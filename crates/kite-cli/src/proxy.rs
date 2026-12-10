//! Proxy mode: one yamux tunnel to the relay and a local listener whose every connection becomes a
//! new stream. The relay speaks SOCKS5 on each stream, so this side never parses it.

use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// Most concurrent streams. The relay closes the whole tunnel past 256 and may keep a stream for
/// up to its connect timeout after this side dropped it, hence the headroom.
pub const MAX_STREAMS: usize = 224;

/// Copy buffer per direction per connection.
const BUF: usize = 16 * 1024;

/// A local client must send its first bytes within this time, or it gives up its slot.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

/// The relay closes a tunnel that carried no stream for 5 minutes (`kite_relay::Config`). An idle
/// proxy would end that way, so a stream is opened and dropped well before then.
const KEEPALIVE: Duration = Duration::from_secs(120);

type OpenRequest = oneshot::Sender<yamux::Stream>;

/// Bytes carried since the session began, as seen at the local connections; clients turn the
/// difference between two readings into a speed.
#[derive(Default)]
pub struct Bytes {
    /// From the computer to the phone.
    pub up: AtomicU64,
    /// From the phone to the computer.
    pub down: AtomicU64,
}

/// A local connection that adds what passes through it to [`Bytes`].
struct Counted {
    inner: TcpStream,
    bytes: Arc<Bytes>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if r.is_ready() {
            let n = (buf.filled().len() - before) as u64;
            self.bytes.up.fetch_add(n, Ordering::Relaxed);
        }
        r
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = r {
            self.bytes.down.fetch_add(n as u64, Ordering::Relaxed);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves local connections from `listener` through a tunnel to the relay until the tunnel fails
/// or `shutdown` completes (`Ok`). `active` tracks the number of open streams and `bytes` what
/// they carry. The listener stays open when this returns, so the caller can serve it through a new
/// tunnel.
pub async fn run<T>(
    tunnel: T,
    listener: &TcpListener,
    active: Arc<AtomicUsize>,
    bytes: Arc<Bytes>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (opener, requests) = mpsc::channel::<OpenRequest>(1);
    let driver = drive(tunnel, requests);
    tokio::pin!(driver, shutdown);
    let mut conns = JoinSet::new();
    loop {
        active.store(conns.len(), Ordering::Relaxed);
        tokio::select! {
            r = &mut driver => return r,
            Some(_) = conns.join_next() => {}
            // At the cap new connections wait in the kernel's accept queue.
            accepted = listener.accept(), if conns.len() < MAX_STREAMS => match accepted {
                Ok((local, _)) => {
                    conns.spawn(pipe(local, opener.clone(), bytes.clone()));
                }
                Err(e) => {
                    eprintln!("kite: accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            () = &mut shutdown => {
                conns.shutdown().await;
                drop(opener);
                // The relay gets a clean close unless it stopped answering.
                let _ = tokio::time::timeout(Duration::from_secs(2), driver).await;
                return Ok(());
            }
        }
    }
}

/// Pipes one local connection into a new stream until both sides are done.
async fn pipe(local: TcpStream, opener: mpsc::Sender<OpenRequest>, bytes: Arc<Bytes>) {
    let _ = local.set_nodelay(true);
    // No stream is opened before the client speaks, so idle connections cannot hold slots forever.
    let mut first = [0u8; 1];
    match tokio::time::timeout(FIRST_BYTE_TIMEOUT, local.peek(&mut first)).await {
        Ok(Ok(n)) if n > 0 => {}
        _ => return,
    }
    let (tx, rx) = oneshot::channel();
    if opener.send(tx).await.is_err() {
        return;
    }
    let Ok(stream) = rx.await else { return };
    let mut stream = stream.compat();
    let mut local = Counted {
        inner: local,
        bytes,
    };
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut local, &mut stream, BUF, BUF).await;
}

/// Runs the yamux client on `tunnel` and opens a stream for each request. Closes the tunnel cleanly
/// once every request sender is gone; an error if the relay closed it or it failed.
async fn drive<T>(tunnel: T, mut requests: mpsc::Receiver<OpenRequest>) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut cfg = yamux::Config::default();
    cfg.set_max_num_streams(MAX_STREAMS);
    // Same per-tunnel limit as the relay: every stream keeps yamux's fixed 256 KiB window.
    cfg.set_max_connection_receive_window(Some(MAX_STREAMS * yamux::DEFAULT_CREDIT as usize));
    let mut conn = yamux::Connection::new(tunnel.compat(), cfg, yamux::Mode::Client);
    let mut waiting: Option<OpenRequest> = None;
    let mut keepalive =
        tokio::time::interval_at(tokio::time::Instant::now() + KEEPALIVE, KEEPALIVE);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut ping = false;
    poll_fn(|cx| loop {
        if keepalive.poll_tick(cx).is_ready() {
            ping = true;
        }
        if ping {
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => {
                    ping = false;
                    // The relay learns of a stream with its first frame, so send a SOCKS5
                    // greeting and close. It restarts the relay's idle timer; its reply is dropped.
                    tokio::spawn(async move {
                        let mut stream = stream.compat();
                        let _ = stream.write_all(&[5, 1, 0]).await;
                        let _ = stream.shutdown().await;
                    });
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Pending => {}
            }
        }
        if waiting.is_none() {
            match requests.poll_recv(cx) {
                Poll::Ready(Some(tx)) => waiting = Some(tx),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {}
            }
        }
        if let Some(tx) = waiting.take() {
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => {
                    let _ = tx.send(stream);
                    continue;
                }
                // The stream cap keeps this below yamux's own limit, so any error is fatal.
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Pending => waiting = Some(tx),
            }
        }
        // Polling inbound is what moves bytes. The relay never opens streams; any it does is dropped.
        match conn.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(_))) => {}
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the relay closed the tunnel",
                )))
            }
            Poll::Pending => return Poll::Pending,
        }
    })
    .await?;
    // shortcut: a relay that hangs but keeps TCP open is not noticed (yamux 0.14 has no keepalive
    // ping), and over USB the adb server keeps its socket open while the phone app is wedged; add
    // a liveness check with the encrypted session layer (#9).
    poll_fn(|cx| conn.poll_close(cx))
        .await
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::task::JoinHandle;

    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// A relay on one end of an in-memory tunnel; the other end is for the client.
    fn relay() -> (DuplexStream, JoinHandle<io::Result<()>>) {
        let (client, server) = duplex(64 * 1024);
        let cfg = kite_relay::Config {
            allow_loopback: true,
            ..kite_relay::Config::default()
        };
        (client, tokio::spawn(kite_relay::serve(server, cfg)))
    }

    struct Proxy {
        addr: SocketAddr,
        active: Arc<AtomicUsize>,
        bytes: Arc<Bytes>,
        stop: oneshot::Sender<()>,
        task: JoinHandle<io::Result<()>>,
    }

    async fn proxy<T>(tunnel: T) -> Proxy
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(Bytes::default());
        let (stop, stopped) = oneshot::channel::<()>();
        let (a, b) = (active.clone(), bytes.clone());
        let task = tokio::spawn(async move {
            run(tunnel, &listener, a, b, async {
                let _ = stopped.await;
            })
            .await
        });
        Proxy {
            addr,
            active,
            bytes,
            stop,
            task,
        }
    }

    /// SOCKS5 greeting and CONNECT to `to` in one write; returns the reply code.
    async fn socks_connect(s: &mut TcpStream, to: SocketAddr) -> u8 {
        let SocketAddr::V4(to) = to else {
            panic!("IPv4 only")
        };
        let mut req = vec![5, 1, 0, 5, 1, 0, 1];
        req.extend_from_slice(&to.ip().octets());
        req.extend_from_slice(&to.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut resp = [0u8; 12];
        s.read_exact(&mut resp).await.unwrap();
        resp[1]
    }

    async fn echoes(s: &mut TcpStream, msg: &[u8]) {
        s.write_all(msg).await.unwrap();
        let mut back = vec![0u8; msg.len()];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(back, msg);
    }

    #[tokio::test]
    async fn pipes_a_local_connection_through_the_relay() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        assert_eq!(socks_connect(&mut s, echo).await, 0);
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let (mut r, mut w) = s.into_split();
        let sent = data.clone();
        let writer = tokio::spawn(async move { w.write_all(&sent).await.unwrap() });
        let mut back = vec![0u8; data.len()];
        r.read_exact(&mut back).await.unwrap();
        writer.await.unwrap();
        assert!(back == data, "echoed bytes differ");
        // The SOCKS5 request and reply count too, so a little more than the payload.
        for counter in [&p.bytes.up, &p.bytes.down] {
            let n = counter.load(Ordering::Relaxed);
            assert!((300_000..300_100).contains(&n), "{n}");
        }
    }

    #[tokio::test]
    async fn holds_connections_past_the_cap_until_a_stream_frees() {
        let echo = echo_server().await;
        let (tunnel, relay) = relay();
        let p = proxy(tunnel).await;
        let mut open = Vec::new();
        for _ in 0..MAX_STREAMS {
            let mut s = TcpStream::connect(p.addr).await.unwrap();
            assert_eq!(socks_connect(&mut s, echo).await, 0);
            open.push(s);
        }
        assert_eq!(p.active.load(Ordering::Relaxed), MAX_STREAMS);

        // One more connects in the kernel but gets no stream yet.
        let mut extra = TcpStream::connect(p.addr).await.unwrap();
        let waiting =
            tokio::time::timeout(Duration::from_millis(300), socks_connect(&mut extra, echo));
        assert!(waiting.await.is_err(), "served past the cap");

        // Its request is already sent; closing one stream lets it through.
        let mut first = open.remove(0);
        first.shutdown().await.unwrap();
        let mut resp = [0u8; 12];
        extra.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp[1], 0);
        echoes(&mut extra, b"after the cap").await;
        echoes(&mut open[0], b"tunnel still up").await;
        assert!(!relay.is_finished(), "relay closed the tunnel");
    }

    #[tokio::test(start_paused = true)]
    async fn drops_a_silent_local_client() {
        let (tunnel, _relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        let mut buf = [0u8; 1];
        // The paused clock jumps past the first-byte timeout while nothing else can run.
        assert!(matches!(s.read(&mut buf).await, Ok(0) | Err(_)));
        // The run loop refreshes `active` when it collects the finished connection, a pass after
        // the client sees the close; wait for that, not for a guess of how long it takes.
        let gone = async {
            while p.active.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(1), gone)
                .await
                .is_ok(),
            "the dropped client still counts as active"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_tunnel_outlives_the_relays_idle_timeout() {
        let (tunnel, relay) = relay();
        let p = proxy(tunnel).await;
        // The relay's idle timeout is 5 minutes; the clock is paused, so this takes no real time.
        tokio::time::sleep(Duration::from_secs(1000)).await;
        assert!(!relay.is_finished(), "the relay closed an idle tunnel");
        assert!(!p.task.is_finished(), "the proxy ended");
    }

    #[tokio::test]
    async fn ends_when_the_relay_closes_the_tunnel() {
        let (tunnel, relay) = duplex(1024);
        let p = proxy(tunnel).await;
        drop(relay);
        assert!(p.task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn shutdown_closes_the_tunnel_cleanly() {
        let echo = echo_server().await;
        let (tunnel, relay) = relay();
        let p = proxy(tunnel).await;
        let mut s = TcpStream::connect(p.addr).await.unwrap();
        assert_eq!(socks_connect(&mut s, echo).await, 0);
        p.stop.send(()).unwrap();
        p.task.await.unwrap().unwrap();
        // The relay sees the tunnel end and the local connection is closed.
        relay.await.unwrap().unwrap();
        let mut buf = [0u8; 1];
        assert!(matches!(s.read(&mut buf).await, Ok(0) | Err(_)));
    }

    /// Throughput of the whole pipeline on loopback, with no phone: client -> proxy -> yamux ->
    /// Noise -> TCP (as adb forward) -> Noise -> relay -> SOCKS5 -> a local source or sink. The
    /// relay and the targets each get their own thread, as the phone and the internet would.
    /// `cargo test --release -p kite-cli bench_pipeline -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_pipeline() {
        use kite_relay::noise::{self, StaticKey};
        use std::time::Instant;

        const TOTAL: usize = 512 << 20;
        fn rt() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        }
        fn thread<F: Future<Output = ()> + Send + 'static>(f: F) {
            std::thread::spawn(move || rt().block_on(f));
        }

        // Targets: one sends TOTAL bytes per connection, the other reads to the end.
        let (tx, rx) = std::sync::mpsc::channel();
        thread(async move {
            let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((source.local_addr().unwrap(), sink.local_addr().unwrap()))
                .unwrap();
            loop {
                tokio::select! {
                    Ok((mut s, _)) = source.accept() => { tokio::spawn(async move {
                        let chunk = vec![7u8; 64 * 1024];
                        let mut n = 0;
                        while n < TOTAL {
                            if s.write_all(&chunk).await.is_err() { return; }
                            n += chunk.len();
                        }
                    }); }
                    Ok((mut s, _)) = sink.accept() => { tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
                    }); }
                }
            }
        });
        let (source, sink) = rx.recv().unwrap();

        // The phone: Noise responder and relay on one thread.
        let (tx, rx) = std::sync::mpsc::channel();
        thread(async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            let (s, _) = l.accept().await.unwrap();
            s.set_nodelay(true).unwrap();
            let key = StaticKey::generate().unwrap();
            let (session, _) = noise::accept(s, &key).await.unwrap();
            let cfg = kite_relay::Config {
                allow_loopback: true,
                ..kite_relay::Config::default()
            };
            let _ = kite_relay::serve(session, cfg).await;
        });
        let phone = rx.recv().unwrap();

        rt().block_on(async move {
            let s = TcpStream::connect(phone).await.unwrap();
            s.set_nodelay(true).unwrap();
            let key = StaticKey::generate().unwrap();
            let (session, _) = noise::connect(s, &key, |_| true).await.unwrap();
            let p = proxy(session).await;
            for (name, conns) in [("1 connection", 1), ("4 connections", 4)] {
                for down in [true, false] {
                    let each = TOTAL / conns;
                    let start = Instant::now();
                    let mut set = JoinSet::new();
                    for _ in 0..conns {
                        let addr = p.addr;
                        set.spawn(async move {
                            let mut s = TcpStream::connect(addr).await.unwrap();
                            assert_eq!(
                                socks_connect(&mut s, if down { source } else { sink }).await,
                                0
                            );
                            let mut buf = vec![0u8; 64 * 1024];
                            let mut n = 0;
                            while n < each {
                                let k = buf.len().min(each - n);
                                if down {
                                    n += s.read(&mut buf[..k]).await.unwrap();
                                } else {
                                    s.write_all(&buf[..k]).await.unwrap();
                                    n += k;
                                }
                            }
                        });
                    }
                    while set.join_next().await.is_some() {}
                    let secs = start.elapsed().as_secs_f64();
                    let mbps = (each * conns) as f64 * 8.0 / secs / 1e6;
                    let dir = if down { "down" } else { "up" };
                    println!("{name:>14} {dir:>4}: {mbps:8.0} Mbit/s");
                }
            }
        });
    }
}
