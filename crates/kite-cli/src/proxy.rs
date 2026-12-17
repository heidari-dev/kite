//! One yamux tunnel to the relay, in which every local connection becomes a new stream. In proxy mode
//! they come to a local port; in TUN mode tun2proxy hands them over in memory. The relay speaks
//! SOCKS5 on each stream, so this side never parses it.

use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// Most concurrent streams, with a phone that takes as many. The relay may keep a stream for a moment
/// after this side dropped it, hence the headroom.
pub const MAX_STREAMS: usize = kite_relay::MAX_STREAMS - HEADROOM;
const HEADROOM: usize = 32;

/// The cap until the phone says what it takes: older ones close the whole tunnel past 256.
const OLD_PHONE: usize = 256 - HEADROOM;

/// Copy buffer per direction per connection, and what an in-memory flow holds per direction.
const BUF: usize = 16 * 1024;

/// A local client must send its first bytes within this time, or it gives up its slot.
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(10);

/// What a program sent before it ended in order gets this long to reach the relay.
const LINGER: Duration = Duration::from_secs(5);

/// The relay closes a tunnel that carried no stream for 5 minutes (`kite_relay::Config`). An idle
/// proxy would end that way, so a stream is opened and dropped well before then.
const KEEPALIVE: Duration = Duration::from_secs(120);

type OpenRequest = oneshot::Sender<yamux::Stream>;

/// Bytes carried since the session began, as seen at the streams to the relay; clients turn the
/// difference between two readings into a speed.
#[derive(Default)]
pub struct Bytes {
    /// From the computer to the phone.
    pub up: AtomicU64,
    /// From the phone to the computer.
    pub down: AtomicU64,
}

/// Where local connections come from.
pub enum Source {
    /// Programs that connect to this port.
    Port(TcpListener),
    /// Flows from [`flow`], in memory.
    Flows(mpsc::Receiver<Flow>),
}

impl Source {
    async fn accept(&mut self) -> io::Result<Local> {
        match self {
            Self::Port(listener) => {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Local::Port(stream))
            }
            Self::Flows(flows) => match flows.recv().await {
                Some(flow) => Ok(Local::Flow(flow)),
                // The TUN side ended; the caller's shutdown follows.
                None => std::future::pending().await,
            },
        }
    }

    /// Closes local connections as they come, so programs fail at once while nothing carries them.
    pub async fn refuse(&mut self) -> Infallible {
        loop {
            match self.accept().await {
                Ok(local) => drop(local),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
}

enum Local {
    Port(TcpStream),
    Flow(Flow),
}

/// This side of an in-memory flow, for [`Source::Flows`].
pub struct Flow {
    pub stream: DuplexStream,
    /// Completes when the other side is dropped.
    pub gone: oneshot::Receiver<Infallible>,
}

/// The program's side of an in-memory flow. Dropped before the target's end of stream, it is a reset
/// connection: the flow ends at once, whatever the target does.
#[derive(Debug)]
pub struct FlowStream {
    inner: DuplexStream,
    _gone: oneshot::Sender<Infallible>,
}

/// A new in-memory flow.
pub fn flow() -> (FlowStream, Flow) {
    let (inner, stream) = tokio::io::duplex(BUF);
    let (_gone, gone) = oneshot::channel();
    (FlowStream { inner, _gone }, Flow { stream, gone })
}

impl AsyncRead for FlowStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FlowStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A stream to the relay that adds what passes through it to [`Bytes`].
struct Counted<T> {
    inner: T,
    bytes: Arc<Bytes>,
    /// The target sent everything.
    ended: Arc<AtomicBool>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if r.is_ready() {
            let n = (buf.filled().len() - before) as u64;
            self.bytes.down.fetch_add(n, Ordering::Relaxed);
            if n == 0 && matches!(r, Poll::Ready(Ok(()))) {
                self.ended.store(true, Ordering::Relaxed);
            }
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = r {
            self.bytes.up.fetch_add(n as u64, Ordering::Relaxed);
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

/// Serves local connections from `source` through a tunnel to the relay until the tunnel fails
/// or `shutdown` completes (`Ok`). `active` tracks the number of open streams and `bytes` what
/// they carry. The source stays open when this returns, so the caller can serve it through a new
/// tunnel.
pub async fn run<T>(
    tunnel: T,
    source: &mut Source,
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
    let cap = Arc::new(AtomicUsize::new(OLD_PHONE));
    let (asker, answer) = (opener.clone(), cap.clone());
    conns.spawn(async move {
        if let Some(limit) = ask_limit(asker).await {
            let limit = limit.saturating_sub(HEADROOM);
            answer.store(limit.clamp(1, MAX_STREAMS), Ordering::Relaxed);
        }
    });
    loop {
        active.store(conns.len(), Ordering::Relaxed);
        tokio::select! {
            r = &mut driver => return r,
            Some(_) = conns.join_next() => {}
            // At the cap new connections wait: in the kernel's accept queue, or in tun2proxy.
            accepted = source.accept(), if conns.len() < cap.load(Ordering::Relaxed) => match accepted {
                Ok(local) => {
                    let (opener, bytes) = (opener.clone(), bytes.clone());
                    match local {
                        Local::Port(s) => conns.spawn(pipe(s, None, opener, bytes)),
                        Local::Flow(f) => conns.spawn(pipe(f.stream, Some(f.gone), opener, bytes)),
                    };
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

/// Asks the phone how many streams it takes; `None` from one that does not know the question.
async fn ask_limit(opener: mpsc::Sender<OpenRequest>) -> Option<usize> {
    let ask = async {
        let (tx, rx) = oneshot::channel();
        opener.send(tx).await.ok()?;
        let mut s = rx.await.ok()?.compat();
        let SocketAddr::V4(to) = kite_relay::LIMIT_ADDR else {
            return None;
        };
        let mut request = vec![5, 1, 0, 5, 1, 0, 1];
        request.extend_from_slice(&to.ip().octets());
        request.extend_from_slice(&to.port().to_be_bytes());
        s.write_all(&request).await.ok()?;
        let mut reply = [0; 12];
        s.read_exact(&mut reply).await.ok()?;
        (reply[3] == 0 && reply[5] == 1 && reply[6..10] == to.ip().octets())
            .then(|| usize::from(u16::from_be_bytes([reply[10], reply[11]])))
    };
    tokio::time::timeout(Duration::from_secs(15), ask)
        .await
        .ok()?
}

/// Pipes one local connection into a new stream until both sides are done, or the program is `gone`.
async fn pipe<L>(
    mut local: L,
    gone: Option<oneshot::Receiver<Infallible>>,
    opener: mpsc::Sender<OpenRequest>,
    bytes: Arc<Bytes>,
) where
    L: AsyncRead + AsyncWrite + Unpin,
{
    // No stream is opened before the client speaks, so idle connections cannot hold slots forever.
    let mut first = [0u8; 512];
    let n = match tokio::time::timeout(FIRST_BYTE_TIMEOUT, local.read(&mut first)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let (tx, rx) = oneshot::channel();
    if opener.send(tx).await.is_err() {
        return;
    }
    let Ok(stream) = rx.await else { return };
    let ended = Arc::new(AtomicBool::new(false));
    let mut stream = Counted {
        inner: stream.compat(),
        bytes,
        ended: ended.clone(),
    };
    let copy = async {
        stream.write_all(&first[..n]).await?;
        stream.flush().await?;
        tokio::io::copy_bidirectional_with_sizes(&mut local, &mut stream, BUF, BUF).await
    };
    tokio::pin!(copy);
    let gone = async {
        match gone {
            Some(gone) => drop(gone.await),
            // A TCP connection reports its own end.
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        // First: a reset also ends the program's data. If `copy` saw that end before, it would pass on
        // an orderly one, and the phone would keep the connection for a target that says nothing.
        biased;
        () = gone => {}
        _ = &mut copy => return,
    }
    // A program that ends in order stays for the target's end of stream. After that it may leave with
    // data still on its way; before that it was reset, and nothing of it goes on.
    if ended.load(Ordering::Relaxed) {
        let _ = tokio::time::timeout(LINGER, copy).await;
    }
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

    /// What a phone that takes 256 leaves.
    const CAP: usize = 224;
    use tokio::io::duplex;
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
            max_streams: CAP + HEADROOM,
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
        serve(tunnel, Source::Port(listener), addr)
    }

    /// TUN mode's proxy, and where its flows go in.
    fn flow_proxy<T>(tunnel: T) -> (Proxy, mpsc::Sender<Flow>)
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(1);
        let nowhere = SocketAddr::from(([0, 0, 0, 0], 0));
        (serve(tunnel, Source::Flows(rx), nowhere), tx)
    }

    fn serve<T>(tunnel: T, mut source: Source, addr: SocketAddr) -> Proxy
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let active = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(Bytes::default());
        let (stop, stopped) = oneshot::channel::<()>();
        let (a, b) = (active.clone(), bytes.clone());
        let task = tokio::spawn(async move {
            run(tunnel, &mut source, a, b, async {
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
    async fn socks_connect<S>(s: &mut S, to: SocketAddr) -> u8
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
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

    async fn echoes<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, msg: &[u8]) {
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
        for _ in 0..CAP {
            let mut s = TcpStream::connect(p.addr).await.unwrap();
            assert_eq!(socks_connect(&mut s, echo).await, 0);
            open.push(s);
        }
        assert_eq!(p.active.load(Ordering::Relaxed), CAP);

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

    /// Opens an in-memory flow to `to`.
    async fn open_flow(flows: &mpsc::Sender<Flow>, to: SocketAddr) -> FlowStream {
        let (mut s, ours) = flow();
        flows.send(ours).await.unwrap();
        assert_eq!(socks_connect(&mut s, to).await, 0);
        s
    }

    async fn until_idle(p: &Proxy, within: Duration) {
        let idle = async {
            while p.active.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let r = tokio::time::timeout(within, idle).await;
        assert!(r.is_ok(), "a flow is still open");
    }

    #[tokio::test]
    async fn carries_a_flow_in_memory() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let s = open_flow(&flows, echo).await;
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let (mut r, mut w) = tokio::io::split(s);
        let sent = data.clone();
        let writer = tokio::spawn(async move { w.write_all(&sent).await.unwrap() });
        let mut back = vec![0u8; data.len()];
        r.read_exact(&mut back).await.unwrap();
        writer.await.unwrap();
        assert!(back == data, "echoed bytes differ");
        for counter in [&p.bytes.up, &p.bytes.down] {
            let n = counter.load(Ordering::Relaxed);
            assert!((300_000..300_100).contains(&n), "{n}");
        }
    }

    /// A VPN client closes a program's connection so that nothing of it goes on outside the VPN.
    #[tokio::test]
    async fn a_dropped_flow_ends_at_once_while_the_target_is_silent() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, to).await;
        s.write_all(b"hello").await.unwrap();
        let (mut remote, _) = target.accept().await.unwrap();
        let mut buf = [0u8; 5];
        remote.read_exact(&mut buf).await.unwrap();

        drop(s);
        until_idle(&p, Duration::from_secs(1)).await;
        let end = tokio::time::timeout(Duration::from_secs(1), remote.read(&mut buf)).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "the target was not told");
    }

    /// The same while the target reads nothing, so data is stuck on the way to it.
    #[tokio::test]
    async fn a_dropped_flow_ends_at_once_while_its_data_is_stuck() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, to).await;
        let _remote = target.accept().await.unwrap();
        let chunk = [0u8; 16 * 1024];
        while tokio::time::timeout(Duration::from_millis(300), s.write_all(&chunk))
            .await
            .is_ok()
        {}
        drop(s);
        until_idle(&p, Duration::from_secs(1)).await;
    }

    /// The target ends first, reads slowly, and the program leaves as soon as it sent everything.
    #[tokio::test]
    async fn an_orderly_end_delivers_everything() {
        const SIZE: usize = 1 << 20;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, to).await;
        let (mut remote, _) = target.accept().await.unwrap();
        remote.shutdown().await.unwrap();
        assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
        let program = tokio::spawn(async move {
            s.write_all(&vec![7; SIZE]).await.unwrap();
            s.shutdown().await.unwrap();
        });
        let mut got = 0;
        let mut buf = vec![0; 64 * 1024];
        loop {
            match remote.read(&mut buf).await.unwrap() {
                0 => break,
                n => got += n,
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        program.await.unwrap();
        assert_eq!(got, SIZE);
        until_idle(&p, Duration::from_secs(1)).await;
    }

    /// tun2proxy ends the program's data also when the connection was reset, and then drops the flow.
    #[tokio::test]
    async fn a_shut_down_flow_that_is_dropped_ends_at_once() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        // A silent target, with nothing on its way and with data stuck on it.
        for stuck in [false, true] {
            let mut s = open_flow(&flows, to).await;
            let _remote = target.accept().await.unwrap();
            let chunk = [0u8; 16 * 1024];
            while stuck
                && tokio::time::timeout(Duration::from_millis(300), s.write_all(&chunk))
                    .await
                    .is_ok()
            {}
            s.shutdown().await.unwrap();
            drop(s);
            until_idle(&p, Duration::from_secs(1)).await;
        }
    }

    /// Browsers and VPN clients reset connections all the time, often while the target says nothing.
    /// The phone must not keep them, or it runs into its stream limit and ends the whole tunnel.
    #[tokio::test]
    async fn resets_do_not_use_up_the_phones_streams() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut remotes = Vec::new();
        for i in 0..400 {
            let (mut s, ours) = flow();
            flows.send(ours).await.unwrap();
            let open = tokio::time::timeout(Duration::from_secs(5), async {
                s.write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1]).await?;
                s.write_all(&to.port().to_be_bytes()).await?;
                s.read_exact(&mut [0; 12]).await
            });
            assert!(
                matches!(open.await, Ok(Ok(_))),
                "the tunnel ended after {i} resets"
            );
            remotes.push(target.accept().await.unwrap().0);
            drop(s);
        }
        // The phone let go of every target, though none of them said anything.
        for mut r in remotes {
            let end = tokio::time::timeout(Duration::from_secs(5), r.read(&mut [0; 1])).await;
            assert!(
                matches!(end, Ok(Ok(0) | Err(_))),
                "a reset connection is still open"
            );
        }
        assert!(!p.task.is_finished());
    }

    #[tokio::test]
    async fn a_program_that_stops_reading_holds_back_only_its_own_flow() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let (_p, flows) = flow_proxy(tunnel);
        // It writes but never reads, until nothing more is taken from it.
        let mut stuck = open_flow(&flows, echo).await;
        let chunk = [0u8; 16 * 1024];
        while tokio::time::timeout(Duration::from_millis(300), stuck.write_all(&chunk))
            .await
            .is_ok()
        {}
        let mut other = open_flow(&flows, echo).await;
        let other = tokio::time::timeout(Duration::from_secs(5), echoes(&mut other, &[1; 100_000]));
        assert!(other.await.is_ok(), "a stuck flow blocked another one");
    }

    /// A browser and a VPN client together open more than the 224 that older phones allow.
    #[tokio::test]
    async fn a_phone_that_takes_more_gets_more() {
        let echo = echo_server().await;
        let (client, server) = duplex(64 * 1024);
        let cfg = kite_relay::Config {
            allow_loopback: true,
            max_streams: 300 + HEADROOM,
            ..kite_relay::Config::default()
        };
        tokio::spawn(kite_relay::serve(server, cfg));
        let (_p, flows) = flow_proxy(client);
        let mut open = Vec::new();
        for i in 0..300 {
            let s = tokio::time::timeout(Duration::from_secs(5), open_flow(&flows, echo)).await;
            open.push(s.unwrap_or_else(|_| panic!("connection {i} was not taken")));
        }
    }

    #[tokio::test]
    async fn flows_past_the_cap_wait_outside() {
        let echo = echo_server().await;
        let (tunnel, _relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut open = Vec::new();
        for _ in 0..CAP {
            open.push(open_flow(&flows, echo).await);
        }
        assert_eq!(p.active.load(Ordering::Relaxed), CAP);
        let extra = tokio::spawn(async move { open_flow(&flows, echo).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!extra.is_finished(), "served past the cap");
        open.pop();
        let mut extra = extra.await.unwrap();
        echoes(&mut extra, b"after the cap").await;
    }

    #[tokio::test(start_paused = true)]
    async fn drops_a_silent_flow() {
        let (tunnel, _relay) = relay();
        let (_p, flows) = flow_proxy(tunnel);
        let (mut s, ours) = flow();
        flows.send(ours).await.unwrap();
        let start = tokio::time::Instant::now();
        assert!(matches!(s.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
        assert!(start.elapsed() >= FIRST_BYTE_TIMEOUT);
    }

    /// With the link gone nothing carries a flow, and nothing else may.
    #[tokio::test]
    async fn flows_fail_closed_without_a_link() {
        let echo = echo_server().await;
        let (tunnel, relay) = relay();
        let (p, flows) = flow_proxy(tunnel);
        let mut s = open_flow(&flows, echo).await;
        relay.abort();
        assert!(p.task.await.unwrap().is_err());
        let end = tokio::time::timeout(Duration::from_secs(1), s.read(&mut [0u8; 1])).await;
        assert!(
            matches!(end, Ok(Ok(0) | Err(_))),
            "an open flow outlived the link"
        );
        assert!(s.write_all(b"x").await.is_err());
        // Between two tunnels.
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move { Source::Flows(rx).refuse().await });
        let (mut s, ours) = flow();
        tx.send(ours).await.unwrap();
        assert!(matches!(s.read(&mut [0u8; 1]).await, Ok(0) | Err(_)));
    }

    /// Throughput of the whole pipeline on loopback, with no phone: client (over
    /// a local port, then in memory) -> proxy -> yamux ->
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
            let key = StaticKey::generate().unwrap();
            while let Ok((s, _)) = l.accept().await {
                s.set_nodelay(true).unwrap();
                let (session, _) = noise::accept(s, &key).await.unwrap();
                let cfg = kite_relay::Config {
                    allow_loopback: true,
                    ..kite_relay::Config::default()
                };
                let _ = kite_relay::serve(session, cfg).await;
            }
        });
        let phone = rx.recv().unwrap();

        for memory in [false, true] {
            rt().block_on(async move {
                let s = TcpStream::connect(phone).await.unwrap();
                s.set_nodelay(true).unwrap();
                let key = StaticKey::generate().unwrap();
                let (session, _) = noise::connect(s, &key, |_| true).await.unwrap();
                let (p, flows) = if memory {
                    let (p, flows) = flow_proxy(session);
                    (p, Some(flows))
                } else {
                    (proxy(session).await, None)
                };
                let way = if memory { "memory" } else { "port" };
                for (name, conns) in [("1 connection", 1), ("4 connections", 4)] {
                    for down in [true, false] {
                        let each = TOTAL / conns;
                        let start = Instant::now();
                        let mut set = JoinSet::new();
                        for _ in 0..conns {
                            let (addr, flows) = (p.addr, flows.clone());
                            let to = if down { source } else { sink };
                            set.spawn(async move {
                                match flows {
                                    Some(flows) => {
                                        let s = open_flow(&flows, to).await;
                                        transfer(s, down, each).await;
                                    }
                                    None => {
                                        let mut s = TcpStream::connect(addr).await.unwrap();
                                        assert_eq!(socks_connect(&mut s, to).await, 0);
                                        transfer(s, down, each).await;
                                    }
                                }
                            });
                        }
                        while set.join_next().await.is_some() {}
                        let secs = start.elapsed().as_secs_f64();
                        let mbps = (each * conns) as f64 * 8.0 / secs / 1e6;
                        let dir = if down { "down" } else { "up" };
                        println!("{way:>6} {name:>14} {dir:>4}: {mbps:8.0} Mbit/s");
                    }
                }
            });
        }
    }

    async fn transfer<S>(mut s: S, down: bool, each: usize)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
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
    }
}
