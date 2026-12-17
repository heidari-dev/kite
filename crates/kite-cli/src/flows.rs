//! What tun2proxy's flows get, the same on every OS: limits, how the daemon learns the cap was hit,
//! and the way to the proxy.

use crate::proxy::{flow, Flow};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tun2proxy::{Args, Connector, ProxyParameters, ProxyStream};

/// tun2proxy wants an address for its proxy, though [`connector`] is what it uses. TEST-NET-1
/// (RFC 5737) never routes, so a dial past the connector would fail, not leak.
const NO_ADDRESS: &str = "socks5://192.0.2.1:1080";

/// Idle seconds before a UDP flow ends. tun2proxy's 10 s drops replies to a nested WireGuard
/// (25 s keepalive) or OpenVPN; the relay keeps idle UDP for 60 s, so the two now agree.
const UDP_TIMEOUT: u64 = 60;
/// Streams to the relay that carry all UDP except DNS (tun2proxy's own default).
const UDPGW_CONNECTIONS: usize = 5;
/// Each TCP flow and each DNS query takes one proxy stream; udpgw and the proxy's keepalive take
/// the rest. Kept under the proxy's cap so a new flow is refused here, where it is counted.
const MAX_SESSIONS: usize = crate::proxy::MAX_STREAMS - UDPGW_CONNECTIONS - 1;

/// Flows refused at the cap since the tunnel started.
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// Catches tun2proxy's warning for a refused flow; it is the only sign it gives.
struct Watch;

impl log::Log for Watch {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Warn && m.target().starts_with("tun2proxy")
    }

    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata())
            && r.args().to_string().starts_with("Too many sessions")
            && REFUSED.fetch_add(1, Ordering::Relaxed) == 0
        {
            eprintln!("kite: {} flow limit reached ({MAX_SESSIONS}); new connections wait for old ones to close", crate::session::stamp());
        }
    }

    fn flush(&self) {}
}

/// Streams to the proxy that end in `flows`, in memory. A VPN client that closes the TCP connections
/// of other programs finds none here, and no program can connect to what is not a port.
pub fn connector(flows: mpsc::Sender<Flow>) -> Connector {
    Arc::new(move || {
        let flows = flows.clone();
        Box::pin(async move {
            // Waits for a turn before it takes any memory.
            let turn = flows
                .reserve()
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::ConnectionRefused))?;
            let (theirs, ours) = flow();
            turn.send(ours);
            Ok(Box::new(theirs) as ProxyStream)
        })
    })
}

/// Sets the limits on a tunnel about to start and clears the count.
pub fn limit(args: &mut Args) -> io::Result<()> {
    args.proxy(ProxyParameters::try_from(NO_ADDRESS).map_err(io::Error::other)?);
    args.udpgw_connections(UDPGW_CONNECTIONS);
    args.udp_timeout = UDP_TIMEOUT;
    args.max_sessions = MAX_SESSIONS;
    REFUSED.store(0, Ordering::Relaxed);
    // Fails only when a logger is already set, which is then this one.
    if log::set_logger(&Watch).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    Ok(())
}

pub fn refused() -> u64 {
    REFUSED.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{PacketBuilder, SlicedPacket, TcpHeader, TransportSlice};
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use tun2proxy::CancellationToken;

    #[test]
    fn refused_flows_are_counted() {
        let mut args = Args::default();
        limit(&mut args).unwrap();
        assert_eq!((args.udp_timeout, args.max_sessions), (60, 986));
        log::warn!(target: "tun2proxy", "Too many sessions that over 986, dropping new session");
        log::warn!(target: "tun2proxy", "something else");
        log::warn!(target: "other", "Too many sessions");
        assert_eq!(refused(), 1);
        limit(&mut args).unwrap();
        assert_eq!(refused(), 0);
    }

    /// An adapter made of two queues of packets.
    struct Adapter {
        from_computer: mpsc::UnboundedReceiver<Vec<u8>>,
        to_computer: mpsc::UnboundedSender<Vec<u8>>,
    }

    impl AsyncRead for Adapter {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.from_computer.poll_recv(cx) {
                Poll::Ready(Some(p)) => buf.put_slice(&p),
                Poll::Ready(None) => {}
                Poll::Pending => return Poll::Pending,
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Adapter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let _ = self.to_computer.send(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The computer's side of one TCP connection to 203.0.113.5:80, packet by packet.
    struct Client {
        to_stack: mpsc::UnboundedSender<Vec<u8>>,
        from_stack: mpsc::UnboundedReceiver<Vec<u8>>,
        seq: u32,
        ack: u32,
    }

    impl Client {
        fn send(&mut self, flags: impl Fn(&mut TcpHeader), data: &[u8]) {
            let mut tcp = TcpHeader::new(40000, 80, self.seq, 65535);
            tcp.acknowledgment_number = self.ack;
            flags(&mut tcp);
            self.seq += data.len() as u32 + u32::from(tcp.syn);
            let mut p = Vec::new();
            PacketBuilder::ipv4([198, 18, 0, 1], [203, 0, 113, 5], 64)
                .tcp_header(tcp)
                .write(&mut p, data)
                .unwrap();
            self.to_stack.send(p).unwrap();
        }

        async fn connect(&mut self) {
            self.send(|t| t.syn = true, &[]);
            let reply = self.from_stack.recv().await.unwrap();
            let reply = SlicedPacket::from_ip(&reply).unwrap();
            let Some(TransportSlice::Tcp(t)) = reply.transport else {
                panic!("not TCP")
            };
            assert!(t.syn() && t.ack());
            self.ack = t.sequence_number() + 1;
            self.send(|t| t.ack = true, &[]);
        }
    }

    impl Client {
        /// Takes the next data and acknowledges it.
        async fn data(&mut self) -> Vec<u8> {
            loop {
                let packet = soon(self.from_stack.recv()).await.unwrap();
                let packet = SlicedPacket::from_ip(&packet).unwrap();
                if let Some(TransportSlice::Tcp(t)) = packet.transport {
                    if !t.payload().is_empty() {
                        self.ack = t.sequence_number() + t.payload().len() as u32;
                        self.send(|t| t.ack = true, &[]);
                        return t.payload().to_vec();
                    }
                }
            }
        }
    }

    /// A program's connection through tun2proxy, and the proxy's end of its flow after the SOCKS
    /// handshake.
    async fn connected() -> (Client, Flow, CancellationToken) {
        let (to_stack, from_computer) = mpsc::unbounded_channel();
        let (to_computer, from_stack) = mpsc::unbounded_channel();
        let adapter = Adapter {
            from_computer,
            to_computer,
        };
        let mut args = Args::default();
        limit(&mut args).unwrap();
        let (tx, mut flows) = mpsc::channel(1);
        let stop = CancellationToken::new();
        let run = tun2proxy::run_with(adapter, 1500, args, Some(connector(tx)), stop.clone());
        tokio::spawn(run);
        let mut client = Client {
            to_stack,
            from_stack,
            seq: 1000,
            ack: 0,
        };
        client.connect().await;
        let mut flow = flows.recv().await.unwrap();
        let mut greeting = [0; 5];
        flow.stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[..3], [5, 3, 0]);
        flow.stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        flow.stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [5, 1, 0, 1, 203, 0, 113, 5, 0, 80]);
        // The reply, and the target's first bytes right behind it.
        let granted = [&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], b"220 ready"].concat();
        flow.stream.write_all(&granted).await.unwrap();
        assert_eq!(client.data().await, b"220 ready");
        client.send(|t| (t.ack, t.psh) = (true, true), b"hello");
        let mut hello = [0; 5];
        flow.stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        (client, flow, stop)
    }

    async fn soon<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(2), f)
            .await
            .expect("too late")
    }

    #[tokio::test]
    async fn a_reset_connection_ends_its_flow_at_once() {
        let (mut client, flow, _stop) = connected().await;
        client.send(|t| (t.rst, t.ack) = (true, true), &[]);
        soon(flow.gone).await.unwrap_err();
    }

    #[tokio::test]
    async fn a_half_closed_connection_keeps_its_flow_until_it_is_reset() {
        let (mut client, mut flow, _stop) = connected().await;
        client.send(|t| (t.fin, t.ack) = (true, true), &[]);
        client.seq += 1;
        // The end of the program's data comes through, and the flow stays for the answer.
        assert_eq!(soon(flow.stream.read(&mut [0; 1])).await.unwrap(), 0);
        let more = tokio::time::timeout(Duration::from_millis(300), &mut flow.gone);
        assert!(more.await.is_err(), "a half-closed flow ended");
        client.send(|t| (t.rst, t.ack) = (true, true), &[]);
        soon(flow.gone).await.unwrap_err();
    }

    /// The target finishes first and the program's upload is still on its way when the stack has
    /// forgotten the connection.
    #[tokio::test]
    async fn an_orderly_end_delivers_a_held_up_upload() {
        let (mut client, mut flow, _stop) = connected().await;
        flow.stream.shutdown().await.unwrap();
        let fin = loop {
            let packet = soon(client.from_stack.recv()).await.unwrap();
            let packet = SlicedPacket::from_ip(&packet).unwrap();
            match packet.transport {
                Some(TransportSlice::Tcp(t)) if t.fin() => break t.sequence_number(),
                _ => {}
            }
        };
        client.ack = fin + 1;
        client.send(|t| t.ack = true, &[]);
        // More than the 16 KiB a flow holds, within the stack's window, and nothing reads it yet.
        const SIZE: usize = 13 * 1400;
        for _ in 0..13 {
            client.send(|t| (t.ack, t.psh) = (true, true), &[7; 1400]);
        }
        client.send(|t| (t.fin, t.ack) = (true, true), &[]);
        // Past the stack's TIME_WAIT of 2 s.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let mut got = Vec::new();
        soon(flow.stream.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got.len(), SIZE);
    }

    /// A name lookup is one question and one answer. It must not keep its place among the flows for
    /// as long as a UDP flow may be idle.
    #[tokio::test]
    async fn a_lookup_ends_soon_after_its_answer() {
        let (to_stack, from_computer) = mpsc::unbounded_channel();
        let (to_computer, mut from_stack) = mpsc::unbounded_channel();
        let adapter = Adapter {
            from_computer,
            to_computer,
        };
        let mut args = Args::default();
        args.dns(tun2proxy::ArgDns::OverTcp);
        limit(&mut args).unwrap();
        let (tx, mut flows) = mpsc::channel(1);
        let stop = CancellationToken::new();
        tokio::spawn(tun2proxy::run_with(
            adapter,
            1500,
            args,
            Some(connector(tx)),
            stop.clone(),
        ));
        // "example.com", type A.
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let mut p = Vec::new();
        PacketBuilder::ipv4([198, 18, 0, 1], [1, 1, 1, 1], 64)
            .udp(50000, 53)
            .write(&mut p, query)
            .unwrap();
        to_stack.send(p).unwrap();
        let mut flow = soon(flows.recv()).await.unwrap();
        let mut greeting = [0; 5];
        soon(flow.stream.read_exact(&mut greeting)).await.unwrap();
        flow.stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        flow.stream.read_exact(&mut request).await.unwrap();
        flow.stream
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut asked = vec![0; 2 + query.len()];
        soon(flow.stream.read_exact(&mut asked)).await.unwrap();
        let mut answer = asked.clone();
        answer[4] |= 0x80;
        flow.stream.write_all(&answer).await.unwrap();
        assert!(soon(from_stack.recv()).await.is_some());
        let end = tokio::time::timeout(Duration::from_secs(5), flow.gone).await;
        assert!(end.is_ok(), "an answered lookup still holds its flow");
    }

    #[tokio::test]
    async fn a_stopped_tunnel_drops_its_flows() {
        let (_client, flow, stop) = connected().await;
        stop.cancel();
        soon(flow.gone).await.unwrap_err();
    }
}
