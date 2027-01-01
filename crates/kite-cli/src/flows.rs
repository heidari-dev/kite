//! What tun2proxy's flows get, the same on every OS: limits, how the daemon learns the cap was hit,
//! and the way to the proxy.

use crate::proxy::{flow, Flow};
use kite_link::connects::Connects;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tun2proxy::{Args, Connector, OnConnect, ProxyParameters, ProxyStream};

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

/// Has every program's connect answered the way the phone's went, and its connection end the way the
/// target's did. A flow that ends before that, by the
/// cap, a lost link or a stop, is a refused one.
pub fn answers(connects: Arc<Connects>) -> OnConnect {
    Arc::new(move |program, target| {
        let mut connect = connects.begin(program, target);
        let mut up = false;
        Box::new(move |failure| match failure {
            None => {
                up = true;
                connect.connected();
            }
            Some(_) if up => connect.broken(),
            Some(io::ErrorKind::TimedOut) => connect.unanswered(),
            Some(_) => connect.refused(),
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
    use kite_link::ipfrag::{Device, STACK_MTU};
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
        port: u16,
        seq: u32,
        ack: u32,
    }

    impl Client {
        fn send(&mut self, flags: impl Fn(&mut TcpHeader), data: &[u8]) {
            let mut tcp = TcpHeader::new(self.port, 80, self.seq, 65535);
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

        fn syn(&mut self) {
            self.seq = 1000;
            self.send(|t| t.syn = true, &[]);
        }

        async fn next(&mut self) -> TcpHeader {
            header(&soon(self.from_stack.recv()).await.unwrap())
        }

        /// That nothing comes for a while.
        async fn hears_nothing(&mut self) {
            let next = tokio::time::timeout(Duration::from_millis(300), self.from_stack.recv());
            assert!(next.await.is_err(), "an answer");
        }

        /// Takes the SYN-ACK and completes the handshake.
        async fn established(&mut self) {
            let t = self.next().await;
            assert!(t.syn && t.ack && !t.rst);
            self.ack = t.sequence_number + 1;
            self.send(|t| t.ack = true, &[]);
        }

        async fn refused(&mut self) {
            let t = self.next().await;
            assert!(t.rst && t.ack && !t.syn);
            assert_eq!((t.source_port, t.acknowledgment_number), (80, 1001));
        }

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

    fn header(packet: &[u8]) -> TcpHeader {
        match SlicedPacket::from_ip(packet).unwrap().transport {
            Some(TransportSlice::Tcp(t)) => t.to_header(),
            _ => panic!("not TCP"),
        }
    }

    /// A tunnel with everything between the adapter and the proxy, and a program on it.
    fn tunnel(max_sessions: usize) -> (Client, mpsc::Receiver<Flow>, CancellationToken) {
        let (to_stack, from_computer) = mpsc::unbounded_channel();
        let (to_computer, from_stack) = mpsc::unbounded_channel();
        let connects = Arc::<Connects>::default();
        let adapter = Adapter {
            from_computer,
            to_computer,
        };
        let mut args = Args::default();
        limit(&mut args).unwrap();
        args.max_sessions = max_sessions;
        args.dns(tun2proxy::ArgDns::OverTcp)
            .dns_addr([1, 1, 1, 1].into());
        let (tx, flows) = mpsc::channel(1);
        let stop = CancellationToken::new();
        tokio::spawn(tun2proxy::run_with(
            Device::new(adapter, 1500, connects.clone()),
            STACK_MTU,
            args,
            Some(connector(tx)),
            Some(answers(connects)),
            stop.clone(),
        ));
        let client = Client {
            to_stack,
            from_stack,
            port: 40000,
            seq: 1000,
            ack: 0,
        };
        (client, flows, stop)
    }

    /// The next flow, up to its SOCKS request.
    async fn asked(flows: &mut mpsc::Receiver<Flow>) -> Flow {
        let mut flow = soon(flows.recv()).await.unwrap();
        let mut greeting = [0; 5];
        soon(flow.stream.read_exact(&mut greeting)).await.unwrap();
        assert_eq!(greeting[..3], [5, 3, 0]);
        flow.stream.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 10];
        soon(flow.stream.read_exact(&mut request)).await.unwrap();
        assert_eq!(request, [5, 1, 0, 1, 203, 0, 113, 5, 0, 80]);
        flow
    }

    async fn reply(flow: &mut Flow, code: u8) {
        let reply = [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
        flow.stream.write_all(&reply).await.unwrap();
    }

    /// A program's connection through tun2proxy, and the proxy's end of its flow after the SOCKS
    /// handshake.
    async fn connected() -> (Client, Flow, CancellationToken) {
        let (mut client, mut flows, stop) = tunnel(MAX_SESSIONS);
        client.syn();
        let mut flow = asked(&mut flows).await;
        // The reply, and the target's first bytes right behind it.
        let granted = [&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], b"220 ready"].concat();
        flow.stream.write_all(&granted).await.unwrap();
        client.established().await;
        assert_eq!(client.data().await, b"220 ready");
        client.send(|t| (t.ack, t.psh) = (true, true), b"hello");
        let mut hello = [0; 5];
        flow.stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");
        (client, flow, stop)
    }

    /// Lookups as programs send them, through the whole stack: with encrypted DNS on none of them goes
    /// to the phone, and a connection to a site does.
    #[tokio::test]
    async fn encrypted_dns_takes_the_lookups_and_nothing_else() {
        use crate::proxy::tests::{noting_phone, LOOKUP};
        let (mut client, flows, _stop) = tunnel(MAX_SESSIONS);
        let (link, phone) = tokio::io::duplex(64 * 1024);
        let noted = noting_phone(phone);
        let dns = Arc::new(crate::proxy::Dns::default());
        dns.set(true);
        tokio::spawn(async move {
            let mut source = crate::proxy::Source::Flows(flows);
            let (active, bytes) = Default::default();
            crate::proxy::run(
                link,
                &mut source,
                active,
                bytes,
                dns,
                Arc::default(),
                std::future::pending(),
            )
            .await
        });
        // tun2proxy sends one to a private address on to 1.1.1.1.
        let v4 = [[10, 0, 0, 1], [203, 0, 113, 53]];
        let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 53];
        let v4 = v4.map(|to| PacketBuilder::ipv4([198, 18, 0, 1], to, 64));
        let v6 = PacketBuilder::ipv6([0xfd; 16], v6, 64);
        for (port, packet) in (50000..).zip(v4.into_iter().chain([v6])) {
            let mut p = Vec::new();
            packet.udp(port, 53).write(&mut p, &LOOKUP[2..]).unwrap();
            client.to_stack.send(p).unwrap();
            let answer = soon(client.from_stack.recv()).await.unwrap();
            let Some(TransportSlice::Udp(u)) = SlicedPacket::from_ip(&answer).unwrap().transport
            else {
                panic!("not UDP");
            };
            assert_eq!((u.source_port(), u.destination_port()), (53, port));
            // The same question, and that the server failed: no resolver is real here.
            assert_eq!(u.payload()[..2], LOOKUP[2..4]);
            assert_eq!(u.payload()[3] & 15, 2);
        }
        client.syn();
        client.established().await;
        client.send(|t| (t.ack, t.psh) = (true, true), &[7; 48]);
        let site = "203.0.113.5:80".parse().unwrap();
        for _ in 0..100 {
            if noted.lock().unwrap().iter().any(|(to, _)| *to == site) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let noted = noted.lock().unwrap();
        assert!(noted
            .iter()
            .any(|(to, sent)| (*to, &sent[..]) == (site, &[7; 48])));
        let resolver = |to| kite_link::dot::SERVERS.iter().any(|s| s.at == to);
        assert!(noted.iter().all(|(to, _)| *to == site || resolver(*to)));
        assert!(noted.len() > 3);
    }

    #[tokio::test]
    async fn a_connect_is_one_trip_to_the_phone() {
        let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
        client.syn();
        let mut flow = soon(flows.recv()).await.unwrap();
        // The greeting and the request, with no answer to the first yet.
        let mut both = [0; 15];
        soon(flow.stream.read_exact(&mut both)).await.unwrap();
        assert_eq!(both[5..], [5, 1, 0, 1, 203, 0, 113, 5, 0, 80]);
        // Both answers may come at once too, and in pieces.
        let answer = [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for byte in answer {
            flow.stream.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
        client.established().await;
    }

    #[tokio::test]
    async fn a_connect_is_answered_when_the_phone_is_through() {
        let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
        client.syn();
        let mut flow = asked(&mut flows).await;
        client.hears_nothing().await;
        // The program asks again, as its system does. It stays one flow.
        for _ in 0..3 {
            client.syn();
        }
        client.hears_nothing().await;
        assert!(flows.try_recv().is_err(), "a second flow");
        reply(&mut flow, 0).await;
        client.established().await;
        client.send(|t| (t.ack, t.psh) = (true, true), b"hi");
        soon(flow.stream.read_exact(&mut [0; 2])).await.unwrap();
    }

    #[tokio::test]
    async fn an_unusual_syn_is_not_answered_early() {
        let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
        client.send(|t| (t.syn, t.fin) = (true, true), &[]);
        client.hears_nothing().await;
        assert!(flows.try_recv().is_err(), "a flow for SYN and FIN");
        client.seq = 1000;
        client.send(|t| t.syn = true, b"early");
        let mut flow = asked(&mut flows).await;
        client.hears_nothing().await;
        reply(&mut flow, 0).await;
        client.established().await;
    }

    #[tokio::test]
    async fn a_failed_connect_fails_for_the_program_and_frees_its_flow() {
        // Refused, not allowed, a general failure and the phone gone: reset.
        for code in [Some(5), Some(2), Some(1), None] {
            let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
            client.syn();
            let mut flow = asked(&mut flows).await;
            match code {
                Some(code) => reply(&mut flow, code).await,
                None => drop(flow.stream),
            }
            client.refused().await;
            soon(flow.gone).await.unwrap_err();
            client.hears_nothing().await;
            // The same SYN again, as Windows sends it: a new try.
            client.syn();
            let mut flow = asked(&mut flows).await;
            reply(&mut flow, 0).await;
            client.established().await;
        }
    }

    #[tokio::test]
    async fn a_connect_without_an_answer_stays_without_one() {
        let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
        client.syn();
        let mut flow = asked(&mut flows).await;
        // Host unreachable, which the phone also says when its time is up.
        reply(&mut flow, 4).await;
        soon(flow.gone).await.unwrap_err();
        client.hears_nothing().await;
        client.syn();
        asked(&mut flows).await;
    }

    #[tokio::test]
    async fn a_connect_past_the_flow_limit_is_refused() {
        let (mut client, mut flows, _stop) = tunnel(1);
        client.syn();
        let mut first = asked(&mut flows).await;
        client.port += 1;
        client.syn();
        client.refused().await;
        // The wait of the first one is what counted, and it goes on.
        reply(&mut first, 0).await;
        client.port -= 1;
        client.established().await;
    }

    #[tokio::test]
    async fn many_connects_wait_at_once() {
        const MANY: u16 = 500;
        let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
        let mut waiting = Vec::new();
        for _ in 0..MANY {
            client.port += 1;
            client.syn();
            waiting.push(asked(&mut flows).await);
        }
        client.hears_nothing().await;
        for (n, flow) in waiting.iter_mut().enumerate() {
            reply(flow, if n % 2 == 0 { 0 } else { 5 }).await;
        }
        let (mut answered, mut reset) = (0, 0);
        for _ in 0..MANY {
            let t = client.next().await;
            answered += u16::from(t.syn);
            reset += u16::from(t.rst);
        }
        assert_eq!((answered, reset), (MANY / 2, MANY / 2));
    }

    /// The stack's timer runs from its first SYN-ACK and doubles each time it repeats it unheard. What is
    /// left of that after a slow connect must not slow a lost segment down for long.
    #[tokio::test(start_paused = true)]
    async fn a_slow_connect_leaves_no_slow_retransmissions() {
        let (mut client, mut flows, _stop) = tunnel(MAX_SESSIONS);
        client.syn();
        let mut flow = asked(&mut flows).await;
        tokio::time::sleep(Duration::from_millis(7500)).await;
        reply(&mut flow, 0).await;
        client.established().await;
        // One segment that arrives puts the timer right.
        flow.stream.write_all(b"one").await.unwrap();
        assert_eq!(client.data().await, b"one");
        flow.stream.write_all(b"two").await.unwrap();
        let lost = client.next().await;
        let start = tokio::time::Instant::now();
        let again = loop {
            let packet = client.from_stack.recv().await.unwrap();
            if header(&packet).psh {
                break header(&packet);
            }
        };
        assert_eq!(again.sequence_number, lost.sequence_number);
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(1100),
            "sent again after {took:?}"
        );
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
            None,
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

    /// The stream of a UDP flow is kept for the next one. If the phone ended it meanwhile, as it does when
    /// the link was lost, or left something in it, the next flow must not lose its first datagram to it.
    #[tokio::test]
    async fn a_udp_flow_does_not_start_on_a_stale_stream() {
        for ended in [true, false] {
            let (to_stack, from_computer) = mpsc::unbounded_channel();
            let (to_computer, mut from_stack) = mpsc::unbounded_channel();
            let adapter = Adapter {
                from_computer,
                to_computer,
            };
            let mut args = Args::default();
            args.udpgw_server(kite_relay::udpgw::ADDR);
            limit(&mut args).unwrap();
            args.udp_timeout = 1;
            let (tx, mut flows) = mpsc::channel(1);
            let stop = CancellationToken::new();
            tokio::spawn(tun2proxy::run_with(
                adapter,
                1500,
                args,
                Some(connector(tx)),
                None,
                stop.clone(),
            ));
            let ask = |port: u16| {
                let mut p = Vec::new();
                PacketBuilder::ipv4([198, 18, 0, 1], [203, 0, 113, 5], 64)
                    .udp(port, 7)
                    .write(&mut p, b"hello")
                    .unwrap();
                to_stack.send(p).unwrap();
            };
            ask(50000);
            let mut first = gateway(&mut flows).await;
            let sent = frame(&mut first).await;
            first.stream.write_all(&sent).await.unwrap();
            assert!(soon(from_stack.recv()).await.is_some());
            // The flow is over: a frame that says so, and the stream waits for the next one.
            let close = frame(&mut first).await;
            assert_eq!(close[2], 4);
            if ended {
                first.stream.shutdown().await.unwrap();
            } else {
                first.stream.write_all(&close).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            ask(50001);
            let mut second = gateway(&mut flows).await;
            let sent = frame(&mut second).await;
            assert!(sent.ends_with(b"hello"));
            second.stream.write_all(&sent).await.unwrap();
            assert!(soon(from_stack.recv()).await.is_some());
        }
    }

    /// The next flow, which has to be one to the UDP gateway, granted.
    async fn gateway(flows: &mut mpsc::Receiver<Flow>) -> Flow {
        let mut flow = soon(flows.recv()).await.unwrap();
        soon(flow.stream.read_exact(&mut [0; 15])).await.unwrap();
        let granted = [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        flow.stream.write_all(&granted).await.unwrap();
        flow
    }

    /// The next gateway frame, with its length in front.
    async fn frame(flow: &mut Flow) -> Vec<u8> {
        let mut frame = vec![0; 2];
        let wait = Duration::from_secs(5);
        let read = flow.stream.read_exact(&mut frame);
        tokio::time::timeout(wait, read)
            .await
            .expect("no frame")
            .unwrap();
        let len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        frame.resize(2 + len, 0);
        soon(flow.stream.read_exact(&mut frame[2..])).await.unwrap();
        frame
    }

    #[tokio::test]
    async fn a_stopped_tunnel_drops_its_flows() {
        let (_client, flow, stop) = connected().await;
        stop.cancel();
        soon(flow.gone).await.unwrap_err();
    }
}
