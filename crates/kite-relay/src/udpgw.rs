//! UDP gateway, wire-compatible with the udpgw client in tun2proxy.
//!
//! Every frame is `LEN u16 | FLAGS u8 | CONN_ID u16 | [SOCKS5 address] | payload`, big-endian,
//! where LEN counts the bytes after itself and only DATA frames carry an address. Each
//! CONN_ID gets its own UDP socket on the phone, connected to the resolved target.

use crate::socks5::{put_address, read_address, resolve, Target};
use crate::steady::Way;
use crate::{net, Config};
use socket2::{Domain, Socket, Type};
use std::collections::hash_map::{Entry, HashMap};
use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};

/// SOCKS5 CONNECT target that selects this handler instead of a TCP connection. TEST-NET-1
/// (RFC 5737) never routes, and tun2proxy's virtual DNS already owns 198.18.0.0/15.
pub const ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7300);

const KEEPALIVE: u8 = 0x01;
pub(crate) const DATA: u8 = 0x02;
const CLOSE: u8 = 0x04;
const ERR: u8 = 0x20;

/// Largest frame: the length field plus a body of up to `u16::MAX` bytes.
const MAX_FRAME: usize = 2 + u16::MAX as usize;
/// UDP sockets per gateway stream. tun2proxy uses one stream per flow, so this is generous.
const MAX_SESSIONS: usize = 16;
/// A UDP socket with no traffic for this long is closed.
const UDP_IDLE: Duration = Duration::from_secs(60);

/// An answer that comes this soon after the phone's VPN changed may have been on its way before.
const ON_ITS_WAY: Duration = Duration::from_secs(1);
/// How long a socket with an address from before that change may go without an answer.
const NO_ANSWER: Duration = Duration::from_secs(2);

/// A socket keeps its address. When the phone's VPN comes, what such a socket sends goes into it with the
/// address of the network below, which most VPNs answer with silence, for as long as the flow goes on.
struct Doubt {
    since: Instant,
    /// The first datagram that an answer is waited for.
    asked: Option<Instant>,
}

impl Doubt {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            asked: None,
        }
    }

    fn is_early(&self) -> bool {
        self.since.elapsed() < ON_ITS_WAY
    }

    /// A datagram is to go out. True if the socket had its chance.
    fn asks(&mut self) -> bool {
        !self.is_early() && self.asked.get_or_insert_with(Instant::now).elapsed() >= NO_ANSWER
    }
}

struct Session {
    sock: UdpSocket,
    peer: SocketAddr,
    target: Target,
    /// FLAGS, CONN_ID and the peer address: everything in a reply frame after LEN.
    head: Vec<u8>,
    last: Instant,
    way: Way,
    doubt: Option<Doubt>,
}

impl Session {
    /// Whether a new socket would have another address.
    fn is_dated(&self) -> bool {
        let Ok(mine) = self.sock.local_addr() else {
            return false;
        };
        net::source_to(self.peer).is_some_and(|now| now != mine.ip())
    }
}

/// Serves udpgw frames on `stream` until it closes, sends a malformed frame, stops reading or
/// stays silent for the idle timeout. tun2proxy's keepalives count as traffic.
pub async fn serve<S>(mut stream: S, cfg: &Config) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut sessions = HashMap::new();
    let mut inbuf = Vec::new();
    // Zeroed, so pages are only touched by datagrams that need them.
    let mut out = vec![0u8; MAX_FRAME];
    let mut sweep = tokio::time::interval(UDP_IDLE);
    let mut active = Instant::now();
    let (mut steady, mut vpn) = (cfg.steady.watch(), cfg.net.vpn.subscribe());
    loop {
        tokio::select! {
            n = read_more(&mut stream, &mut inbuf) => {
                if n? == 0 {
                    return Ok(());
                }
                active = Instant::now();
                while let Some(len) = frame_len(&inbuf)? {
                    let control = handle(&inbuf[2..len], &mut sessions, cfg).await;
                    inbuf.drain(..len);
                    if let Some(frame) = control {
                        timeout(cfg.idle_timeout, stream.write_all(&frame)).await??;
                    }
                }
                // tun2proxy keeps idle gateway streams pooled; don't let one keep a big frame's buffer.
                if inbuf.is_empty() && inbuf.capacity() > 8192 {
                    inbuf = Vec::new();
                }
            }
            (id, got) = poll_fn(|cx| poll_recv_any(&sessions, &mut out, cx)) => {
                let frame = match (got, sessions.get_mut(&id)) {
                    (Ok(n), Some(s)) => {
                        s.last = Instant::now();
                        s.doubt = s.doubt.take().filter(Doubt::is_early);
                        cfg.net.heard(s.peer);
                        let body = s.head.len() + n;
                        out[..2].copy_from_slice(&(body as u16).to_be_bytes());
                        out[2..2 + s.head.len()].copy_from_slice(&s.head);
                        &out[..2 + body]
                    }
                    // The VPN takes its sockets along; the flow goes on with the next one.
                    (Err(e), Some(s))
                        if matches!(s.way, Way::Vpn(_)) && e.kind() != ErrorKind::ConnectionRefused =>
                    {
                        sessions.remove(&id);
                        continue;
                    }
                    _ => {
                        sessions.remove(&id);
                        out[..5].copy_from_slice(&control(ERR, id));
                        &out[..5]
                    }
                };
                timeout(cfg.idle_timeout, stream.write_all(frame)).await??;
                active = Instant::now();
            }
            // The phone's VPN went away, and its sockets with it. The flows stay: their next datagram gets a new
            // socket once a VPN is back, and is lost until then, as on any network.
            _ = steady.changed() => sessions.retain(|_, s| !cfg.steady.is_closed(&s.way, &cfg.net)),
            _ = vpn.changed() => {
                sessions.retain(|_, s| !cfg.steady.is_closed(&s.way, &cfg.net));
                for s in sessions.values_mut() {
                    s.doubt = s.is_dated().then(Doubt::new);
                }
            }
            _ = sweep.tick() => sessions.retain(|_, s| s.last.elapsed() < UDP_IDLE),
            _ = tokio::time::sleep_until(active + cfg.idle_timeout) => {
                return Err(io::Error::new(ErrorKind::TimedOut, "idle timeout"));
            }
        }
    }
}

/// Cancel safe: `read_buf` either reads into `buf` or leaves it untouched.
async fn read_more<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<usize> {
    buf.reserve(4096);
    r.read_buf(buf).await
}

/// Length of the first complete frame in `buf`, if there is one.
pub(crate) fn frame_len(buf: &[u8]) -> io::Result<Option<usize>> {
    let [hi, lo, ..] = *buf else { return Ok(None) };
    let body = u16::from_be_bytes([hi, lo]) as usize;
    if body < 3 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "udpgw frame too short",
        ));
    }
    Ok((buf.len() >= 2 + body).then_some(2 + body))
}

fn control(flags: u8, id: u16) -> [u8; 5] {
    let [hi, lo] = id.to_be_bytes();
    [0, 3, flags, hi, lo]
}

/// Handles one frame body and returns the control frame to send back, if any.
async fn handle(
    body: &[u8],
    sessions: &mut HashMap<u16, Session>,
    cfg: &Config,
) -> Option<[u8; 5]> {
    // frame_len guarantees FLAGS and CONN_ID.
    let [flags, hi, lo, rest @ ..] = body else {
        return None;
    };
    let id = u16::from_be_bytes([*hi, *lo]);
    match *flags {
        KEEPALIVE => Some(control(KEEPALIVE, id)),
        CLOSE => {
            sessions.remove(&id);
            None
        }
        DATA => match send(id, rest, sessions, cfg).await {
            Ok(()) => None,
            Err(_) => {
                sessions.remove(&id);
                Some(control(ERR, id))
            }
        },
        _ => Some(control(ERR, id)),
    }
}

async fn send(
    id: u16,
    rest: &[u8],
    sessions: &mut HashMap<u16, Session>,
    cfg: &Config,
) -> io::Result<()> {
    let (target, payload) = parse_data(rest).await?;
    let Some(way) = cfg.steady.now(&cfg.net) else {
        return Ok(());
    };
    // Not on a socket from before the VPN that now counts, nor on one that a VPN gives no answers to.
    if sessions.get_mut(&id).is_some_and(|s| {
        cfg.steady.is_closed(&s.way, &cfg.net) || s.doubt.as_mut().is_some_and(Doubt::asks)
    }) {
        sessions.remove(&id);
    }
    let full = sessions.len() >= MAX_SESSIONS;
    let session = match sessions.entry(id) {
        Entry::Occupied(e) if e.get().target == target => e.into_mut(),
        Entry::Occupied(mut e) => {
            e.insert(open(id, target, cfg, way).await?);
            e.into_mut()
        }
        Entry::Vacant(_) if full => return Err(io::Error::other("too many UDP sessions")),
        Entry::Vacant(e) => {
            let opened = open(id, target, cfg, way.clone()).await;
            if opened.is_err() && cfg.steady.just_closed(&way, &cfg.net).await {
                return Ok(());
            }
            e.insert(opened?)
        }
    };
    session.last = Instant::now();
    cfg.net.asked(session.peer);
    let sent = session.sock.send(payload).await;
    if sent.is_err() && cfg.steady.just_closed(&session.way, &cfg.net).await {
        return Ok(());
    }
    sent.map(drop)
}

/// Splits what follows CONN_ID in a DATA frame into the target and the payload.
pub(crate) async fn parse_data(mut rest: &[u8]) -> io::Result<(Target, &[u8])> {
    let atyp = rest.read_u8().await?;
    let target = read_address(&mut rest, atyp).await?;
    Ok((target, rest))
}

async fn open(id: u16, target: Target, cfg: &Config, way: Way) -> io::Result<Session> {
    let peer = timeout(cfg.connect_timeout, resolve(&target, &way))
        .await??
        .into_iter()
        .find(|a| cfg.allows(a.ip()))
        .ok_or_else(|| io::Error::new(ErrorKind::PermissionDenied, "target not allowed"))?;
    let sock = Socket::new(Domain::for_address(peer), Type::DGRAM, None)?;
    // iOS and macOS cap datagrams at the send buffer size, 9216 bytes by default.
    sock.set_send_buffer_size(u16::MAX as usize)?;
    sock.set_nonblocking(true)?;
    if let Way::Any = way {
        let any: IpAddr = match peer {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        sock.bind(&SocketAddr::new(any, 0).into())?;
    } else {
        way.tie(&sock, peer)?;
    }
    let sock = UdpSocket::from_std(sock.into())?;
    sock.connect(peer).await?;

    let mut head = vec![DATA];
    head.extend_from_slice(&id.to_be_bytes());
    put_address(&mut head, peer);
    Ok(Session {
        sock,
        peer,
        target,
        head,
        last: Instant::now(),
        way,
        doubt: None,
    })
}

/// Receives one datagram from any session straight into `out`, after room for its header.
// shortcut: always scans sessions in map order, so one busy socket can starve the others on
// the same stream; tun2proxy opens one stream per flow, revisit if a client multiplexes more.
fn poll_recv_any(
    sessions: &HashMap<u16, Session>,
    out: &mut [u8],
    cx: &mut Context<'_>,
) -> Poll<(u16, io::Result<usize>)> {
    for (&id, s) in sessions {
        let mut buf = ReadBuf::new(&mut out[2 + s.head.len()..]);
        if let Poll::Ready(r) = s.sock.poll_recv(cx, &mut buf) {
            return Poll::Ready((id, r.map(|()| buf.filled().len())));
        }
    }
    Poll::Pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, DuplexStream};

    #[tokio::test(start_paused = true)]
    async fn a_dated_socket_gets_time_to_show_that_it_works() {
        let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
        let mut doubt = Doubt::new();
        // What is sent and comes now says nothing.
        assert!(!doubt.asks() && doubt.is_early());
        // However late the next datagram is, its answer is waited for.
        wait(30_000).await;
        assert!(!doubt.asks() && !doubt.is_early());
        wait(1_900).await;
        assert!(!doubt.asks());
        wait(200).await;
        assert!(doubt.asks());
    }

    /// The phone's VPN comes, and the addresses stay as they are: nothing happens to the flows.
    #[tokio::test]
    async fn a_socket_with_the_right_address_stays() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = loopback_cfg();
        let mut client = start(cfg.clone());
        let frame = data_frame(7, echo.local_addr().unwrap(), b"x");
        let mut buf = [0; 9];
        client.write_all(&frame).await.unwrap();
        let (_, first) = echo.recv_from(&mut buf).await.unwrap();
        cfg.net.set_vpn(crate::steady::tests::vpn());
        // Without an answer for longer than a socket in doubt would last.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(900)).await;
            client.write_all(&frame).await.unwrap();
            assert_eq!(echo.recv_from(&mut buf).await.unwrap().1, first);
        }
    }

    fn loopback_cfg() -> Config {
        Config {
            allow_loopback: true,
            ..Config::default()
        }
    }

    fn start(cfg: Config) -> DuplexStream {
        let (client, server) = duplex(MAX_FRAME * 2);
        tokio::spawn(async move { serve(server, &cfg).await });
        client
    }

    async fn udp_echo(addr: &str) -> SocketAddr {
        let addr: SocketAddr = addr.parse().unwrap();
        let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, None).unwrap();
        sock.set_send_buffer_size(u16::MAX as usize).unwrap();
        sock.set_nonblocking(true).unwrap();
        sock.bind(&addr.into()).unwrap();
        let sock = UdpSocket::from_std(sock.into()).unwrap();
        let local = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; u16::MAX as usize];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        local
    }

    fn data_frame(id: u16, to: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![DATA];
        body.extend_from_slice(&id.to_be_bytes());
        put_address(&mut body, to);
        body.extend_from_slice(payload);
        let mut frame = (body.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        frame
    }

    async fn read_frame(client: &mut DuplexStream) -> Vec<u8> {
        let len = client.read_u16().await.unwrap();
        let mut body = vec![0u8; len as usize];
        client.read_exact(&mut body).await.unwrap();
        body
    }

    async fn round_trip(payload_len: usize) {
        let echo = udp_echo("127.0.0.1:0").await;
        let mut client = start(loopback_cfg());
        let payload: Vec<u8> = (0..payload_len).map(|i| i as u8).collect();
        client
            .write_all(&data_frame(7, echo, &payload))
            .await
            .unwrap();
        let body = read_frame(&mut client).await;
        let mut expected = vec![DATA, 0, 7];
        put_address(&mut expected, echo);
        expected.extend_from_slice(&payload);
        assert_eq!(body.len(), expected.len());
        assert!(body == expected, "reply differs from the echoed datagram");
    }

    #[tokio::test]
    async fn relays_dns_sized_datagram() {
        round_trip(512).await;
    }

    #[tokio::test]
    async fn relays_max_sized_datagram() {
        // Largest IPv4 UDP payload; its frame body is 65517 of 65535 bytes.
        round_trip(65_507).await;
    }

    #[tokio::test]
    async fn relays_over_ipv6() {
        let echo = udp_echo("[::1]:0").await;
        let mut client = start(loopback_cfg());
        client.write_all(&data_frame(1, echo, b"q")).await.unwrap();
        let body = read_frame(&mut client).await;
        assert_eq!(body.last(), Some(&b'q'));
        assert_eq!(&body[..3], &[DATA, 0, 1]);
    }

    #[tokio::test]
    async fn answers_keepalive() {
        let mut client = start(loopback_cfg());
        client.write_all(&control(KEEPALIVE, 9)).await.unwrap();
        assert_eq!(read_frame(&mut client).await, [KEEPALIVE, 0, 9]);
    }

    #[tokio::test]
    async fn refuses_loopback_by_default() {
        let echo = udp_echo("127.0.0.1:0").await;
        let mut client = start(Config::default());
        client.write_all(&data_frame(3, echo, b"x")).await.unwrap();
        assert_eq!(read_frame(&mut client).await, [ERR, 0, 3]);
    }

    #[tokio::test]
    async fn reuses_the_stream_after_close_with_a_new_id() {
        let echo = udp_echo("127.0.0.1:0").await;
        let mut client = start(loopback_cfg());
        client.write_all(&data_frame(1, echo, b"a")).await.unwrap();
        assert_eq!(read_frame(&mut client).await.last(), Some(&b'a'));
        client.write_all(&control(CLOSE, 1)).await.unwrap();
        client.write_all(&data_frame(2, echo, b"b")).await.unwrap();
        let body = read_frame(&mut client).await;
        assert_eq!(&body[..3], &[DATA, 0, 2]);
        assert_eq!(body.last(), Some(&b'b'));
    }

    #[tokio::test]
    async fn closes_a_silent_stream() {
        let cfg = Config {
            idle_timeout: Duration::from_millis(100),
            ..loopback_cfg()
        };
        let mut client = start(cfg);
        client.write_all(&control(KEEPALIVE, 1)).await.unwrap();
        assert_eq!(read_frame(&mut client).await, [KEEPALIVE, 0, 1]);
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[test]
    fn frame_len_waits_for_a_whole_frame() {
        assert_eq!(frame_len(&[]).unwrap(), None);
        assert_eq!(frame_len(&[0]).unwrap(), None);
        assert_eq!(frame_len(&[0, 3, KEEPALIVE, 0]).unwrap(), None);
        assert_eq!(frame_len(&[0, 3, KEEPALIVE, 0, 1, 0]).unwrap(), Some(5));
        assert!(frame_len(&[0, 2, 0, 0]).is_err());
    }
}
