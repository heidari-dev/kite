//! Phone-side relay: encrypted multiplexed sessions that open real sockets on the phone.

#![forbid(unsafe_code)]

use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinSet;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

// Entry points for the cargo-fuzz targets. Compiled only when fuzzing, never in a release build.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod fuzz;
mod names;
pub mod net;
pub mod noise;
pub mod pair;
pub mod socks5;
pub mod steady;
pub mod udpgw;
pub mod wifi;

/// Most concurrent streams (TCP connections plus UDP gateways) per tunnel; one more is reset. A busy
/// computer needs several hundred. Each stream may buffer up to 256 KiB, but only while its target
/// takes no data, so a paired computer can make the phone hold at most 257 MiB, [`SPARE_WINDOW`] included.
pub const MAX_STREAMS: usize = 1024;

/// SOCKS5 CONNECT target that answers with the stream limit, as the port of the bound address. Phones
/// from before it refuse the address like any other that does not route.
pub const LIMIT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7301);

/// CONNECT target where the phone answers lookups itself, see `names`. Phones from before it fail to
/// reach the address.
pub const DNS_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 53);

/// What the streams of a tunnel together may have on its way beyond yamux's 256 KiB each. Yamux gives it to those
/// that are held up by the link's round trip, as on busy WiFi, where 256 KiB allow one of them 100 Mbit/s at 20 ms.
pub const SPARE_WINDOW: usize = 1 << 20;

/// Starts a stream that the computer's Kite itself opens, in place of SOCKS5's version: then comes one byte
/// for what it wants, and the phone answers with the same two. No program can send it, since the computer passes
/// on SOCKS5 only. Phones from before it drop the stream at once.
pub const OWN: u8 = 0x4b;
/// After [`OWN`]: the phone tells of its Internet and its VPN, see `net`.
pub const TELL_NET: u8 = 1;
/// After [`OWN`]: once the phone has answered, the computer says what it is called, as one byte for the length and
/// then the name.
pub const MY_NAME: u8 = 6;

/// How long a tunnel that this side ends waits for the computer to hang up.
const GOODBYE: Duration = Duration::from_secs(1);

/// Serves one tunnel: a yamux server on `tunnel` where every inbound stream is a SOCKS5 session.
/// Returns when the tunnel closes, fails or carries no session for the idle timeout; its sessions
/// are dropped with it.
pub async fn serve<T>(tunnel: T, cfg: Config) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    serve_until(tunnel, cfg, std::future::pending()).await
}

/// [`serve`], until the phone's user ends it with `leave`. The computer is told, so that it does not
/// take the end for a lost link and dial again: a stream from this side, which it never gets
/// otherwise, says so. Computers from before it drop the stream and see the tunnel close.
pub async fn serve_until<T>(
    tunnel: T,
    cfg: Config,
    leave: impl Future<Output = ()>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    tokio::pin!(leave);
    let mut mux = yamux::Config::default();
    // Yamux closes the whole tunnel past its own limit. The computer cannot know how many of the
    // streams it dropped are still open here, so that limit leaves room to refuse just the new one.
    let mux_streams = 2 * cfg.max_streams;
    mux.set_max_num_streams(mux_streams);
    mux.set_max_connection_receive_window(Some(
        mux_streams * yamux::DEFAULT_CREDIT as usize + SPARE_WINDOW,
    ));
    let mut conn = yamux::Connection::new(tunnel.compat(), mux, yamux::Mode::Server);
    let cfg = Arc::new(cfg);
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            next = poll_fn(|cx| conn.poll_next_inbound(cx)) => match next {
                Some(Ok(stream)) => {
                    while sessions.try_join_next().is_some() {}
                    if sessions.len() >= cfg.max_streams {
                        continue; // Dropping a stream resets it.
                    }
                    let cfg = cfg.clone();
                    let stream = Muxed::new(stream);
                    sessions.spawn(async move {
                        let _ = socks5::serve(stream, &cfg).await;
                    });
                }
                Some(Err(e)) => return Err(io::Error::other(e)),
                None => return Ok(()),
            },
            () = &mut leave => break,
            Some(_) = sessions.join_next() => {}
            // Yamux answers pings internally, so they don't keep an empty tunnel alive.
            _ = tokio::time::sleep(cfg.idle_timeout), if sessions.is_empty() => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "idle tunnel"));
            }
        }
    }
    drop(sessions);
    let goodbye = async {
        let stream = poll_fn(|cx| conn.poll_new_outbound(cx)).await;
        let mut stream = stream.map_err(io::Error::other)?.compat();
        // The computer learns of a stream with its first byte.
        stream.write_all(&[0]).await?;
        // Reading on until it hangs up: closing with its data unread would reset the connection, and
        // the reset can overtake the goodbye.
        while let Some(Ok(_)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {}
        io::Result::Ok(())
    };
    let _ = tokio::time::timeout(GOODBYE, goodbye).await;
    Ok(())
}

/// A stream of the tunnel. Yamux reads a reset, and the end of the whole tunnel, like an orderly end; here
/// that is an error. Else a session on the phone would wait for a silent target until its idle timeout, and a
/// program on the computer would take what it got so far for everything.
pub struct Muxed {
    inner: Compat<yamux::Stream>,
    /// This side sent its end of stream, so the stream may close in order.
    ended: bool,
}

impl Muxed {
    pub fn new(stream: yamux::Stream) -> Self {
        Self {
            inner: stream.compat(),
            ended: false,
        }
    }
}

impl AsyncRead for Muxed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let end = buf.filled().len() == before && buf.remaining() > 0;
        if end && !self.ended && self.inner.get_ref().is_closed() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Muxed {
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
        self.ended = true;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Limits shared by every session.
#[derive(Debug, Clone)]
pub struct Config {
    /// Time allowed for the SOCKS5 handshake, name resolution and the outbound connect together.
    pub connect_timeout: Duration,
    /// A relayed connection with no traffic in either direction for this long is closed.
    pub idle_timeout: Duration,
    /// Allow targets on the phone's own loopback. For tests and local development only.
    pub allow_loopback: bool,
    /// Refuse every target that is not on the loopback (which `allow_loopback` still decides). For
    /// tests that run the relay on the computer under test, where its own connections would
    /// otherwise enter that computer's tunnel and loop back to it.
    pub refuse_external: bool,
    /// Most concurrent streams per tunnel, see [`MAX_STREAMS`].
    pub max_streams: usize,
    /// What the computers are told of the phone's Internet; shared by every tunnel.
    pub net: Arc<net::Net>,
    /// "Phone VPN only" of this tunnel.
    pub steady: Arc<steady::Steady>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            allow_loopback: false,
            refuse_external: false,
            max_streams: MAX_STREAMS,
            net: Arc::default(),
            steady: Arc::default(),
        }
    }
}

impl Config {
    /// Whether the relay may open a socket to `ip`. The phone's own loopback and interface
    /// addresses, link-local, unspecified, broadcast and multicast addresses are refused.
    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return self.allow_loopback;
        }
        if self.refuse_external {
            return false;
        }
        if ip.is_unspecified() || ip.is_multicast() || is_local(ip) {
            return false;
        }
        match ip {
            // 0.0.0.0/8 means "this host" on most stacks.
            IpAddr::V4(v4) => !(v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] == 0),
            IpAddr::V6(v6) => {
                let s = v6.segments();
                // IPv4-compatible (::/96) and NAT64 (64:ff9b::/96) forms carry an IPv4 target.
                if let Some(v4) = v6.to_ipv4() {
                    return self.allows(v4.into());
                }
                if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                    let v4 = Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
                    return self.allows(v4.into());
                }
                s[0] & 0xffc0 != 0xfe80
            }
        }
    }
}

/// Whether `ip` is assigned to one of this host's interfaces (WiFi, hotspot gateway, WiFi Direct,
/// cellular, VPN tun). A paired computer must not reach services the phone exposes on 0.0.0.0.
/// The OS only lets us bind an address it owns, so a bind probe reads the live interface table at
/// connect time. Any error other than "address not available" counts as local, so it fails closed.
fn is_local(ip: IpAddr) -> bool {
    match UdpSocket::bind((ip, 0)) {
        Ok(_) => true,
        Err(e) => e.kind() != io::ErrorKind::AddrNotAvailable,
    }
}

/// A non-loopback address of this machine, for tests.
#[cfg(test)]
pub(crate) fn own_address() -> Option<IpAddr> {
    net::source_addresses()
        .into_iter()
        .find(|ip| !ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn refuse_external_leaves_only_the_loopback_to_allow_loopback() {
        let cfg = Config {
            refuse_external: true,
            ..Config::default()
        };
        for ip in ["8.8.8.8", "10.0.0.2", "2001:db8::1", "127.0.0.1"] {
            assert!(!cfg.allows(ip.parse().unwrap()), "{ip}");
        }
        let cfg = Config {
            allow_loopback: true,
            ..cfg
        };
        assert!(cfg.allows("127.0.0.1".parse().unwrap()));
        assert!(!cfg.allows("8.8.8.8".parse().unwrap()));
        assert!(Config::default().allows("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn allows_public_and_private_addresses() {
        let cfg = Config::default();
        for ip in [
            "1.1.1.1",
            "192.168.254.253",
            "10.254.253.252",
            "2606:4700::1111",
            "64:ff9b::101:101",
        ] {
            assert!(cfg.allows(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn refuses_local_and_special_addresses() {
        let cfg = Config::default();
        for ip in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "fe80::1",
            "febf::1",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "::ffff:169.254.1.1",
            "::7f00:1",
            "::a9fe:101",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:101",
        ] {
            assert!(!cfg.allows(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn refuses_own_interface_addresses() {
        let Some(own) = super::own_address() else {
            return; // no non-loopback interface on this machine
        };
        for cfg in [
            Config::default(),
            Config {
                allow_loopback: true,
                ..Config::default()
            },
        ] {
            assert!(!cfg.allows(own), "{own}");
        }
    }

    #[test]
    fn loopback_only_when_enabled() {
        let cfg = Config {
            allow_loopback: true,
            ..Config::default()
        };
        assert!(cfg.allows("127.0.0.1".parse().unwrap()));
        assert!(cfg.allows("::1".parse().unwrap()));
        assert!(!cfg.allows("169.254.1.1".parse().unwrap()));
    }
}
