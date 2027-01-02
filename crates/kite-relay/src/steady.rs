//! "Phone VPN only": once a VPN of the phone carried a computer's tunnel, nothing of that tunnel goes out
//! without one until the user says so.
//!
//! Every socket and every lookup is tied to the VPN's own network, so when the VPN goes away they fail
//! instead of taking another way. Noticing it could never be fast enough. Until a VPN is back new
//! connections and lookups wait, the open TCP connections end, and UDP goes on with new sockets.

use crate::names;
use crate::net::Net;
use crate::noise::KEY_LEN;
use socket2::{Domain, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

/// How long a new connection waits for the VPN. Programs give up about then.
pub(crate) const PATIENCE: Duration = Duration::from_secs(30);
/// Name servers of a VPN that are asked, and how long each has for its answer.
const MAX_SERVERS: usize = 3;
const SERVER_PATIENCE: Duration = Duration::from_millis(1500);
/// How long the news that the VPN is gone may come after the first error that it causes.
const NEWS: Duration = Duration::from_secs(1);

/// The network of a VPN on the phone that carries this app.
pub trait Vpn: Send + Sync {
    /// Ties a socket that is not connected yet to this network for good. False if the network is gone.
    fn tie(&self, fd: i32) -> bool;
    /// The phone's IPv4 or IPv6 address in the VPN.
    fn source(&self, v6: bool) -> Option<IpAddr>;
    /// The name of the VPN's network card.
    fn card(&self) -> &str;
    /// The system's number of that card, which no other one gets later; 0 if it is not known.
    fn index(&self) -> u32;
    /// The VPN's name servers; without any, lookups wait.
    fn servers(&self) -> &[SocketAddr];
}

/// Whether the system lets this app tie a socket to a network card. Without it some packets of a connection that breaks
/// can still leave outside the VPN. It is tried, since the number of the version does not tell what a phone's
/// maker changed.
pub(crate) fn can_hold() -> bool {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    return [Type::STREAM, Type::DGRAM]
        .iter()
        .all(|kind| on_card(Domain::IPV4, *kind, "lo", 1).is_ok());
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    cfg!(test)
}

/// A new socket tied to the network card `name`. Whatever the system sends for it, also after this app has closed it,
/// leaves through that card or not at all. True if it is an IPv6 socket in place of an IPv4 one.
#[cfg(any(target_os = "android", target_os = "linux"))]
fn on_card(domain: Domain, kind: Type, name: &str, index: u32) -> io::Result<(Socket, bool)> {
    let socket = Socket::new(domain, kind, None)?;
    // Before Linux 5.7 this is for root alone.
    if socket.bind_device(Some(name.as_bytes())).is_ok() {
        return Ok((socket, false));
    }
    let socket = Socket::new(Domain::IPV6, kind, None)?;
    by_scope(&socket, name, index)?;
    Ok((socket, domain == Domain::IPV4))
}

/// The same for an IPv6 socket on an older system. Binding to a link-local address names the card too, and the card stays
/// when the address then turns out to be none of this phone's.
#[cfg(any(target_os = "android", target_os = "linux"))]
fn by_scope(socket: &Socket, name: &str, index: u32) -> io::Result<()> {
    use std::net::{Ipv6Addr, SocketAddrV6};
    socket.set_only_v6(false)?;
    let nobody = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x6b69, 0x7465, 0x6b69, 0x7465);
    let bound = socket.bind(&SocketAddrV6::new(nobody, 0, 0, index).into());
    // What counts is what the system says of the socket now.
    if bound.is_err() && socket.device()?.as_deref() == Some(name.as_bytes()) {
        return Ok(());
    }
    Err(io::ErrorKind::Unsupported.into())
}

/// What a computer wants of its tunnel, said after [`crate::OWN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wish {
    /// The option is on, and the user has just connected.
    On,
    /// The same connection after a lost link. The phone may know that a VPN carried it.
    Again,
    /// The same, and the computer knows that a VPN carried it.
    AgainInVpn,
    /// The option is off, or the user goes on without the VPN.
    Off,
}

impl Wish {
    const ALL: [Self; 4] = [Self::On, Self::Again, Self::AgainInVpn, Self::Off];

    pub fn code(self) -> u8 {
        crate::TELL_NET + 1 + self as u8
    }

    pub(crate) fn of(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|w| w.code() == code)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Off,
    /// On, and no VPN carried the tunnel yet: everything goes out as it always does.
    Watching,
    /// A VPN carried it.
    Holding,
}

/// The option on one tunnel.
pub struct Steady {
    mode: watch::Sender<Mode>,
    /// The computer, where it is known.
    computer: Option<[u8; KEY_LEN]>,
}

impl Default for Steady {
    fn default() -> Self {
        Self::new(None)
    }
}

impl std::fmt::Debug for Steady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Steady(..)")
    }
}

/// How a connection goes out.
#[derive(Clone)]
pub(crate) enum Way {
    /// As the phone decides.
    Any,
    Vpn(Arc<dyn Vpn>),
}

impl Steady {
    pub(crate) fn new(computer: Option<[u8; KEY_LEN]>) -> Self {
        Self {
            mode: watch::channel(Mode::Off).0,
            computer,
        }
    }

    pub(crate) fn wish(&self, wish: Wish, net: &Net) {
        let mut held = net.held.lock().unwrap_or_else(PoisonError::into_inner);
        let known = self.computer.is_some_and(|c| held.contains(&c));
        let mode = match wish {
            Wish::Off => Mode::Off,
            Wish::AgainInVpn => Mode::Holding,
            Wish::Again if known => Mode::Holding,
            Wish::On | Wish::Again => Mode::Watching,
        };
        if let Some(computer) = self.computer {
            if mode == Mode::Holding {
                held.insert(computer);
            } else {
                held.remove(&computer);
            }
        }
        drop(held);
        self.set(mode, net);
        self.look(net);
    }

    /// Holds from now on if a VPN is there.
    pub(crate) fn look(&self, net: &Net) {
        if net.vpn.borrow().now.is_some() {
            self.hold(net);
        }
    }

    fn set(&self, mode: Mode, net: &Net) {
        let was = self.mode.send_replace(mode);
        if mode == Mode::Holding {
            net.holding.fetch_add(1, Ordering::Relaxed);
        }
        if was == Mode::Holding {
            net.holding.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn hold(&self, net: &Net) {
        let began = *self.mode.borrow() == Mode::Watching;
        if began {
            self.set(Mode::Holding, net);
        }
        if let Some(computer) = self.computer.filter(|_| began) {
            let mut held = net.held.lock().unwrap_or_else(PoisonError::into_inner);
            held.insert(computer);
        }
    }

    /// Ends with the tunnel, whatever way that ends.
    pub(crate) fn until_dropped<'a>(&'a self, net: &'a Net) -> impl Drop + 'a {
        struct End<'a>(&'a Steady, &'a Net);
        impl Drop for End<'_> {
            fn drop(&mut self) {
                self.0.set(Mode::Off, self.1);
            }
        }
        End(self, net)
    }

    pub(crate) fn holds(&self) -> bool {
        *self.mode.borrow() == Mode::Holding
    }

    pub(crate) fn watch(&self) -> watch::Receiver<Mode> {
        self.mode.subscribe()
    }

    /// The way out now; `None` while the VPN is waited for.
    pub(crate) fn now(&self, net: &Net) -> Option<Way> {
        let vpn = net.vpn.borrow().now.clone();
        if vpn.is_some() {
            self.hold(net);
        }
        if !self.holds() {
            return Some(Way::Any);
        }
        vpn.map(Way::Vpn)
    }

    /// The way out, once there is one.
    pub(crate) async fn way(&self, net: &Net) -> Way {
        let (mut vpn, mut mode) = (net.vpn.subscribe(), self.mode.subscribe());
        loop {
            vpn.mark_unchanged();
            mode.mark_unchanged();
            if let Some(way) = self.now(net) {
                return way;
            }
            tokio::select! {
                _ = vpn.changed() => {}
                _ = mode.changed() => {}
            }
        }
    }

    /// Whether nothing may go out on `way` any more.
    pub(crate) fn is_closed(&self, way: &Way, net: &Net) -> bool {
        match way {
            Way::Any => self.holds(),
            Way::Vpn(mine) => !net.vpn.borrow().is(mine),
        }
    }

    /// Completes once that is so.
    pub(crate) async fn closed(&self, way: &Way, net: &Net) {
        // Neither sender goes away before this does.
        let _ = match way {
            Way::Any => {
                let mut mode = self.mode.subscribe();
                mode.wait_for(|m| *m == Mode::Holding).await.map(drop)
            }
            Way::Vpn(mine) => {
                let mut vpn = net.vpn.subscribe();
                vpn.wait_for(|vpn| !vpn.is(mine)).await.map(drop)
            }
        };
    }

    /// Whether `way` closed, or does so right now: an error can arrive before the news that explains it.
    pub(crate) async fn just_closed(&self, way: &Way, net: &Net) -> bool {
        matches!(way, Way::Vpn(_)) && timeout(NEWS, self.closed(way, net)).await.is_ok()
    }
}

impl Way {
    /// A new socket that sends to `to` this way and no other, and `to` as the socket takes it.
    pub(crate) fn socket(&self, to: SocketAddr, kind: Type) -> io::Result<(Socket, SocketAddr)> {
        let Self::Vpn(vpn) = self else {
            let socket = Socket::new(Domain::for_address(to), kind, None)?;
            socket.set_nonblocking(true)?;
            return Ok((socket, to));
        };
        if vpn.card().is_empty() {
            // It would mean any card.
            return Err(io::ErrorKind::NetworkDown.into());
        }
        // While a VPN is being taken down, Android may for a moment send what was meant for it over the network
        // below (the rule for VPNs that carry a part only). The address goes with the VPN's card, and without it the
        // system finds no way for this socket.
        // The card itself does the same for what the system still sends when the connections break.
        #[cfg(any(target_os = "android", target_os = "linux"))]
        let (socket, mapped) = on_card(Domain::for_address(to), kind, vpn.card(), vpn.index())?;
        // Only tests run the relay elsewhere.
        #[cfg(not(any(target_os = "android", target_os = "linux")))]
        let (socket, mapped) = (Socket::new(Domain::for_address(to), kind, None)?, false);
        socket.set_nonblocking(true)?;
        #[cfg(unix)]
        let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
        #[cfg(not(unix))]
        let fd = -1;
        if !vpn.tie(fd) {
            return Err(io::ErrorKind::NetworkDown.into());
        }
        let source = vpn.source(to.is_ipv6());
        let source = source.ok_or(io::ErrorKind::NetworkUnreachable)?;
        let fit = |at: SocketAddr| match at.ip() {
            IpAddr::V4(ip) if mapped => SocketAddr::new(ip.to_ipv6_mapped().into(), at.port()),
            _ => at,
        };
        socket.bind(&fit(SocketAddr::new(source, 0)).into())?;
        Ok((socket, fit(to)))
    }

    pub(crate) async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        if matches!(self, Self::Any) {
            return TcpStream::connect(to).await;
        }
        let (socket, to) = self.socket(to, Type::STREAM)?;
        TcpSocket::from_std_stream(socket.into()).connect(to).await
    }

    /// The addresses of `name`, of one kind only if the caller needs no other.
    pub(crate) async fn look_up(&self, name: &str, only: Option<u16>) -> io::Result<Vec<IpAddr>> {
        let Self::Vpn(vpn) = self else {
            let found = tokio::net::lookup_host((name, 0)).await?;
            return Ok(found.map(|a| a.ip()).collect());
        };
        if let Ok(ip) = name.parse() {
            return Ok(vec![ip]);
        }
        // Not by Android's resolver: while a VPN comes or goes it asks the network below.
        let mut found = Vec::new();
        for kind in [names::A, names::AAAA] {
            let wanted = kind == names::A || vpn.source(true).is_some();
            if only.is_none_or(|only| only == kind) && wanted {
                found.extend(self.ask(vpn.servers(), name, kind).await?);
            }
        }
        Ok(found)
    }

    async fn ask(&self, servers: &[SocketAddr], name: &str, kind: u16) -> io::Result<Vec<IpAddr>> {
        let id = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), name) as u16;
        let question = names::query(id, name, kind).ok_or(io::ErrorKind::InvalidInput)?;
        if servers.is_empty() {
            // Nobody else may be asked; Android would ask the network below. The caller gives up by its own clock.
            return std::future::pending().await;
        }
        let mut last = io::ErrorKind::TimedOut.into();
        // Twice round, as datagrams get lost.
        for server in servers
            .iter()
            .take(MAX_SERVERS)
            .cycle()
            .take(2 * MAX_SERVERS)
        {
            match timeout(SERVER_PATIENCE, self.ask_one(*server, &question)).await {
                Ok(Ok(answer)) => {
                    let found = names::addresses(&question, &answer);
                    return found.ok_or(io::ErrorKind::NotFound.into());
                }
                Ok(Err(e)) => last = e,
                Err(_) => {}
            }
        }
        Err(last)
    }

    async fn ask_one(&self, server: SocketAddr, question: &[u8]) -> io::Result<Vec<u8>> {
        let (socket, server) = self.socket(server, Type::DGRAM)?;
        let socket = tokio::net::UdpSocket::from_std(socket.into())?;
        socket.connect(server).await?;
        socket.send(question).await?;
        let mut answer = vec![0; names::MAX_ANSWER];
        loop {
            let n = socket.recv(&mut answer).await?;
            // What is not the answer to this is a late one, or a forged one.
            if answer[..n].starts_with(&question[..2]) {
                answer.truncate(n);
                return Ok(answer);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{net, socks5, udpgw, Config};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::net::{TcpListener, UdpSocket};

    const COMPUTER: [u8; KEY_LEN] = [7; KEY_LEN];

    /// A VPN whose network is there or not, whatever the app has heard of it.
    #[derive(Default)]
    struct Test {
        gone: AtomicBool,
        tied: AtomicUsize,
        servers: Vec<SocketAddr>,
    }

    impl Vpn for Test {
        fn tie(&self, _: i32) -> bool {
            self.tied.fetch_add(1, Ordering::Relaxed);
            !self.gone.load(Ordering::Relaxed)
        }

        fn source(&self, v6: bool) -> Option<IpAddr> {
            (!v6).then_some([127, 0, 0, 1].into())
        }

        fn card(&self) -> &str {
            "lo"
        }

        fn index(&self) -> u32 {
            1
        }

        fn servers(&self) -> &[SocketAddr] {
            &self.servers
        }
    }

    pub(crate) fn vpn() -> Option<Arc<dyn Vpn>> {
        Some(Arc::new(Test::default()))
    }

    fn config() -> Config {
        Config {
            allow_loopback: true,
            steady: Arc::new(Steady::new(Some(COMPUTER))),
            ..Config::default()
        }
    }

    fn up(cfg: &Config) -> Arc<Test> {
        let vpn = Arc::new(Test::default());
        cfg.net.set_vpn(Some(vpn.clone()));
        // As the stream that tells the computer does.
        cfg.steady.look(&cfg.net);
        vpn
    }

    /// A session that asks for `to`, up to the answer.
    async fn ask(cfg: &Config, to: SocketAddr) -> DuplexStream {
        let (mut client, server) = duplex(64 * 1024);
        let cfg = cfg.clone();
        tokio::spawn(async move { socks5::serve(server, &cfg).await });
        let mut request = vec![5, 1, 0, 5, 1, 0];
        socks5::put_address(&mut request, to);
        client.write_all(&request).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        client
    }

    /// The code of the answer.
    async fn answer(client: &mut DuplexStream) -> u8 {
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        reply[1]
    }

    async fn is_quiet(client: &mut DuplexStream) -> bool {
        let read = client.read_u8();
        timeout(Duration::from_millis(300), read).await.is_err()
    }

    /// A stream of the computer's Kite itself.
    async fn own(cfg: &Config, what: u8) -> DuplexStream {
        let (mut client, server) = duplex(64);
        let cfg = cfg.clone();
        tokio::spawn(async move { socks5::serve(server, &cfg).await });
        client.write_all(&[crate::OWN, what]).await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [crate::OWN, what]);
        client
    }

    async fn say(cfg: &Config, wish: Wish) {
        own(cfg, wish.code()).await;
    }

    /// What phones before Linux 5.7 use, where the other way is for root alone.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[tokio::test]
    async fn an_older_system_ties_a_socket_by_the_number_of_the_card() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let tie = |name, index| {
            let socket = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
            by_scope(&socket, name, index).map(|()| socket)
        };
        let socket = tie("lo", 1).unwrap();
        // It still takes an address and reaches what is on that card, here over IPv4.
        let mapped = |ip: [u8; 4], port| {
            SocketAddr::new(std::net::Ipv4Addr::from(ip).to_ipv6_mapped().into(), port)
        };
        socket.bind(&mapped([127, 0, 0, 1], 0).into()).unwrap();
        socket
            .connect(&mapped([127, 0, 0, 1], to.port()).into())
            .unwrap();
        // A card that is gone, or another one than was meant, is no card.
        for (name, index) in [("lo", 4_000_000), ("tun0", 1), ("lo", 0)] {
            assert!(tie(name, index).is_err());
        }
    }

    #[tokio::test]
    async fn tcp_waits_for_the_vpn_and_ends_with_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let cfg = config();
        say(&cfg, Wish::On).await;
        // No VPN yet: as always, until one comes.
        let mut early = ask(&cfg, to).await;
        assert_eq!(answer(&mut early).await, 0);
        let vpn = up(&cfg);
        assert_eq!(early.read(&mut [0]).await.unwrap(), 0, "goes on outside it");
        let mut open = ask(&cfg, to).await;
        assert_eq!(answer(&mut open).await, 0);
        assert_eq!(vpn.tied.load(Ordering::Relaxed), 1);
        for _ in 0..2 {
            drop(listener.accept().await.unwrap());
        }

        // The network goes before the app hears of it: nothing gets out meanwhile.
        vpn.gone.store(true, Ordering::Relaxed);
        let mut waiting = ask(&cfg, to).await;
        assert!(is_quiet(&mut waiting).await);
        cfg.net.set_vpn(None);
        assert_eq!(open.read(&mut [0]).await.unwrap(), 0, "the open one ends");
        let mut later = ask(&cfg, to).await;
        assert!(is_quiet(&mut waiting).await && is_quiet(&mut later).await);
        let accepted = timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(accepted.is_err(), "a connection outside the VPN");

        let vpn = up(&cfg);
        assert_eq!(answer(&mut waiting).await, 0);
        assert_eq!(answer(&mut later).await, 0);
        assert_eq!(vpn.tied.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn udp_flows_go_on_with_new_sockets() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = config();
        say(&cfg, Wish::On).await;
        let vpn = up(&cfg);
        let mut flow = ask(&cfg, udpgw::ADDR).await;
        assert_eq!(answer(&mut flow).await, 0);
        let mut datagram = vec![0, 0, 2, 0, 1];
        socks5::put_address(&mut datagram, echo.local_addr().unwrap());
        datagram.push(b'x');
        datagram[1] = datagram.len() as u8 - 2;
        let mut buf = [0; 9];
        flow.write_all(&datagram).await.unwrap();
        let (_, first) = echo.recv_from(&mut buf).await.unwrap();

        vpn.gone.store(true, Ordering::Relaxed);
        cfg.net.set_vpn(None);
        for _ in 0..3 {
            flow.write_all(&datagram).await.unwrap();
        }
        assert!(is_quiet(&mut flow).await, "the flow was ended");
        let got = timeout(Duration::from_millis(50), echo.recv_from(&mut buf)).await;
        assert!(got.is_err(), "a datagram outside the VPN");

        up(&cfg);
        flow.write_all(&datagram).await.unwrap();
        let (_, second) = echo.recv_from(&mut buf).await.unwrap();
        assert_ne!(first, second);
        echo.send_to(b"y", second).await.unwrap();
        let mut back = vec![0; datagram.len()];
        flow.read_exact(&mut back).await.unwrap();
        assert_eq!(back.last(), Some(&b'y'));
    }

    #[tokio::test]
    async fn names_are_asked_in_the_vpn_only() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = config();
        say(&cfg, Wish::On).await;
        let vpn = Arc::new(Test {
            // The first one says nothing.
            servers: vec!["127.0.0.1:9".parse().unwrap(), server.local_addr().unwrap()],
            ..Test::default()
        });
        cfg.net.set_vpn(Some(vpn.clone()));
        let way = cfg.steady.way(&cfg.net).await;
        let answer = async {
            let mut buf = [0; 512];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let question = names::Question::parse(&buf[..n]).unwrap();
            // A forged one first, with another number.
            let mut answer = question.answer(0, &[[25, 1, 1, 2].into()]);
            answer[0] ^= 1;
            server.send_to(&answer, from).await.unwrap();
            answer = question.answer(0, &[[25, 1, 1, 1].into()]);
            server.send_to(&answer, from).await.unwrap();
        };
        // The system itself knows this name.
        let (found, ()) = tokio::join!(way.look_up("localhost", None), answer);
        assert_eq!(found.unwrap(), [IpAddr::from([25, 1, 1, 1])]);
        assert!(vpn.tied.load(Ordering::Relaxed) >= 1);
        vpn.gone.store(true, Ordering::Relaxed);
        assert!(way.look_up("localhost", None).await.is_err());
    }

    #[tokio::test]
    async fn a_new_tunnel_goes_on_where_the_last_one_was() {
        let again = |last: &Config| Config {
            steady: config().steady,
            ..last.clone()
        };
        let waits = |cfg: &Config| cfg.steady.now(&cfg.net).is_none();
        let cfg = config();
        say(&cfg, Wish::On).await;
        up(&cfg);
        cfg.net.set_vpn(None);
        assert!(waits(&cfg));
        // The phone knows.
        let cfg = again(&cfg);
        say(&cfg, Wish::Again).await;
        assert!(waits(&cfg));
        // "Go on without VPN", also for the tunnel after.
        say(&cfg, Wish::Off).await;
        assert!(!waits(&cfg));
        let cfg = again(&cfg);
        say(&cfg, Wish::Again).await;
        assert!(!waits(&cfg));
        // The computer knows, and the phone's app was started anew.
        let cfg = config();
        say(&cfg, Wish::AgainInVpn).await;
        assert!(waits(&cfg));
        // Another connection starts from nothing.
        let cfg = again(&cfg);
        say(&cfg, Wish::On).await;
        assert!(!waits(&cfg));
    }

    #[tokio::test]
    async fn a_phone_that_cannot_hold_says_so_and_goes_on_as_always() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = Config {
            net: Arc::new(net::Net::of_an_old_phone()),
            ..config()
        };
        cfg.net.tell(net::VPN);
        let mut told = own(&cfg, crate::TELL_NET).await;
        let facts = told.read_u8().await.unwrap();
        assert_eq!(facts, net::VPN | net::CANNOT_HOLD);
        for wish in Wish::ALL {
            let (mut client, server) = duplex(64);
            let asked = [crate::OWN, wish.code()];
            client.write_all(&asked).await.unwrap();
            assert!(socks5::serve(server, &cfg).await.is_err());
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        }
        let vpn = up(&cfg);
        cfg.net.set_vpn(None);
        let mut open = ask(&cfg, listener.local_addr().unwrap()).await;
        assert_eq!(answer(&mut open).await, 0);
        assert_eq!(vpn.tied.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn the_computer_hears_of_a_vpn_that_stays_away() {
        let cfg = config();
        cfg.net.tell(net::VPN);
        say(&cfg, Wish::On).await;
        up(&cfg);
        let mut told = own(&cfg, crate::TELL_NET).await;
        assert_eq!(told.read_u8().await.unwrap(), net::VPN);
        // Short losses look as before.
        cfg.net.set_vpn(None);
        cfg.net.tell(0);
        assert_eq!(told.read_u8().await.unwrap(), net::HOLDS | net::VPN);
        up(&cfg);
        assert_eq!(told.read_u8().await.unwrap(), net::VPN);
        // A longer one is told, and so is a phone that has no Internet at all.
        cfg.net.set_vpn(None);
        assert_eq!(told.read_u8().await.unwrap(), net::HOLDS | net::VPN);
        assert_eq!(cfg.net.silence(), Duration::ZERO);
        assert_eq!(told.read_u8().await.unwrap(), net::HOLDS | net::WAITS);
        cfg.net.tell(net::NO_INTERNET);
        assert_eq!(told.read_u8().await.unwrap(), net::HOLDS | net::NO_INTERNET);
        cfg.net.tell(0);
        assert_eq!(told.read_u8().await.unwrap(), net::HOLDS | net::WAITS);
        say(&cfg, Wish::Off).await;
        assert_eq!(told.read_u8().await.unwrap(), 0);
    }
}
