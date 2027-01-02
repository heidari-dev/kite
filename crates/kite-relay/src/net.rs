//! What the phone knows of its own way to the Internet, and how the computer hears of it.
//!
//! The app says whether a VPN carries the relay's connections and whether the Internet works. For the
//! second it needs to know whether anything comes back, which only the relay sees.

use crate::noise::KEY_LEN;
use crate::pair::clean_name;
use crate::steady::{self, Vpn};
use crate::Config;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

/// A VPN of the phone carries the relay's connections.
pub const VPN: u8 = 1;
/// A VPN carried this tunnel and is gone, for longer than a moment, and nothing goes out (see `steady`).
pub const WAITS: u8 = 4;
/// The same from the first moment on. [`VPN`] stays until [`WAITS`], since a short loss is not told.
pub const HOLDS: u8 = 8;
/// The phone's Internet, or the one behind that VPN, does not work, and not just for a moment.
pub const NO_INTERNET: u8 = 2;
/// The phone is too old to keep a tunnel to its VPN (see `steady`), so it does not take that wish.
pub const CANNOT_HOLD: u8 = 16;

pub struct Net {
    /// What the computers are told; `None` until the app said something.
    told: watch::Sender<Option<u8>>,
    began: Instant,
    /// When the oldest question to the Internet went out that nothing came back after, in milliseconds
    /// since `began`; 0 if none waits.
    asked: AtomicU64,
    /// Data came since the app last found out by itself.
    data: AtomicBool,
    pub(crate) vpn: watch::Sender<VpnNow>,
    /// The computers whose last tunnel a VPN carried, with "Phone VPN only" on. At most the paired ones.
    pub(crate) held: Mutex<HashSet<[u8; KEY_LEN]>>,
    /// The tunnels that go out through a VPN or not at all.
    pub(crate) holding: AtomicUsize,
    pub(crate) can_hold: bool,
    /// What the computers call themselves, by their keys. At most the paired ones.
    names: Mutex<HashMap<[u8; KEY_LEN], String>>,
    /// The computers that are connected, in the order they came; one that reconnects can be here twice.
    online: Mutex<Vec<[u8; KEY_LEN]>>,
}

/// The VPN that carries the app, and since when that is so.
pub(crate) struct VpnNow {
    pub now: Option<Arc<dyn Vpn>>,
    pub since: Instant,
}

impl VpnNow {
    pub fn is(&self, vpn: &Arc<dyn Vpn>) -> bool {
        self.now.as_ref().is_some_and(|now| Arc::ptr_eq(now, vpn))
    }
}

/// How long a VPN may be gone before the user is asked. Android does not say who turned it off.
const AWAY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

impl Default for Net {
    fn default() -> Self {
        Self {
            told: watch::channel(None).0,
            began: Instant::now(),
            asked: AtomicU64::new(0),
            data: AtomicBool::new(true),
            vpn: watch::Sender::new(VpnNow {
                now: None,
                since: Instant::now(),
            }),
            held: Mutex::default(),
            holding: AtomicUsize::new(0),
            can_hold: steady::can_hold(),
            names: Mutex::default(),
            online: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Net(..)")
    }
}

impl Net {
    #[cfg(test)]
    pub(crate) fn of_an_old_phone() -> Self {
        Self {
            can_hold: false,
            ..Self::default()
        }
    }

    /// What the computer with this key said that it is called, since the app started.
    pub fn name_of(&self, computer: &[u8; KEY_LEN]) -> Option<String> {
        let names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        names.get(computer).cloned()
    }

    /// The keys of the computers that are connected now.
    pub fn online(&self) -> Vec<[u8; KEY_LEN]> {
        let online = self.online.lock().unwrap_or_else(PoisonError::into_inner);
        let mut once: Vec<[u8; KEY_LEN]> = Vec::new();
        for key in online.iter() {
            if !once.contains(key) {
                once.push(*key);
            }
        }
        once
    }

    /// The computer is connected until what this returns is dropped.
    pub(crate) fn join(&self, computer: [u8; KEY_LEN]) -> impl Drop + '_ {
        struct Online<'a>(&'a Net, [u8; KEY_LEN]);
        impl Drop for Online<'_> {
            fn drop(&mut self) {
                let online = self.0.online.lock();
                let mut online = online.unwrap_or_else(PoisonError::into_inner);
                if let Some(at) = online.iter().position(|key| *key == self.1) {
                    online.remove(at);
                }
            }
        }
        let online = self.online.lock();
        online
            .unwrap_or_else(PoisonError::into_inner)
            .push(computer);
        Online(self, computer)
    }

    /// Takes the name of a tunnel's computer, which may be anything.
    pub(crate) async fn hear_name<S: AsyncRead + Unpin>(
        &self,
        computer: Option<[u8; KEY_LEN]>,
        stream: &mut S,
    ) -> io::Result<()> {
        let mut name = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut name).await?;
        let name = std::str::from_utf8(&name).ok().and_then(clean_name);
        if let Some((computer, name)) = computer.zip(name) {
            let names = self.names.lock();
            names
                .unwrap_or_else(PoisonError::into_inner)
                .insert(computer, name);
        }
        Ok(())
    }

    /// The computer is not paired any more.
    pub fn forget_name(&self, computer: &[u8; KEY_LEN]) {
        let names = self.names.lock();
        names
            .unwrap_or_else(PoisonError::into_inner)
            .remove(computer);
    }

    /// Tells every computer, also those that come later: [`VPN`] and [`NO_INTERNET`].
    pub fn tell(&self, facts: u8) {
        self.told
            .send_if_modified(|told| told.replace(facts) != Some(facts));
    }

    /// The VPN that carries the app now, or none. A VPN that comes back is a new one.
    pub fn set_vpn(&self, now: Option<Arc<dyn Vpn>>) {
        self.vpn.send_if_modified(|vpn| {
            let news = vpn.now.is_some() || now.is_some();
            if news {
                let since = Instant::now();
                *vpn = VpnNow { now, since };
            }
            news
        });
    }

    /// What the computer of a tunnel is told, and when that changes by itself.
    fn facts(&self, cfg: &Config) -> (Option<u8>, Option<Instant>) {
        let told = *self.told.borrow();
        cfg.steady.look(self);
        let vpn = self.vpn.borrow();
        if !cfg.steady.holds() {
            let cannot = if self.can_hold { 0 } else { CANNOT_HOLD };
            return (told.map(|told| told | cannot), None);
        }
        if vpn.now.is_some() {
            return (Some(told.unwrap_or(0) | VPN), None);
        }
        let no_internet = told.unwrap_or(0) & NO_INTERNET;
        let asks = vpn.since + AWAY;
        let waits = Instant::now() >= asks;
        let seen = match (no_internet, waits) {
            (0, false) => VPN,
            (0, true) => WAITS,
            _ => no_internet,
        };
        (Some(HOLDS | seen), (!waits).then_some(asks))
    }

    /// Something goes out to `to`: a connection, or a datagram.
    pub(crate) fn asked(&self, to: SocketAddr) {
        if self.asked.load(Ordering::Relaxed) == 0 && is_public(to.ip()) {
            let now = self.began.elapsed().as_millis() as u64;
            self.asked.store(now.max(1), Ordering::Relaxed);
        }
    }

    /// Data came from `from`. Only data counts: some VPNs accept a connection before they have made it.
    pub(crate) fn heard(&self, from: SocketAddr) {
        // Names, and web pages without encryption, are what a network without Internet answers itself.
        if self.asked.load(Ordering::Relaxed) != 0
            && is_public(from.ip())
            && !matches!(from.port(), 53 | 80)
        {
            self.asked.store(0, Ordering::Relaxed);
            self.data.store(true, Ordering::Relaxed);
        }
    }

    /// Whether data came from the Internet since [`Net::works`].
    pub fn data_since(&self) -> bool {
        self.data.load(Ordering::Relaxed)
    }

    /// For how long nothing came back although something was asked; zero if nothing is waited for.
    pub fn silence(&self) -> Duration {
        // Then the app must not go and look by itself, past the VPN.
        if self.holding.load(Ordering::Relaxed) > 0 && self.vpn.borrow().now.is_none() {
            return Duration::ZERO;
        }
        match self.asked.load(Ordering::Relaxed) {
            0 => Duration::ZERO,
            at => self
                .began
                .elapsed()
                .saturating_sub(Duration::from_millis(at)),
        }
    }

    /// From now on [`Net::data_since`] is about what comes next.
    pub fn await_data(&self) {
        self.data.store(false, Ordering::Relaxed);
    }

    /// The app found by itself that the Internet works.
    pub fn works(&self) {
        self.asked.store(0, Ordering::Relaxed);
        self.data.store(false, Ordering::Relaxed);
    }
}

/// Whether `ip` is on the Internet and not in a local network.
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || (a, b & 0xc0) == (100, 64)
                || a == 0
                || a >= 224)
        }
        // Global unicast, and IPv4 behind NAT64.
        IpAddr::V6(ip) => {
            ip.segments()[0] & 0xe000 == 0x2000 || ip.segments()[..2] == [0x64, 0xff9b]
        }
    }
}

/// The addresses that connections of this process to the Internet would leave from now, IPv4 and IPv6 where
/// there is a way, which tells the networks that carry them. Nothing is sent.
pub fn source_addresses() -> Vec<IpAddr> {
    // Any public addresses do that no VPN app treats in its own way, as some do with DNS servers.
    let to: [SocketAddr; 2] = [
        SocketAddr::from(([23, 45, 67, 89], 9)),
        SocketAddr::from(([0x2600, 0, 0, 0, 0, 0, 0, 1], 9)),
    ];
    to.into_iter().filter_map(source_to).collect()
}

/// The address that a new connection to `to` would leave from. Nothing is sent.
pub(crate) fn source_to(to: SocketAddr) -> Option<IpAddr> {
    let domain = socket2::Domain::for_address(to);
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None).ok()?;
    socket.connect(&to.into()).ok()?;
    Some(socket.local_addr().ok()?.as_socket()?.ip())
}

/// Sends one byte with what is known, and another whenever that changes. The stream ends by itself after
/// half the idle time and the computer asks again, so that one that is gone does not keep the tunnel.
pub(crate) async fn serve<S>(mut stream: S, cfg: &Config) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut told, mut vpn) = (cfg.net.told.subscribe(), cfg.net.vpn.subscribe());
    let mut steady = cfg.steady.watch();
    let mut sent = None;
    let end = sleep(cfg.idle_timeout / 2);
    tokio::pin!(end);
    let mut nothing = [0];
    loop {
        told.mark_unchanged();
        vpn.mark_unchanged();
        steady.mark_unchanged();
        let (facts, until) = cfg.net.facts(cfg);
        if let Some(facts) = facts.filter(|_| facts != sent) {
            sent = Some(facts);
            timeout(cfg.connect_timeout, async {
                stream.write_all(&[facts]).await?;
                stream.flush().await
            })
            .await??;
        }
        tokio::select! {
            // The senders are in `cfg`, so these do not fail.
            _ = told.changed() => {}
            _ = vpn.changed() => {}
            _ = steady.changed() => {}
            () = tokio::time::sleep_until(until.unwrap_or_else(Instant::now).into()), if until.is_some() => {}
            // The computer says nothing here, so this is its end.
            _ = stream.read(&mut nothing) => return Ok(()),
            () = &mut end => {
                return timeout(cfg.connect_timeout, stream.shutdown()).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(to: &str) -> SocketAddr {
        to.parse().unwrap()
    }

    #[test]
    fn only_data_from_the_internet_proves_that_it_works() {
        let net = Net::default();
        for local in [
            "192.168.1.1:443",
            "100.64.0.1:443",
            "[fd00::1]:443",
            "127.0.0.1:443",
        ] {
            net.asked(at(local));
            assert_eq!(net.silence(), Duration::ZERO, "{local}");
        }
        net.asked(at("1.1.1.1:53"));
        std::thread::sleep(Duration::from_millis(5));
        for no_proof in ["1.1.1.1:53", "25.1.1.1:80", "192.168.1.1:443"] {
            net.heard(at(no_proof));
            assert!(net.silence() > Duration::ZERO, "{no_proof}");
        }
        // The oldest one counts.
        let before = net.silence();
        net.asked(at("25.1.1.1:443"));
        assert!(net.silence() >= before);
        net.works();
        assert!(net.silence() == Duration::ZERO && !net.data_since());
        net.asked(at("25.1.1.1:443"));
        net.heard(at("[2606:4700::1111]:443"));
        assert!(net.silence() == Duration::ZERO && net.data_since());
    }

    #[tokio::test]
    async fn a_computers_name_is_made_safe_and_kept_by_its_key() {
        let net = Net::default();
        let (ours, other) = ([1; KEY_LEN], [2; KEY_LEN]);
        let say = async |computer, bytes: &[u8]| net.hear_name(computer, &mut &*bytes).await;
        say(Some(ours), b"\x0bANNA-LAPTOP").await.unwrap();
        assert_eq!(net.name_of(&ours).as_deref(), Some("ANNA-LAPTOP"));
        assert_eq!(net.name_of(&other), None);
        // Nothing to show, or not text: the last good one stays.
        for bad in [&b"\x00"[..], b"\x02\xff\xfe", b"\x03 \n\t"] {
            say(Some(ours), bad).await.unwrap();
        }
        assert_eq!(net.name_of(&ours).as_deref(), Some("ANNA-LAPTOP"));
        // Shorter than it says.
        assert!(say(Some(ours), b"\x09abc").await.is_err());
        // Another direction, another line, and far too long.
        let text = format!("a\u{202e}b\n{}", "c".repeat(200));
        let mut long = vec![text.len() as u8];
        long.extend(text.as_bytes());
        say(Some(ours), &long).await.unwrap();
        let name = net.name_of(&ours).unwrap();
        assert!(name.starts_with("abcc") && name.len() <= crate::pair::MAX_NAME);
        say(None, b"\x01x").await.unwrap();
        net.forget_name(&ours);
        assert_eq!(net.name_of(&ours), None);
    }

    #[test]
    fn a_computer_that_comes_again_stays_until_its_last_tunnel_ends() {
        let net = Net::default();
        let first = net.join([1; KEY_LEN]);
        let other = net.join([2; KEY_LEN]);
        let again = net.join([1; KEY_LEN]);
        assert_eq!(net.online(), [[1; KEY_LEN], [2; KEY_LEN]]);
        drop(first);
        drop(other);
        assert_eq!(net.online(), [[1; KEY_LEN]]);
        drop(again);
        assert!(net.online().is_empty());
    }

    #[tokio::test]
    async fn computers_hear_what_is_known_and_every_change() {
        let cfg = Config {
            idle_timeout: Duration::from_millis(400),
            ..Config::default()
        };
        let (mut computer, phone) = tokio::io::duplex(16);
        let serving = cfg.clone();
        let task = tokio::spawn(async move { serve(phone, &serving).await });
        cfg.net.tell(VPN);
        assert_eq!(computer.read_u8().await.unwrap(), VPN);
        cfg.net.tell(VPN);
        cfg.net.tell(VPN | NO_INTERNET);
        assert_eq!(computer.read_u8().await.unwrap(), VPN | NO_INTERNET);
        // Then it ends, and there was nothing else.
        assert_eq!(computer.read(&mut [0]).await.unwrap(), 0);
        task.await.unwrap().unwrap();
        // One that comes later hears it at once, and its end is noticed.
        let (mut computer, phone) = tokio::io::duplex(16);
        let task = tokio::spawn(async move { serve(phone, &cfg).await });
        assert_eq!(computer.read_u8().await.unwrap(), VPN | NO_INTERNET);
        drop(computer);
        task.await.unwrap().unwrap();
    }
}
