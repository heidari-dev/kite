#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
//! One connection of this computer to the phone, shared by `kite connect --foreground` and the
//! daemon: dial and pair-check the relay, then serve the SOCKS5 proxy or TUN mode through it.
//!
//! With the kill switch a lost link is not the end: the proxy listener (and in TUN mode the device,
//! its rules and tun2proxy) stay up, local connections are refused at once, and the relay is dialled
//! again with backoff until it answers or the user disconnects. Nothing reaches the network
//! meanwhile, because everything that enters the tunnel ends at a proxy with no tunnel behind it.

use crate::microsoft::Microsoft;
use crate::proxy::{Bytes, Dns, Flow, PhoneNet, Source};
use crate::store::Store;
use crate::{dial, proxy, Transport, Tunnel};
use kite_ipc::State;
use kite_relay::noise::{StaticKey, KEY_LEN};
use kite_relay::pair;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

/// Wait before the first dial after a lost link: a VPN client that closes every connection when it starts
/// leaves the phone in reach, and programs repeat their first packet after a second. Not if the link was
/// lost within [`MIN_BACKOFF`]: the phone takes 10 connections in 10 s.
const FIRST_WAIT: Duration = Duration::from_millis(200);
/// The wait before the next dial, doubled up to [`MAX_BACKOFF`].
const MIN_BACKOFF: Duration = Duration::from_secs(1);
/// Without the kill switch a lost link ends the session, but not for a moment's loss: a USB reset or a
/// phone switching networks is over within this time. Nothing leaves the tunnel meanwhile.
const GRACE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });

/// The time for the log (UTC); the Windows service's file has no other.
pub fn stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "{:02}:{:02}:{:02}Z",
        now / 3600 % 24,
        now / 60 % 60,
        now % 60
    )
}
const MAX_BACKOFF: Duration = Duration::from_secs(15);
/// The phone takes up to 14 s to be sure that it has no Internet.
const DNS_WAIT: Duration = Duration::from_secs(15);

pub struct Params {
    pub transport: Transport,
    pub tun: bool,
    /// Proxy mode: where to serve the SOCKS5 proxy.
    pub listen: SocketAddr,
    pub kill_switch: bool,
}

/// What the rest of the program may read about a running session.
pub struct Shared {
    /// Open streams.
    pub active: Arc<AtomicUsize>,
    /// What they carried since the session began.
    pub bytes: Arc<Bytes>,
    /// Encrypted DNS, which may change while the session runs.
    pub dns: Arc<Dns>,
    /// What the phone says of its Internet.
    pub net: Arc<PhoneNet>,
    /// "Block Microsoft connections", which may change while the session runs.
    pub microsoft: Microsoft,
    live: Mutex<Live>,
    /// The phone's user ended the session, see [`Shared::take_phone_left`].
    left: AtomicBool,
    /// The link was lost, see [`Shared::take_lost`].
    lost: AtomicBool,
    /// The session has ended and its kill switch still blocks traffic, see [`Shared::blocks`].
    blocks: AtomicBool,
    /// The phones this session may use.
    phones: Phones,
    /// The one it uses.
    phone: Mutex<Option<[u8; KEY_LEN]>>,
}

struct Live {
    state: State,
    error: Option<String>,
    reconnects: u32,
    up_since: Option<Instant>,
}

/// A copy of what [`Shared`] holds.
pub struct Snapshot {
    pub state: State,
    pub error: Option<String>,
    pub reconnects: u32,
    pub uptime: Duration,
}

impl Default for Shared {
    fn default() -> Self {
        let dns = Arc::<Dns>::default();
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            bytes: Arc::default(),
            net: Arc::default(),
            microsoft: Microsoft::new(dns.clone()),
            dns,
            live: Mutex::new(Live {
                state: State::Connecting,
                error: None,
                reconnects: 0,
                up_since: None,
            }),
            left: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            blocks: AtomicBool::new(false),
            phones: Phones::default(),
            phone: Mutex::default(),
        }
    }
}

/// The paired phones a session may use. Removing one ends its open tunnel and fails any redial.
struct Phones {
    list: Mutex<Vec<[u8; KEY_LEN]>>,
    removals: watch::Sender<()>,
}

impl Default for Phones {
    fn default() -> Self {
        Self {
            list: Mutex::default(),
            removals: watch::channel(()).0,
        }
    }
}

impl Phones {
    fn list(&self) -> std::sync::MutexGuard<'_, Vec<[u8; KEY_LEN]>> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Completes once `key` is not paired.
    async fn unpaired(&self, key: &[u8; KEY_LEN]) {
        // Subscribing first means a removal after the check still wakes the wait.
        let mut removals = self.removals.subscribe();
        while self.list().contains(key) {
            if removals.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Shared {
    /// For a session that `data` counts and limits.
    pub fn counting(data: Arc<crate::data::Data>) -> Self {
        Self {
            bytes: Arc::new(Bytes {
                data,
                ..Bytes::default()
            }),
            ..Self::default()
        }
    }

    /// Unpairs a phone: a tunnel open to it ends at once and it is not dialled again.
    pub fn unpair(&self, key: &[u8; KEY_LEN]) {
        self.phones.list().retain(|k| k != key);
        self.phones.removals.send_replace(());
    }

    /// The phone of the connection, or of the last one.
    pub fn phone(&self) -> Option<[u8; KEY_LEN]> {
        *self.phone.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_phone_left(&self) {
        self.left.store(true, Ordering::Relaxed);
    }

    /// Whether the phone's user ended this session, so that nothing starts it again by itself.
    /// True once.
    pub fn take_phone_left(&self) -> bool {
        self.left.swap(false, Ordering::Relaxed)
    }

    /// Whether the session was up and ended because the phone was gone for too long. True once.
    pub fn take_lost(&self) -> bool {
        self.lost.swap(false, Ordering::Relaxed)
    }

    /// Why encrypted DNS does not answer. Without Internet nothing does, so this waits until a phone that tells
    /// would have said so.
    pub fn dns_error(&self) -> Option<String> {
        let wait = if self.net.told() {
            DNS_WAIT
        } else {
            Duration::ZERO
        };
        self.dns
            .error(wait)
            .filter(|_| !self.net.no_internet() && !self.net.holds())
    }

    fn live(&self) -> std::sync::MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether traffic stays blocked after this session. A start that failed leaves nothing, unless a
    /// tunnel lost before it had.
    pub fn blocks(&self) -> bool {
        self.blocks.load(Ordering::Relaxed)
    }

    /// The user lifted the block, and with it goes what the session ended with.
    pub fn lifted(&self) {
        self.blocks.store(false, Ordering::Relaxed);
        self.live().error = None;
    }

    /// Call it before [`Shared::finish`], so nobody sees the end without the block.
    pub fn set_blocks(&self) {
        self.blocks.store(true, Ordering::Relaxed);
    }

    fn set(&self, state: State, error: Option<String>) {
        let mut live = self.live();
        live.up_since = (state == State::Connected).then(Instant::now);
        live.state = state;
        live.error = error;
        if state != State::Connected {
            self.active.store(0, Ordering::Relaxed);
        }
    }

    /// The session ended with `result`.
    pub fn finish(&self, result: &io::Result<()>) {
        // Ended by somebody, not by a lost link.
        if result.is_ok() {
            self.net.forget();
        }
        self.set(State::Idle, result.as_ref().err().map(ToString::to_string));
    }

    pub fn snapshot(&self) -> Snapshot {
        let live = self.live();
        Snapshot {
            state: live.state,
            error: live.error.clone(),
            reconnects: live.reconnects,
            uptime: live.up_since.map_or(Duration::ZERO, |t| t.elapsed()),
        }
    }
}

/// How to reach and recognise the phone.
struct Link {
    /// Where the relay is dialled; replaced when a lookup finds the phone at a new address.
    transport: Mutex<Transport>,
    /// The phone was found with mDNS (`--wifi` without an address), so it can be looked up again.
    lookup: bool,
    /// Where the last tunnel reached the relay.
    reached: Mutex<Option<SocketAddr>>,
    /// The phone it reached, where it was looked up. A lost link is made again to that one only.
    phone: Mutex<Option<[u8; KEY_LEN]>>,
    tun: bool,
    kill_switch: bool,
    key: StaticKey,
    /// For the ADB key and the phone's last address.
    store: Store,
}

impl Link {
    /// A tunnel to the relay, once the phone proved to be a paired one, and the address it
    /// reaches the relay at (the adb server's, for USB).
    async fn establish(&self, phones: &Phones) -> io::Result<(Tunnel, Option<SocketAddr>)> {
        let transport = self
            .transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let stream = dial(&transport, self.tun, &self.store).await?;
        let relay = stream.peer_addr().ok();
        *self.reached.lock().unwrap_or_else(PoisonError::into_inner) = relay;
        let mut known = phones.list().clone();
        let phone = *self.phone.lock().unwrap_or_else(PoisonError::into_inner);
        known.retain(|k| phone.is_none_or(|phone| phone == *k));
        let tunnel = pair::connect(stream, &self.key, &known).await?;
        Ok((tunnel, relay))
    }

    /// `establish` for a link that was lost. A phone that was found with mDNS may have come back
    /// at another address (a new hotspot subnet, a new DHCP lease), so when the old one fails it is
    /// looked up again, and the kill switch is told to let the new address through.
    async fn redial(&self, phones: &Phones) -> io::Result<(Tunnel, Option<SocketAddr>)> {
        // With the kill switch on, `permit` keeps the way to the phone open.
        let lost = match self.establish(phones).await {
            Ok(tunnel) => return Ok(tunnel),
            Err(e) => e,
        };
        if !self.lookup {
            return Err(lost);
        }
        let old = *self.reached.lock().unwrap_or_else(PoisonError::into_inner);
        // The block lets the question out only while it is asked. Where it cannot be told to
        // (macOS), the old address is all there is.
        if self.permit(old, true).await.is_err() {
            return Err(lost);
        }
        let found = crate::nearby::candidates(self.mark(), &self.store).await;
        // With several phones here, only the one of this connection takes the handshake.
        for new in found
            .unwrap_or_default()
            .into_iter()
            .filter(|at| Some(*at) != old)
        {
            // Failing to close the lookup again is not worth losing the new address for.
            let _ = self.permit(Some(new), false).await;
            *self
                .transport
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Transport::Tcp(new.to_string());
            if let Ok(tunnel) = self.establish(phones).await {
                return Ok(tunnel);
            }
        }
        let _ = self.permit(old, false).await;
        *self.reached.lock().unwrap_or_else(PoisonError::into_inner) = old;
        if let Some(old) = old {
            *self
                .transport
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Transport::Tcp(old.to_string());
        }
        Err(lost)
    }

    /// The routing mark that lets the lookup past the kill switch (Linux).
    fn mark(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        return self.tun.then_some(crate::route::TABLE);
        #[cfg(not(target_os = "linux"))]
        None
    }

    /// Tells the kill switch which relay address to let through, and whether this program may ask
    /// the network for the phone. Without the kill switch there is no block, and none is put up.
    async fn permit(&self, relay: Option<SocketAddr>, discovery: bool) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if self.tun && self.kill_switch {
            return crate::tun::allow(relay, discovery).await;
        }
        let _ = (relay, discovery);
        Ok(())
    }
}

/// A session that reached its relay once.
pub struct Started {
    link: Link,
    first: Tunnel,
    /// Where `first` reached the relay, for TUN mode to keep that traffic out of the tunnel.
    relay: Option<SocketAddr>,
    source: Source,
    /// TUN mode's way into `source`.
    flows: Option<mpsc::Sender<Flow>>,
    kill_switch: bool,
}

/// Binds the proxy and dials the relay. This is where a missing pairing or an absent phone shows
/// up, before anything of the system is touched.
pub async fn start(p: &Params, store: &Store, shared: &Shared) -> io::Result<Started> {
    // The block a crashed kill switch left would stop the dial below. Connecting without the kill
    // switch is the user asking for the network back; with it the block stays until it is replaced.
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    if p.tun
        && !p.kill_switch
        && (cfg!(not(target_os = "linux")) || crate::tun::blocked().await.unwrap_or(false))
    {
        crate::tun::restore().await?;
    }
    let phones = store.phones()?;
    if phones.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "not paired with a phone yet: run kite pair first",
        ));
    }
    *shared.phones.list() = phones;
    // A phone removed while this ran must not come back with the list above.
    let now = store.phones()?;
    shared.phones.list().retain(|k| now.contains(k));
    // TUN mode takes its flows in memory and opens no port.
    let (source, flows) = if p.tun {
        let (tx, rx) = mpsc::channel(1);
        (Source::Flows(rx), Some(tx))
    } else {
        (Source::Port(TcpListener::bind(p.listen).await?), None)
    };
    let link = Link {
        // Once, before the tunnel exists, so the first dial does not wait on a lookup twice.
        transport: Mutex::new(crate::resolve(&p.transport, store).await?),
        lookup: matches!(p.transport, Transport::Wifi(None) | Transport::WifiPhone(_)),
        reached: Mutex::new(None),
        phone: Mutex::new(None),
        tun: p.tun,
        kill_switch: p.kill_switch,
        key: store.key()?,
        store: store.clone(),
    };
    let (first, relay) = link.establish(&shared.phones).await?;
    if let (Transport::Wifi(_) | Transport::WifiPhone(_), Some(at)) = (&p.transport, relay) {
        // Only a help for the next lookup; the connection is up without it.
        let _ = store.save_last_wifi(at);
    }
    if let Some(phone) = first.peer_key() {
        // Only for the order in which the phones are listed.
        let _ = store.save_last_phone(&phone);
        if link.lookup {
            // Another phone found instead would be another way out.
            *link.phone.lock().unwrap_or_else(PoisonError::into_inner) = Some(phone);
        }
    }
    Ok(Started {
        link,
        first,
        relay,
        source,
        flows,
        kill_switch: p.kill_switch,
    })
}

impl Started {
    /// What is being shared, for the user.
    pub fn mode(&self) -> io::Result<String> {
        Ok(match &self.source {
            Source::Port(listener) => format!("SOCKS5 proxy on {}", listener.local_addr()?),
            Source::Flows(_) => "all traffic through the tunnel".to_string(),
        })
    }

    /// Serves until `shutdown` completes or the phone's user disconnects (both `Ok`), or the link is
    /// lost. With the kill switch only `shutdown` ends it.
    pub async fn serve(
        self,
        shared: &Shared,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let Self {
            link,
            first,
            relay,
            mut source,
            flows,
            kill_switch,
        } = self;
        let _microsoft = shared.microsoft.connected();
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Some(flows) = flows {
            return crate::tun::run(
                crate::flows::connector(flows),
                relay,
                kill_switch,
                |token| {
                    keep(
                        &link,
                        first,
                        &mut source,
                        shared,
                        kill_switch,
                        token.cancelled_owned(),
                    )
                },
                shutdown,
            )
            .await;
        }
        keep(&link, first, &mut source, shared, kill_switch, shutdown).await
    }
}

/// Serves `source` through `first`, and with `reconnect` through a new tunnel each time the
/// link is lost, until `shutdown` completes or the data limit is reached (an error).
async fn keep(
    link: &Link,
    first: Tunnel,
    source: &mut Source,
    shared: &Shared,
    reconnect: bool,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut full = false;
    let ended = {
        let stop = async {
            tokio::select! {
                biased;
                () = shutdown => {}
                () = shared.bytes.data.filled() => full = true,
            }
        };
        keep_until(link, first, source, shared, reconnect, stop).await
    };
    // The phone hears the same clean close as at a disconnect, but the kill switch keeps blocking:
    // what would go around the phone now is what the user turned it on for.
    if full {
        eprintln!("kite: {} data limit reached", stamp());
        // It may have cut off a search for the phone, which the block was opened for.
        if link.lookup {
            let phone = *link.reached.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = link.permit(phone, false).await;
        }
        return Err(crate::data::limit_reached());
    }
    ended
}

/// [`keep`], without the data limit.
async fn keep_until(
    link: &Link,
    first: Tunnel,
    source: &mut Source,
    shared: &Shared,
    reconnect: bool,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    tokio::pin!(shutdown);
    let mut tunnel = first;
    loop {
        // Ok means shutdown; the tunnel itself ends in an error.
        let Some(phone) = tunnel.peer_key() else {
            return Err(io::Error::other("tunnel without a phone key"));
        };
        *shared.phone.lock().unwrap_or_else(PoisonError::into_inner) = Some(phone);
        shared.set(State::Connected, None);
        let since = Instant::now();
        let run = proxy::run(
            tunnel,
            source,
            shared.active.clone(),
            shared.bytes.clone(),
            shared.dns.clone(),
            shared.net.clone(),
            shutdown.as_mut(),
        );
        // Dropping `run` closes the tunnel and every stream in it.
        let ended = tokio::select! {
            r = run => r,
            () = shared.phones.unpaired(&phone) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the phone was unpaired",
            )),
        };
        shared.net.hear(None);
        let Err(lost) = ended else {
            return Ok(());
        };
        let stood = since.elapsed() >= MIN_BACKOFF;
        eprintln!("kite: {} link lost: {lost}", stamp());
        // With the kill switch only this computer's user may let traffic past the tunnel.
        if !reconnect && proxy::PhoneLeft::is(&lost) {
            shared.set_phone_left();
            return Ok(());
        }
        let unpaired = lost.kind() == io::ErrorKind::PermissionDenied;
        if !reconnect && unpaired {
            return Err(lost);
        }
        let give_up = (!reconnect).then(|| tokio::time::Instant::now() + GRACE);
        let expired = async {
            match give_up {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(expired);
        shared.set(State::Reconnecting, Some(lost.to_string()));
        let mut delay = if stood { FIRST_WAIT } else { MIN_BACKOFF };
        tunnel = loop {
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                () = &mut expired => {
                    shared.lost.store(true, Ordering::Relaxed);
                    return Err(lost);
                }
                never = source.refuse() => match never {},
                () = tokio::time::sleep(delay) => {}
            }
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                () = &mut expired => {
                    shared.lost.store(true, Ordering::Relaxed);
                    return Err(lost);
                }
                never = source.refuse() => match never {},
                r = link.redial(&shared.phones) => match r {
                    Ok((t, _)) => break t,
                    Err(e) => shared.set(State::Reconnecting, Some(e.to_string())),
                },
            }
            delay = (delay * 2).clamp(MIN_BACKOFF, MAX_BACKOFF);
        };
        eprintln!("kite: {} link back", stamp());
        shared.live().reconnects += 1;
    }
}
