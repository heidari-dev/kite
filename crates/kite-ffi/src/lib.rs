//! Bindings of the phone relay for the mobile apps (uniffi: Kotlin and Swift).
//!
//! On Android the relay listens on the abstract Unix socket that `kite connect --usb` opens through
//! adb; on both phones it listens on TCP on the addresses the app gives it. It runs on its own thread with a single-threaded tokio runtime, and opens every outbound socket in
//! the app's process, so the phone's VPN applies to them. A file descriptor crosses the FFI only to be
//! tied to the VPN's network, while "Phone VPN only" is on.
//! Every computer runs the Noise handshake and must be paired (see `kite_relay::pair`).

// uniffi's generated scaffolding needs `allow`, which `forbid` would refuse.
#![deny(unsafe_code)]
// The USB socket only exists where abstract Unix sockets do.
#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

use kite_relay::noise::{StaticKey, KEY_LEN};
use kite_relay::pair::Pairing;
use kite_relay::wifi::{self, Admission, Ticket};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle as Task;

uniffi::setup_scaffolding!();

/// At most this many computers at once; more connections are closed right away.
const MAX_TUNNELS: usize = 4;

/// A running relay. Dropping it stops it as well.
#[derive(uniffi::Object)]
pub struct Relay {
    stop: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<Counters>,
    pairing: Arc<Pairing>,
    shared: Shared,
    handle: tokio::runtime::Handle,
    /// The WiFi listeners. Dropping the runtime ends them as well.
    wifi: Mutex<HashMap<SocketAddr, Task<()>>>,
    /// The loopback listener that usbmuxd reaches over USB (iPhone).
    usb: Mutex<Option<Task<()>>>,
    /// Where `kite-gate` brings computers on WiFi while a VPN blocks them.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gate: Mutex<Option<Task<()>>>,
}

/// A new private key for the relay. The app stores it and passes it to [`Relay::start`].
#[uniffi::export]
pub fn generate_key() -> Result<Vec<u8>, RelayError> {
    Ok(StaticKey::generate()?.as_bytes().to_vec())
}

/// A short name for a computer's key to show the user, the same one `kite pair` prints on the
/// computer. None if `key` is not a key.
#[uniffi::export]
pub fn fingerprint(key: Vec<u8>) -> Option<String> {
    <[u8; KEY_LEN]>::try_from(key)
        .ok()
        .and_then(|k| kite_relay::pair::fingerprint(&k))
}

/// Live counters of the tunnels' bytes, including framing.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Bytes received from computers.
    pub bytes_in: u64,
    /// Bytes sent to computers.
    pub bytes_out: u64,
    /// Computers connected now.
    pub tunnels: u32,
    /// Those of [`Stats::tunnels`] that came in on the abstract socket, which is USB on Android.
    pub usb_tunnels: u32,
}

#[derive(uniffi::Error, Debug)]
/// `reason`, not `message`: Kotlin exceptions already have a `message`.
pub enum RelayError {
    Io { reason: String },
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayError::Io { reason } => f.write_str(reason),
        }
    }
}

impl From<io::Error> for RelayError {
    fn from(e: io::Error) -> Self {
        RelayError::Io {
            reason: e.to_string(),
        }
    }
}

/// The network of a VPN that carries the app's connections, see `kite_relay::steady`.
#[uniffi::export(with_foreign)]
pub trait VpnNetwork: Send + Sync {
    /// Ties the socket `fd`, which stays the relay's, to this network for good. False if the network is gone.
    /// Must not throw.
    fn tie(&self, fd: i32) -> bool;
}

/// What the phone has in a VPN.
#[derive(uniffi::Record)]
pub struct VpnFacts {
    /// [`Relay::source_addresses`] with it.
    pub addresses: Vec<String>,
    /// The name of its network interface.
    pub card: String,
    /// Its name servers.
    pub dns: Vec<String>,
}

struct AppVpn {
    network: Arc<dyn VpnNetwork>,
    addresses: Vec<IpAddr>,
    card: String,
    servers: Vec<SocketAddr>,
}

impl kite_relay::steady::Vpn for AppVpn {
    fn tie(&self, fd: i32) -> bool {
        self.network.tie(fd)
    }

    fn source(&self, v6: bool) -> Option<IpAddr> {
        self.addresses.iter().copied().find(|ip| ip.is_ipv6() == v6)
    }

    fn card(&self) -> &str {
        &self.card
    }

    fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }
}

#[uniffi::export]
impl Relay {
    /// Listens on the abstract Unix socket `socket_name` and relays every paired computer that
    /// connects. `key` is the relay's private key from [`generate_key`] (wiped here); `peers` are
    /// the public keys of the computers paired earlier. Fails if the name is taken, for example
    /// by another running relay.
    #[uniffi::constructor]
    pub fn start(
        socket_name: String,
        key: Vec<u8>,
        peers: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, RelayError> {
        Self::run(Some(socket_name), key, peers)
    }

    /// Like [`Relay::start`] without the abstract socket, for phones that have none (the iPhone):
    /// computers reach this relay only through the addresses given to [`Relay::share_wifi`].
    #[uniffi::constructor]
    pub fn start_tcp(key: Vec<u8>, peers: Vec<Vec<u8>>) -> Result<Arc<Self>, RelayError> {
        Self::run(None, key, peers)
    }

    /// Makes the relay listen for computers on exactly these addresses, the phone's own on WiFi,
    /// hotspot or ethernet networks, and stops listening on any it listened on before. An empty
    /// list stops all, and so does the end of the network the app saw: call it again when the
    /// networks change. Private IPv4 addresses only; a cellular or VPN interface's address is the
    /// app's to leave out. Returns the `address:port` pairs now listening. Computers that pair or
    /// connect this way go through the same handshake and pairing as over USB.
    pub fn share_wifi(&self, addresses: Vec<String>) -> Result<Vec<String>, RelayError> {
        self.share_wifi_on(addresses, wifi::PORT)
    }

    /// Makes the relay listen on the phone's loopback address, port 47810, which is where usbmuxd
    /// brings the computers that connect over USB to an iPhone. Nothing but the phone's own
    /// programs and usbmuxd can reach it. Does nothing if it already listens. The handshake,
    /// pairing and admission caps are those of the WiFi listeners.
    pub fn share_usb(&self) -> Result<(), RelayError> {
        self.share_usb_on(wifi::PORT)
    }

    /// Listens on the abstract Unix socket `socket_name` for `kite-gate`, the program that takes
    /// computers on WiFi in while a VPN keeps this app from it (rooted Android phones), or stops
    /// with None, which ends those computers' sessions. They go through the same caps per address,
    /// handshake and pairing as on the WiFi listeners.
    pub fn share_gate(&self, socket_name: Option<String>) -> Result<(), RelayError> {
        Ok(self.share_gate_on(socket_name.as_deref())?)
    }

    /// Lets one more computer pair for two minutes. Call it only when the user asks to pair.
    pub fn open_pairing(&self) {
        self.pairing.open();
    }

    pub fn discovered_computer(&self) -> Option<bool> {
        self.pairing.discovery()
    }

    /// Whether a paired computer looked for this phone in the last 15 s, over USB or WiFi.
    pub fn paired_computer_nearby(&self) -> bool {
        self.pairing.paired_nearby()
    }

    /// Whether that computer connects when [`Relay::request_connect`] asks it to.
    pub fn computer_takes_requests(&self) -> bool {
        self.pairing.takes_requests()
    }

    pub fn request_connect(&self) -> bool {
        self.pairing.request_connect()
    }

    pub fn cancel_request(&self) {
        self.pairing.cancel_request();
    }

    /// The computer asking to pair, as a fingerprint of its key, or None. Ask the user whether
    /// to allow it and pass the answer to [`Relay::answer_pairing`]; the code appears after a yes.
    pub fn pairing_request(&self) -> Option<String> {
        self.pairing
            .request()
            .and_then(|key| kite_relay::pair::fingerprint(&key))
    }

    /// The user's answer to [`Relay::pairing_request`], with the fingerprint that was shown. It
    /// does nothing if another computer is waiting by now.
    pub fn answer_pairing(&self, fingerprint: String, allow: bool) {
        if let Some(key) = self
            .pairing
            .request()
            .filter(|k| kite_relay::pair::fingerprint(k).is_some_and(|f| f == fingerprint))
        {
            self.pairing.answer(&key, allow);
        }
    }

    /// The 6-digit code to show while a computer is pairing, or None.
    pub fn pairing_code(&self) -> Option<String> {
        self.pairing.pairing_code()
    }

    /// What the phone is called, for the lists of paired computers. Nobody else is told.
    pub fn set_name(&self, name: String) {
        self.pairing.set_name(&name);
    }

    /// Allows new USB code requests while the Android sharing screen is in front.
    pub fn set_usb_pairing_foreground(&self, foreground: bool) {
        self.pairing.set_usb_foreground(foreground);
    }

    pub fn usb_pairing_request(&self) -> Option<UsbPairingRequest> {
        let (id, key, verified) = self.pairing.usb_request()?;
        Some(UsbPairingRequest {
            id,
            fingerprint: kite_relay::pair::fingerprint(&key)?,
            verified,
            over_usb: self.pairing.request_is_usb(),
        })
    }

    /// True for a match, false for a wrong code, None if the attempt has ended.
    pub fn answer_usb_pairing(&self, id: u64, code: Option<String>) -> Option<bool> {
        self.pairing.answer_usb(id, code.as_deref())
    }

    /// The addresses, IPv4 and IPv6, that the relay's connections to the Internet leave from now, to tell
    /// which of the phone's networks carry them.
    pub fn source_addresses(&self) -> Vec<String> {
        let addresses = kite_relay::net::source_addresses();
        addresses.iter().map(ToString::to_string).collect()
    }

    /// For how many milliseconds nothing came back from the Internet although a computer asked for
    /// something; 0 if nothing is waited for.
    pub fn silence(&self) -> u64 {
        self.shared.net.silence().as_millis() as u64
    }

    /// The app found by itself that the Internet works, so [`Relay::silence`] starts again.
    pub fn internet_works(&self) {
        self.shared.net.works();
    }

    /// Whether data came from the Internet since [`Relay::internet_works`] or [`Relay::await_data`].
    pub fn data_since(&self) -> bool {
        self.shared.net.data_since()
    }

    pub fn await_data(&self) {
        self.shared.net.await_data();
    }

    /// Tells the computers whether the phone's VPN carries their connections, and that the Internet, or
    /// the one behind that VPN, has not worked for a while.
    pub fn tell_network(&self, vpn: bool, no_internet: bool) {
        let vpn = if vpn { kite_relay::net::VPN } else { 0 };
        let down = if no_internet {
            kite_relay::net::NO_INTERNET
        } else {
            0
        };
        self.shared.net.tell(vpn | down);
    }

    /// The VPN that carries the relay's connections from now on, or none. To be told right when it
    /// changes; one that comes back is a new one.
    pub fn set_vpn(&self, vpn: Option<Arc<dyn VpnNetwork>>, facts: VpnFacts) {
        let ips = |list: &[String]| -> Vec<IpAddr> {
            list.iter().filter_map(|ip| ip.parse().ok()).collect()
        };
        let dns = ips(&facts.dns);
        let vpn = vpn.map(|network| {
            Arc::new(AppVpn {
                network,
                addresses: ips(&facts.addresses),
                card: facts.card,
                servers: dns.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect(),
            }) as Arc<dyn kite_relay::steady::Vpn>
        });
        self.shared.net.set_vpn(vpn);
    }

    /// Public keys of the paired computers; the app stores them for the next start.
    pub fn peers(&self) -> Vec<Vec<u8>> {
        self.pairing.peers().iter().map(|k| k.to_vec()).collect()
    }

    /// Unpairs a computer and ends the tunnels it has up.
    pub fn remove_peer(&self, key: Vec<u8>) -> bool {
        key.try_into().is_ok_and(|k| {
            self.shared.net.forget_name(&k);
            self.pairing.remove(&k)
        })
    }

    /// What a paired computer said that it is called, or None: it has not connected since the start, or it does not
    /// say. Safe to show; the app keeps it for the next start.
    pub fn computer_name(&self, key: Vec<u8>) -> Option<String> {
        self.shared.net.name_of(&key.try_into().ok()?)
    }

    /// The public keys of the computers that are connected now, in the order they came.
    pub fn connected_computers(&self) -> Vec<Vec<u8>> {
        let online = self.shared.net.online();
        online.iter().map(|k| k.to_vec()).collect()
    }

    /// Ends every tunnel and tells the computers that the user meant it, so they do not dial again.
    /// Waits up to a moment for them to hang up. Call it off the UI thread, before anything the
    /// tunnels run through goes away; [`Relay::stop`] does it too.
    pub fn leave(&self) {
        self.pairing.leave();
        self.wait_for(|c| c.tunnels.load(Ordering::Relaxed) == 0);
    }

    /// [`Relay::leave`] for the computers on WiFi alone: the user turned sharing over WiFi off.
    /// Those that come later are served again.
    pub fn leave_wifi(&self) {
        self.shared.wifi_off.send_replace(());
        self.pairing.forget_nearby();
        self.wait_for(|c| {
            c.tunnels.load(Ordering::Relaxed) <= c.usb_tunnels.load(Ordering::Relaxed)
        });
    }

    /// The USB cable was pulled out. Some phones leave the connection of adb open when that happens, so
    /// a computer would count as connected until something else ends it. No goodbye: if it is still
    /// there after all, it dials again.
    pub fn unplugged(&self) {
        self.pairing.unplugged();
        self.shared.usb_off.send_replace(());
    }

    /// Stops the relay and waits up to a few seconds for it. Call it off the UI thread.
    pub fn stop(&self) {
        self.leave();
        drop(
            self.stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        if let Some(thread) = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = thread.join();
        }
    }

    pub fn stats(&self) -> Stats {
        Stats {
            bytes_in: self.counters.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.counters.bytes_out.load(Ordering::Relaxed),
            tunnels: self.counters.tunnels.load(Ordering::Relaxed),
            usb_tunnels: self.counters.usb_tunnels.load(Ordering::Relaxed),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(uniffi::Record)]
pub struct UsbPairingRequest {
    pub id: u64,
    pub fingerprint: String,
    pub verified: bool,
    pub over_usb: bool,
}

#[derive(Default)]
struct Counters {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    tunnels: AtomicU32,
    usb_tunnels: AtomicU32,
}

impl Counters {
    /// A place among the [`MAX_TUNNELS`] computers, for every transport together.
    fn admit(self: &Arc<Self>) -> Option<TunnelSlot> {
        let slot = TunnelSlot(self.clone());
        // Past the limit the slot's drop gives the count back.
        (self.tunnels.fetch_add(1, Ordering::Relaxed) < MAX_TUNNELS as u32).then_some(slot)
    }
}

/// Counts a computer as connected until dropped.
struct TunnelSlot(Arc<Counters>);

impl Drop for TunnelSlot {
    fn drop(&mut self) {
        self.0.tunnels.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Counts an admitted computer as connected over USB until dropped.
struct UsbSlot(Arc<Counters>);

impl UsbSlot {
    fn new(counters: &Arc<Counters>) -> Self {
        counters.usb_tunnels.fetch_add(1, Ordering::Relaxed);
        Self(counters.clone())
    }
}

impl Drop for UsbSlot {
    fn drop(&mut self) {
        self.0.usb_tunnels.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What every tunnel needs.
#[derive(Clone)]
struct Shared {
    android: bool,
    key: Arc<StaticKey>,
    pairing: Arc<Pairing>,
    counters: Arc<Counters>,
    admission: Admission,
    net: Arc<kite_relay::net::Net>,
    /// Ends the tunnels over WiFi, see [`Relay::leave_wifi`].
    wifi_off: Arc<tokio::sync::watch::Sender<()>>,
    /// Ends the tunnels over USB, see [`Relay::unplugged`].
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    usb_off: Arc<tokio::sync::watch::Sender<()>>,
}

impl Shared {
    fn config(&self) -> kite_relay::Config {
        kite_relay::Config {
            net: self.net.clone(),
            ..kite_relay::Config::default()
        }
    }

    /// One computer that reached a WiFi listener. The ticket is held until the handshake and any
    /// pairing are over; only then does the computer count as a tunnel, so strangers cannot use up
    /// the places of paired computers.
    async fn wifi_tunnel<S>(&self, stream: S, ticket: Ticket)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = Counted {
            inner: stream,
            counters: self.counters.clone(),
        };
        // From before the handshake, so a computer that is still in it hears of the switch too.
        let mut off = self.wifi_off.subscribe();
        // Unknown computers stop here, unless pairing is open.
        let session = if self.android {
            kite_relay::pair::accept_android(stream, &self.key, &self.pairing).await
        } else {
            kite_relay::pair::accept(stream, &self.key, &self.pairing).await
        };
        drop(ticket);
        let Ok(Some(session)) = session else {
            return;
        };
        let Some(_slot) = self.counters.admit() else {
            return;
        };
        let off = async {
            let _ = off.changed().await;
        };
        let _ = kite_relay::pair::serve_until(session, self.config(), &self.pairing, off).await;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Shared {
    /// One connection from `kite-gate`: the computer's IPv4 address in four bytes, then what the
    /// computer sends.
    async fn gate_tunnel(&self, mut stream: tokio::net::UnixStream) {
        let mut from = [0; 4];
        let read = tokio::io::AsyncReadExt::read_exact(&mut stream, &mut from);
        if !matches!(
            tokio::time::timeout(Duration::from_secs(5), read).await,
            Ok(Ok(_))
        ) {
            return;
        }
        if let Some(ticket) = self.admission.enter(IpAddr::from(from)) {
            self.wifi_tunnel(stream, ticket).await;
        }
    }

    /// One computer that reached the abstract socket. It counts as a tunnel only after the
    /// handshake and any pairing, so one that is still pairing or is refused is not "connected".
    async fn usb_tunnel(&self, stream: tokio::net::UnixStream) {
        let stream = Counted {
            inner: stream,
            counters: self.counters.clone(),
        };
        // Unpaired computers stop here, unless pairing is open.
        let Ok(Some(session)) =
            kite_relay::pair::accept_android_usb(stream, &self.key, &self.pairing).await
        else {
            return;
        };
        let Some(_slot) = self.counters.admit() else {
            return;
        };
        let _usb = UsbSlot::new(&self.counters);
        let _ = kite_relay::pair::serve(session, self.config(), &self.pairing).await;
    }
}

impl Relay {
    /// Waits for tunnels that were told to end, a little longer than their goodbye may take.
    fn wait_for(&self, done: impl Fn(&Counters) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_millis(1200);
        while !done(&self.counters) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn run(
        socket_name: Option<String>,
        mut key: Vec<u8>,
        peers: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, RelayError> {
        let key = StaticKey::from_bytes(&mut key)?;
        if socket_name
            .as_ref()
            .is_some_and(|n| n.is_empty() || n.len() > 100)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad socket name").into());
        }
        let peers = peers
            .into_iter()
            .map(|p| p.try_into())
            .collect::<Result<Vec<[u8; KEY_LEN]>, _>>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad peer key"))?;
        let pairing = Arc::new(Pairing::new(peers));
        // Bound before the runtime exists: dropping a runtime panics if the caller is async.
        let listener = socket_name.as_deref().map(listen).transpose()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            // Name lookups run on blocking threads; the default allows 512 of them.
            .max_blocking_threads(8)
            .build()?;
        let registered = {
            let _guard = rt.enter();
            listener.map(register).transpose()
        };
        let listener = match registered {
            Ok(listener) => listener,
            Err(e) => {
                rt.shutdown_background();
                return Err(e.into());
            }
        };
        let counters = Arc::new(Counters::default());
        let (stop, stopped) = oneshot::channel();
        let shared = Shared {
            android: socket_name.is_some(),
            key: Arc::new(key),
            pairing: pairing.clone(),
            counters: counters.clone(),
            admission: Admission::default(),
            net: Arc::default(),
            wifi_off: Arc::new(tokio::sync::watch::channel(()).0),
            usb_off: Arc::new(tokio::sync::watch::channel(()).0),
        };
        let handle = rt.handle().clone();
        let thread = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("kite-relay".into())
                .spawn(move || {
                    rt.block_on(async {
                        match listener {
                            Some(listener) => accept(listener, shared, stopped).await,
                            // The WiFi listeners run on this runtime until the stop.
                            None => drop(stopped.await),
                        }
                    });
                    // Lookups still running on blocking threads must not hold up the app.
                    rt.shutdown_timeout(Duration::from_secs(2));
                })?
        };
        Ok(Arc::new(Relay {
            stop: Mutex::new(Some(stop)),
            thread: Mutex::new(Some(thread)),
            counters,
            pairing,
            shared,
            handle,
            wifi: Mutex::new(HashMap::new()),
            usb: Mutex::new(None),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gate: Mutex::new(None),
        }))
    }

    fn share_wifi_on(&self, addresses: Vec<String>, port: u16) -> Result<Vec<String>, RelayError> {
        let want = addresses
            .iter()
            .map(|a| a.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, port)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad address"))?;
        let mut live = self.wifi.lock().unwrap_or_else(PoisonError::into_inner);
        live.retain(|addr, task| {
            let keep = want.contains(addr) && !task.is_finished();
            if !keep {
                // Its sessions end with it.
                task.abort();
            }
            keep
        });
        let mut failed = None;
        for addr in want {
            if live.contains_key(&addr) {
                continue;
            }
            match self.listen_wifi(addr) {
                Ok(task) => {
                    live.insert(addr, task);
                }
                Err(e) => failed = Some(e),
            }
        }
        match failed {
            Some(e) if live.is_empty() => Err(e.into()),
            _ => {
                let mut up: Vec<_> = live.keys().map(|a| a.to_string()).collect();
                up.sort();
                Ok(up)
            }
        }
    }

    fn share_usb_on(&self, port: u16) -> Result<(), RelayError> {
        let mut usb = self.usb.lock().unwrap_or_else(PoisonError::into_inner);
        if usb.as_ref().is_some_and(|task| !task.is_finished()) {
            return Ok(());
        }
        *usb = Some(self.listen_on(|| {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        })?);
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn share_gate_on(&self, name: Option<&str>) -> io::Result<()> {
        let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(task) = gate.take() {
            task.abort();
        }
        let Some(name) = name else {
            return Ok(());
        };
        let _guard = self.handle.enter();
        let listener = register(retry_in_use(|| listen(name))?)?;
        let shared = self.shared.clone();
        *gate = Some(self.handle.spawn(async move {
            accept_from(listener, MAX_GATE, move |stream| {
                let shared = shared.clone();
                async move { shared.gate_tunnel(stream).await }
            })
            .await
        }));
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn share_gate_on(&self, name: Option<&str>) -> io::Result<()> {
        name.map_or(Ok(()), |n| listen(n).map(|_| ()))
    }

    fn listen_wifi(&self, addr: SocketAddr) -> io::Result<Task<()>> {
        self.listen_on(|| wifi::bind(addr.ip(), addr.port()))
    }

    fn listen_on(
        &self,
        bind: impl Fn() -> io::Result<std::net::TcpListener>,
    ) -> io::Result<Task<()>> {
        let std = retry_in_use(bind)?;
        let _guard = self.handle.enter();
        let listener = tokio::net::TcpListener::from_std(std)?;
        let shared = self.shared.clone();
        let admission = shared.admission.clone();
        Ok(self.handle.spawn(wifi::accept_loop(
            listener,
            admission,
            move |stream, ticket| {
                let shared = shared.clone();
                async move { shared.wifi_tunnel(stream, ticket).await }
            },
        )))
    }
}

/// Binds what may still be in use: a listener stopped a moment ago closes its socket when the relay
/// thread next runs, so the address may be busy for a few milliseconds. Called from the app's worker
/// thread.
fn retry_in_use<T>(bind: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 0;
    loop {
        match bind() {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 50 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            bound => return bound,
        }
    }
}

/// Connections from `kite-gate` at once, those that have not proved anything included. It takes no
/// more than 16.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_GATE: usize = 16;

/// Runs `serve` for each connection on `listener` from root, shell or this app, at most `max` at
/// once, until dropped; that ends them.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn accept_from<F, Fut>(listener: tokio::net::UnixListener, max: usize, serve: F)
where
    F: Fn(tokio::net::UnixStream) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let allowed = allowed_uids();
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = sessions.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let peer = stream.peer_cred().map(|c| c.uid());
                    if peer.is_ok_and(|uid| allowed.contains(&uid)) && sessions.len() < max {
                        sessions.spawn(serve(stream));
                    }
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn listen(name: &str) -> io::Result<std::os::unix::net::UnixListener> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    let listener = std::os::unix::net::UnixListener::bind_addr(&addr)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn register(listener: std::os::unix::net::UnixListener) -> io::Result<tokio::net::UnixListener> {
    tokio::net::UnixListener::from_std(listener)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn listen(_: &str) -> io::Result<Unsupported> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the relay listens on Android and Linux only",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn register(listener: Unsupported) -> io::Result<Unsupported> {
    match listener {}
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
enum Unsupported {}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn accept(listener: Unsupported, _: Shared, _: oneshot::Receiver<()>) {
    match listener {}
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn accept(
    listener: tokio::net::UnixListener,
    shared: Shared,
    mut stopped: oneshot::Receiver<()>,
) {
    let allowed = allowed_uids();
    let mut tunnels = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            // A stop request, or the Relay dropped without one.
            _ = &mut stopped => return,
            Some(_) = tunnels.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    // Any app on the phone can reach an abstract socket. Only adbd (shell, or
                    // root on debug builds) and this app may use the relay; others would get
                    // network access they were not granted.
                    let peer = stream.peer_cred().map(|c| c.uid());
                    // Handshakes in flight are capped like the places; a computer counts only
                    // once it has proved it is paired, as over WiFi.
                    if peer.is_ok_and(|uid| allowed.contains(&uid)) && tunnels.len() < MAX_TUNNELS {
                        let shared = shared.clone();
                        // Before the task runs, so it hears of a cable that goes right now.
                        let mut off = shared.usb_off.subscribe();
                        tunnels.spawn(async move {
                            tokio::select! {
                                () = shared.usb_tunnel(stream) => {}
                                _ = off.changed() => {}
                            }
                        });
                    }
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
        }
    }
}

/// Root, shell (adbd runs as shell on release builds) and this process's own user.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn allowed_uids() -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    // /proc/self belongs to the process's user; this avoids an unsafe getuid() call.
    let own = std::fs::metadata("/proc/self").map(|m| m.uid());
    [0, 2000].into_iter().chain(own.ok()).collect()
}

/// Counts the bytes that pass through a tunnel.
struct Counted<S> {
    inner: S,
    counters: Arc<Counters>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        let read = (buf.filled().len() - before) as u64;
        self.counters.bytes_in.fetch_add(read, Ordering::Relaxed);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = polled {
            self.counters
                .bytes_out
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kite_relay::pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_bytes_both_ways() {
        let (a, mut b) = tokio::io::duplex(64);
        let counters = Arc::new(Counters::default());
        let mut counted = Counted {
            inner: a,
            counters: counters.clone(),
        };
        counted.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        b.read_exact(&mut got).await.unwrap();
        b.write_all(b"abc").await.unwrap();
        let mut back = [0u8; 3];
        counted.read_exact(&mut back).await.unwrap();
        assert_eq!(counters.bytes_out.load(Ordering::Relaxed), 5);
        assert_eq!(counters.bytes_in.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn tunnel_places_are_shared_and_given_back() {
        let counters = Arc::new(Counters::default());
        let held: Vec<_> = (0..MAX_TUNNELS)
            .map(|_| counters.admit().unwrap())
            .collect();
        assert!(counters.admit().is_none());
        assert_eq!(counters.tunnels.load(Ordering::Relaxed), MAX_TUNNELS as u32);
        drop(held);
        assert_eq!(counters.tunnels.load(Ordering::Relaxed), 0);
        assert!(counters.admit().is_some());
    }

    fn key() -> Vec<u8> {
        generate_key().unwrap()
    }

    /// A private IPv4 address of this machine, if it has one. The OS picks the source address of a
    /// UDP socket "connected" to a TEST-NET address; nothing is sent.
    fn private_address() -> Option<IpAddr> {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect("192.0.2.1:9").ok()?;
        let ip = sock.local_addr().ok()?.ip();
        wifi::shareable(ip).then_some(ip)
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn serves_computers_that_the_gate_brings_with_the_wifi_caps() {
        use std::os::linux::net::SocketAddrExt;
        let computer = StaticKey::generate().unwrap();
        let phone = key();
        let phone_public = StaticKey::from_bytes(&mut phone.clone())
            .unwrap()
            .public()
            .unwrap();
        let peers = vec![computer.public().unwrap().to_vec()];
        let relay = Relay::start(name("gate-usb"), phone, peers).unwrap();
        let gate = name("gate");
        relay.share_gate(Some(gate.clone())).unwrap();
        let dial = |from: [u8; 4]| {
            let at = std::os::unix::net::SocketAddr::from_abstract_name(&gate).unwrap();
            async move {
                let s = std::os::unix::net::UnixStream::connect_addr(&at).unwrap();
                s.set_nonblocking(true).unwrap();
                let mut s = tokio::net::UnixStream::from_std(s).unwrap();
                s.write_all(&from).await.unwrap();
                s
            }
        };
        let session =
            pair::connect(dial([192, 168, 43, 2]).await, &computer, &[phone_public]).await;
        assert!(session.is_ok(), "paired computer refused");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.stats().tunnels != 1 {
            assert!(std::time::Instant::now() < deadline, "tunnel not counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(relay.stats().usb_tunnels, 0, "the gate is not USB");

        // The cap counts the computer's address, not the gate: one address is full, another is not.
        let mut held = Vec::new();
        for _ in 0..wifi::MAX_PER_ADDRESS {
            held.push(dial([192, 168, 43, 9]).await);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut refused = dial([192, 168, 43, 9]).await;
        let end = tokio::time::timeout(Duration::from_secs(2), refused.read(&mut [0; 1])).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "over the cap");
        let mut other = dial([192, 168, 43, 10]).await;
        let end = tokio::time::timeout(Duration::from_millis(300), other.read(&mut [0; 1])).await;
        assert!(
            end.is_err(),
            "another address still waits for its handshake"
        );

        relay.share_gate(None).unwrap();
        while relay.stats().tunnels != 0 {
            assert!(std::time::Instant::now() < deadline, "tunnel still up");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn serves_paired_computers_over_wifi_only_while_listening() {
        let Some(ip) = private_address() else {
            return; // no private address on this machine
        };
        let (computer, stranger) = (
            StaticKey::generate().unwrap(),
            StaticKey::generate().unwrap(),
        );
        let phone = key();
        let phone_public = StaticKey::from_bytes(&mut phone.clone())
            .unwrap()
            .public()
            .unwrap();
        let relay = Relay::start(
            name("wifi"),
            phone,
            vec![computer.public().unwrap().to_vec()],
        )
        .unwrap();
        let port = free_port();

        // Never a wildcard, loopback or public address.
        for bad in ["0.0.0.0", "127.0.0.1", "8.8.8.8", "::", "nonsense"] {
            assert!(
                relay.share_wifi_on(vec![bad.into()], port).is_err(),
                "{bad}"
            );
        }

        assert_eq!(
            relay.share_wifi_on(vec![ip.to_string()], port).unwrap(),
            vec![format!("{ip}:{port}")]
        );
        // The same list again changes nothing.
        assert_eq!(
            relay
                .share_wifi_on(vec![ip.to_string()], port)
                .unwrap()
                .len(),
            1
        );

        let dial = || async { tokio::net::TcpStream::connect((ip, port)).await.unwrap() };
        // A stranger gets no tunnel while pairing is closed; a paired computer does.
        assert!(pair::start(dial().await, &stranger).await.is_err());
        let session = pair::connect(dial().await, &computer, &[phone_public]).await;
        assert!(session.is_ok(), "paired computer refused");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.stats().tunnels != 1 {
            assert!(std::time::Instant::now() < deadline, "tunnel not counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(relay.stats().usb_tunnels, 0, "WiFi is not USB");

        // The network went away: the listener and the tunnel it carried end.
        assert!(relay.share_wifi_on(vec![], port).unwrap().is_empty());
        loop {
            let up = tokio::net::TcpStream::connect((ip, port)).await.is_ok();
            if !up && relay.stats().tunnels == 0 {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "listener still up");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The network came back right away: the address is free again.
        assert_eq!(
            relay
                .share_wifi_on(vec![ip.to_string()], port)
                .unwrap()
                .len(),
            1
        );
        relay.share_wifi_on(vec![], port).unwrap();
        relay.share_wifi_on(vec![ip.to_string()], port).unwrap();
        drop(session);
    }

    /// The iPhone's relay: no abstract socket, computers come in over TCP only.
    #[tokio::test]
    async fn serves_over_tcp_without_the_usb_socket() {
        let Some(ip) = private_address() else {
            return; // no private address on this machine
        };
        let computer = StaticKey::generate().unwrap();
        let phone = key();
        let phone_public = StaticKey::from_bytes(&mut phone.clone())
            .unwrap()
            .public()
            .unwrap();
        let relay = Relay::start_tcp(phone, vec![computer.public().unwrap().to_vec()]).unwrap();
        assert!(Relay::start_tcp(vec![1; 31], vec![]).is_err());
        let port = free_port();
        relay.share_wifi_on(vec![ip.to_string()], port).unwrap();

        let probe = || async {
            let stream = tokio::net::TcpStream::connect((ip, port)).await.unwrap();
            pair::probe(stream).await.unwrap()
        };
        assert_eq!(probe().await, pair::PhoneAvailability::Ready);
        relay.open_pairing();
        assert_eq!(probe().await, pair::PhoneAvailability::PairRequested);
        assert_eq!(relay.stats().tunnels, 0);

        let stream = tokio::net::TcpStream::connect((ip, port)).await.unwrap();
        let session = pair::connect(stream, &computer, &[phone_public]).await;
        assert!(session.is_ok(), "paired computer refused");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.stats().tunnels != 1 {
            assert!(std::time::Instant::now() < deadline, "tunnel not counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(session);
        relay.stop();
        relay.stop(); // twice is fine
    }

    /// The iPhone's USB path: usbmuxd connects to the app's loopback port.
    #[tokio::test]
    async fn serves_paired_computers_on_loopback_for_usbmuxd() {
        let (computer, stranger) = (
            StaticKey::generate().unwrap(),
            StaticKey::generate().unwrap(),
        );
        let phone = key();
        let phone_public = StaticKey::from_bytes(&mut phone.clone())
            .unwrap()
            .public()
            .unwrap();
        let relay = Relay::start_tcp(phone, vec![computer.public().unwrap().to_vec()]).unwrap();
        let port = free_port();
        relay.share_usb_on(port).unwrap();
        relay.share_usb_on(port).unwrap(); // already listening

        let dial = || async {
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap()
        };
        assert!(pair::start(dial().await, &stranger).await.is_err());
        let session = pair::connect(dial().await, &computer, &[phone_public]).await;
        assert!(session.is_ok(), "paired computer refused");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.stats().tunnels != 1 {
            assert!(std::time::Instant::now() < deadline, "tunnel not counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The WiFi listeners' list does not touch it, and stopping the relay ends it.
        relay.share_wifi_on(vec![], port).unwrap();
        drop(session);
        relay.stop();
        loop {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
            {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "listener still up");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(Relay::start(String::new(), key(), vec![]).is_err());
        assert!(Relay::start("x".repeat(101), key(), vec![]).is_err());
        assert!(Relay::start("kite-bad-key".into(), vec![1; 31], vec![]).is_err());
        assert!(Relay::start("kite-bad-peer".into(), key(), vec![vec![1; 33]]).is_err());
    }

    #[cfg(target_os = "linux")]
    fn name(test: &str) -> String {
        format!("kite-test-{test}-{}", std::process::id())
    }

    #[cfg(target_os = "linux")]
    async fn dial(name: &str) -> tokio::net::UnixStream {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let s = std::os::unix::net::UnixStream::connect_addr(&addr).unwrap();
        s.set_nonblocking(true).unwrap();
        tokio::net::UnixStream::from_std(s).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runs_counts_and_stops() {
        let name = name("run");
        let relay = Relay::start(name.clone(), key(), vec![]).unwrap();
        assert!(
            Relay::start(name.clone(), key(), vec![]).is_err(),
            "name is taken"
        );

        let mut computer = dial(&name).await;
        // Not a Noise handshake, so the relay ends the tunnel after reading it; the bytes count.
        computer.write_all(b"not a handshake").await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.stats().bytes_in == 0 {
            assert!(std::time::Instant::now() < deadline, "no bytes counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        relay.stop();
        relay.stop(); // twice is fine
                      // The name is free again once the relay stopped.
        drop(Relay::start(name, key(), vec![]).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn counts_a_usb_computer_only_after_its_handshake() {
        let name = name("count");
        let relay = Relay::start(name.clone(), key(), vec![]).unwrap();
        // Connected but silent: the relay is waiting for its handshake.
        let _waiting = dial(&name).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(relay.stats().tunnels, 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn android_usb_requests_a_code_before_starting_a_tunnel() {
        let name = name("display");
        let phone = StaticKey::generate().unwrap();
        let computer = StaticKey::generate().unwrap();
        let relay = Relay::start(name.clone(), phone.as_bytes().to_vec(), vec![]).unwrap();
        relay.set_usb_pairing_foreground(true);

        assert_eq!(
            pair::probe(dial(&name).await).await.unwrap(),
            pair::PhoneAvailability::Ready
        );
        relay.open_pairing();
        assert_eq!(
            pair::probe(dial(&name).await).await.unwrap(),
            pair::PhoneAvailability::PairRequested
        );
        assert_eq!(relay.stats().tunnels, 0);

        let mut attempt = pair::start_usb_display(dial(&name).await, &computer)
            .await
            .unwrap();
        let (_, code) = attempt.displayed_code().unwrap();
        let request = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(request) = relay.usb_pairing_request() {
                    break request;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("no USB pairing request");

        assert!(!request.verified && request.over_usb);
        assert_eq!(relay.stats().tunnels, 0);
        assert_eq!(relay.answer_usb_pairing(request.id, Some(code)), Some(true));
        assert!(relay.peers().is_empty());
        assert_eq!(relay.stats().tunnels, 0);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let phone_public = phone.public().unwrap();
        assert_eq!(
            attempt.phone_accepted(deadline).await.unwrap(),
            phone_public
        );
        // The phone keeps the computer only once the user clicks Done on the computer.
        assert!(relay.peers().is_empty());
        assert_eq!(
            attempt.confirm_display_with_io().await.unwrap().0.key,
            phone_public
        );
        assert_eq!(relay.peers(), vec![computer.public().unwrap().to_vec()]);
        assert_eq!(relay.stats().tunnels, 0);

        let _tunnel = pair::connect(dial(&name).await, &computer, &[phone_public])
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while relay.stats().tunnels == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("paired tunnel was not counted");
        assert_eq!(relay.stats().usb_tunnels, 1);

        // The cable goes; whatever carried the connection stays open and silent.
        relay.unplugged();
        tokio::time::timeout(Duration::from_secs(5), async {
            while relay.stats().tunnels != 0 || relay.stats().usb_tunnels != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("still connected without a cable");
        assert_eq!(relay.discovered_computer(), None);
        // The next cable works.
        let _tunnel = pair::connect(dial(&name).await, &computer, &[phone_public])
            .await
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pairs_a_computer_only_when_opened() {
        let name = name("pair");
        let phone = key();
        let relay = Relay::start(name.clone(), phone.clone(), vec![]).unwrap();
        let computer = StaticKey::generate().unwrap();

        // Closed: an unknown computer is refused.
        assert!(pair::start(dial(&name).await, &computer).await.is_err());

        relay.open_pairing();
        let attempt = pair::start(dial(&name).await, &computer).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.pairing_request().is_none() {
            assert!(std::time::Instant::now() < deadline, "no request shown");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            relay.pairing_code(),
            None,
            "code hidden before the user allows"
        );
        let shown = relay.pairing_request().unwrap();
        relay.answer_pairing(shown, true);
        let code = loop {
            if let Some(code) = relay.pairing_code() {
                break code;
            }
            assert!(std::time::Instant::now() < deadline, "no code shown");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let pinned = attempt.finish(&code).await.unwrap().key;

        let mut phone = phone;
        assert_eq!(
            pinned,
            StaticKey::from_bytes(&mut phone).unwrap().public().unwrap()
        );
        let computer_public = computer.public().unwrap().to_vec();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while relay.peers() != vec![computer_public.clone()] {
            assert!(std::time::Instant::now() < deadline, "computer not stored");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(relay.remove_peer(computer_public.clone()));
        assert!(!relay.remove_peer(computer_public));
        assert!(!relay.remove_peer(vec![0; 3]));
    }
}
