//! `kite daemon`: owns the transports, the TUN device and the tunnel, and answers the `kite`
//! command and the desktop app on a Unix socket, or a named pipe on Windows (protocol in
//! `kite-ipc`).
//!
//! Who may talk to it is the system's business, see `sock.rs` and `pipe.rs`: the socket and the
//! pipe are closed to everyone but root or the administrators and the group `kite`, and each
//! caller is checked again. Every request is a fixed command with typed arguments; no path or
//! command line of a client is ever used. The tunnel runs on its own thread with its own runtime,
//! so a slow request never stalls it and it never stalls a request.

use crate::auto::{self, Last};
use crate::data::Data;
use crate::nearby;
use crate::session::{self, Params, Shared};
use crate::store::{hex, Store};
use crate::Transport;
use kite_ipc::{
    read_line, DataUse, Device, DisplayPairing, Mode, PairedPhone, Request, Response, State, Stats,
    Status, MAX_LISTED, MAX_REQUEST,
};
use kite_relay::noise::KEY_LEN;
use kite_relay::pair::{self, PairAttempt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;
use std::{future::Future, io};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, Semaphore};
use tokio::time::{timeout, Instant};

#[cfg(windows)]
mod pipe;
#[cfg(unix)]
mod sock;
#[cfg(windows)]
use pipe as os;
#[cfg(unix)]
use sock as os;

/// Open client connections at once; more are closed on arrival.
const MAX_CLIENTS: usize = 8;
/// A client has this long to send its request.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest time one request may take, pairing's dial and handshake included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Dialling the phone and its side of the pairing handshake.
const PAIR_START_TIMEOUT: Duration = Duration::from_secs(25);
/// Up to 4 s of it goes to finding a phone on WiFi. The desktop app gives up after 7 s.
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
/// How long a disconnect waits for the tunnel to come down. On Windows taking the DNS rule off
/// (PowerShell, up to 15 s) comes after the few seconds the tunnel's tasks get to wind down.
const STOP_TIMEOUT: Duration = Duration::from_secs(if cfg!(windows) { 25 } else { 10 });
/// How long one look for plugged-in phones may take; an adb server that has just started can be
/// slow. Looks start every [`auto::POLL`] and a slow one skips the next.
const LOOK_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Options {
    /// The Unix socket, or on Windows the named pipe (`\.\pipe\NAME`).
    pub socket: PathBuf,
    /// Holds the daemon's key and the paired phones.
    pub state: PathBuf,
}

/// Runs the daemon until `shutdown` completes.
pub async fn run(opts: Options, shutdown: impl Future<Output = ()>) -> io::Result<()> {
    run_with(opts, shutdown, || {}).await
}

/// [`run`], calling `ready` once the daemon accepts clients.
pub async fn run_with(
    opts: Options,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce(),
) -> io::Result<()> {
    let store = Store::at(opts.state)?;
    let mut server = os::Server::bind(opts.socket).await?;
    let inner = Inner {
        standing: crate::tun::blocked().await.unwrap_or(false),
        auto: Auto {
            on: store.auto_connect(),
            ..Auto::default()
        },
        names: store.phone_names(),
        quit: store.quit(),
        ..Inner::default()
    };
    kite_link::adb::hold(inner.quit);
    let data = Arc::<Data>::default();
    if let Some((used, since)) = store.data_used() {
        data.restore(used, since);
    }
    data.set_limit(store.data_limit());
    data.set_rate(store.speed_limit());
    let daemon = Arc::new(Daemon {
        kept: Mutex::new((data.used(), Instant::now())),
        data,
        store,
        inner: Mutex::new(inner),
        probe_slot: Arc::new(Semaphore::new(1)),
    });
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    let poll = tokio::spawn({
        let daemon = daemon.clone();
        async move {
            let mut tick = tokio::time::interval(auto::POLL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                daemon.keep_data_used(false);
                daemon.auto_connect().await;
                daemon.look_again().await;
                if let Some(request) = daemon.phone_connection_request().await {
                    log(&request);
                    let _ = daemon.start_unasked(request, true).await;
                }
            }
        }
    });
    eprintln!("kite: daemon ready");
    ready();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = server.accept() => match accepted {
                Ok(Some((stream, admin))) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                    let daemon = daemon.clone();
                    tokio::spawn(async move {
                        client(stream, admin, &daemon).await;
                        drop(slot);
                    });
                }
                // A caller the system says may not talk to the daemon.
                Ok(None) => {}
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
        }
    }
    daemon.inner().closing = true;
    kite_link::adb::hold(true);
    poll.abort();
    daemon.disconnect().await;
    daemon.keep_data_used(true);
    kite_link::adb::stop_started().await;
    Ok(())
}

/// Serves one client: requests are answered in order until it hangs up or breaks the protocol.
/// `admin` says whether the client may change the paired phones; it is only asked for requests
/// that do.
async fn client(stream: os::Stream, mut admin: os::Admin, daemon: &Daemon) {
    let (read, mut write) = tokio::io::split(stream);
    let mut read = BufReader::with_capacity(MAX_REQUEST, read);
    loop {
        let line = match timeout(READ_TIMEOUT, read_line(&mut read, MAX_REQUEST)).await {
            Ok(Ok(Some(line))) => line,
            // Hung up, too slow or too long: the connection is not worth answering.
            _ => return,
        };
        let response = match Request::parse(&line) {
            Ok(req) => {
                log(&req);
                let privileged = changes_trust(&req);
                let admin = privileged && admin();
                let quit = req == (Request::Quit {});
                // Waits up to the code's lifetime; closing the connection cancels the pairing.
                if matches!(req, Request::PairDisplayWait { .. }) {
                    tokio::select! {
                        biased;
                        _ = read_line(&mut read, MAX_REQUEST) => return,
                        response = daemon.handle(req, admin) => response,
                    }
                } else {
                    let response = timeout(REQUEST_TIMEOUT, daemon.handle(req, admin))
                        .await
                        .unwrap_or_else(|_| Response::err("timed out"));
                    // Quit leaves the phone to other programs, however the disconnect went, unless the app was
                    // opened again meanwhile. Not after Disconnect: the next look for a phone's request would
                    // start adb again at once.
                    if quit && daemon.inner().quit {
                        kite_link::adb::stop_started().await;
                    }
                    response
                }
            }
            Err(e) => Response::err(e),
        };
        match timeout(WRITE_TIMEOUT, write.write_all(&response.line())).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
}

fn changes_trust(req: &Request) -> bool {
    matches!(
        req,
        Request::PairStart { .. }
            | Request::Pair { .. }
            | Request::PairDisplayStart { .. }
            | Request::PairDisplayWifiStart { .. }
            | Request::PairDisplayWait { .. }
            | Request::PairDisplayAnswer { .. }
    )
}

/// Who wants a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// The user at this computer.
    Here,
    ByPhone,
    /// It starts by itself: a cable was plugged in, or a lost phone is back.
    ByNobody,
}

/// What the log says of a request, without keys, codes, addresses or the caller's identity (CodeQL treats
/// peer credentials as secrets). None for one that changes nothing, such as the window's looks each second.
fn log_line(req: &Request) -> Option<String> {
    Some(match req {
        Request::Connect {
            mode, kill_switch, ..
        } => format!("connect {mode:?} kill_switch={kill_switch}"),
        Request::Disconnect {} => "disconnect".into(),
        Request::Quit {} => "quit".into(),
        Request::SetAutoConnect { on } => format!("auto_connect {on}"),
        Request::SetEncryptedDns { on } => format!("encrypted_dns {on}"),
        Request::SetSteady { on } => format!("steady {on}"),
        Request::GoOnWithoutVpn {} => "go_on_without_vpn".into(),
        Request::SetBlockMicrosoft { on } => format!("block_microsoft {on}"),
        Request::SetAllowPhoneConnect { on } => format!("allow_phone_connect {on}"),
        Request::SetKillSwitch { on } => format!("kill_switch {on}"),
        Request::ResetData {} => "reset_data".into(),
        Request::SetDataLimit { bytes } => format!("data_limit {bytes:?}"),
        Request::SetSpeedLimit { mbps } => format!("speed_limit {mbps:?}"),
        Request::PairStart { .. } => "pair_start".into(),
        Request::Pair { .. } => "pair".into(),
        Request::PairDisplayStart { .. } | Request::PairDisplayWifiStart { .. } => {
            "pair_display_start".into()
        }
        Request::PairDisplayWait { .. } => "pair_display_wait".into(),
        Request::PairDisplayAnswer { .. } => "pair_display_answer".into(),
        Request::RemovePeer { .. } => "remove_peer".into(),
        _ => return None,
    })
}

/// Whether a network card carries traffic that the tunnel should. Not looked at on macOS.
fn around_tunnel() -> bool {
    #[cfg(any(windows, target_os = "linux"))]
    return crate::tun::around();
    #[cfg(not(any(windows, target_os = "linux")))]
    false
}

/// Requests that change something go to the system log.
fn log(req: &Request) {
    let Some(what) = log_line(req) else { return };
    // A client in the group cannot fill the disk by asking in a loop: a few lines a second at most.
    static WINDOW: Mutex<(Option<Instant>, u32)> = Mutex::new((None, 0));
    {
        let mut w = WINDOW.lock().unwrap_or_else(PoisonError::into_inner);
        if w.0.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
            *w = (Some(Instant::now()), 0);
        }
        w.1 += 1;
        if w.1 > 20 {
            return;
        }
    }
    eprintln!("kite: {} {what}", crate::session::stamp());
}

struct Daemon {
    store: Store,
    /// Counts for every session, and holds the limits.
    data: Arc<Data>,
    /// The counter as the store has it, and since when.
    kept: Mutex<(u64, Instant)>,
    inner: Mutex<Inner>,
    /// A direct USB stream must finish closing before a pairing or tunnel can use the device.
    probe_slot: Arc<Semaphore>,
}

#[derive(Default)]
struct Inner {
    session: Option<Active>,
    pairing: Pairing,
    /// The user ended a connection here before it was up: the phone's request for it may still stand
    /// and is not followed. Over once the phone is asked and has none, is unplugged, or the user
    /// connects here.
    phone_held: bool,
    /// The daemon is shutting down: nothing new starts.
    closing: bool,
    /// The kill switch of an earlier run of the daemon blocks traffic, and nothing was started since.
    standing: bool,
    auto: Auto,
    /// The user quit the desktop app: nothing starts by itself until they open it again.
    quit: bool,
    /// The USB serial each stored phone last answered on, for one that tells no name; only keys still stored.
    serials: HashMap<[u8; KEY_LEN], String>,
    /// What the stored phones call themselves, as the store has it.
    /// The phone of a lost WiFi link is looked for.
    look: Option<Look>,
    names: HashMap<[u8; KEY_LEN], String>,
}

impl Inner {
    /// A paired phone as the desktop lists it.
    fn listed(&self, key: &[u8; KEY_LEN], last: Option<[u8; KEY_LEN]>) -> PairedPhone {
        PairedPhone {
            key: hex(key),
            fingerprint: pair::fingerprint(key).unwrap_or_default(),
            name: self.names.get(key).or(self.serials.get(key)).cloned(),
            last_used: last.as_ref() == Some(key),
        }
    }
}

/// "Connect when the phone is plugged in", and where its polling stands.
#[derive(Default)]
struct Auto {
    on: bool,
    /// The user disconnected, here or on the phone: see [`auto::pick`].
    held: bool,
    /// An attempt is going on, so the next one is not logged again.
    trying: bool,
    /// Pauses between attempts, and giving up: see [`auto::Retry`].
    retry: auto::Retry,
}

impl Inner {
    /// Brings `look` up to date with what became of the session.
    fn note_loss(&mut self) {
        let Some(a) = &self.session else { return };
        if a.shared.snapshot().state == State::Connected {
            self.look = None;
        } else if a.idle() && a.shared.take_lost() {
            let over_wifi = matches!(
                a.request,
                Request::Connect {
                    transport: kite_ipc::Transport::Wifi { .. },
                    ..
                }
            );
            let mut request = a.request.clone();
            // That phone, not another one that is there meanwhile.
            if let Request::Connect {
                transport: kite_ipc::Transport::Wifi { addr: None, phone },
                ..
            } = &mut request
            {
                *phone = a.shared.phone().map(|k| hex(&k));
            }
            self.look = over_wifi.then(|| Look {
                request,
                next: Instant::now() + LOOK_FIRST,
                wait: LOOK_FIRST,
                looks: 0,
            });
        }
    }
}

/// The connection to start again when its phone is back.
struct Look {
    request: Request,
    next: Instant,
    wait: Duration,
    looks: u32,
}

/// The pause between two looks for the phone of a lost WiFi link: a look asks the network for it.
const LOOK_FIRST: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 4 });
const LOOK_LAST: Duration = Duration::from_secs(30);

#[derive(Default)]
enum Pairing {
    #[default]
    None,
    /// Dialling the phone, or one step of a pairing going on; at most one pairing at a time.
    Starting,
    Waiting(Box<PairAttempt<kite_link::Stream>>, Instant),
}

/// Puts `back` (or nothing) in the pairing slot when a display pairing step ends, also when the
/// client hangs up and the step is dropped.
struct Restore<'a> {
    daemon: &'a Daemon,
    back: Option<Pairing>,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        self.daemon.inner().pairing = self.back.take().unwrap_or_default();
    }
}

/// The tunnel, or what is left of the last one.
struct Active {
    shared: Arc<Shared>,
    /// What started it, with the kill switch the user chose.
    request: Request,
    transport: String,
    mode: Mode,
    kill_switch: bool,
    listen: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Active {
    /// The tunnel has ended. A thread that died without saying so counts too.
    fn idle(&self) -> bool {
        self.shared.snapshot().state == State::Idle
            || self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }
}

impl Daemon {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn handle(&self, req: Request, admin: bool) -> Response {
        if !admin && changes_trust(&req) {
            return Response::err(if cfg!(windows) {
                "changing the paired phones needs an administrator; run this from an administrator prompt"
            } else {
                "changing the paired phones needs root or the daemon's user; try sudo"
            });
        }
        match req {
            Request::Status {} => self.status(),
            Request::Stats {} => self.stats(),
            Request::Devices {} => match kite_link::devices().await {
                Ok(list) => Response {
                    devices: Some(
                        list.into_iter()
                            .map(|(serial, state)| Device { serial, state })
                            .collect(),
                    ),
                    ..Response::ok()
                },
                Err(e) => Response::err(e.to_string()),
            },
            Request::Probe { transport } => self.probe(transport.into()).await,
            Request::Connect {
                transport,
                mode,
                kill_switch,
                listen,
            } => {
                self.end_quit();
                {
                    let mut inner = self.inner();
                    inner.phone_held = false;
                    inner.look = None;
                }
                self.connect(transport, mode, kill_switch, listen)
            }
            Request::Opened {} => {
                self.end_quit();
                Response::ok()
            }
            Request::Disconnect {} | Request::Quit {} => {
                if req == (Request::Quit {}) {
                    {
                        let mut inner = self.inner();
                        inner.quit = true;
                        kite_link::adb::hold(true);
                    }
                    // It holds until the daemon ends all the same.
                    if let Err(e) = self.store.set_quit(true) {
                        eprintln!("kite: cannot keep that the app was quit: {e}");
                    }
                }
                {
                    let mut inner = self.inner();
                    inner.auto.held = true;
                    inner.note_loss();
                    if inner.look.take().is_some() {
                        if let Some(a) = &inner.session {
                            // The user knows why it ended.
                            a.shared.lifted();
                        }
                    }
                    // A phone forgets its request once a tunnel is up, so after one every request is a
                    // new tap. Before that, the request this ends would start it again.
                    inner.phone_held = inner
                        .session
                        .as_ref()
                        .is_some_and(|a| a.shared.snapshot().state == State::Connecting);
                }
                self.disconnect().await
            }
            Request::SetAutoConnect { on } => match self.store.set_auto_connect(on) {
                Ok(()) => {
                    // Changing it is a fresh start: an earlier Disconnect does not hold a phone
                    // back. Saying the same again changes nothing.
                    let mut inner = self.inner();
                    if inner.auto.on != on {
                        inner.auto = Auto {
                            on,
                            ..Auto::default()
                        };
                    }
                    Response::ok()
                }
                Err(e) => Response::err(e.to_string()),
            },
            Request::SetEncryptedDns { on } => {
                let inner = self.inner();
                match self.store.set_encrypted_dns(on) {
                    Ok(()) => {
                        if let Some(session) = &inner.session {
                            session.shared.dns.set(on);
                        }
                        Response::ok()
                    }
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::SetSteady { on } => {
                let inner = self.inner();
                let session = inner.session.as_ref();
                if on && session.is_some_and(|s| s.shared.net.cannot_hold()) {
                    return Response::err(crate::client::CANNOT_HOLD);
                }
                match self.store.set_steady(on) {
                    Ok(()) => {
                        if let Some(session) = &inner.session {
                            session.shared.net.set_steady(on);
                        }
                        Response::ok()
                    }
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::GoOnWithoutVpn {} => match &self.inner().session {
                Some(session) => {
                    session.shared.net.set_steady(false);
                    Response::ok()
                }
                None => Response::err("not connected"),
            },
            Request::SetBlockMicrosoft { on } => {
                let inner = self.inner();
                if on && !cfg!(windows) {
                    return Response::err("Microsoft connections can only be blocked on Windows");
                }
                let apply = |on| {
                    let session = inner.session.as_ref();
                    session.map_or(Ok(()), |a| a.shared.microsoft.set(on))
                };
                // Whichever step fails, the store and the filters end up saying the same.
                let done = if on {
                    apply(true)
                        .and_then(|()| self.store.set_block_microsoft(true))
                        .inspect_err(|_| {
                            let _ = apply(self.store.block_microsoft());
                        })
                } else {
                    self.store
                        .set_block_microsoft(false)
                        .and_then(|()| apply(false))
                };
                match done {
                    Ok(()) => Response::ok(),
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::SetAllowPhoneConnect { on } => {
                let _inner = self.inner();
                match self.store.set_allow_phone_connect(on) {
                    Ok(()) => Response::ok(),
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::SetKillSwitch { on } => {
                let _inner = self.inner();
                match self.store.set_kill_switch(on) {
                    Ok(()) => Response::ok(),
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::ResetData {} => {
                self.data.reset();
                match self.store.save_data_used(0, self.data.since()) {
                    Ok(()) => Response::ok(),
                    Err(e) => Response::err(e.to_string()),
                }
            }
            Request::SetDataLimit { bytes } => match self.store.set_data_limit(bytes) {
                Ok(()) => {
                    self.data.set_limit(bytes);
                    Response::ok()
                }
                Err(e) => Response::err(e.to_string()),
            },
            Request::SetSpeedLimit { mbps } => match self.store.set_speed_limit(mbps) {
                Ok(()) => {
                    self.data.set_rate(mbps);
                    Response::ok()
                }
                Err(e) => Response::err(e.to_string()),
            },
            Request::PairStart { transport } => self.pair_start(transport, false).await,
            Request::PairDisplayStart { serial } => {
                self.pair_start(kite_ipc::Transport::Usb { serial }, true)
                    .await
            }
            Request::PairDisplayWifiStart { addr } => {
                self.pair_start(kite_ipc::Transport::Wifi { addr, phone: None }, true)
                    .await
            }
            Request::PairDisplayWait { attempt } => self.pair_display_wait(attempt).await,
            Request::PairDisplayAnswer { attempt, allow } => {
                self.pair_display_answer(attempt, allow).await
            }
            Request::Pair { code } => self.pair(&code).await,
            Request::Peers {} => match self.store.phones() {
                Ok(phones) => self.peers(&phones),
                Err(e) => Response::err(e.to_string()),
            },
            // Open to every caller that may connect: it only takes trust away (see the threat model).
            Request::RemovePeer { key } => match self.store.remove_phone(&key) {
                Ok(phone) => {
                    let mut inner = self.inner();
                    inner.serials.remove(&phone);
                    if inner.names.remove(&phone).is_some() {
                        self.save_names(&inner);
                    }
                    drop(inner);
                    // The open tunnel to it ends too, and it is not dialled again.
                    if let Some(active) = &self.inner().session {
                        active.shared.unpair(&phone);
                    }
                    peers(vec![hex(&phone)])
                }
                Err(e) => Response::err(e.to_string()),
            },
        }
    }

    fn peers(&self, phones: &[[u8; KEY_LEN]]) -> Response {
        let inner = self.inner();
        let last = self.store.last_phone();
        let listed = phones
            .iter()
            .take(MAX_LISTED)
            .map(|k| inner.listed(k, last))
            .collect();
        Response {
            paired_phones: Some(listed),
            ..peers(phones.iter().map(|k| hex(k)).collect())
        }
    }

    fn status(&self) -> Response {
        let mut inner = self.inner();
        inner.note_loss();
        let data = Some(DataUse {
            used: self.data.used(),
            since: self.data.since(),
            limit: self.data.limit(),
            mbps: self.data.rate(),
        });
        let pairing = matches!(&inner.pairing, Pairing::Waiting(_, d) if Instant::now() < *d);
        let status = match &inner.session {
            None => Status {
                state: State::Idle,
                transport: None,
                mode: None,
                kill_switch: inner.standing,
                error: inner.standing.then(|| STILL_BLOCKED.to_string()),
                phone: None,
                looking: false,
                looks: 0,
                pairing,
                auto_connect: inner.auto.on,
                allow_phone_connect: self.store.allow_phone_connect(),
                kill_switch_setting: self.store.kill_switch(),
                encrypted_dns: self.store.encrypted_dns(),
                dns_error: None,
                phone_vpn: false,
                no_internet: false,
                steady: self.store.steady(),
                waits_for_vpn: false,
                steady_unknown: false,
                steady_cannot: false,
                around_tunnel: false,
                block_microsoft: self.block_microsoft(),
                block_microsoft_error: None,
                listen: None,
                data,
            },
            Some(a) => {
                let s = a.shared.snapshot();
                let of_the_limit = |e: &str| e.starts_with(crate::data::LIMIT_REACHED);
                let error = match s.error {
                    // The limit was raised or the counter reset since; the block of the kill switch stays.
                    Some(e) if of_the_limit(&e) && !self.data.full() => {
                        a.shared.blocks().then(|| STILL_BLOCKED.to_string())
                    }
                    e => e,
                };
                let look = inner.look.as_ref().filter(|_| s.state == State::Idle);
                Status {
                    state: s.state,
                    transport: Some(a.transport.clone()),
                    mode: Some(a.mode),
                    kill_switch: match s.state {
                        State::Idle => a.shared.blocks(),
                        // A connection in proxy mode leaves an earlier block as it is.
                        _ => a.kill_switch || inner.standing,
                    },
                    error,
                    phone: a.shared.phone().and_then(|k| inner.names.get(&k).cloned()),
                    looking: look.is_some(),
                    looks: look.map_or(0, |l| l.looks),
                    pairing,
                    auto_connect: inner.auto.on,
                    allow_phone_connect: self.store.allow_phone_connect(),
                    kill_switch_setting: self.store.kill_switch(),
                    encrypted_dns: self.store.encrypted_dns(),
                    dns_error: a.shared.dns_error(),
                    phone_vpn: s.state == State::Connected && a.shared.net.vpn(),
                    no_internet: s.state == State::Connected && a.shared.net.no_internet(),
                    steady: self.store.steady(),
                    waits_for_vpn: s.state == State::Connected && a.shared.net.waits(),
                    steady_unknown: s.state == State::Connected && a.shared.net.old_app(),
                    steady_cannot: s.state == State::Connected && a.shared.net.cannot_hold(),
                    around_tunnel: a.mode == Mode::Tun
                        && s.state != State::Idle
                        // On Windows the kill switch stops it.
                        && !(cfg!(windows) && a.kill_switch)
                        && around_tunnel(),
                    block_microsoft: self.block_microsoft(),
                    block_microsoft_error: a.shared.microsoft.error(),
                    listen: (a.mode == Mode::Proxy).then_some(a.listen),
                    data,
                }
            }
        };
        Response {
            status: Some(status),
            ..Response::ok()
        }
    }

    /// The user is back after Quit. That is a fresh start: a phone that is plugged in counts as just plugged in.
    fn end_quit(&self) {
        let mut inner = self.inner();
        if !inner.quit {
            return;
        }
        inner.quit = false;
        kite_link::adb::hold(false);
        inner.auto = Auto {
            on: inner.auto.on,
            ..Auto::default()
        };
        if let Err(e) = self.store.set_quit(false) {
            eprintln!("kite: cannot keep that the app was opened: {e}");
        }
    }

    fn block_microsoft(&self) -> Option<bool> {
        cfg!(windows).then(|| self.store.block_microsoft())
    }

    fn stats(&self) -> Response {
        let stats = match &self.inner().session {
            None => Stats {
                streams: 0,
                max_streams: crate::proxy::MAX_STREAMS,
                reconnects: 0,
                uptime_secs: 0,
                bytes_up: 0,
                bytes_down: 0,
                refused_flows: 0,
            },
            Some(a) => {
                let s = a.shared.snapshot();
                Stats {
                    streams: a.shared.active.load(Ordering::Relaxed),
                    max_streams: crate::proxy::MAX_STREAMS,
                    reconnects: s.reconnects,
                    uptime_secs: s.uptime.as_secs(),
                    bytes_up: a.shared.bytes.up.load(Ordering::Relaxed),
                    bytes_down: a.shared.bytes.down.load(Ordering::Relaxed),
                    refused_flows: if a.mode == Mode::Tun {
                        crate::flows::refused()
                    } else {
                        0
                    },
                }
            }
        };
        Response {
            stats: Some(stats),
            ..Response::ok()
        }
    }

    /// Starts the tunnel on its own thread and returns; the outcome shows in `status`.
    fn connect(
        &self,
        transport: kite_ipc::Transport,
        mode: Mode,
        kill_switch: bool,
        listen: Option<SocketAddr>,
    ) -> Response {
        self.start_connection(
            transport,
            mode,
            kill_switch,
            listen,
            Asked::Here,
            kill_switch,
        )
    }

    /// The kill switch of a connection that nobody at this computer asks for right now: as the user set it, or
    /// as `last` time if they never did.
    fn chosen_kill_switch(&self, mode: Mode, last: bool) -> bool {
        mode == Mode::Tun && self.store.kill_switch().unwrap_or(last)
    }

    /// Starts such a connection. While a lost tunnel's block is up it takes the kill switch on, because only
    /// the user lifts that; what is remembered for the next time stays as it was.
    async fn start_unasked(&self, request: Request, from_phone: bool) -> Response {
        let Request::Connect {
            transport,
            mode,
            kill_switch,
            listen,
        } = request
        else {
            return Response::err("not a connection");
        };
        let armed = kill_switch || mode == Mode::Tun && crate::tun::blocked().await.unwrap_or(true);
        let asked = if from_phone {
            Asked::ByPhone
        } else {
            Asked::ByNobody
        };
        self.start_connection(transport, mode, armed, listen, asked, kill_switch)
    }

    fn start_connection(
        &self,
        transport: kite_ipc::Transport,
        mode: Mode,
        kill_switch: bool,
        listen: Option<SocketAddr>,
        asked: Asked,
        remembered_kill_switch: bool,
    ) -> Response {
        let mut inner = self.inner();
        if asked == Asked::ByPhone && (!self.store.allow_phone_connect() || inner.phone_held) {
            return Response::err("connections requested by a phone are disabled");
        }
        if inner.closing {
            return Response::err("the daemon is shutting down");
        }
        // One that was about to start by itself when the user quit.
        if inner.quit {
            return Response::err("the app was quit");
        }
        if self.data.full() {
            return Response::err(crate::data::LIMIT_REACHED);
        }
        if let Some(old) = &mut inner.session {
            if !old.idle() {
                return Response::err("already connected; disconnect first");
            }
            if let Some(thread) = old.thread.take() {
                let _ = thread.join();
            }
            // The block outlives the session that put it up.
            let blocks = old.shared.blocks();
            inner.standing |= blocks;
        }
        let remember = Request::Connect {
            transport: transport.clone(),
            mode,
            kill_switch: remembered_kill_switch,
            listen,
        };
        let params = Params {
            transport: transport.into(),
            tun: mode == Mode::Tun,
            listen: listen.unwrap_or(SocketAddr::from(([127, 0, 0, 1], 1080))),
            kill_switch,
        };
        let shown = params.transport.to_string();
        let listen = params.listen;
        let tun = params.tun;
        let shared = Arc::new(Shared::counting(self.data.clone()));
        shared.dns.set(self.store.encrypted_dns());
        shared.net.set_steady(self.store.steady());
        if asked != Asked::Here {
            let before = inner.session.as_ref().map(|old| &*old.shared.net);
            shared.net.follow(before);
        }
        // Nothing is connected yet, so nothing to put up that could fail.
        let _ = shared.microsoft.set(self.store.block_microsoft());
        let (stop, stopped) = oneshot::channel();
        let request = remember.clone();
        let (store, theirs) = (self.store.clone(), shared.clone());
        let probe_slot = self.probe_slot.clone();
        let thread = std::thread::Builder::new()
            .name("kite-session".into())
            .spawn(move || {
                let result = crate::block_on(
                    async {
                        let ended =
                            session(params, store, theirs.clone(), stopped, probe_slot, remember)
                                .await;
                        let said = |e: &io::Error| e.to_string().contains("stays blocked");
                        if !ended.as_ref().is_err_and(said)
                            && !crate::tun::blocked().await.unwrap_or(false)
                        {
                            return ended;
                        }
                        // Also after a connection in proxy mode that ended well: the block is of an
                        // earlier one.
                        theirs.set_blocks();
                        Err(match ended {
                            Ok(()) => io::Error::other(STILL_BLOCKED),
                            Err(e) => still_blocked(e),
                        })
                    },
                    tun,
                );
                if let Err(e) = &result {
                    let mut why = e.to_string();
                    if why.starts_with(nearby::SEVERAL) {
                        why.truncate(nearby::SEVERAL.len());
                    }
                    eprintln!("kite: {} ended: {why}", crate::session::stamp());
                }
                theirs.finish(&result);
            });
        match thread {
            Ok(thread) => {
                inner.standing &= !tun;
                inner.session = Some(Active {
                    shared,
                    request,
                    transport: shown,
                    mode,
                    kill_switch,
                    listen,
                    stop: Some(stop),
                    thread: Some(thread),
                });
                Response::ok()
            }
            Err(e) => Response::err(format!("cannot start the tunnel: {e}")),
        }
    }

    /// Writes the counter to the store: when much was used or a minute has passed, so that a computer
    /// that loses power forgets little, or `now`.
    fn keep_data_used(&self, now: bool) {
        const MUCH: u64 = 10_000_000;
        const A_WHILE: Duration = Duration::from_secs(60);
        let used = self.data.used();
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let new = used.abs_diff(kept.0);
        let now = now || self.data.full();
        if new == 0 || !now && new < MUCH && kept.1.elapsed() < A_WHILE {
            return;
        }
        if let Err(e) = self.store.save_data_used(used, self.data.since()) {
            eprintln!("kite: cannot keep the data counter: {e}");
        }
        *kept = (used, Instant::now());
    }

    /// Whether a phone may start a connection: not once the data limit is reached, which its Connect
    /// button then says as it does for the switch, nor after Quit.
    fn takes_phone(&self, inner: &Inner) -> bool {
        self.store.allow_phone_connect() && !self.data.full() && !inner.quit
    }

    /// One look at the USB bus for "connect when the phone is plugged in". Nothing is asked of
    /// the bus while the setting is off or a tunnel is up.
    async fn auto_connect(&self) {
        let busy = |i: &Inner| {
            i.closing || self.data.full() || i.session.as_ref().is_some_and(|a| !a.idle())
        };
        {
            let mut inner = self.inner();
            // Not before the tunnel is down: until then it says Connected, which lets go again below.
            let left = |a: &Active| a.idle() && a.shared.take_phone_left();
            if inner.session.as_ref().is_some_and(left) {
                inner.auto.held = true;
            }
            if !inner.auto.on || inner.quit {
                return;
            }
            // A tunnel that a Disconnect is taking down still says Connected, and must stay held.
            let up = |i: &Inner| {
                i.session.as_ref().is_some_and(|a| {
                    a.stop.is_some() && a.shared.snapshot().state == State::Connected
                })
            };
            if up(&inner) {
                // It worked: the next unplug starts from nothing, and a drop is tried again.
                inner.auto.retry.reset();
                inner.auto.held = false;
            }
            if busy(&inner) || inner.auto.retry.pause() {
                return;
            }
        }
        // Without a paired phone every try would fail, and get in the way of pairing one.
        if self.store.phones().is_ok_and(|phones| phones.is_empty()) {
            return;
        }
        // Without a USB connection to repeat, or without an adb server, there is nothing to do.
        let Ok(Some(last)) = self.store.last_usb() else {
            return;
        };
        let look = || timeout(LOOK_TIMEOUT, kite_link::devices());
        let Ok(Ok(mut found)) = look().await else {
            return;
        };
        if self.inner().auto.held {
            // An adb server that is starting lists nothing for a moment. That is not an unplug.
            if !auto::plugged(&last, &found) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Ok(Ok(again)) = look().await else { return };
                found = again;
            }
            if auto::plugged(&last, &found) {
                self.inner().auto.trying = false;
                return;
            }
        }
        // adb's `device`, and `iPhone` from kite-link: not `unauthorized` or `offline`.
        let phones: Vec<String> = found
            .into_iter()
            .filter(|(_, state)| matches!(state.as_str(), "device" | "iPhone"))
            .map(|(serial, _)| serial)
            .collect();
        let (serial, first) = {
            let mut inner = self.inner();
            let busy = busy(&inner);
            let auto = &mut inner.auto;
            let serial = auto::pick(auto.on, busy, Some(&last), &phones, &mut auto.held);
            let first = !auto.trying;
            auto.trying = serial.is_some();
            if serial.is_none() {
                auto.retry.reset();
            } else if auto.retry.tried() {
                // The last try: it waits for the phone to be plugged in again.
                auto.held = true;
            }
            (serial, first)
        };
        let Some(serial) = serial else { return };
        let req = Request::Connect {
            transport: kite_ipc::Transport::Usb {
                serial: Some(serial),
            },
            mode: last.mode,
            kill_switch: self.chosen_kill_switch(last.mode, last.kill_switch),
            listen: None,
        };
        if req.check().is_err() {
            return;
        }
        if first {
            log(&req);
        }
        // A failure shows in `status`; the next look tries again.
        self.start_unasked(req, false).await;
    }

    /// Starts a lost WiFi connection again once its phone is back. Not one over USB: a pulled cable ends that,
    /// and "connect when the phone is plugged in" is a choice of its own. With the kill switch the session
    /// does not end, and looks for the phone itself.
    async fn look_again(&self) {
        let transport = {
            let mut inner = self.inner();
            inner.note_loss();
            if inner.session.as_ref().is_some_and(|a| !a.idle()) {
                return;
            }
            if inner.closing || self.data.full() {
                inner.look = None;
            }
            if inner.quit {
                return;
            }
            let Some(look) = &mut inner.look else { return };
            if Instant::now() < look.next {
                return;
            }
            look.wait = (look.wait * 2).min(LOOK_LAST);
            look.next = Instant::now() + look.wait;
            look.looks = look.looks.saturating_add(1);
            let Request::Connect { transport, .. } = &look.request else {
                return;
            };
            transport.clone()
        };
        let gone = |phones: Vec<[u8; KEY_LEN]>| match &transport {
            kite_ipc::Transport::Wifi {
                phone: Some(key), ..
            } => !phones.iter().any(|k| hex(&k[..]) == *key),
            _ => phones.is_empty(),
        };
        if self.store.phones().is_ok_and(gone) {
            self.inner().look = None;
            return;
        }
        // Only a paired phone that shares counts: a start touches the system, so none is made in vain.
        if self.probe(transport.into()).await.probe_paired != Some(true) {
            return;
        }
        // Disconnect may have come meanwhile.
        let request = self.inner().look.as_ref().map(|l| l.request.clone());
        let Some(mut request) = request else { return };
        if let Request::Connect {
            mode, kill_switch, ..
        } = &mut request
        {
            *kill_switch = self.chosen_kill_switch(*mode, *kill_switch);
        }
        // With the kill switch the phone's address has to be known, not a name.
        if request.check().is_err() {
            return;
        }
        self.start_unasked(request, false).await;
        if self.inner().look.is_none() {
            self.disconnect().await;
        }
    }

    /// Takes the tunnel down, and with it the routes it set up, and waits for that. Whoever asks
    /// while another disconnect is still running waits for it too.
    async fn disconnect(&self) -> Response {
        let (stop, stopping_tun) = {
            let mut inner = self.inner();
            let session = inner.session.as_mut();
            let stopping_tun = session
                .as_ref()
                .filter(|a| cfg!(target_os = "linux") && a.mode == Mode::Tun && !a.idle())
                .map(|a| a.shared.clone());
            (session.and_then(|a| a.stop.take()), stopping_tun)
        };
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
        let down = async {
            while !self.inner().session.as_ref().is_none_or(Active::idle) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if timeout(STOP_TIMEOUT, down).await.is_err() {
            return Response::err("the tunnel did not stop in time");
        }
        // A tunnel that ended with the kill switch on left its block behind; this lifts it. So does
        // a service that started again after a crash and knows of no session.
        let session = self.inner().session.as_ref().map(|a| a.kill_switch);
        let leftover = session.unwrap_or(cfg!(any(windows, target_os = "macos")))
            || crate::tun::blocked().await.unwrap_or(false);
        if leftover {
            if let Err(e) = crate::tun::restore().await {
                return Response::err(e.to_string());
            }
            // Not before: a Disconnect that failed can be tried again.
            let mut inner = self.inner();
            inner.standing = false;
            if let Some(a) = &mut inner.session {
                a.kill_switch = false;
                a.shared.lifted();
            }
        } else if let Some(error) = stopping_tun.and_then(|shared| shared.snapshot().error) {
            return Response::err(error);
        }
        Response::ok()
    }

    /// A paired phone plugged in by USB that asks this computer to connect. Only over USB: an
    /// idle computer sends nothing on the network, and nothing is dialled unless an Android
    /// phone is plugged in and allowed adb.
    async fn phone_connection_request(&self) -> Option<Request> {
        {
            let inner = self.inner();
            if !self.takes_phone(&inner)
                || inner.closing
                || inner.session.as_ref().is_some_and(|a| !a.idle())
                || !self.store.phones().is_ok_and(|p| !p.is_empty())
            {
                return None;
            }
        }
        let found = timeout(LOOK_TIMEOUT, kite_link::devices())
            .await
            .ok()?
            .ok()?;
        let plugged: Vec<String> = found
            .into_iter()
            .filter(|(_, state)| state == "device")
            .map(|(serial, _)| serial)
            .collect();
        let request = self.phone_connect_target(&plugged)?;
        let Request::Connect { transport, .. } = &request else {
            return None;
        };
        let probe = self.probe(transport.clone().into()).await;
        self.follows(probe.connect_requested).then_some(request)
    }

    /// Whether to follow a phone that was just asked if it wants to connect; `None` is no answer. A
    /// request from before a Disconnect here is not followed. It is over once the phone says no.
    fn follows(&self, wants: Option<bool>) -> bool {
        let mut inner = self.inner();
        if wants == Some(false) {
            inner.phone_held = false;
        }
        wants == Some(true) && !inner.phone_held
    }

    /// The connection a phone's request would start, on one of the `plugged` USB phones: the
    /// last one used, else the only one. None while a tunnel is up.
    fn phone_connect_target(&self, plugged: &[String]) -> Option<Request> {
        let (mode, kill_switch, listen) = match self.store.last_connection() {
            Some(Request::Connect {
                mode,
                kill_switch,
                listen,
                ..
            }) => (mode, kill_switch, listen),
            _ => (Mode::Tun, false, None),
        };
        let kill_switch = self.chosen_kill_switch(mode, kill_switch);
        let last = Last {
            mode,
            kill_switch,
            serial: self.store.last_usb().ok().flatten().and_then(|l| l.serial),
        };
        let mut inner = self.inner();
        let busy = inner.closing || inner.session.as_ref().is_some_and(|a| !a.idle());
        if plugged.is_empty() {
            inner.phone_held = false;
        }
        let serial = auto::pick(true, busy, Some(&last), plugged, &mut false)?;
        Some(Request::Connect {
            transport: kite_ipc::Transport::Usb {
                serial: Some(serial),
            },
            mode,
            kill_switch,
            listen,
        })
    }

    async fn probe(&self, transport: Transport) -> Response {
        enum Nearby {
            One(Transport),
            Several(Vec<(SocketAddr, pair::Phone)>),
        }
        let _slot = {
            let inner = self.inner();
            let pairing = match &inner.pairing {
                Pairing::None => false,
                Pairing::Starting => true,
                Pairing::Waiting(_, deadline) => Instant::now() < *deadline,
            };
            if inner.closing
                || inner.session.as_ref().is_some_and(|active| !active.idle())
                || pairing
            {
                return Response::err("the phone is already in use");
            }
            let Ok(slot) = self.probe_slot.try_acquire() else {
                return Response::err("discovery is already in progress");
            };
            slot
        };
        let deadline = Instant::now() + PROBE_TIMEOUT;
        // Once for both attempts below: finding a phone on WiFi takes seconds.
        let resolved = tokio::time::timeout_at(deadline, async {
            if transport != Transport::Wifi(None) {
                let transport = crate::resolve(&transport, &self.store).await?;
                return Ok((Nearby::One(transport), None));
            }
            let around = nearby::around(&self.store).await?;
            let phone = match around.phone {
                nearby::Nearby::One(at) => Nearby::One(Transport::Tcp(at.to_string())),
                nearby::Nearby::Several(phones) => Nearby::Several(phones),
            };
            Ok((phone, around.new.map(|at| at.to_string())))
        });
        let (transport, new_phone) = &match resolved
            .await
            .map_err(io::Error::from)
            .and_then(|found| found)
        {
            Ok((Nearby::One(transport), new)) => (transport, new),
            Ok((Nearby::Several(phones), new)) => return self.several(phones, new),
            Err(e) => return Response::err(e.to_string()),
        };
        let phones = match self.store.phones() {
            Ok(phones) => phones,
            Err(error) => return Response::err(error.to_string()),
        };
        let phones = phones.as_slice();
        let takes_requests = self.takes_phone(&self.inner());
        let attempt = |authenticated| async move {
            let mut stream =
                tokio::time::timeout_at(deadline, crate::dial(transport, false, &self.store))
                    .await??;
            let reply = if authenticated {
                let key = self.store.key()?;
                let probe = pair::probe_with_key(&mut stream, &key, phones, takes_requests);
                tokio::time::timeout_at(deadline, probe)
                    .await
                    .map(|reply| reply.map(|(availability, phone)| (availability, Some(phone))))
            } else {
                tokio::time::timeout_at(deadline, pair::probe(&mut stream))
                    .await
                    .map(|reply| reply.map(|availability| (availability, None)))
            };
            stream.close().await;
            reply?
        };
        let (reply, authenticated) = if phones.is_empty() {
            (attempt(false).await, false)
        } else {
            match attempt(true).await {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    (attempt(false).await, false)
                }
                reply => (reply, true),
            }
        };
        match reply {
            Ok((availability, phone)) => {
                let key = phone.as_ref().map(|p| p.key);
                if let Some(phone) = phone {
                    if let Transport::Usb(Some(serial)) = transport {
                        let mut inner = self.inner();
                        inner.serials.retain(|k, _| phones.contains(k));
                        inner.serials.insert(phone.key, serial.clone());
                    }
                    self.learn_name(phone);
                }
                Response {
                    pair_requested: Some(availability == pair::PhoneAvailability::PairRequested),
                    probe_paired: Some(matches!(
                        availability,
                        pair::PhoneAvailability::Paired | pair::PhoneAvailability::ConnectRequested
                    )),
                    connect_requested: Some(
                        authenticated && availability == pair::PhoneAvailability::ConnectRequested,
                    ),
                    // Two to choose from.
                    nearby: key.filter(|_| new_phone.is_some()).map(|k| {
                        let last = self.store.last_phone();
                        vec![self.inner().listed(&k, last)]
                    }),
                    new_phone: key.and(new_phone.clone()),
                    ..Response::ok()
                }
            }
            Err(e) => Response::err(e.to_string()),
        }
    }

    /// The answer to a probe that finds several paired phones: the user has to pick one.
    fn several(
        &self,
        phones: Vec<(SocketAddr, pair::Phone)>,
        new_phone: Option<String>,
    ) -> Response {
        let last = self.store.last_phone();
        let keys: Vec<_> = phones.iter().map(|(_, p)| p.key).collect();
        for (_, phone) in phones {
            self.learn_name(phone);
        }
        let inner = self.inner();
        Response {
            pair_requested: Some(false),
            probe_paired: Some(true),
            connect_requested: Some(false),
            nearby: Some(keys.iter().map(|k| inner.listed(k, last)).collect()),
            new_phone,
            ..Response::ok()
        }
    }

    /// Keeps what a paired phone calls itself.
    fn learn_name(&self, phone: pair::Phone) {
        let Some(name) = phone.name else { return };
        let mut inner = self.inner();
        if inner.names.get(&phone.key) == Some(&name) {
            return;
        }
        // It may have been removed while it answered.
        if !self.store.phones().is_ok_and(|p| p.contains(&phone.key)) {
            return;
        }
        inner.names.insert(phone.key, name);
        self.save_names(&inner);
    }

    fn save_names(&self, inner: &Inner) {
        if let Err(e) = self.store.save_phone_names(&inner.names) {
            eprintln!("kite: cannot keep the phones' names: {e}");
        }
    }

    async fn pair_start(&self, transport: kite_ipc::Transport, display: bool) -> Response {
        self.end_quit();
        let left = {
            let mut inner = self.inner();
            if inner.closing {
                return Response::err("the daemon is shutting down");
            }
            match &inner.pairing {
                Pairing::Starting => return Response::err("a pairing is already in progress"),
                // Only the window's pairing says when it is given up. One that waits for a typed code may
                // have been left with Ctrl+C or a code that is none, so a new start takes its place.
                Pairing::Waiting(attempt, deadline)
                    if attempt.display_id().is_some() && Instant::now() < *deadline =>
                {
                    return Response::err("a pairing is already waiting for its code");
                }
                _ => std::mem::replace(&mut inner.pairing, Pairing::Starting),
            }
        };
        // Inside the request timeout, so the marker is always reset.
        let attempt = timeout(PAIR_START_TIMEOUT, async {
            if let Pairing::Waiting(attempt, _) = left {
                // A phone on the cable takes one connection at a time.
                attempt.into_io().close().await;
            }
            let _slot = self.probe_slot.acquire().await.map_err(io::Error::other)?;
            let key = self.store.key()?;
            let name =
                pair::fingerprint(&key.public()?).ok_or_else(|| io::Error::other("no BLAKE2s"))?;
            let stream = crate::dial(&transport.clone().into(), false, &self.store).await?;
            let attempt = if display {
                pair::start_usb_display(stream, &key).await?
            } else {
                pair::start(stream, &key).await?
            };
            Ok((attempt, name))
        })
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the phone did not answer",
            ))
        });
        let mut inner = self.inner();
        match attempt {
            Ok((attempt, name)) => {
                let display_pairing = attempt
                    .displayed_code()
                    .map(|(attempt, code)| DisplayPairing { attempt, code });
                inner.pairing =
                    Pairing::Waiting(Box::new(attempt), Instant::now() + pair::CODE_LIFETIME);
                Response {
                    fingerprint: Some(name),
                    display_pairing,
                    ..Response::ok()
                }
            }
            Err(e) => {
                inner.pairing = Pairing::None;
                Response::err(e.to_string())
            }
        }
    }

    /// One try per `pair_start`: the attempt is used up whatever the code.
    async fn pair(&self, code: &str) -> Response {
        let attempt = {
            let mut inner = self.inner();
            if !matches!(&inner.pairing, Pairing::Waiting(attempt, _) if attempt.display_id().is_none())
            {
                return Response::err("no pairing is waiting for a code; start one first");
            }
            match std::mem::take(&mut inner.pairing) {
                Pairing::Waiting(attempt, deadline) if Instant::now() < deadline => attempt,
                _ => return Response::err("the pairing expired; start a new one"),
            }
        };
        self.store_pair_result(attempt.finish(code).await)
    }

    /// Takes display attempt `id` out of the slot, which stays busy until the step ends. None if
    /// that attempt is not waiting.
    fn take_display(&self, id: u64) -> Option<(Box<PairAttempt<kite_link::Stream>>, Instant)> {
        let mut inner = self.inner();
        if !matches!(&inner.pairing, Pairing::Waiting(attempt, _) if attempt.display_id() == Some(id))
        {
            return None;
        }
        match std::mem::replace(&mut inner.pairing, Pairing::Starting) {
            Pairing::Waiting(attempt, deadline) => Some((attempt, deadline)),
            other => {
                inner.pairing = other;
                None
            }
        }
    }

    /// Waits for the phone to report that its user typed the code, and answers with the phone's
    /// fingerprint for the Done step. Stores nothing: see [`PairAttempt::phone_accepted`].
    async fn pair_display_wait(&self, id: u64) -> Response {
        let Some((mut attempt, deadline)) = self.take_display(id) else {
            return pairing_ended();
        };
        let mut restore = Restore {
            daemon: self,
            back: None,
        };
        match attempt.phone_accepted(deadline).await {
            Ok(phone) => {
                let fingerprint = pair::fingerprint(&phone);
                restore.back = Some(Pairing::Waiting(attempt, deadline));
                Response {
                    fingerprint,
                    ..Response::ok()
                }
            }
            Err(e) => Response::err(e.to_string()),
        }
    }

    /// Done (`allow`) or Cancel for display attempt `id`. Done stores the phone, and only after
    /// [`Daemon::pair_display_wait`] saw the phone accept the code; Cancel stores nothing.
    async fn pair_display_answer(&self, id: u64, allow: bool) -> Response {
        let Some((attempt, deadline)) = self.take_display(id) else {
            return pairing_ended();
        };
        let _restore = Restore {
            daemon: self,
            back: None,
        };
        if !allow {
            return Response::ok();
        }
        if Instant::now() >= deadline {
            return Response::err("The code expired. Try pairing again.");
        }
        let result = match attempt.confirm_display_with_io().await {
            Ok((phone, stream)) => {
                stream.close().await;
                Ok(phone)
            }
            Err(error) => Err(error),
        };
        self.store_pair_result(result)
    }

    fn store_pair_result(&self, result: io::Result<pair::Phone>) -> Response {
        match result.and_then(|phone| self.store.add_phone(phone.key).map(|()| phone)) {
            Ok(phone) => {
                let key = hex(&phone.key);
                self.learn_name(phone);
                peers(vec![key])
            }
            Err(e) => Response::err(e.to_string()),
        }
    }
}

const STILL_BLOCKED: &str = "traffic stays blocked until `kite disconnect`";

/// Says that the way out is closed, for an error that does not yet.
fn still_blocked(e: io::Error) -> io::Error {
    if e.to_string().contains("stays blocked") {
        return e;
    }
    io::Error::new(e.kind(), format!("{e}; {STILL_BLOCKED}"))
}

fn pairing_ended() -> Response {
    Response::err("This pairing has ended. Try pairing again.")
}

fn peers(keys: Vec<String>) -> Response {
    Response {
        peers: Some(keys),
        ..Response::ok()
    }
}

impl From<kite_ipc::Transport> for Transport {
    fn from(t: kite_ipc::Transport) -> Self {
        match t {
            kite_ipc::Transport::Tcp { addr } => Self::Tcp(addr),
            kite_ipc::Transport::Usb { serial } => Self::Usb(serial),
            kite_ipc::Transport::Wifi { addr, phone } => {
                // The request was checked: a key is 64 hex digits.
                match phone.and_then(|key| crate::store::decode(&key)) {
                    Some(key) => Self::WifiPhone(key),
                    None => Self::Wifi(addr),
                }
            }
        }
    }
}

/// The tunnel's thread: connects, then serves until told to stop.
async fn session(
    p: Params,
    store: Store,
    shared: Arc<Shared>,
    stopped: oneshot::Receiver<()>,
    probe_slot: Arc<Semaphore>,
    remember: Request,
) -> io::Result<()> {
    // A dropped sender stops it as well.
    let stopped = async {
        let _ = stopped.await;
    };
    tokio::pin!(stopped);
    let probe_slot = tokio::select! {
        r = probe_slot.acquire() => r.map_err(io::Error::other)?,
        () = &mut stopped => return Ok(()),
    };
    let started = tokio::select! {
        r = session::start(&p, &store, &shared) => r?,
        () = &mut stopped => return Ok(()),
    };
    drop(probe_slot);
    if let Err(e) = store.save_connection(&remember) {
        eprintln!("kite: cannot remember connection settings: {e}");
    }
    // The next plug-in repeats this connection.
    if let (Transport::Usb(serial), Request::Connect { kill_switch, .. }) =
        (&p.transport, &remember)
    {
        let last = Last {
            mode: if p.tun { Mode::Tun } else { Mode::Proxy },
            // Not `p`'s: a block that was up turned that on.
            kill_switch: *kill_switch,
            serial: serial.clone(),
        };
        if let Err(e) = store.save_last_usb(&last) {
            eprintln!("kite: cannot remember this USB connection: {e}");
        }
    }
    started.serve(&shared, stopped).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    /// The window asks each second. Those must not use up the lines that a Disconnect needs.
    #[test]
    fn only_what_changes_something_is_a_line_of_the_log() {
        let wifi = kite_ipc::Transport::Wifi {
            addr: Some("192.168.1.7".into()),
            phone: None,
        };
        let probe = Request::Probe {
            transport: wifi.clone(),
        };
        for asked in [Request::Status {}, Request::Stats {}, probe] {
            assert_eq!(log_line(&asked), None);
        }
        let connect = Request::Connect {
            transport: wifi,
            mode: Mode::Tun,
            kill_switch: true,
            listen: None,
        };
        let said = "connect Tun kill_switch=true";
        assert_eq!(log_line(&connect).as_deref(), Some(said));
        assert_eq!(
            log_line(&Request::Disconnect {}).as_deref(),
            Some("disconnect")
        );
    }

    struct Running {
        socket: PathBuf,
        stop: oneshot::Sender<()>,
        task: tokio::task::JoinHandle<io::Result<()>>,
        dir: PathBuf,
    }

    async fn start(name: &str) -> Running {
        let dir = std::env::temp_dir().join(format!("kite-daemon-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = os::test_path(&dir, name);
        let opts = Options {
            socket: socket.clone(),
            state: dir.join("state"),
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(run(opts, async {
            let _ = stopped.await;
        }));
        for _ in 0..100 {
            if os::connect(&socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Running {
            socket,
            stop,
            task,
            dir,
        }
    }

    impl Running {
        async fn end(self) {
            self.stop.send(()).unwrap();
            self.task.await.unwrap().unwrap();
            #[cfg(unix)]
            assert!(!self.socket.exists(), "socket left behind");
            std::fs::remove_dir_all(self.dir).unwrap();
        }
    }

    async fn ask(socket: &std::path::Path, line: &str) -> Response {
        let mut s = os::connect(socket).await.unwrap();
        s.write_all(
            format!(
                "{line}
"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut reply = String::new();
        BufReader::new(s).read_line(&mut reply).await.unwrap();
        Response::parse(reply.trim_end().as_bytes()).unwrap()
    }

    fn daemon_at(running: &Running) -> Daemon {
        Daemon {
            data: Arc::default(),
            kept: Mutex::new((0, Instant::now())),
            store: Store::at(running.dir.join("state")).unwrap(),
            inner: Mutex::new(Inner::default()),
            probe_slot: Arc::new(Semaphore::new(1)),
        }
    }

    #[tokio::test]
    async fn phone_connect_is_usb_only_and_respects_a_disconnect() {
        let running = start("phone-connect").await;
        let daemon = daemon_at(&running);
        let plugged = ["PHONE".to_string()];
        // No paired phone: nothing is listed or dialled.
        assert_eq!(daemon.phone_connection_request().await, None);
        let phone = kite_relay::noise::StaticKey::generate().unwrap();
        daemon.store.add_phone(phone.public().unwrap()).unwrap();
        let wifi = Request::Connect {
            transport: kite_ipc::Transport::Wifi {
                addr: Some("192.0.2.1:47810".into()),
                phone: None,
            },
            mode: Mode::Proxy,
            kill_switch: false,
            listen: Some("127.0.0.1:1081".parse().unwrap()),
        };
        daemon.store.save_connection(&wifi).unwrap();
        // The last connection was over WiFi: still only the plugged-in phone, with its settings.
        assert_eq!(daemon.phone_connect_target(&[]), None);
        let usb = Request::Connect {
            transport: kite_ipc::Transport::Usb {
                serial: Some("PHONE".into()),
            },
            mode: Mode::Proxy,
            kill_switch: false,
            listen: Some("127.0.0.1:1081".parse().unwrap()),
        };
        assert_eq!(daemon.phone_connect_target(&plugged), Some(usb.clone()));
        // The kill switch is what the user chose since, and until then as last time.
        for last in [false, true] {
            let tun = |kill_switch| Request::Connect {
                transport: kite_ipc::Transport::Usb {
                    serial: Some("PHONE".into()),
                },
                mode: Mode::Tun,
                kill_switch,
                listen: None,
            };
            daemon.store.save_connection(&tun(last)).unwrap();
            assert_eq!(daemon.phone_connect_target(&plugged), Some(tun(last)));
            let set = Request::SetKillSwitch { on: !last };
            assert!(daemon.handle(set, false).await.ok);
            assert_eq!(daemon.phone_connect_target(&plugged), Some(tun(!last)));
            let status = daemon.status().status.unwrap();
            assert_eq!(status.kill_switch_setting, Some(!last));
            std::fs::remove_file(running.dir.join("state").join("kill-switch")).unwrap();
        }
        daemon.store.save_connection(&wifi).unwrap();

        // A Disconnect with nothing to end leaves the phone's next tap alone.
        // Lifting a leftover firewall block may fail here without admin rights; that is not tested.
        daemon.handle(Request::Disconnect {}, false).await;
        assert!(daemon.follows(Some(true)));
        // One before the tunnel is up ends the phone's request too, until the phone says that it is
        // over. Whatever listens here never answers, so the session stays at connecting.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connecting = Request::Connect {
            transport: kite_ipc::Transport::Tcp {
                addr: silent.local_addr().unwrap().to_string(),
            },
            mode: Mode::Proxy,
            kill_switch: false,
            listen: Some("127.0.0.1:0".parse().unwrap()),
        };
        assert!(daemon.handle(connecting.clone(), false).await.ok);
        daemon.handle(Request::Disconnect {}, false).await;
        assert_eq!(daemon.phone_connect_target(&plugged), Some(usb.clone()));
        assert!(
            !daemon.follows(Some(true)) && !daemon.follows(None) && !daemon.follows(Some(true))
        );
        let refused = daemon.start_connection(
            kite_ipc::Transport::Usb { serial: None },
            Mode::Tun,
            false,
            None,
            Asked::ByPhone,
            false,
        );
        assert!(!refused.ok);
        assert!(!daemon.follows(Some(false)));
        assert!(daemon.follows(Some(true)));
        // Or it is unplugged.
        assert!(daemon.handle(connecting.clone(), false).await.ok);
        daemon.handle(Request::Disconnect {}, false).await;
        assert_eq!(daemon.phone_connect_target(&[]), None);
        assert!(daemon.follows(Some(true)));
        // Or until the user connects on this computer.
        assert!(daemon.handle(connecting, false).await.ok);
        daemon.handle(Request::Disconnect {}, false).await;
        assert!(daemon.inner().phone_held);
        let tcp = Request::Connect {
            transport: kite_ipc::Transport::Tcp {
                addr: "127.0.0.1:9".into(),
            },
            mode: Mode::Proxy,
            kill_switch: false,
            listen: Some("127.0.0.1:0".parse().unwrap()),
        };
        assert!(daemon.handle(tcp, false).await.ok);
        assert!(!daemon.inner().phone_held);
        daemon.handle(Request::Disconnect {}, false).await;

        // After Quit nothing starts by itself until the window is opened, also not in a daemon that starts again.
        let takes = || daemon.takes_phone(&daemon.inner());
        assert!(takes());
        daemon.handle(Request::Quit {}, false).await;
        assert!(!takes() && daemon.store.quit() && daemon.inner().auto.held);
        let nowhere = kite_ipc::Transport::Tcp {
            addr: "127.0.0.1:9".into(),
        };
        // Not even one that was on its way when the user quit.
        let late = daemon.start_connection(
            nowhere.clone(),
            Mode::Proxy,
            false,
            None,
            Asked::Here,
            false,
        );
        assert_eq!(late.error.as_deref(), Some("the app was quit"));
        // Pairing is asked for by a person too.
        let pair = Request::PairStart { transport: nowhere };
        assert!(!daemon.handle(pair, true).await.ok);
        assert!(takes() && !daemon.store.quit());
        daemon.handle(Request::Quit {}, false).await;
        for _ in 0..2 {
            assert!(daemon.handle(Request::Opened {}, false).await.ok);
            assert!(takes() && !daemon.store.quit() && !daemon.inner().auto.held);
        }

        // Turned off: no request is followed.
        daemon.store.set_allow_phone_connect(false).unwrap();
        daemon.inner().phone_held = false;
        assert_eq!(daemon.phone_connection_request().await, None);
        let refused = daemon.start_connection(
            kite_ipc::Transport::Usb { serial: None },
            Mode::Tun,
            false,
            None,
            Asked::ByPhone,
            false,
        );
        assert!(!refused.ok);
        running.end().await;
    }

    #[tokio::test]
    async fn blocking_microsoft_is_off_at_first_and_only_on_windows() {
        let running = start("microsoft").await;
        let shown = async || {
            let status = ask(&running.socket, r#"{"cmd":"status"}"#).await.status;
            status.unwrap().block_microsoft
        };
        assert_eq!(shown().await, cfg!(windows).then_some(false));
        let on = ask(
            &running.socket,
            r#"{"cmd":"set_block_microsoft","on":true}"#,
        )
        .await;
        assert_eq!(on.ok, cfg!(windows));
        assert_eq!(shown().await, cfg!(windows).then_some(true));
        let off = ask(
            &running.socket,
            r#"{"cmd":"set_block_microsoft","on":false}"#,
        )
        .await;
        assert!(off.ok);
        assert_eq!(shown().await, cfg!(windows).then_some(false));
        running.end().await;
    }

    #[tokio::test]
    async fn display_pairing_stores_the_phone_only_after_done() {
        let running = start("display-pair").await;
        let daemon = daemon_at(&running);
        let computer = daemon.store.key().unwrap().public().unwrap();
        let phone = Arc::new(kite_relay::noise::StaticKey::generate().unwrap());
        let pairing = Arc::new(pair::Pairing::new(vec![]));
        pairing.set_usb_foreground(true);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let transport = kite_ipc::Transport::Wifi {
            addr: Some(listener.local_addr().unwrap().to_string()),
            phone: None,
        };
        // Whatever answers the dial: it reports a match at once, as a rogue that works out the
        // code itself would, and as the real phone does once its user typed the code.
        let relay = {
            let (phone, pairing) = (phone.clone(), pairing.clone());
            tokio::spawn(async move {
                let mut results = Vec::new();
                for _ in 0..3 {
                    pairing.open();
                    let (stream, _) = listener.accept().await.unwrap();
                    results.push(pair::accept_android(stream, &phone, &pairing).await.is_ok());
                }
                results
            })
        };
        let start = || async {
            let r = daemon.pair_start(transport.clone(), true).await;
            assert!(r.ok, "{:?}", r.error);
            let attempt = r.display_pairing.unwrap();
            let (id, _, _) = pairing.usb_request().unwrap();
            assert_eq!(pairing.answer_usb(id, Some(&attempt.code)), Some(true));
            attempt.attempt
        };

        // Done before the phone accepted is refused and ends the attempt.
        let id = start().await;
        assert!(!daemon.pair_display_answer(id, true).await.ok);
        assert!(!daemon.pair_display_wait(id).await.ok);
        // The phone accepted, the user cancelled: nothing is stored on either side.
        let id = start().await;
        let waited = daemon.pair_display_wait(id).await;
        assert!(waited.ok, "{:?}", waited.error);
        assert_eq!(
            waited.fingerprint,
            pair::fingerprint(&phone.public().unwrap())
        );
        assert!(daemon.store.phones().unwrap().is_empty());
        assert!(daemon.pair_display_answer(id, false).await.ok);
        assert!(daemon.store.phones().unwrap().is_empty());
        // Done after the phone accepted pairs both sides.
        let id = start().await;
        assert!(daemon.pair_display_wait(id).await.ok);
        assert!(daemon.store.phones().unwrap().is_empty());
        let done = daemon.pair_display_answer(id, true).await;
        assert!(done.ok, "{:?}", done.error);
        assert_eq!(
            daemon.store.phones().unwrap(),
            vec![phone.public().unwrap()]
        );
        assert_eq!(relay.await.unwrap(), [false, false, true]);
        assert_eq!(pairing.peers(), vec![computer]);
        running.end().await;
    }

    #[tokio::test]
    async fn a_new_pairing_replaces_one_whose_code_was_never_typed() {
        let running = start("pair-again").await;
        let daemon = daemon_at(&running);
        let phone = kite_relay::noise::StaticKey::generate().unwrap();
        let pairing = Arc::new(pair::Pairing::new(Vec::new()));
        pairing.set_usb_foreground(true);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let transport = kite_ipc::Transport::Wifi {
            addr: Some(listener.local_addr().unwrap().to_string()),
            phone: None,
        };
        let relay = {
            let pairing = pairing.clone();
            tokio::spawn(async move {
                loop {
                    pairing.open();
                    let (stream, _) = listener.accept().await.unwrap();
                    let _ = pair::accept_android(stream, &phone, &pairing).await;
                }
            })
        };
        let user = tokio::spawn(async move {
            loop {
                if let Some(computer) = pairing.request() {
                    pairing.answer(&computer, true);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        for _ in 0..2 {
            let r = daemon.pair_start(transport.clone(), false).await;
            assert!(r.ok, "{:?}", r.error);
        }
        // The window shows its code to somebody: that one is not taken away.
        let r = daemon.pair_start(transport.clone(), true).await;
        assert!(r.ok, "{:?}", r.error);
        let id = r.display_pairing.unwrap().attempt;
        assert!(!daemon.pair_start(transport, false).await.ok);
        assert!(daemon.pair_display_answer(id, false).await.ok);
        relay.abort();
        user.abort();
        running.end().await;
    }

    #[tokio::test]
    async fn reads_the_phone_pair_request_without_opening_a_tunnel() {
        let daemon = start("probe").await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let key = kite_relay::noise::StaticKey::generate().unwrap();
            let pairing = pair::Pairing::new(vec![]);
            for open in [false, true] {
                if open {
                    pairing.open();
                }
                let (stream, _) = listener.accept().await.unwrap();
                assert!(pair::accept(stream, &key, &pairing)
                    .await
                    .unwrap()
                    .is_none());
                assert!(pairing.request().is_none());
            }
        });
        let probe =
            format!(r#"{{"cmd":"probe","transport":{{"type":"wifi","addr":"{address}"}}}}"#);
        for requested in [false, true] {
            let response = ask(&daemon.socket, &probe).await;
            assert!(response.ok, "{:?}", response.error);
            assert_eq!(response.pair_requested, Some(requested));
            let status = ask(&daemon.socket, r#"{"cmd":"status"}"#)
                .await
                .status
                .unwrap();
            assert_eq!(status.state, State::Idle);
            assert!(!status.pairing);
        }
        relay.await.unwrap();
        daemon.end().await;
    }

    #[tokio::test]
    async fn answers_commands_and_refuses_bad_ones() {
        let d = start("cmds").await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&d.socket).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o660);
        }

        let r = ask(&d.socket, r#"{"cmd":"status"}"#).await;
        assert_eq!(r.status.unwrap().state, State::Idle);
        let r = ask(&d.socket, r#"{"cmd":"peers"}"#).await;
        assert_eq!(r.peers, Some(vec![]));
        for bad in [
            r#"{"cmd":"status","x":1}"#,
            r#"{"cmd":"shell"}"#,
            "not json",
            r#"{"cmd":"remove_peer","key":"zz"}"#,
            r#"{"cmd":"pair","code":"123456"}"#,
            r#"{"cmd":"remove_peer","key":"ab"}"#,
        ] {
            let r = ask(&d.socket, bad).await;
            assert!(!r.ok && r.error.is_some(), "{bad}");
        }
        // Not paired yet: the tunnel starts and ends at once, and says why.
        let r = ask(
            &d.socket,
            r#"{"cmd":"connect","transport":{"type":"tcp","addr":"127.0.0.1:9"},"mode":"proxy"}"#,
        )
        .await;
        assert!(r.ok);
        let mut error = None;
        for _ in 0..100 {
            let s = ask(&d.socket, r#"{"cmd":"status"}"#).await.status.unwrap();
            if s.state == State::Idle {
                error = s.error;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(error.unwrap().contains("not paired"));
        let r = ask(&d.socket, r#"{"cmd":"stats"}"#).await;
        assert_eq!(r.stats.unwrap().streams, 0);
        assert!(ask(&d.socket, r#"{"cmd":"disconnect"}"#).await.ok);

        // Pairing is for administrators (on Linux: root and the daemon's own user).
        let start = r#"{"cmd":"pair_start","transport":{"type":"tcp","addr":"127.0.0.1:9"}}"#;
        if !os::test_is_admin() {
            for line in [r#"{"cmd":"pair","code":"123456"}"#, start] {
                let r = ask(&d.socket, line).await;
                assert!(r.error.unwrap().contains("changing the paired phones"));
            }
            return d.end().await;
        }
        // A code with no pairing started is refused, and a failed start leaves nothing behind.
        let r = ask(&d.socket, r#"{"cmd":"pair","code":"123456"}"#).await;
        assert!(r.error.unwrap().contains("no pairing"));
        for _ in 0..2 {
            let r = ask(&d.socket, start).await;
            assert!(!r.ok && !r.error.unwrap().contains("already"));
        }
        d.end().await;
    }

    /// A phone that has the daemon with this store paired, and where it listens.
    async fn phone(store: &Store) -> SocketAddr {
        let phone = Arc::new(kite_relay::noise::StaticKey::generate().unwrap());
        store.add_phone(phone.public().unwrap()).unwrap();
        let pairing = Arc::new(kite_relay::pair::Pairing::new(vec![store
            .key()
            .unwrap()
            .public()
            .unwrap()]));
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        share(relay, phone, pairing);
        addr
    }

    /// Serves as `phone`. Ending the task ends its tunnels too, as a phone does that is out of reach.
    fn share(
        relay: tokio::net::TcpListener,
        phone: Arc<kite_relay::noise::StaticKey>,
        pairing: Arc<kite_relay::pair::Pairing>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tunnels = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = relay.accept().await {
                let (phone, pairing) = (phone.clone(), pairing.clone());
                tunnels.spawn(async move {
                    let Some(s) = kite_relay::pair::accept(stream, &phone, &pairing).await? else {
                        return Ok(());
                    };
                    let cfg = kite_relay::Config {
                        allow_loopback: true,
                        ..kite_relay::Config::default()
                    };
                    kite_relay::pair::serve(s, cfg, &pairing).await
                });
            }
        })
    }

    /// Over WiFi and without the kill switch: the phone is out of reach for longer than a session waits.
    #[tokio::test]
    async fn a_lost_wifi_connection_starts_again_when_the_phone_is_back() {
        let d = start("look").await;
        let store = Store::at(d.dir.join("state")).unwrap();
        let phone = Arc::new(kite_relay::noise::StaticKey::generate().unwrap());
        store.add_phone(phone.public().unwrap()).unwrap();
        let computer = store.key().unwrap().public().unwrap();
        let pairing = Arc::new(kite_relay::pair::Pairing::new(vec![computer]));
        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap();
        let mut there = share(relay, phone.clone(), pairing.clone());
        let connect = format!(
            r#"{{"cmd":"connect","transport":{{"type":"wifi","addr":"{addr}"}},"mode":"proxy","kill_switch":false,"listen":"127.0.0.1:0"}}"#
        );
        let status = || async {
            let r = ask(&d.socket, r#"{"cmd":"status"}"#).await;
            r.status.unwrap()
        };
        let until = |state, looking| async move {
            for _ in 0..150 {
                let s = status().await;
                if (s.state, s.looking) == (state, looking) {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("{:?}, not {state:?} {looking}", status().await);
        };
        assert!(ask(&d.socket, &connect).await.ok);
        until(State::Connected, false).await;
        for round in 0..2 {
            there.abort();
            let _ = there.await;
            let s = until(State::Idle, true).await;
            assert!(s.error.is_some());
            // Each look is counted, from none after each loss.
            assert!(s.looks <= 1, "{}", s.looks);
            for _ in 0..100 {
                if status().await.looks > s.looks {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(status().await.looks > s.looks);
            if round == 1 {
                break;
            }
            let relay = tokio::net::TcpListener::bind(addr).await.unwrap();
            there = share(relay, phone.clone(), pairing.clone());
            until(State::Connected, false).await;
        }
        // Disconnect ends the looking, and nothing of it is left to see.
        assert!(ask(&d.socket, r#"{"cmd":"disconnect"}"#).await.ok);
        let s = until(State::Idle, false).await;
        assert_eq!((s.error, s.looks), (None, 0));
        let relay = tokio::net::TcpListener::bind(addr).await.unwrap();
        let there = share(relay, phone.clone(), pairing.clone());
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(status().await.state, State::Idle);

        // The phone's user ends it: nothing is looked for.
        assert!(ask(&d.socket, &connect).await.ok);
        until(State::Connected, false).await;
        pairing.leave();
        until(State::Idle, false).await;
        there.abort();
        d.end().await;
    }

    /// Asks a server that sends `n` bytes, through the proxy at `proxy`, and says how many came.
    async fn download(proxy: SocketAddr, n: usize) -> usize {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port().to_be_bytes();
        let send = async {
            let (mut s, _) = server.accept().await.unwrap();
            let _ = s.write_all(&vec![7; n]).await;
        };
        let take = async {
            let mut s = tokio::net::TcpStream::connect(proxy).await.unwrap();
            let request = [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]];
            s.write_all(&request).await.unwrap();
            let mut reply = [0; 12];
            s.read_exact(&mut reply).await.unwrap();
            let (mut all, mut buf) = (0, vec![0; 64 * 1024]);
            while let Ok(got @ 1..) = s.read(&mut buf).await {
                all += got;
            }
            all
        };
        timeout(Duration::from_secs(20), async {
            tokio::join!(send, take).1
        })
        .await
        .expect("the download hangs")
    }

    #[tokio::test]
    async fn the_data_limit_ends_the_connection_and_starts_none_until_it_is_lifted() {
        let d = start("limit").await;
        let store = Store::at(d.dir.join("state")).unwrap();
        let addr = phone(&store).await;
        let proxy = {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            free.local_addr().unwrap()
        };
        let connect = format!(
            r#"{{"cmd":"connect","transport":{{"type":"tcp","addr":"{addr}"}},"mode":"proxy","listen":"{proxy}"}}"#
        );
        let status = || async { ask(&d.socket, r#"{"cmd":"status"}"#).await.status.unwrap() };
        let becomes = |state: State| async move {
            timeout(Duration::from_secs(10), async {
                loop {
                    let s = status().await;
                    if s.state == state {
                        return s;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("not {state:?}"))
        };

        assert!(ask(&d.socket, &connect).await.ok);
        becomes(State::Connected).await;
        assert_eq!(download(proxy, 1_500_000).await, 1_500_000);
        let used = status().await.data.unwrap().used;
        // What came, and the few bytes that asked for it.
        assert!((1_500_000..1_501_000).contains(&used), "{used}");

        let limit = r#"{"cmd":"set_data_limit","bytes":3000000}"#;
        assert!(ask(&d.socket, limit).await.ok);
        assert_eq!(status().await.state, State::Connected);
        let got = download(proxy, 20_000_000).await;
        assert!(got < 3_000_000, "{got} came past the limit");
        let s = becomes(State::Idle).await;
        let error = s.error.unwrap();
        assert!(error.starts_with(crate::data::LIMIT_REACHED), "{error}");
        assert!(s.data.unwrap().full());

        // Neither the user, nor the phone, nor a new daemon gets past it.
        let refused = ask(&d.socket, &connect).await;
        assert_eq!(refused.error.as_deref(), Some(crate::data::LIMIT_REACHED));
        let _ = d.stop.send(());
        d.task.await.unwrap().unwrap();
        let stop = Arc::new(tokio::sync::Notify::new());
        // Windows may keep the first daemon's pipe for a moment, which refuses the second.
        let second = async {
            loop {
                let opts = Options {
                    socket: d.socket.clone(),
                    state: d.dir.join("state"),
                };
                let stop = stop.clone();
                let task = tokio::spawn(run(opts, stop.notified_owned()));
                while !task.is_finished() {
                    if os::connect(&d.socket).await.is_ok() {
                        return Some(task);
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let Ok(Some(task)) = timeout(Duration::from_secs(10), second).await else {
            panic!("the second daemon did not start");
        };
        let kept = status().await.data.unwrap();
        assert!(kept.full() && kept.used >= 3_000_000, "{kept:?}");
        assert!(!ask(&d.socket, &connect).await.ok);

        // Raising it, or starting to count again, lets it connect.
        assert!(
            ask(&d.socket, r#"{"cmd":"set_data_limit","bytes":4000000}"#)
                .await
                .ok
        );
        assert!(ask(&d.socket, &connect).await.ok);
        becomes(State::Connected).await;
        download(proxy, 20_000_000).await;
        becomes(State::Idle).await;
        assert!(ask(&d.socket, r#"{"cmd":"reset_data"}"#).await.ok);
        let s = status().await;
        assert_eq!((s.error, s.data.unwrap().used), (None, 0));
        assert!(ask(&d.socket, &connect).await.ok);
        becomes(State::Connected).await;
        // One below what is used ends it at once.
        assert_eq!(download(proxy, 1_500_000).await, 1_500_000);
        assert!(
            ask(&d.socket, r#"{"cmd":"set_data_limit","bytes":1000000}"#)
                .await
                .ok
        );
        becomes(State::Idle).await;

        stop.notify_one();
        task.await.unwrap().unwrap();
        std::fs::remove_dir_all(d.dir).unwrap();
    }

    #[tokio::test]
    async fn the_speed_limit_slows_a_running_connection_and_is_kept() {
        let d = start("speed").await;
        let store = Store::at(d.dir.join("state")).unwrap();
        let addr = phone(&store).await;
        let proxy = {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            free.local_addr().unwrap()
        };
        let connect = format!(
            r#"{{"cmd":"connect","transport":{{"type":"tcp","addr":"{addr}"}},"mode":"proxy","listen":"{proxy}"}}"#
        );
        assert!(ask(&d.socket, &connect).await.ok);
        let connected = async {
            let status = r#"{"cmd":"status"}"#;
            while ask(&d.socket, status).await.status.unwrap().state != State::Connected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(10), connected)
            .await
            .expect("the tunnel did not come up");
        assert!(
            ask(&d.socket, r#"{"cmd":"set_speed_limit","mbps":8}"#)
                .await
                .ok
        );
        assert_eq!(store.speed_limit(), Some(8));
        // 2 MB over four connections at 1 MB a second.
        let start = Instant::now();
        let all = tokio::join!(
            download(proxy, 500_000),
            download(proxy, 500_000),
            download(proxy, 500_000),
            download(proxy, 500_000),
        );
        let took = start.elapsed().as_secs_f64();
        assert_eq!(all, (500_000, 500_000, 500_000, 500_000));
        assert!((1.7..2.6).contains(&took), "{took}");
        assert!(
            ask(&d.socket, r#"{"cmd":"set_speed_limit","mbps":null}"#)
                .await
                .ok
        );
        // The same amount, which an unoptimised build still carries well below the two seconds of the limit.
        let start = Instant::now();
        assert_eq!(download(proxy, 2_000_000).await, 2_000_000);
        let took = start.elapsed().as_secs_f64();
        assert!(took < 1.7, "{took}");
        d.end().await;
    }

    #[tokio::test]
    async fn removing_a_phone_ends_the_open_tunnel_and_the_redial() {
        // Removing needs no administrator: it only takes trust away.
        let d = start("unpair").await;
        let store = Store::at(d.dir.join("state")).unwrap();
        let addr = phone(&store).await;

        let connect = format!(
            r#"{{"cmd":"connect","transport":{{"type":"tcp","addr":"{addr}"}},"mode":"proxy","listen":"127.0.0.1:0"}}"#
        );
        assert!(ask(&d.socket, &connect).await.ok);
        let state = || async { ask(&d.socket, r#"{"cmd":"status"}"#).await.status.unwrap() };
        timeout(Duration::from_secs(5), async {
            while state().await.state != State::Connected {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the tunnel did not come up");

        let key = hex(&store.phones().unwrap()[0]);
        let line = format!(r#"{{"cmd":"remove_peer","key":"{key}"}}"#);
        assert!(ask(&d.socket, &line).await.ok);
        let ended = timeout(Duration::from_secs(5), async {
            loop {
                let s = state().await;
                if s.state == State::Idle {
                    return s.error;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the tunnel to the removed phone is still up");
        assert!(ended.unwrap().contains("unpaired"));

        // Connecting again fails until the phone is paired again.
        assert!(ask(&d.socket, &connect).await.ok);
        let again = timeout(Duration::from_secs(5), async {
            loop {
                let s = state().await;
                if s.state == State::Idle {
                    return s.error;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(again.unwrap().contains("not paired"));
        d.end().await;
    }

    #[tokio::test]
    async fn a_disconnect_on_either_side_is_not_undone() {
        use kite_relay::{noise::StaticKey, pair};
        let d = start("disconnects").await;
        let daemon = daemon_at(&d);
        let phone = Arc::new(StaticKey::generate().unwrap());
        daemon.store.add_phone(phone.public().unwrap()).unwrap();
        let computer = daemon.store.key().unwrap().public().unwrap();
        daemon.inner().auto.on = true;
        let state = || {
            let status = daemon.status().status.unwrap();
            (status.state, status.error)
        };
        let until = |want: State| async move {
            let there = async {
                while state().0 != want {
                    assert_ne!((state().0, want), (State::Reconnecting, State::Idle));
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let there = timeout(Duration::from_secs(5), there).await;
            assert!(there.is_ok(), "never {want:?}: {:?}", state());
        };
        for kill_switch in [false, true] {
            let pairing = Arc::new(pair::Pairing::new(vec![computer]));
            let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = relay.local_addr().unwrap().to_string();
            let (key, theirs) = (phone.clone(), pairing.clone());
            let relay = tokio::spawn(async move {
                while let Ok((stream, _)) = relay.accept().await {
                    let (key, pairing) = (key.clone(), theirs.clone());
                    tokio::spawn(async move {
                        let session = pair::accept(stream, &key, &pairing).await?;
                        let session = session.expect("a tunnel");
                        pair::serve(session, kite_relay::Config::default(), &pairing).await
                    });
                }
            });
            let connect = || {
                daemon.connect(
                    kite_ipc::Transport::Tcp { addr: addr.clone() },
                    Mode::Proxy,
                    kill_switch,
                    Some("127.0.0.1:0".parse().unwrap()),
                )
            };
            assert!(connect().ok);
            until(State::Connected).await;
            daemon.auto_connect().await;
            assert!(!daemon.inner().auto.held);

            // Here: a look while the tunnel is still coming down does not forget the Disconnect.
            daemon.inner().auto.held = true;
            let stop = daemon.inner().session.as_mut().unwrap().stop.take();
            daemon.auto_connect().await;
            assert_eq!(state().0, State::Connected);
            assert!(daemon.inner().auto.held);
            stop.unwrap().send(()).unwrap();
            until(State::Idle).await;

            // On the phone, with looks while the tunnel is still coming down.
            assert!(connect().ok);
            until(State::Connected).await;
            let stop = {
                let mut inner = daemon.inner();
                let session = inner.session.as_mut().unwrap();
                session.shared.set_phone_left();
                session.stop.take()
            };
            daemon.auto_connect().await;
            daemon.auto_connect().await;
            stop.unwrap().send(()).unwrap();
            until(State::Idle).await;
            daemon.inner().auto.held = false;
            daemon.auto_connect().await;
            assert!(daemon.inner().auto.held);

            // On the phone: no redial, no error, and auto-connect waits for the next plug-in.
            assert!(connect().ok);
            until(State::Connected).await;
            daemon.auto_connect().await;
            pairing.leave();
            if kill_switch {
                // Only this computer's user lifts the block.
                until(State::Reconnecting).await;
                daemon.disconnect().await;
            } else {
                until(State::Idle).await;
                assert_eq!(state().1, None);
                daemon.auto_connect().await;
                assert!(daemon.inner().auto.held);
                daemon.inner().auto.held = false;
                daemon.auto_connect().await;
                assert!(
                    !daemon.inner().auto.held,
                    "held again without a new disconnect"
                );
            }
            relay.abort();
        }
        d.end().await;
    }

    /// Programs send their first packet again after a second. The link has to be back by then.
    #[tokio::test]
    async fn a_link_that_was_reset_is_back_within_a_second() {
        let d = start("cut-link").await;
        let daemon = daemon_at(&d);
        let phone = phone(&daemon.store).await;
        let wire = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = wire.local_addr().unwrap().to_string();
        let cut = Arc::new(tokio::sync::Notify::new());
        let cutting = cut.clone();
        let wire = tokio::spawn(async move {
            while let Ok((mut computer, _)) = wire.accept().await {
                let mut phone = tokio::net::TcpStream::connect(phone).await.unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut computer, &mut phone) => {}
                    () = cutting.notified() => computer.set_zero_linger().unwrap(),
                }
            }
        });
        let connect = daemon.connect(
            kite_ipc::Transport::Tcp { addr },
            Mode::Proxy,
            false,
            Some("127.0.0.1:0".parse().unwrap()),
        );
        assert!(connect.ok);
        let until = |want: State| {
            let daemon = &daemon;
            let there = async move {
                while daemon.status().status.unwrap().state != want {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(Duration::from_secs(5), there)
        };
        until(State::Connected).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        cut.notify_one();
        until(State::Reconnecting).await.unwrap();
        let lost = Instant::now();
        until(State::Connected).await.unwrap();
        assert!(lost.elapsed() < Duration::from_millis(900));
        wire.abort();
        d.end().await;
    }

    #[tokio::test]
    async fn a_start_that_failed_shows_no_kill_switch() {
        let d = start("failed-start").await;
        let daemon = daemon_at(&d);
        let phone = kite_relay::noise::StaticKey::generate().unwrap();
        daemon.store.add_phone(phone.public().unwrap()).unwrap();
        // Nobody listens there any more.
        let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gone.local_addr().unwrap().to_string();
        drop(gone);
        let connect = daemon.connect(
            kite_ipc::Transport::Tcp { addr },
            Mode::Proxy,
            true,
            Some("127.0.0.1:0".parse().unwrap()),
        );
        assert!(connect.ok);
        let status = || daemon.status().status.unwrap();
        assert!(status().kill_switch || status().state == State::Idle);
        timeout(Duration::from_secs(20), async {
            while status().state != State::Idle {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("still connecting");
        assert!(status().error.is_some() && !status().kill_switch);
        d.end().await;
    }

    #[tokio::test]
    async fn lists_paired_phones_and_removes_one_without_an_administrator() {
        let running = start("list").await;
        let daemon = daemon_at(&running);
        let phones: Vec<_> = (0..MAX_LISTED + 2)
            .map(|_| {
                kite_relay::noise::StaticKey::generate()
                    .unwrap()
                    .public()
                    .unwrap()
            })
            .collect();
        for phone in &phones {
            daemon.store.add_phone(*phone).unwrap();
        }
        let stored = daemon.store.phones().unwrap();
        daemon.inner().serials.insert(stored[1], "Pixel-8".into());

        let r = daemon.handle(Request::Peers {}, false).await;
        assert_eq!(r.peers.unwrap().len(), MAX_LISTED + 2);
        let listed = r.paired_phones.unwrap();
        assert_eq!(listed.len(), MAX_LISTED);
        assert_eq!(listed[0].key, hex(&stored[0]));
        assert_eq!(
            listed[0].fingerprint,
            pair::fingerprint(&stored[0]).unwrap()
        );
        assert_eq!(listed[0].name, None);
        assert_eq!(listed[1].name.as_deref(), Some("Pixel-8"));

        let remove = Request::RemovePeer {
            key: hex(&stored[1]),
        };
        assert!(daemon.handle(remove, false).await.ok);
        assert!(!daemon.store.phones().unwrap().contains(&stored[1]));
        assert!(daemon.inner().serials.is_empty());
        // Its own name goes before the serial, and is kept for the next start of the daemon.
        let phone = |name: &str| pair::Phone {
            key: stored[2],
            name: Some(name.into()),
        };
        daemon.inner().serials.insert(stored[2], "SERIAL".into());
        for name in ["Galaxy A17", "Sara's phone"] {
            daemon.learn_name(phone(name));
            let r = daemon.handle(Request::Peers {}, false).await;
            assert_eq!(r.paired_phones.unwrap()[1].name.as_deref(), Some(name));
            assert_eq!(daemon.store.phone_names()[&stored[2]], name);
        }
        let key = hex(&stored[2]);
        assert!(daemon.handle(Request::RemovePeer { key }, false).await.ok);
        assert!(daemon.store.phone_names().is_empty());
        daemon.learn_name(phone("Galaxy A17"));
        assert!(daemon.store.phone_names().is_empty());
        // Adding a phone still needs one.
        let r = daemon
            .handle(
                Request::Pair {
                    code: "123456".into(),
                },
                false,
            )
            .await;
        assert!(r.error.unwrap().contains("changing the paired phones"));
        running.end().await;
    }

    #[tokio::test]
    async fn auto_connect_is_off_until_turned_on_and_is_kept() {
        let d = start("auto").await;
        let on = || async {
            let status = ask(&d.socket, r#"{"cmd":"status"}"#).await.status.unwrap();
            status.auto_connect
        };
        let set = |on: &str| format!(r#"{{"cmd":"set_auto_connect","on":{on}}}"#);
        let store = Store::at(d.dir.join("state")).unwrap();
        assert!(!on().await && !store.auto_connect());
        assert!(ask(&d.socket, &set("true")).await.ok);
        assert!(on().await && store.auto_connect());
        assert!(!ask(&d.socket, &set("1")).await.ok);
        assert!(on().await);
        assert!(ask(&d.socket, &set("false")).await.ok);
        assert!(!on().await && !store.auto_connect());
        d.end().await;
    }

    #[tokio::test]
    async fn encrypted_dns_is_off_until_turned_on_and_is_kept() {
        let d = start("dns").await;
        let on = || async {
            let status = ask(&d.socket, r#"{"cmd":"status"}"#).await.status.unwrap();
            status.encrypted_dns
        };
        let set = |on: &str| format!(r#"{{"cmd":"set_encrypted_dns","on":{on}}}"#);
        let store = Store::at(d.dir.join("state")).unwrap();
        assert!(!on().await && !store.encrypted_dns());
        assert!(ask(&d.socket, &set("true")).await.ok);
        assert!(on().await && store.encrypted_dns());
        assert!(ask(&d.socket, &set("false")).await.ok);
        assert!(ask(&d.socket, &set("false")).await.ok);
        assert!(!on().await && !store.encrypted_dns());
        d.end().await;
    }

    #[tokio::test]
    async fn drops_oversized_clients() {
        let d = start("limits").await;
        let mut s = os::connect(&d.socket).await.unwrap();
        s.write_all(&vec![b'a'; MAX_REQUEST + 1]).await.unwrap();
        let mut buf = Vec::new();
        // The daemon closes the connection without an answer; a pipe may report that as an error.
        let read = s.read_to_end(&mut buf).await;
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        assert!(buf.is_empty());
        assert!(ask(&d.socket, r#"{"cmd":"status"}"#).await.ok);
        d.end().await;
    }

    #[tokio::test]
    async fn refuses_a_second_daemon_on_the_same_socket() {
        let d = start("twice").await;
        let opts = Options {
            socket: d.socket.clone(),
            state: d.dir.join("state"),
        };
        let err = run(opts, std::future::pending()).await.unwrap_err();
        assert!(err.to_string().contains("already running"), "{err}");
        d.end().await;
    }
}
