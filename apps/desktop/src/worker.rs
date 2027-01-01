//! Keeps what the window and the tray show in step with the daemon: polls it, runs the user's
//! commands, and publishes a [`View`] whenever something changed. No UI types in here.

use crate::daemon::{call, CallError};
use kite_ipc::{Device, Mode, Request, State, Status, Transport};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::watch;

/// Time between polls while the window is open, and while only the tray is.
const POLL_OPEN: Duration = Duration::from_secs(1);
const POLL_TRAY: Duration = Duration::from_secs(3);
/// Phones and paired phones change rarely; they are asked for this often while the window is open
/// and a phone is listed. With none listed one is being plugged in, so they are asked every poll.
const SLOW: Duration = Duration::from_secs(3);
/// The daemon answers a poll at once; a command may take long (pairing dials the phone).
const POLL_WAIT: Duration = Duration::from_secs(5);
pub(crate) const COMMAND_WAIT: Duration = Duration::from_secs(35);
/// Connecting this long gets a hint about the phone.
const SLOW_CONNECT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Discovery {
    pub paired: bool,
    pub pair_requested: bool,
    /// The paired phones there, when it is several: one has to be picked.
    pub nearby: Vec<kite_ipc::PairedPhone>,
    /// The address of a new phone beside the paired ones, whose user is about to pair it.
    pub new_phone: Option<String>,
}

pub type ProbeResult = Result<Discovery, String>;

pub async fn discover(
    socket: PathBuf,
    mut selected: watch::Receiver<Option<Transport>>,
    publish: impl Fn(Transport, ProbeResult),
) {
    loop {
        let target = selected.borrow_and_update().clone();
        if let Some(transport) = target {
            let request = Request::Probe {
                transport: transport.clone(),
            };
            let reply = tokio::select! {
                result = call(&socket, &request, Duration::from_secs(7)) => result,
                changed = selected.changed() => {
                    if changed.is_err() { return; }
                    continue;
                }
            };
            if let Some(result) = probe_result(reply) {
                publish(transport, result);
            }
            tokio::select! {
                () = tokio::time::sleep(SLOW) => {},
                changed = selected.changed() => if changed.is_err() { return; },
            }
        } else if selected.changed().await.is_err() {
            return;
        }
    }
}

fn probe_result(reply: Result<kite_ipc::Response, CallError>) -> Option<ProbeResult> {
    Some(match reply {
        Ok(r) => r
            .pair_requested
            .map(|pair_requested| Discovery {
                paired: r.probe_paired.unwrap_or(false),
                pair_requested,
                nearby: r.nearby.unwrap_or_default(),
                new_phone: r.new_phone,
            })
            .ok_or_else(|| "The Kite service did not report phone readiness.".into()),
        Err(CallError::Refused(why))
            if why == "the phone is already in use"
                || why == "discovery is already in progress" =>
        {
            return None;
        }
        Err(CallError::Refused(why) | CallError::Unreachable(why)) => Err(why),
    })
}

pub(crate) const NO_FINGERPRINT: &str =
    "The Kite service did not say which computer this is, so the phone's \
     fingerprint cannot be checked. Update Kite and try again.";

#[cfg(any(test, target_os = "linux"))]
fn linux_pair_command(transport: &Transport, refusal: Option<&str>) -> Option<String> {
    if !refusal.is_some_and(|why| why.starts_with("changing the paired phones needs root")) {
        return None;
    }
    Request::PairStart {
        transport: transport.clone(),
    }
    .check()
    .ok()?;
    let args = match transport {
        Transport::Usb { serial: None } => "--usb".into(),
        Transport::Usb {
            serial: Some(serial),
        } => format!("--usb --serial '{serial}'"),
        Transport::Wifi { addr: None, .. } => "--wifi".into(),
        Transport::Wifi {
            addr: Some(addr), ..
        } if !addr.starts_with('-')
            && addr
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_:[]%".contains(&c)) =>
        {
            format!("--wifi '{addr}'")
        }
        _ => return None,
    };
    Some(format!("sudo kite pair {args}"))
}

/// What the user asked for.
#[derive(PartialEq, Eq)]
pub enum Cmd {
    Connect {
        transport: Transport,
        mode: Mode,
        kill_switch: bool,
    },
    #[cfg(windows)]
    RetryConnect(Request),
    #[cfg(windows)]
    DismissRecovery,
    Disconnect,
    /// Disconnect, and start nothing until the app is back. The worker ends with it.
    Quit,
    /// "Connect when the phone is plugged in", which the daemon keeps.
    SetAutoConnect {
        on: bool,
    },
    SetAllowPhoneConnect {
        on: bool,
    },
    SetKillSwitch {
        on: bool,
    },
    SetEncryptedDns {
        on: bool,
    },
    SetSteady {
        on: bool,
    },
    GoOnWithoutVpn,
    SetBlockMicrosoft {
        on: bool,
    },
    ResetData,
    SetDataLimit {
        bytes: Option<u64>,
    },
    SetSpeedLimit {
        mbps: Option<u32>,
    },
    /// Forgets a paired phone, by its full key.
    RemovePeer {
        key: String,
    },
    #[cfg_attr(windows, allow(dead_code))]
    PairStart {
        transport: Transport,
    },
    #[cfg(not(windows))]
    Pair {
        code: String,
    },
    #[cfg(not(windows))]
    PairCancel,
    /// Done: the phone says the code was accepted.
    #[cfg(not(windows))]
    PairConfirm,
    /// The user opened the window.
    Opened,
    /// Ask for everything now.
    #[cfg_attr(not(windows), allow(dead_code))]
    Refresh,
}

// The pairing code must not reach a log through a stray `{:?}`.
impl std::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(not(windows))]
            Self::Pair { .. } => f.write_str("Pair { code: .. }"),
            Self::Connect { mode, .. } => write!(f, "Connect {{ mode: {mode:?}, .. }}"),
            #[cfg(windows)]
            Self::RetryConnect(_) => f.write_str("RetryConnect { .. }"),
            #[cfg(windows)]
            Self::DismissRecovery => f.write_str("DismissRecovery"),
            Self::Quit => f.write_str("Quit"),
            Self::Disconnect => f.write_str("Disconnect"),
            Self::SetAutoConnect { on } => write!(f, "SetAutoConnect {{ on: {on} }}"),
            Self::SetAllowPhoneConnect { on } => write!(f, "SetAllowPhoneConnect {{ on: {on} }}"),
            Self::SetKillSwitch { on } => write!(f, "SetKillSwitch {{ on: {on} }}"),
            Self::SetEncryptedDns { on } => write!(f, "SetEncryptedDns {{ on: {on} }}"),
            Self::SetSteady { on } => write!(f, "SetSteady {{ on: {on} }}"),
            Self::GoOnWithoutVpn => write!(f, "GoOnWithoutVpn"),
            Self::SetBlockMicrosoft { on } => write!(f, "SetBlockMicrosoft {{ on: {on} }}"),
            Self::ResetData => f.write_str("ResetData"),
            Self::SetDataLimit { bytes } => write!(f, "SetDataLimit {{ bytes: {bytes:?} }}"),
            Self::SetSpeedLimit { mbps } => write!(f, "SetSpeedLimit {{ mbps: {mbps:?} }}"),
            Self::RemovePeer { .. } => f.write_str("RemovePeer { .. }"),
            Self::PairStart { .. } => f.write_str("PairStart { .. }"),
            #[cfg(not(windows))]
            Self::PairCancel => f.write_str("PairCancel"),
            #[cfg(not(windows))]
            Self::PairConfirm => f.write_str("PairConfirm"),
            Self::Opened => f.write_str("Opened"),
            Self::Refresh => f.write_str("Refresh"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Pair {
    #[default]
    Idle,
    /// The phone is showing a code. The fingerprint is this computer's, for the user to compare
    /// with the one on the phone.
    Waiting {
        fingerprint: String,
    },
    #[cfg(not(windows))]
    Display {
        fingerprint: String,
        attempt: kite_ipc::DisplayPairing,
    },
    /// The phone accepted the code. Nothing is stored until the user clicks Done, which they
    /// should only do once the phone says Code accepted: whatever answered the dial can claim a
    /// match.
    /// The fingerprint is the phone's.
    #[cfg(not(windows))]
    Confirm {
        fingerprint: String,
        attempt: u64,
    },
    /// Paired; the start of the phone's key.
    #[cfg(not(windows))]
    Done(String),
    Failed(String),
}

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub request: Request,
    expires: Instant,
}

/// Everything the UI shows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct View {
    /// The daemon cannot be used; says what to do. Nothing else is shown then.
    pub unreachable: Option<String>,
    pub status: Option<Status>,
    pub devices: Vec<Device>,
    /// Why the phones could not be listed (no adb server, say).
    pub devices_error: Option<String>,
    /// How many phones are paired with this computer.
    pub paired: usize,
    /// The first of them, as Settings lists them.
    pub paired_phones: Vec<kite_ipc::PairedPhone>,
    /// Bytes per second to and from the phone.
    pub up: u64,
    pub down: u64,
    pub pair: Pair,
    #[cfg(target_os = "linux")]
    pub linux_pair_fallback: Option<(Transport, String)>,
    #[cfg(windows)]
    pub recovery: Option<Recovery>,
    /// Lets the window acknowledge a reply even if two attempts have the same outcome.
    pub pair_answers: u64,
    pub action_answers: u64,
    /// Counts the answers to `SetAutoConnect`, `SetAllowPhoneConnect`, `SetEncryptedDns`, `SetBlockMicrosoft`
    /// and the ones about data.
    pub setting_answers: u64,
    /// Why the daemon refused the last of those; the switch shows the daemon's value again.
    pub setting_refused: Option<String>,
    /// The daemon refused the last command; its words.
    pub message: Option<String>,
    /// Seconds the tunnel has been up.
    pub uptime: u64,
    /// Connecting has gone on longer than [`SLOW_CONNECT`].
    pub slow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Disconnected,
    Connecting,
    Connected,
    Error,
}

impl View {
    pub fn state(&self) -> Option<State> {
        self.status.as_ref().map(|s| s.state)
    }

    /// The daemon looks for the phone of a lost WiFi link, and connects again by itself.
    pub fn looking(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s.looking)
    }

    /// Grows each time the daemon looks for it.
    pub fn looks(&self) -> u32 {
        self.status.as_ref().map_or(0, |s| s.looks)
    }

    pub fn can_pair(&self) -> bool {
        self.unreachable.is_none() && self.state() == Some(State::Idle) && !self.looking()
    }

    pub fn recovery_request(&self) -> Option<&Request> {
        #[cfg(windows)]
        if let Some(offer) = &self.recovery {
            if offer.expires > Instant::now() && self.can_pair() {
                return Some(&offer.request);
            }
        }
        None
    }

    /// The counter and its limit, when the limit keeps everything from connecting.
    pub fn limit_reached(&self) -> Option<&kite_ipc::DataUse> {
        let s = self.status.as_ref()?;
        s.data
            .as_ref()
            .filter(|d| d.full() && s.state == State::Idle)
    }

    /// The kill switch blocks the Internet, and no connection is there or on its way.
    pub fn blocked(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.state == State::Idle && !s.looking && s.kill_switch)
    }

    /// The last connection attempt or link ended with an error and nothing is running. The data limit is
    /// not one: it did what the user asked for.
    pub fn failure(&self) -> Option<&str> {
        if self.limit_reached().is_some() {
            return None;
        }
        let s = self.status.as_ref()?;
        s.error
            .as_deref()
            .filter(|_| s.state == State::Idle && !s.looking)
    }

    pub fn icon(&self) -> Icon {
        if self.unreachable.is_some() || self.failure().is_some() {
            return Icon::Error;
        }
        match self.state() {
            Some(State::Connected) => Icon::Connected,
            Some(State::Connecting) => Icon::Connecting,
            // The spec: the icon switches to Disconnected when the link is lost, even though the
            // kill switch keeps retrying (the window says so).
            _ => Icon::Disconnected,
        }
    }
}

/// Speeds are averaged over this long, so a burst does not make the numbers jump.
const SMOOTH: Duration = Duration::from_secs(2);

/// Turns readings of the byte counters into speeds, in bytes per second, over the last
/// [`SMOOTH`]: the oldest reading kept is the newest one at least that old.
#[derive(Default)]
pub struct Meter(std::collections::VecDeque<(Instant, u64, u64)>);

impl Meter {
    pub fn rate(&mut self, now: Instant, up: u64, down: u64) -> (u64, u64) {
        // A counter that went back is a new session.
        if self
            .0
            .back()
            .is_some_and(|&(t, u, d)| now <= t || up < u || down < d)
        {
            self.0.clear();
        }
        self.0.push_back((now, up, down));
        while self.0.len() > 2 && now.duration_since(self.0[1].0) >= SMOOTH {
            self.0.pop_front();
        }
        let &(t, u, d) = &self.0[0];
        if now <= t {
            return (0, 0);
        }
        let secs = now.duration_since(t).as_secs_f64();
        (
            ((up - u) as f64 / secs) as u64,
            ((down - d) as f64 / secs) as u64,
        )
    }

    pub fn reset(&mut self) {
        self.0.clear();
    }
}

/// A speed in bits per second, as speed tests show it: "0 kbps", "950 kbps", "1.2 Mbps",
/// "35 Mbps".
pub fn format_rate(bytes_per_sec: u64) -> String {
    let mut value = bytes_per_sec.saturating_mul(8) as f64 / 1000.0;
    let mut unit = 0;
    // 999.5 and up would round to "1000" in this unit.
    while value >= 999.5 && unit < 2 {
        value /= 1000.0;
        unit += 1;
    }
    let unit = ["kbps", "Mbps", "Gbps"][unit];
    if value == 0.0 || value >= 9.95 {
        format!("{value:.0} {unit}")
    } else {
        format!("{value:.1} {unit}")
    }
}

#[cfg(test)]
mod rate_tests {
    use super::*;

    #[test]
    fn the_meter_turns_counters_into_speeds() {
        let mut m = Meter::default();
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        assert_eq!(m.rate(t, 100, 100), (0, 0));
        assert_eq!(m.rate(at(2), 2100, 4100), (1000, 2000));
        // A counter that went back is a new session.
        assert_eq!(m.rate(at(3), 5, 5), (0, 0));
        m.reset();
        assert_eq!(m.rate(at(4), 9000, 9000), (0, 0));
    }

    #[test]
    fn a_known_transfer_shows_its_speed_in_megabits() {
        // 2.5 MB every second for 5 s, read once a second as the window does.
        let mut m = Meter::default();
        let t = Instant::now();
        let mut shown = String::new();
        for s in 0..=5u64 {
            let (up, down) = m.rate(t + Duration::from_secs(s), s * 250_000, s * 2_500_000);
            shown = format!("{} {}", format_rate(down), format_rate(up));
        }
        assert_eq!(shown, "20 Mbps 2.0 Mbps");
    }

    #[test]
    fn a_burst_is_spread_over_two_seconds() {
        let mut m = Meter::default();
        let t = Instant::now();
        let at = |ms: u64| t + Duration::from_millis(ms);
        m.rate(at(0), 0, 0);
        m.rate(at(1000), 0, 0);
        // 4 MB in the last second, then nothing.
        assert_eq!(m.rate(at(2000), 0, 4_000_000).1, 2_000_000);
        assert_eq!(m.rate(at(3000), 0, 4_000_000).1, 2_000_000);
        assert_eq!(m.rate(at(4000), 0, 4_000_000).1, 0);
        // Readings 10 ms apart: 1 MB/s over the last two seconds, and only those readings kept.
        for i in 1..=500 {
            m.rate(at(4000 + i * 10), 0, 4_000_000 + i * 10_000);
        }
        assert_eq!(m.rate(at(9010), 0, 9_010_000).1, 1_000_000);
        assert!(m.0.len() <= 202, "{}", m.0.len());
    }

    #[test]
    fn rates_are_short_to_read() {
        for (n, text) in [
            (0, "0 kbps"),
            (950, "7.6 kbps"),
            (124_000, "992 kbps"),
            (124_950, "1.0 Mbps"),
            (125_000, "1.0 Mbps"),
            (2_400_000, "19 Mbps"),
            (35_000_000, "280 Mbps"),
            (1_240_000_000, "9.9 Gbps"),
            (u64::MAX, "18446744074 Gbps"),
        ] {
            assert_eq!(format_rate(n), text, "{n}");
        }
    }
}

struct Worker {
    socket: PathBuf,
    view: View,
    meter: Meter,
    #[cfg(windows)]
    pending_connect: Option<Request>,
    slow_at: Option<Instant>,
    /// Since when a phone without a driver is listed.
    no_driver_at: Option<Instant>,
    /// When the last `PairStart` was answered.
    pair_at: Option<Instant>,
    #[cfg(not(windows))]
    display_answer: Option<tokio::task::JoinHandle<Result<kite_ipc::Response, CallError>>>,
    /// Since when the daemon says Connecting.
    connecting_at: Option<Instant>,
}

/// A pairing the daemon does not report yet is given this long before it counts as over.
const PAIR_GRACE: Duration = Duration::from_secs(5);

/// Runs until `cmds` closes. `visible` says whether the window is open; `publish` gets a view each
/// time it changes.
pub async fn run(
    socket: PathBuf,
    mut cmds: UnboundedReceiver<Cmd>,
    visible: Arc<AtomicBool>,
    publish: impl Fn(View),
) {
    let mut w = Worker::new(socket);
    let mut shown = None;
    let mut show = |view: &View| {
        if shown.as_ref() != Some(view) {
            publish(view.clone());
            shown = Some(view.clone());
        }
    };
    let mut knows_phones = false;
    loop {
        w.poll(visible.load(Ordering::Relaxed)).await;
        // With the window closed only the state is asked for, but the tray offers Connect only with a paired
        // phone.
        if !knows_phones && w.view.unreachable.is_none() {
            w.read_peers().await;
        }
        knows_phones = w.view.unreachable.is_none();
        show(&w.view);
        #[cfg(windows)]
        kite_win::prefs::restore_icon();
        let wait = if visible.load(Ordering::Relaxed) {
            POLL_OPEN
        } else {
            POLL_TRAY
        };
        tokio::select! {
            cmd = cmds.recv() => match cmd {
                Some(Cmd::Quit) => {
                    let _ = call(&w.socket, &Request::Quit {}, COMMAND_WAIT).await;
                    return;
                }
                Some(cmd) => {
                    let answers = (w.view.action_answers, w.view.setting_answers);
                    w.command(cmd).await;
                    // The answer shows now, not after the poll that follows. Connecting,
                    // disconnecting and the switches answer in the daemon's status, which only
                    // that poll reads; shown earlier, the old status would undo the click.
                    if answers == (w.view.action_answers, w.view.setting_answers) {
                        show(&w.view);
                    }
                }
                None => return,
            },
            () = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(windows)]
fn pairing_refused(message: &str) -> bool {
    matches!(
        message,
        "the phone refused this computer"
            | "the phone is not paired with this computer"
            | "the phone does not know this computer; run kite pair"
    )
}

impl Worker {
    fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            view: View::default(),
            meter: Meter::default(),
            #[cfg(windows)]
            pending_connect: None,
            slow_at: None,
            no_driver_at: None,
            pair_at: None,
            #[cfg(not(windows))]
            display_answer: None,
            connecting_at: None,
        }
    }

    /// A switch the window already shows as flipped: a refusal is kept for Settings, not the card.
    async fn setting(&mut self, req: Request) {
        self.view.setting_refused = match call(&self.socket, &req, COMMAND_WAIT).await {
            Ok(_) => None,
            Err(CallError::Refused(why)) => Some(why),
            Err(CallError::Unreachable(why)) => {
                self.view.unreachable = Some(why);
                None
            }
        };
        self.view.setting_answers = self.view.setting_answers.wrapping_add(1);
    }

    async fn ask(&mut self, req: Request, wait: Duration) -> Option<kite_ipc::Response> {
        match call(&self.socket, &req, wait).await {
            Ok(r) => Some(r),
            Err(CallError::Unreachable(m)) => {
                self.view.unreachable = Some(m);
                None
            }
            Err(CallError::Refused(m)) => {
                if !matches!(
                    req,
                    Request::Status {} | Request::Stats {} | Request::Peers {}
                ) {
                    self.view.message = Some(m);
                }
                None
            }
        }
    }

    async fn command(&mut self, cmd: Cmd) {
        self.view.message = None;
        match cmd {
            Cmd::Connect {
                transport,
                mode,
                kill_switch,
            } => {
                self.meter.reset();
                let req = Request::Connect {
                    transport,
                    mode,
                    kill_switch: kill_switch && mode == Mode::Tun,
                    listen: None,
                };
                #[cfg(windows)]
                {
                    self.view.recovery = None;
                    if self.ask(req.clone(), COMMAND_WAIT).await.is_some()
                        || self.view.message.as_deref().is_some_and(pairing_refused)
                    {
                        self.pending_connect = Some(req);
                    }
                }
                #[cfg(not(windows))]
                self.ask(req, COMMAND_WAIT).await;
                self.view.action_answers = self.view.action_answers.wrapping_add(1);
            }
            #[cfg(windows)]
            Cmd::RetryConnect(req) => {
                if self.view.recovery_request() == Some(&req) {
                    self.slow_at = None;
                    self.meter.reset();
                    self.view.recovery = None;
                    self.ask(req, COMMAND_WAIT).await;
                }
                self.view.action_answers = self.view.action_answers.wrapping_add(1);
            }
            #[cfg(windows)]
            Cmd::DismissRecovery => self.view.recovery = None,
            // Taken by `run`, which ends.
            Cmd::Quit => {}
            Cmd::Disconnect => {
                #[cfg(windows)]
                {
                    self.pending_connect = None;
                    self.view.recovery = None;
                }
                self.ask(Request::Disconnect {}, COMMAND_WAIT).await;
                self.view.action_answers = self.view.action_answers.wrapping_add(1);
            }
            Cmd::SetAutoConnect { on } => self.setting(Request::SetAutoConnect { on }).await,
            Cmd::SetAllowPhoneConnect { on } => {
                self.setting(Request::SetAllowPhoneConnect { on }).await;
            }
            Cmd::SetKillSwitch { on } => self.setting(Request::SetKillSwitch { on }).await,
            Cmd::SetEncryptedDns { on } => self.setting(Request::SetEncryptedDns { on }).await,
            Cmd::SetSteady { on } => self.setting(Request::SetSteady { on }).await,
            Cmd::GoOnWithoutVpn => self.setting(Request::GoOnWithoutVpn {}).await,
            Cmd::SetBlockMicrosoft { on } => self.setting(Request::SetBlockMicrosoft { on }).await,
            Cmd::ResetData => self.setting(Request::ResetData {}).await,
            Cmd::SetDataLimit { bytes } => self.setting(Request::SetDataLimit { bytes }).await,
            Cmd::SetSpeedLimit { mbps } => self.setting(Request::SetSpeedLimit { mbps }).await,
            Cmd::RemovePeer { key } => {
                self.ask(Request::RemovePeer { key }, COMMAND_WAIT).await;
                self.read_peers().await;
            }
            Cmd::PairStart { transport } => {
                #[cfg(not(windows))]
                if self.display_answer.is_some() {
                    return;
                }
                #[cfg(target_os = "linux")]
                let target = {
                    self.view.linux_pair_fallback = None;
                    transport.clone()
                };
                #[cfg(windows)]
                let req = Request::PairStart { transport };
                #[cfg(not(windows))]
                let req = match transport {
                    Transport::Usb { serial } => Request::PairDisplayStart { serial },
                    Transport::Wifi { addr, .. } => Request::PairDisplayWifiStart { addr },
                    transport => Request::PairStart { transport },
                };
                let reply = self.ask(req, COMMAND_WAIT).await;
                self.view.pair_answers = self.view.pair_answers.wrapping_add(1);
                match reply {
                    Some(r) => {
                        self.pair_at = Some(Instant::now());
                        self.view.pair = match r.fingerprint.filter(|value| !value.is_empty()) {
                            Some(fingerprint) => {
                                #[cfg(not(windows))]
                                if let Some(attempt) = r.display_pairing {
                                    if !crate::valid_pair_code(&attempt.code) {
                                        self.view.pair = Pair::Failed(
                                            "The Kite service returned an invalid pairing code."
                                                .into(),
                                        );
                                        return;
                                    }
                                    let socket = self.socket.clone();
                                    let request = Request::PairDisplayWait {
                                        attempt: attempt.attempt,
                                    };
                                    self.display_answer = Some(tokio::spawn(async move {
                                        call(&socket, &request, Duration::from_secs(125)).await
                                    }));
                                    self.view.pair = Pair::Display {
                                        fingerprint,
                                        attempt,
                                    };
                                    return;
                                }
                                Pair::Waiting { fingerprint }
                            }
                            None => Pair::Failed(NO_FINGERPRINT.into()),
                        };
                    }
                    None => {
                        #[cfg(target_os = "linux")]
                        if let Some(command) =
                            linux_pair_command(&target, self.view.message.as_deref())
                        {
                            self.view.linux_pair_fallback = Some((target, command));
                            self.view.message = None;
                            self.view.pair = Pair::Idle;
                            return;
                        }
                        self.pair_failed("Could not start pairing. Try again.");
                    }
                }
            }
            #[cfg(not(windows))]
            Cmd::Pair { code } => {
                if matches!(self.view.pair, Pair::Waiting { .. }) {
                    let r = self.ask(Request::Pair { code }, COMMAND_WAIT).await;
                    match r.and_then(|r| r.peers?.into_iter().next()) {
                        Some(key) => {
                            self.view.pair = Pair::Done(key.chars().take(8).collect());
                            self.read_peers().await;
                        }
                        None => self.pair_failed("Pairing could not be completed. Start it again."),
                    }
                    self.slow_at = None;
                }
                self.view.pair_answers = self.view.pair_answers.wrapping_add(1);
            }
            #[cfg(not(windows))]
            Cmd::PairConfirm => {
                if let Pair::Confirm { attempt, .. } = self.view.pair {
                    let request = Request::PairDisplayAnswer {
                        attempt,
                        allow: true,
                    };
                    let r = self.ask(request, COMMAND_WAIT).await;
                    match r.and_then(|r| r.peers?.into_iter().next()) {
                        Some(key) => {
                            self.view.pair = Pair::Done(key.chars().take(8).collect());
                            self.read_peers().await;
                        }
                        None => self.pair_failed("Pairing could not be completed. Start it again."),
                    }
                }
                self.view.pair_answers = self.view.pair_answers.wrapping_add(1);
            }
            #[cfg(not(windows))]
            Cmd::PairCancel => {
                if let Some(answer) = self.display_answer.take() {
                    // Closing the request stream cancels the wait for the phone.
                    answer.abort();
                }
                let attempt = match &self.view.pair {
                    Pair::Display { attempt, .. } => Some(attempt.attempt),
                    Pair::Confirm { attempt, .. } => Some(*attempt),
                    _ => None,
                };
                if let Some(attempt) = attempt {
                    // The wait may not have reached the daemon yet.
                    let request = Request::PairDisplayAnswer {
                        attempt,
                        allow: false,
                    };
                    let _ = call(&self.socket, &request, POLL_WAIT).await;
                }
                #[cfg(target_os = "linux")]
                {
                    self.view.linux_pair_fallback = None;
                }
                self.view.pair = if matches!(self.view.pair, Pair::Waiting { .. }) {
                    Pair::Failed(
                        "Pairing closed. The unused code expires within two minutes.".into(),
                    )
                } else {
                    Pair::Idle
                };
            }
            Cmd::Opened | Cmd::Refresh => {
                if cmd == Cmd::Opened {
                    let _ = call(&self.socket, &Request::Opened {}, POLL_WAIT).await;
                }
                self.slow_at = None;
                self.view.setting_refused = None;
            }
        }
    }

    fn pair_failed(&mut self, fallback: &str) {
        let why = self.view.message.take().unwrap_or_else(|| fallback.into());
        self.view.pair = Pair::Failed(if why.starts_with("changing the paired phones needs") {
            if cfg!(windows) {
                "Pairing needs an administrator. Ask an administrator to pair this phone."
            } else {
                "Only the system administrator or the account running the Kite service can pair a phone."
            }
            .into()
        } else {
            why
        });
    }

    /// Reads the daemon. With the window closed only the state is asked for.
    async fn poll(&mut self, open: bool) {
        self.view.unreachable = None;
        #[cfg(not(windows))]
        if let Some(answer) = self.display_answer.take_if(|answer| answer.is_finished()) {
            let shown = match &self.view.pair {
                Pair::Display { attempt, .. } => Some(attempt.attempt),
                _ => None,
            };
            self.view.pair = match answer.await {
                Ok(Ok(reply)) => match (shown, reply.fingerprint) {
                    (Some(attempt), Some(fingerprint)) => Pair::Confirm {
                        fingerprint,
                        attempt,
                    },
                    _ => {
                        Pair::Failed("The Kite service did not confirm pairing. Try again.".into())
                    }
                },
                Ok(Err(CallError::Refused(why) | CallError::Unreachable(why))) => Pair::Failed(why),
                Err(_) => Pair::Failed("Pairing stopped. Try again.".into()),
            };
            self.slow_at = None;
        }
        #[cfg(windows)]
        if self.view.recovery_request().is_none() {
            self.view.recovery = None;
        }
        let Some(r) = self.ask(Request::Status {}, POLL_WAIT).await else {
            #[cfg(windows)]
            {
                self.pending_connect = None;
            }
            if self.view.unreachable.is_some() {
                self.view = View {
                    unreachable: self.view.unreachable.take(),
                    pair_answers: self.view.pair_answers,
                    action_answers: self.view.action_answers,
                    setting_answers: self.view.setting_answers,
                    ..View::default()
                };
                #[cfg(not(windows))]
                if let Some(answer) = self.display_answer.take() {
                    answer.abort();
                }
                self.meter.reset();
                self.connecting_at = None;
            }
            return;
        };
        let previous = self.view.state();
        self.view.status = r.status;
        #[cfg(windows)]
        match self.view.state() {
            Some(State::Connecting) => self.view.recovery = None,
            Some(State::Idle) => {
                if let Some(request) = self.pending_connect.take() {
                    let refused = self.view.message.as_deref().or(self.view.failure());
                    if refused.is_some_and(pairing_refused) {
                        self.view.recovery = Some(Recovery {
                            request,
                            expires: Instant::now() + Duration::from_secs(180),
                        });
                    }
                }
            }
            _ => {
                self.pending_connect = None;
                self.view.recovery = None;
            }
        }
        let state = self.view.state();
        if matches!(state, Some(State::Connected | State::Connecting))
            || (state != previous && state.is_some() && self.view.failure().is_none())
        {
            self.view.message = None;
        }
        self.connecting_at = match self.view.state() {
            Some(State::Connecting) => self.connecting_at.or_else(|| Some(Instant::now())),
            _ => None,
        };
        self.view.slow = self
            .connecting_at
            .is_some_and(|t| t.elapsed() >= SLOW_CONNECT);
        // The daemon drops a pairing after two minutes; the code field must go with it.
        let waiting = self.view.status.as_ref().is_some_and(|s| s.pairing);
        let started = self.pair_at.is_some_and(|t| t.elapsed() > PAIR_GRACE);
        #[cfg(not(windows))]
        let confirming = matches!(self.view.pair, Pair::Confirm { .. });
        #[cfg(windows)]
        let confirming = false;
        if (matches!(self.view.pair, Pair::Waiting { .. }) || confirming) && !waiting && started {
            self.view.pair = Pair::Failed("The pairing expired. Start it again.".into());
        }
        if !open {
            // A reading from before the window closed would give a wrong speed on reopening, and
            // the tray must not keep showing one.
            self.meter.reset();
            (self.view.up, self.view.down, self.view.uptime) = (0, 0, 0);
            return;
        }
        let connected = self.view.state() == Some(State::Connected);
        let stats = if connected {
            self.ask(Request::Stats {}, POLL_WAIT)
                .await
                .and_then(|r| r.stats)
        } else {
            None
        };
        // One missed answer does not blank the time.
        self.view.uptime = match &stats {
            Some(s) => s.uptime_secs,
            None if connected => self.view.uptime,
            None => 0,
        };
        (self.view.up, self.view.down) = match stats {
            Some(s) => self.meter.rate(Instant::now(), s.bytes_up, s.bytes_down),
            None => {
                self.meter.reset();
                (0, 0)
            }
        };
        // A daemon that stopped answering is not asked twice more.
        // A phone list the daemon cannot give is not a phone being plugged in.
        let waiting = self.view.devices.is_empty() && self.view.devices_error.is_none();
        if self.view.unreachable.is_some()
            || (!waiting && self.slow_at.is_some_and(|t| t.elapsed() < SLOW))
        {
            return;
        }
        self.slow_at = Some(Instant::now());
        match call(&self.socket, &Request::Devices {}, POLL_WAIT).await {
            Ok(r) => {
                let mut devices = r.devices.unwrap_or_default();
                // Windows sees a phone a moment before its driver is there; only one that stays so has none.
                if !devices.iter().any(|d| d.state == "no-driver") {
                    self.no_driver_at = None;
                } else if self.no_driver_at.get_or_insert_with(Instant::now).elapsed() < SLOW {
                    devices.retain(|d| d.state != "no-driver");
                }
                self.view.devices = devices;
                self.view.devices_error = None;
            }
            Err(CallError::Refused(m)) => {
                self.view.devices.clear();
                self.view.devices_error = Some(m);
            }
            Err(CallError::Unreachable(m)) => {
                self.view.unreachable = Some(m);
                return;
            }
        }
        self.read_peers().await;
    }

    async fn read_peers(&mut self) {
        if let Some(r) = self.ask(Request::Peers {}, POLL_WAIT).await {
            self.view.paired = r.peers.map_or(0, |p| p.len());
            self.view.paired_phones = r.paired_phones.unwrap_or_default();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use kite_ipc::{read_line, Response, Stats, MAX_REQUEST};
    use std::sync::Mutex;
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    /// A daemon that answers every request with `answer` and remembers what it was asked.
    fn daemon(
        name: &str,
        answer: impl Fn(&Request) -> Response + Send + 'static,
    ) -> (PathBuf, Arc<Mutex<Vec<Request>>>) {
        let dir = std::env::temp_dir().join(format!("kite-worker-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("kite.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let (r, mut w) = s.into_split();
                let line = read_line(&mut BufReader::new(r), MAX_REQUEST)
                    .await
                    .unwrap()
                    .unwrap();
                let req = Request::parse(&line).expect("the app sent a request the daemon refuses");
                let reply = answer(&req);
                log.lock().unwrap().push(req);
                let _ = w.write_all(&reply.line()).await;
            }
        });
        (path, asked)
    }

    fn usb() -> Transport {
        Transport::Usb {
            serial: Some("R5CT".into()),
        }
    }

    fn wifi(addr: Option<&str>) -> Transport {
        Transport::Wifi {
            addr: addr.map(Into::into),
            phone: None,
        }
    }

    fn worker(socket: PathBuf) -> Worker {
        Worker::new(socket)
    }

    fn status(state: State, error: Option<&str>) -> Status {
        Status {
            state,
            transport: Some("usb".into()),
            mode: Some(Mode::Tun),
            kill_switch: false,
            error: error.map(Into::into),
            pairing: false,
            auto_connect: false,
            allow_phone_connect: true,
            kill_switch_setting: None,
            encrypted_dns: false,
            dns_error: None,
            phone_vpn: false,
            no_internet: false,
            steady: false,
            waits_for_vpn: false,
            steady_unknown: false,
            steady_cannot: false,
            around_tunnel: false,
            block_microsoft: None,
            block_microsoft_error: None,
            phone: None,
            looking: false,
            looks: 0,
            listen: None,
            data: None,
        }
    }

    fn idle_daemon(name: &str) -> (PathBuf, Arc<Mutex<Vec<Request>>>) {
        daemon(name, |req| match req {
            Request::Status {} => Response {
                status: Some(status(State::Idle, None)),
                ..Response::ok()
            },
            Request::PairStart { .. }
            | Request::PairDisplayStart { .. }
            | Request::PairDisplayWifiStart { .. } => Response {
                fingerprint: Some("3F2A 91C0 77D4 0B1E".into()),
                ..Response::ok()
            },
            Request::Pair { code } if code == "123456" => Response {
                peers: Some(vec!["ab".repeat(32)]),
                ..Response::ok()
            },
            Request::Pair { .. } => Response::err("the code does not match"),
            _ => Response::ok(),
        })
    }

    #[tokio::test]
    async fn an_absent_daemon_is_the_whole_view() {
        let mut w = worker(std::env::temp_dir().join("kite-worker-nothing.sock"));
        w.view.paired = 3;
        w.poll(true).await;
        assert_eq!(
            w.view.unreachable.as_deref(),
            Some(crate::daemon::NOT_RUNNING)
        );
        assert_eq!(w.view.paired, 0);
        assert_eq!(w.view.icon(), Icon::Error);
    }

    #[tokio::test]
    async fn removing_a_phone_reads_the_paired_list_at_once() {
        let (path, asked) = daemon("remove", |req| match req {
            Request::Peers {} => Response {
                peers: Some(Vec::new()),
                paired_phones: Some(Vec::new()),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.view.paired = 1;
        w.command(Cmd::RemovePeer {
            key: "ab".repeat(32),
        })
        .await;
        assert_eq!(w.view.paired, 0);
        // Only the two calls it needs: no phone list, no status.
        let asked = asked.lock().unwrap();
        assert!(
            matches!(
                asked.as_slice(),
                [Request::RemovePeer { .. }, Request::Peers {}]
            ),
            "{asked:?}"
        );
    }

    #[tokio::test]
    async fn phones_are_asked_every_poll_until_one_is_plugged_in() {
        let plugged = Arc::new(AtomicBool::new(false));
        let phone = plugged.clone();
        let (path, asked) = daemon("plug", move |req| match req {
            Request::Devices {} => Response {
                devices: Some(if phone.load(Ordering::Relaxed) {
                    vec![Device {
                        serial: "R5CT".into(),
                        state: "device".into(),
                    }]
                } else {
                    Vec::new()
                }),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let lists = || {
            asked
                .lock()
                .unwrap()
                .iter()
                .filter(|r| matches!(r, Request::Devices {}))
                .count()
        };
        let mut w = worker(path);
        w.poll(true).await;
        w.poll(true).await;
        assert_eq!(lists(), 2, "no phone yet: asked every poll");
        plugged.store(true, Ordering::Relaxed);
        w.poll(true).await;
        assert_eq!(w.view.devices.len(), 1);
        w.poll(true).await;
        assert_eq!(lists(), 3, "a phone is listed: asked every few seconds");
    }

    #[tokio::test]
    async fn a_phone_without_a_driver_is_shown_once_it_stays_so() {
        let (path, _) = daemon("driver", |req| match req {
            Request::Devices {} => Response {
                devices: Some(vec![Device {
                    serial: "R5CT".into(),
                    state: "no-driver".into(),
                }]),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.poll(true).await;
        assert!(
            w.view.devices.is_empty(),
            "adb may still be about to list it"
        );
        w.no_driver_at = Some(Instant::now() - SLOW);
        w.poll(true).await;
        assert_eq!(w.view.devices.len(), 1);
    }

    #[tokio::test]
    async fn polls_state_phones_and_paired_phones() {
        let (path, asked) = daemon("poll", |req| match req {
            Request::Status {} => Response {
                status: Some(status(State::Connected, None)),
                ..Response::ok()
            },
            Request::Stats {} => Response {
                stats: Some(Stats {
                    streams: 1,
                    max_streams: 224,
                    reconnects: 0,
                    uptime_secs: 3,
                    bytes_up: 10,
                    bytes_down: 20,
                    refused_flows: 0,
                }),
                ..Response::ok()
            },
            Request::Devices {} => Response {
                devices: Some(vec![Device {
                    serial: "R5CT".into(),
                    state: "device".into(),
                }]),
                ..Response::ok()
            },
            Request::Peers {} => Response {
                peers: Some(vec!["ab".into(), "cd".into()]),
                ..Response::ok()
            },
            _ => Response::err("unexpected"),
        });
        let mut w = worker(path);
        w.poll(true).await;
        assert_eq!(w.view.icon(), Icon::Connected);
        assert_eq!(w.view.devices[0].serial, "R5CT");
        assert_eq!(w.view.paired, 2);
        assert_eq!((w.view.up, w.view.down), (0, 0), "one reading is no speed");
        assert_eq!(w.view.uptime, 3);
        // The window closed: only the state is asked for.
        let before = asked.lock().unwrap().len();
        w.poll(false).await;
        assert_eq!(asked.lock().unwrap().len(), before + 1);
    }

    #[tokio::test]
    async fn connecting_for_long_is_marked_slow() {
        let (path, _) = daemon("slow", |req| match req {
            Request::Status {} => Response {
                status: Some(status(State::Connecting, None)),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.poll(true).await;
        assert!(!w.view.slow);
        w.connecting_at = Some(Instant::now() - SLOW_CONNECT);
        w.poll(true).await;
        assert!(w.view.slow);
    }

    #[tokio::test]
    async fn phones_that_cannot_be_listed_say_why() {
        let (path, _) = daemon("nophones", |req| match req {
            Request::Devices {} => Response::err("the adb server is not running"),
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.poll(true).await;
        assert!(w.view.unreachable.is_none());
        assert_eq!(
            w.view.devices_error.as_deref(),
            Some("the adb server is not running")
        );
    }

    #[tokio::test]
    async fn started_hidden_it_knows_that_a_phone_is_paired() {
        let (path, _) = daemon("hidden", |req| match req {
            Request::Status {} => Response {
                status: Some(status(State::Idle, None)),
                ..Response::ok()
            },
            Request::Peers {} => Response {
                peers: Some(vec!["ab".into()]),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let (cmds, rx) = tokio::sync::mpsc::unbounded_channel();
        cmds.send(Cmd::Quit).unwrap();
        let first = std::cell::Cell::new(None);
        let ended = run(path, rx, Arc::default(), |view| {
            first.set(first.get().or(Some(view.paired)));
        });
        tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .unwrap();
        assert_eq!(first.get(), Some(1));
    }

    #[tokio::test]
    async fn quit_reaches_the_service_and_ends_the_loop() {
        let (path, asked) = idle_daemon("quit");
        let (cmds, rx) = tokio::sync::mpsc::unbounded_channel();
        cmds.send(Cmd::Opened).unwrap();
        cmds.send(Cmd::Quit).unwrap();
        let ended = run(path, rx, Arc::default(), |_| {});
        tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .unwrap();
        let asked = asked.lock().unwrap();
        assert!(asked.contains(&Request::Opened {}));
        assert_eq!(asked.last(), Some(&Request::Quit {}));
    }

    #[tokio::test]
    async fn connect_names_the_phone_and_drops_the_kill_switch_outside_full_mode() {
        let (path, asked) = idle_daemon("connect");
        let mut w = worker(path);
        for (mode, kill_switch) in [(Mode::Tun, true), (Mode::Proxy, true)] {
            w.command(Cmd::Connect {
                transport: usb(),
                mode,
                kill_switch,
            })
            .await;
        }
        let asked = asked.lock().unwrap();
        let connect = |mode, kill_switch| Request::Connect {
            transport: usb(),
            mode,
            kill_switch,
            listen: None,
        };
        assert_eq!(asked[0], connect(Mode::Tun, true));
        assert_eq!(asked[1], connect(Mode::Proxy, false));
    }

    #[tokio::test]
    async fn switches_the_daemon_keeps_go_to_it() {
        let (path, asked) = idle_daemon("auto");
        let mut w = worker(path);
        w.command(Cmd::SetAutoConnect { on: true }).await;
        w.command(Cmd::SetAutoConnect { on: false }).await;
        w.command(Cmd::SetEncryptedDns { on: true }).await;
        w.command(Cmd::SetBlockMicrosoft { on: true }).await;
        assert_eq!(w.view.message, None);
        let asked = asked.lock().unwrap();
        assert_eq!(asked[0], Request::SetAutoConnect { on: true });
        assert_eq!(asked[1], Request::SetAutoConnect { on: false });
        assert_eq!(asked[2], Request::SetEncryptedDns { on: true });
        assert_eq!(asked[3], Request::SetBlockMicrosoft { on: true });
        assert_eq!(w.view.setting_answers, 4);
        assert_eq!(w.view.setting_refused, None);
    }

    #[tokio::test]
    async fn a_refused_switch_is_answered_and_says_why_in_settings_only() {
        let (path, _) = daemon("refused-switch", |req| match req {
            Request::SetAllowPhoneConnect { .. } => Response::err("the daemon is shutting down"),
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.command(Cmd::SetAllowPhoneConnect { on: false }).await;
        assert_eq!(w.view.setting_answers, 1);
        assert_eq!(
            w.view.setting_refused.as_deref(),
            Some("the daemon is shutting down")
        );
        assert_eq!(w.view.message, None);
        w.command(Cmd::Refresh).await;
        assert_eq!(w.view.setting_refused, None);
    }

    #[tokio::test]
    async fn wifi_connects_and_pairs_with_no_phone_on_usb() {
        let (path, asked) = daemon("wifi", |req| match req {
            Request::Devices {} => Response::err("the adb server is not running"),
            Request::PairStart { .. }
            | Request::PairDisplayStart { .. }
            | Request::PairDisplayWifiStart { .. } => Response {
                fingerprint: Some("3F2A 91C0 77D4 0B1E".into()),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.poll(true).await;
        assert!(w.view.devices.is_empty());
        for addr in [Some("192.168.1.20:47810"), None] {
            w.command(Cmd::Connect {
                transport: wifi(addr),
                mode: Mode::Tun,
                kill_switch: false,
            })
            .await;
            assert_eq!(w.view.message, None);
        }
        w.command(Cmd::PairStart {
            transport: wifi(None),
        })
        .await;
        assert!(matches!(w.view.pair, Pair::Waiting { .. }));
        let asked = asked.lock().unwrap();
        let sent = |i: usize| match &asked[i] {
            Request::Connect { transport, .. } | Request::PairStart { transport } => {
                transport.clone()
            }
            Request::PairDisplayWifiStart { addr } => Transport::Wifi {
                addr: addr.clone(),
                phone: None,
            },
            other => panic!("{other:?}"),
        };
        let n = asked.len();
        assert_eq!(sent(n - 3), wifi(Some("192.168.1.20:47810")));
        assert_eq!(sent(n - 2), wifi(None));
        assert_eq!(sent(n - 1), wifi(None));
    }

    #[tokio::test]
    async fn a_refused_command_keeps_the_daemons_words() {
        let (path, _) = daemon("refuse", |_| {
            Response::err("already connected; disconnect first")
        });
        let mut w = worker(path);
        w.command(Cmd::Disconnect).await;
        assert_eq!(
            w.view.message.as_deref(),
            Some("already connected; disconnect first")
        );
        w.command(Cmd::Refresh).await;
        assert_eq!(w.view.message, None, "the next command clears it");
    }

    #[tokio::test]
    async fn a_connected_poll_clears_a_duplicate_command_refusal() {
        let (path, _) = daemon("duplicate-connect", |request| match request {
            Request::Status {} => Response {
                status: Some(status(State::Connected, None)),
                ..Response::ok()
            },
            _ => Response::err("already connected; disconnect first"),
        });
        let mut w = worker(path);
        w.poll(false).await;
        w.command(Cmd::Disconnect).await;
        assert!(w.view.message.is_some());
        w.poll(true).await;
        assert_eq!(w.view.message, None);
    }

    #[tokio::test]
    async fn desktop_pairing_displays_the_code_and_waits_for_confirmation() {
        let (path, asked) = daemon("display-pair", |request| match request {
            Request::PairDisplayStart { .. } => Response {
                fingerprint: Some("fingerprint".into()),
                display_pairing: Some(kite_ipc::DisplayPairing {
                    attempt: 7,
                    code: "824540".into(),
                }),
                ..Response::ok()
            },
            Request::PairDisplayWait { attempt: 7 } => Response {
                fingerprint: Some("0B1E 77D4 91C0 3F2A".into()),
                ..Response::ok()
            },
            Request::PairDisplayAnswer {
                attempt: 7,
                allow: true,
            } => Response {
                peers: Some(vec!["ab".repeat(32)]),
                ..Response::ok()
            },
            Request::Status {} => Response {
                status: Some(Status {
                    pairing: true,
                    ..status(State::Idle, None)
                }),
                ..Response::ok()
            },
            _ => Response::ok(),
        });
        let mut w = worker(path);
        w.command(Cmd::PairStart { transport: usb() }).await;
        assert!(matches!(&w.view.pair, Pair::Display { attempt, .. } if attempt.code == "824540"));
        assert!(!format!("{:?}", w.view.pair).contains("824540"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while matches!(w.view.pair, Pair::Display { .. }) {
                w.poll(false).await;
            }
        })
        .await
        .unwrap();
        // The phone accepted: the phone's fingerprint and a Done button, nothing stored yet.
        assert_eq!(
            w.view.pair,
            Pair::Confirm {
                fingerprint: "0B1E 77D4 91C0 3F2A".into(),
                attempt: 7
            }
        );
        let allowed = |asked: &[Request]| {
            asked.iter().any(|request| {
                matches!(
                    request,
                    Request::PairDisplayAnswer {
                        attempt: 7,
                        allow: true
                    }
                )
            })
        };
        w.poll(false).await;
        assert!(!allowed(&asked.lock().unwrap()));
        w.command(Cmd::PairConfirm).await;
        assert!(matches!(w.view.pair, Pair::Done(_)));
        assert!(allowed(&asked.lock().unwrap()));
    }

    #[tokio::test]
    async fn pairing_shows_the_fingerprint_then_ends_after_one_try() {
        let (path, _) = idle_daemon("pair");
        let mut w = worker(path);
        let start = || Cmd::PairStart { transport: usb() };
        w.command(start()).await;
        #[cfg(target_os = "linux")]
        assert!(w.view.linux_pair_fallback.is_none());
        assert_eq!(
            w.view.pair,
            Pair::Waiting {
                fingerprint: "3F2A 91C0 77D4 0B1E".into()
            }
        );
        w.command(Cmd::Pair {
            code: "123456".into(),
        })
        .await;
        assert_eq!(w.view.pair, Pair::Done("abababab".into()));

        w.command(start()).await;
        w.command(Cmd::Pair {
            code: "000000".into(),
        })
        .await;
        assert_eq!(w.view.pair, Pair::Failed("the code does not match".into()));
        assert!(w.view.message.is_none());
        assert_eq!(w.view.pair_answers, 4);
    }

    #[tokio::test]
    async fn pairing_without_a_fingerprint_does_not_go_on() {
        let (path, _) = daemon("nofp", |_| Response::ok());
        let mut w = worker(path);
        w.command(Cmd::PairStart { transport: usb() }).await;
        assert_eq!(w.view.pair, Pair::Failed(NO_FINGERPRINT.into()));
    }

    #[tokio::test]
    async fn a_denied_pairing_never_sends_the_code() {
        let (path, asked) = daemon("pair-denied", |_| {
            Response::err("changing the paired phones needs root or the daemon's user; try sudo")
        });
        let mut w = worker(path);
        w.command(Cmd::PairStart { transport: usb() }).await;
        #[cfg(target_os = "linux")]
        {
            assert_eq!(w.view.pair, Pair::Idle);
            assert_eq!(
                w.view.linux_pair_fallback,
                Some((usb(), "sudo kite pair --usb --serial 'R5CT'".into()))
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(&w.view.pair, Pair::Failed(why) if why.contains("administrator")));
        w.command(Cmd::Pair {
            code: "123456".into(),
        })
        .await;
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn closing_the_code_field_never_sends_a_code() {
        let (path, asked) = idle_daemon("pair-close");
        let mut w = worker(path);
        w.command(Cmd::PairStart { transport: usb() }).await;
        w.command(Cmd::PairCancel).await;
        assert!(matches!(&w.view.pair, Pair::Failed(why) if why.contains("expires")));
        w.command(Cmd::Pair {
            code: "123456".into(),
        })
        .await;
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_expired_pairing_closes_the_code_field() {
        let (path, _) = idle_daemon("expire");
        let mut w = worker(path);
        w.command(Cmd::PairStart { transport: usb() }).await;
        // Just started: the daemon may not report it yet.
        w.poll(false).await;
        assert!(matches!(w.view.pair, Pair::Waiting { .. }));
        // The idle daemon reports no pairing waiting.
        w.pair_at = Some(Instant::now() - Duration::from_secs(60));
        w.poll(false).await;
        assert_eq!(
            w.view.pair,
            Pair::Failed("The pairing expired. Start it again.".into())
        );
    }

    #[test]
    fn the_pairing_code_stays_out_of_debug_output() {
        let cmd = Cmd::Pair {
            code: "123456".into(),
        };
        assert!(!format!("{cmd:?}").contains("123456"));
    }

    #[test]
    fn icons_follow_the_state_and_failures() {
        let view = |state, error: Option<&str>| View {
            status: Some(status(state, error)),
            ..View::default()
        };
        assert_eq!(View::default().icon(), Icon::Disconnected);
        assert_eq!(view(State::Idle, None).icon(), Icon::Disconnected);
        assert_eq!(view(State::Connecting, None).icon(), Icon::Connecting);
        assert_eq!(
            view(State::Reconnecting, Some("lost")).icon(),
            Icon::Disconnected
        );
        assert_eq!(view(State::Connected, None).icon(), Icon::Connected);
        assert_eq!(view(State::Idle, Some("not paired")).icon(), Icon::Error);
        // Not an error while the phone is looked for.
        let mut looking = view(State::Idle, Some("the phone disconnected"));
        looking.status.as_mut().unwrap().looking = true;
        assert_eq!(looking.icon(), Icon::Disconnected);
        assert!(looking.failure().is_none() && !looking.can_pair());
        assert_eq!(
            view(State::Idle, Some("not paired")).failure(),
            Some("not paired")
        );
        assert_eq!(view(State::Reconnecting, Some("lost")).failure(), None);
    }
}

#[cfg(all(test, windows))]
mod recovery_tests {
    use super::*;
    use crate::daemon::tests::fake;
    use kite_ipc::Response;

    fn status(state: State, error: Option<&str>) -> Vec<u8> {
        Response {
            status: Some(Status {
                state,
                transport: Some("usb".into()),
                mode: Some(Mode::Tun),
                kill_switch: true,
                error: error.map(str::to_owned),
                pairing: false,
                auto_connect: false,
                allow_phone_connect: true,
                kill_switch_setting: None,
                encrypted_dns: false,
                dns_error: None,
                phone_vpn: false,
                no_internet: false,
                steady: false,
                waits_for_vpn: false,
                steady_unknown: false,
                steady_cannot: false,
                around_tunnel: false,
                block_microsoft: None,
                block_microsoft_error: None,
                phone: None,
                looking: false,
                looks: 0,
                listen: None,
                data: None,
            }),
            ..Response::ok()
        }
        .line()
    }

    #[tokio::test]
    async fn manual_connect_offers_pairing_once_and_retry_keeps_the_request() {
        let stale = || status(State::Idle, Some("the phone refused this computer"));
        let (socket, mut seen) = fake(
            "stale-retry",
            vec![
                Response::ok().line(),
                status(State::Connecting, None),
                stale(),
                stale(),
                Response::ok().line(),
                stale(),
            ],
        );
        let mut worker = Worker::new(socket);
        let transport = Transport::Usb {
            serial: Some("phone".into()),
        };
        let request = Request::Connect {
            transport: transport.clone(),
            mode: Mode::Tun,
            kill_switch: true,
            listen: None,
        };
        worker
            .command(Cmd::Connect {
                transport,
                mode: Mode::Tun,
                kill_switch: true,
            })
            .await;
        worker.poll(false).await;
        assert!(worker.view.recovery.is_none());
        worker.poll(false).await;
        assert_eq!(worker.view.recovery_request(), Some(&request));
        worker.poll(false).await;
        assert_eq!(worker.view.recovery_request(), Some(&request));
        worker.command(Cmd::RetryConnect(request.clone())).await;
        worker.poll(false).await;
        assert!(worker.view.recovery.is_none());

        let mut connects = Vec::new();
        while let Ok(line) = seen.try_recv() {
            let req = Request::parse(line.trim_end().as_bytes()).unwrap();
            if matches!(req, Request::Connect { .. }) {
                connects.push(req);
            }
        }
        assert_eq!(connects, [request.clone(), request]);
    }

    #[tokio::test]
    async fn a_direct_refusal_can_be_dismissed_and_cannot_be_retried_after_expiry() {
        let refused = || Response::err("the phone refused this computer").line();
        let idle = || status(State::Idle, None);
        let (socket, mut seen) = fake(
            "dismiss-recovery",
            vec![refused(), idle(), idle(), refused(), idle(), idle()],
        );
        let mut worker = Worker::new(socket);
        let connect = || Cmd::Connect {
            transport: Transport::Usb { serial: None },
            mode: Mode::Proxy,
            kill_switch: false,
        };
        worker.command(connect()).await;
        worker.poll(false).await;
        let request = worker.view.recovery_request().unwrap().clone();
        worker.command(Cmd::DismissRecovery).await;
        worker.poll(false).await;
        assert!(worker.view.recovery_request().is_none());

        worker.command(connect()).await;
        worker.poll(false).await;
        worker.view.recovery.as_mut().unwrap().expires = Instant::now();
        worker.command(Cmd::RetryConnect(request)).await;
        worker.poll(false).await;
        assert!(worker.view.recovery.is_none());

        let mut connect_count = 0;
        while let Ok(line) = seen.try_recv() {
            if matches!(
                Request::parse(line.trim_end().as_bytes()),
                Ok(Request::Connect { .. })
            ) {
                connect_count += 1;
            }
        }
        assert_eq!(connect_count, 2);
    }

    #[tokio::test]
    async fn a_new_connection_disallows_pairing_and_clears_the_offer() {
        let (socket, _) = fake(
            "connected-clears-recovery",
            vec![
                Response::err("the phone refused this computer").line(),
                status(State::Idle, None),
                status(State::Connected, None),
            ],
        );
        let mut worker = Worker::new(socket);
        worker
            .command(Cmd::Connect {
                transport: Transport::Usb { serial: None },
                mode: Mode::Proxy,
                kill_switch: false,
            })
            .await;
        worker.poll(false).await;
        assert!(worker.view.can_pair());
        assert!(worker.view.recovery_request().is_some());
        worker.poll(false).await;
        assert!(!worker.view.can_pair());
        assert!(worker.view.recovery.is_none());
    }

    #[tokio::test]
    async fn other_failures_and_background_refusals_do_not_offer_pairing() {
        let (socket, _) = fake(
            "no-recovery",
            vec![
                status(State::Idle, Some("the phone refused this computer")),
                Response::ok().line(),
                status(State::Idle, Some("the phone did not answer")),
                status(State::Idle, Some("the phone refused this computer")),
            ],
        );
        let mut worker = Worker::new(socket);
        worker.poll(false).await;
        assert!(worker.view.recovery.is_none());
        worker
            .command(Cmd::Connect {
                transport: Transport::Usb { serial: None },
                mode: Mode::Proxy,
                kill_switch: false,
            })
            .await;
        worker.poll(false).await;
        assert!(worker.view.recovery.is_none());
        worker.poll(false).await;
        assert!(worker.view.recovery.is_none());
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    use kite_ipc::Response;

    #[test]
    fn a_probe_must_confirm_the_relay_and_busy_preserves_the_last_result() {
        assert_eq!(
            probe_result(Ok(Response {
                pair_requested: Some(false),
                ..Response::ok()
            })),
            Some(Ok(Discovery::default()))
        );
        assert!(matches!(probe_result(Ok(Response::ok())), Some(Err(_))));
        assert_eq!(
            probe_result(Err(CallError::Refused("no phone answered".into()))),
            Some(Err("no phone answered".into()))
        );
        assert_eq!(
            probe_result(Err(CallError::Refused(
                "discovery is already in progress".into()
            ))),
            None
        );
    }

    #[test]
    fn linux_copy_command_is_only_for_an_admin_refusal_and_validated_targets() {
        let denied = Some("changing the paired phones needs root or the daemon's user; try sudo");
        let wifi = |addr: Option<&str>| Transport::Wifi {
            addr: addr.map(Into::into),
            phone: None,
        };
        let usb = |serial: Option<&str>| Transport::Usb {
            serial: serial.map(Into::into),
        };
        for (target, command) in [
            (usb(None), "sudo kite pair --usb"),
            (
                usb(Some("R5CT-001")),
                "sudo kite pair --usb --serial 'R5CT-001'",
            ),
            (wifi(None), "sudo kite pair --wifi"),
            (
                wifi(Some("[fe80::1%eth0]:47810")),
                "sudo kite pair --wifi '[fe80::1%eth0]:47810'",
            ),
        ] {
            assert_eq!(
                linux_pair_command(&target, denied).as_deref(),
                Some(command)
            );
            assert_eq!(linux_pair_command(&target, None), None);
            assert_eq!(
                linux_pair_command(&target, Some("the phone did not answer")),
                None
            );
        }
        for unsafe_addr in [
            "--foreground",
            "phone;whoami",
            "$(whoami)",
            "phone'name",
            "phone\nother",
        ] {
            assert_eq!(linux_pair_command(&wifi(Some(unsafe_addr)), denied), None);
        }
        assert_eq!(linux_pair_command(&usb(Some("bad'serial")), denied), None);
    }
}
