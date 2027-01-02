//! What the window and the tray say for a [`View`]: plain functions, no UI types.

use crate::kite::Show;
use crate::worker::{Discovery, Icon, View};
use kite_ipc::{format_bytes, format_limit, DataUse, Device, Mode, State, Transport};

/// Phones listed at most; the daemon's answer is bounded but a window is not a log.
pub const MAX_PHONES: usize = 8;

/// What the big button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Connect,
    Disconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Ready,
    UsbMissing,
    UsbNoAdb,
    UsbNoDriver,
    UsbUnauthorized,
    UsbOffline,
    UsbNotReady,
    UsbRelay,
    WifiAddress,
    WifiRelay,
    /// The window is closed, and only it looks for a phone on WiFi.
    WifiUnseen,
}

impl Link {
    pub fn ready(self) -> bool {
        self == Self::Ready
    }

    fn headline(self, paired: bool) -> &'static str {
        match self {
            Self::Ready if paired => "Ready to connect",
            Self::Ready => "New phone found",
            Self::UsbMissing => "Plug in USB cable",
            Self::UsbNoAdb | Self::UsbNotReady => "Enable USB debugging on phone",
            Self::UsbNoDriver => "Phone needs a USB driver",
            Self::UsbUnauthorized => "Allow USB debugging prompt",
            Self::UsbOffline => "Phone is offline",
            Self::UsbRelay => "Waiting for Kite on your phone",
            Self::WifiAddress => "Check the WiFi address",
            Self::WifiRelay => "Phone not found on WiFi",
            Self::WifiUnseen => "Not connected",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Ready | Self::WifiUnseen => "",
            Self::UsbMissing => "Use a data cable, and turn on USB debugging on the phone",
            Self::UsbNoAdb => {
                "Turn it on in Developer options. Already on? Plug the cable in again and pick File \
                 transfer on the phone"
            }
            Self::UsbNotReady => "Turn it on in Developer options",
            Self::UsbNoDriver => {
                "Install the USB driver of the phone's maker on this computer, or use WiFi"
            }
            Self::UsbUnauthorized => "Unlock the phone and approve the prompt",
            Self::UsbOffline => "Unplug the phone and plug it in again",
            Self::UsbRelay => "Open Kite on the phone and turn it on",
            Self::WifiAddress => "Use Auto or enter the phone's IP address",
            Self::WifiRelay => {
                "Open Kite on your phone and turn on Share over WiFi. If it has a VPN on, allow LAN \
                 access in it"
            }
        }
    }
}

fn probeable(state: &str) -> bool {
    matches!(state, "device" | "iPhone")
}

pub fn usb_link(devices: &[Device], picked: Option<&str>, relay: bool) -> Link {
    if pick(devices, picked).is_some() {
        return if relay { Link::Ready } else { Link::UsbRelay };
    }
    let state = devices
        .iter()
        .find(|d| Some(d.serial.as_str()) == picked)
        .or_else(|| devices.first())
        .map(|d| d.state.as_str());
    match state {
        None => Link::UsbMissing,
        Some("no-adb") => Link::UsbNoAdb,
        Some("no-driver") => Link::UsbNoDriver,
        Some("unauthorized") => Link::UsbUnauthorized,
        Some("offline") => Link::UsbOffline,
        Some(_) => Link::UsbNotReady,
    }
}

pub fn wifi_link(addr_ok: bool, relay: bool) -> Link {
    match (addr_ok, relay) {
        (false, _) => Link::WifiAddress,
        (true, false) => Link::WifiRelay,
        (true, true) => Link::Ready,
    }
}

/// What the user can do next where Connect cannot work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A page of the guides.
    Guide(&'static str),
    Cable,
    Wifi,
    Address,
}

impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Self::Guide(_) => "Show me how",
            Self::Cable => "Use the cable",
            Self::Wifi => "Use WiFi",
            Self::Address => "Change the address",
        }
    }

    pub fn url(self) -> String {
        match self {
            Self::Guide(page) => {
                format!("https://github.com/heidari-dev/kite/blob/main/docs/guides/{page}")
            }
            _ => String::new(),
        }
    }
}

const NOT_FOUND: Step = Step::Guide("troubleshooting.md#the-computer-does-not-find-the-phone");
const DEBUGGING: Step = Step::Guide(if cfg!(windows) {
    "android-windows.md#2-turn-on-usb-debugging"
} else {
    "android-linux.md#2-turn-on-usb-debugging"
});

/// The step for the big button, and another one beside it. None while nothing is missing. With "Automatic" there is
/// no other way to change to.
pub fn steps(link: Link, automatic: bool) -> Option<(Step, Option<Step>)> {
    let wifi = (!automatic).then_some(Step::Wifi);
    Some(match link {
        Link::Ready | Link::WifiUnseen => return None,
        Link::UsbNoAdb | Link::UsbNotReady | Link::UsbUnauthorized => (DEBUGGING, wifi),
        Link::UsbMissing | Link::UsbNoDriver | Link::UsbOffline | Link::UsbRelay => {
            (NOT_FOUND, wifi)
        }
        Link::WifiAddress => (Step::Address, None),
        Link::WifiRelay if automatic => (NOT_FOUND, None),
        Link::WifiRelay => (Step::Cable, Some(NOT_FOUND)),
    })
}

/// A program's own words without what should stay private. Words and short numbers stay. Anything else may be an
/// address, a code, a key or a serial, and so may `known`, what this window knows by name.
pub fn without_private(raw: &str, known: &[&str]) -> String {
    let mut text = raw.to_string();
    for name in known.iter().filter(|n| !n.trim().is_empty()) {
        text = text.replace(name, "…");
    }
    let plain = |word: &&str| {
        let core = word.trim_matches(|c: char| c.is_ascii_punctuation());
        let letters = |c: char| c.is_ascii_alphabetic() || matches!(c, '\'' | '-');
        core.len() <= 20 && core.chars().all(letters)
            || core.len() <= 5 && core.chars().all(|c| c.is_ascii_digit())
    };
    let words: Vec<_> = text
        .split_whitespace()
        .map(|word| if plain(&word) { word } else { "…" })
        .collect();
    words.join(" ")
}

pub struct Card {
    pub icon: Icon,
    pub headline: &'static str,
    /// One plain sentence; the daemon's own words are in `details` when they say more.
    pub detail: String,
    /// "Phone VPN detected" comes before it.
    pub vpn: bool,
    /// Kite waits for the phone's VPN, and the user may go on without it.
    pub waits: bool,
    /// The raw text behind `detail`, for the user to read or copy into a report.
    pub details: String,
    pub action: Action,
    pub label: &'static str,
    pub enabled: bool,
}

/// The text scale for a percentage from the system, never below the designed size.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn text_scale(percent: Option<u32>) -> f32 {
    percent.map_or(1.0, |p| (p as f32 / 100.0).clamp(1.0, 3.0))
}

/// The phone to use: the one the user picked if it is still there and ready, else the first
/// ready one.
pub fn pick<'a>(devices: &'a [Device], picked: Option<&str>) -> Option<&'a str> {
    let ready = |d: &&Device| probeable(&d.state);
    devices
        .iter()
        .filter(ready)
        .find(|d| Some(d.serial.as_str()) == picked)
        .or_else(|| devices.iter().find(ready))
        .map(|d| d.serial.as_str())
}

/// Why a phone cannot be used yet; empty when it can.
pub fn phone_note(state: &str) -> String {
    match state {
        state if probeable(state) => String::new(),
        "no-adb" => "USB media device. On Android, turn on USB debugging".into(),
        "no-driver" => "Windows has no driver for this phone's USB debugging".into(),
        "unauthorized" => "Allow USB debugging on the phone".into(),
        "offline" => "Offline. Unplug the phone and plug it in again".into(),
        other => format!("State: {other}"),
    }
}

pub fn phones_note(v: &View) -> String {
    if !v.devices.is_empty() {
        return String::new();
    }
    v.devices_error
        .clone()
        .unwrap_or_else(|| "No phone found. Plug it in with USB debugging turned on".into())
}

/// What the kite shows: the same story as the icon, but a link that is being retried is the fall
/// of a dropped link.
pub fn kite_state(v: &View, previous: Option<State>, stopping: bool) -> Show {
    if v.unreachable.is_some() || v.failure().is_some() {
        return Show::Error;
    }
    match v.state() {
        Some(State::Connected) => Show::Connected,
        Some(State::Connecting) => Show::Connecting,
        Some(State::Reconnecting) => Show::Dropped,
        Some(State::Idle) if v.looking() => Show::Dropped,
        Some(State::Idle) if previous == Some(State::Connected) && !stopping => Show::Dropped,
        _ => Show::Disconnected,
    }
}

/// How long the user is told to look at the phone while connecting goes on.
pub const SLOW_HINT: &str = "Taking long? Open Kite on the phone and turn it on";

/// The WiFi link was lost for long, with the kill switch off.
const LOOKING: &str =
    "Kite connects again by itself. Until then this computer uses its own connection";

/// The link was lost with the kill switch on.
const BLOCKED_MEANWHILE: &str =
    "The phone dropped out. The kill switch blocks the Internet until it is back or you click Stop";

/// What the kill switch means for the user now, for someone who does not see the window. `previous` is the state
/// before, None when the app has just started. A lost link is told of by [`BLOCKED_NOTICE`], once it lasts.
pub fn kill_switch_notice(previous: Option<State>, v: &View) -> Option<&'static str> {
    let status = v.status.as_ref().filter(|s| s.kill_switch)?;
    match (previous, status.state) {
        (Some(State::Connected | State::Reconnecting), State::Connected) => None,
        (_, State::Connected) => Some(
            "Connected, with the kill switch on. If the phone goes away, this computer has no Internet \
             until you disconnect in Kite",
        ),
        // Blocked since before the app started.
        (None, State::Idle | State::Reconnecting) => Some(BLOCKED_NOTICE),
        _ => None,
    }
}

pub const BLOCKED_NOTICE: &str =
    "The phone is gone, and Kite's kill switch blocks the Internet. Open Kite to lift it";

const NO_INTERNET: &str = "Check its mobile data, data plan or WiFi";
const NO_INTERNET_IN_VPN: &str =
    "Your phone's VPN is on, but nothing comes back\nTry another server in the VPN app";

/// Encrypted DNS is on and no server answers. The connection itself is up, and so is the phone's Internet.
const DNS_DOWN: &str =
    "Encrypted DNS gets no answer. Sites will not open until it does, or you turn \
                        it off in Settings";

const NO_ANSWER: &str = "The phone did not answer.\nOpen Kite on the phone and turn it on";

/// A link that was cut or says nothing, in words that are not the program's own.
pub fn link_error(raw: &str) -> Option<&'static str> {
    let low = raw.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| low.contains(w));
    if has(&["phone did not answer", "handshake timed out"]) {
        Some(NO_ANSWER)
    } else if has(&[
        "closed the tunnel",
        "broken pipe",
        "connection reset",
        "forcibly closed",
        "early eof",
        "unexpected end of file",
    ]) {
        Some("The connection to the phone was cut. Check the cable or the WiFi, then try again")
    } else {
        None
    }
}

/// What to tell the user about an error text from the daemon or adb: a plain sentence, and the raw
/// text when that says more than the sentence.
pub fn explain(raw: &str) -> (String, String) {
    let low = raw.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| low.contains(w));
    // First: it matters more than why the tunnel ended.
    let plain = if has(&["stays blocked"]) {
        "The kill switch blocks the Internet. Try again, or click Unblock the Internet"
    } else if has(&["unauthorized"]) {
        "Allow USB debugging on the phone, then try again"
    } else if has(&["several of your phones"]) {
        "Several of your phones are on this WiFi. The button below lets you pick one"
    } else if has(&["several new phones"]) {
        "Several phones that are not paired are on this WiFi. Turn Share over WiFi off on all but one"
    } else if has(&["not paired", "no paired"]) {
        "This computer is not paired with the phone yet"
    } else if has(&["no phone answered"]) {
        "The phone was not found on this network. Turn on Share over WiFi on it. If it has a VPN on, \
         allow LAN access in it, or use USB"
    } else if has(&["not found", "no device", "no phone"]) {
        "The phone was not found. Check the cable and that USB debugging is on"
    } else if let Some(plain) = link_error(raw) {
        plain
    } else if has(&["did not answer", "not listening"]) {
        NO_ANSWER
    } else if has(&["no driver"]) {
        "Windows has no driver for this phone's USB debugging. Install the USB driver of the phone's maker, \
         or use WiFi"
    } else if raw.chars().count() <= 80 {
        // Already a short sentence of ours, in the daemon's lower case.
        let mut c = raw.trim_end_matches('.').chars();
        let first = c
            .next()
            .map(|f| f.to_uppercase().chain(c).collect::<String>());
        return (first.unwrap_or_default(), String::new());
    } else {
        "Something went wrong"
    };
    (plain.into(), raw.into())
}

/// Where the counter is, on the way to the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Below,
    /// Nine tenths are used.
    Near,
    Full,
}

pub fn level(d: &DataUse) -> Level {
    match d.limit {
        Some(_) if d.full() => Level::Full,
        Some(limit) if d.used >= limit / 10 * 9 => Level::Near,
        _ => Level::Below,
    }
}

/// What is used, with the limit if there is one: `3.2 GB of 5 GB`.
pub fn amount(d: &DataUse) -> String {
    let used = format_bytes(d.used);
    d.limit.map_or_else(
        || used.clone(),
        |limit| format!("{used} of {}", format_limit(limit)),
    )
}

/// The day the counter started, here: `1 December`, with the year if it is another one.
pub fn since(secs: u64, here: &jiff::tz::TimeZone) -> String {
    let at = i64::try_from(secs)
        .ok()
        .and_then(|secs| jiff::Timestamp::from_second(secs).ok());
    at.map_or_else(String::new, |at| {
        let at = at.to_zoned(here.clone());
        let this_year = jiff::Timestamp::now().to_zoned(here.clone()).year();
        let format = if at.year() == this_year {
            "%-d %B"
        } else {
            "%-d %B %Y"
        };
        at.strftime(format).to_string()
    })
}

/// The warning under the bar, near the limit.
pub fn near_note(d: &DataUse) -> String {
    match d.limit {
        Some(limit) if level(d) == Level::Near => {
            format!(
                "Almost at your limit. {} left",
                format_bytes(limit - d.used)
            )
        }
        _ => String::new(),
    }
}

/// What to tell the user outside the window when the counter has come from `old` to `new`. Nothing when
/// the app has only just started, or when the counter did not cross anything.
pub fn data_notice(old: Option<&DataUse>, new: Option<&DataUse>) -> Option<String> {
    let (old, new) = (old?, new?);
    let limit = new.limit?;
    if level(new) <= level(old) {
        return None;
    }
    Some(match level(new) {
        Level::Full => format!(
            "Data limit reached. Kite disconnected at {}",
            format_limit(limit)
        ),
        _ => format!(
            "Almost at your data limit: {} left of {}",
            format_bytes(limit - new.used),
            format_limit(limit)
        ),
    })
}

/// The limit that turning the switch on sets: 5 GB, or the next step of 5 that leaves a gigabyte.
pub fn first_limit(used: u64) -> u64 {
    const GB: u64 = 1_000_000_000;
    ((used.saturating_add(GB)) / (5 * GB) + 1) * 5 * GB
}

/// The limit someone typed. One that is used up already would only end the connection.
pub fn typed_limit(text: &str, used: u64) -> Result<u64, String> {
    let bytes = kite_ipc::bytes_from_gb(text).ok_or("Type a number of GB, such as 5 or 0.5")?;
    if bytes <= used {
        return Err(format!(
            "{} is used already. Type more than that, or reset the counter",
            format_bytes(used)
        ));
    }
    Ok(bytes)
}

/// The choices in Settings, in Mbps; the first is no limit.
pub const SPEEDS: [u32; 5] = [1, 2, 5, 10, 20];

/// The rows for them, and which one is set. A speed set with the command gets a row of its own.
pub fn speed_rows(mbps: Option<u32>) -> (Vec<String>, usize) {
    let mut speeds = SPEEDS.to_vec();
    let at = mbps.map_or(0, |m| {
        1 + speeds.iter().position(|s| *s == m).unwrap_or_else(|| {
            speeds.push(m);
            speeds.len() - 1
        })
    });
    let rows = std::iter::once("No limit".into())
        .chain(speeds.iter().map(|m| format!("{m} Mbps")))
        .collect();
    (rows, at)
}

/// The page once the data limit has ended the connection.
fn limit_card(v: &View, data: &DataUse) -> Card {
    let at = data.limit.map_or_else(String::new, format_limit);
    Card {
        icon: v.icon(),
        headline: "Data limit reached",
        detail: if v.blocked() {
            format!("Kite disconnected at {at}. The kill switch keeps the Internet blocked")
        } else {
            format!("Kite disconnected at {at} and uses no more of the phone's data")
        },
        vpn: false,
        waits: false,
        details: String::new(),
        action: Action::Connect,
        label: "Connect",
        enabled: false,
    }
}

pub fn card(v: &View, mode: Mode, link: Link) -> Card {
    if let Some(data) = v.limit_reached() {
        return limit_card(v, data);
    }
    let busy = |headline, detail: &str| Card {
        icon: v.icon(),
        headline,
        detail: detail.into(),
        vpn: false,
        waits: false,
        details: String::new(),
        action: Action::Disconnect,
        label: "Disconnect",
        enabled: true,
    };
    let proxy = v
        .status
        .as_ref()
        .and_then(|s| s.listen)
        .map_or_else(String::new, |at| {
            format!("Set your browser's SOCKS5 proxy to {at}")
        });
    let status = v.status.as_ref();
    let vpn = status.is_some_and(|s| s.phone_vpn);
    match v.state() {
        Some(State::Connected) if status.is_some_and(|s| s.no_internet) => {
            if vpn {
                busy("No Internet through the VPN", NO_INTERNET_IN_VPN)
            } else {
                busy("Your phone has no Internet", NO_INTERNET)
            }
        }
        Some(State::Connected) if status.is_some_and(|s| s.waits_for_vpn) => Card {
            waits: true,
            ..busy("Waiting for your phone's VPN", "")
        },
        Some(State::Connected) if status.is_some_and(|s| s.dns_error.is_some()) => {
            busy("Connected", DNS_DOWN)
        }
        Some(State::Connected) => Card {
            vpn,
            ..busy(
                "Connected",
                // What runs is what the daemon says, which may have been started from the command line.
                match status.and_then(|s| s.mode).unwrap_or(mode) {
                    Mode::Tun if vpn => "",
                    Mode::Tun => "All traffic goes through the phone",
                    Mode::Proxy => &proxy,
                },
            )
        },
        Some(State::Connecting) => Card {
            label: "Cancel",
            ..busy("Connecting", if v.slow { SLOW_HINT } else { "" })
        },
        Some(State::Idle) if v.looking() => Card {
            label: "Stop",
            ..busy("Looking for your phone", LOOKING)
        },
        Some(State::Reconnecting) => Card {
            label: "Stop",
            ..busy(
                "Reconnecting",
                if v.status.as_ref().is_some_and(|s| s.kill_switch) {
                    BLOCKED_MEANWHILE
                } else {
                    "The phone dropped out. Trying again"
                },
            )
        },
        _ => {
            let (detail, details) = if let Some(raw) = v.message.as_deref().or(v.failure()) {
                explain(raw)
            } else if !link.ready() {
                (link.hint().into(), String::new())
            } else if v.paired == 0 {
                (
                    "It is not paired with this computer yet".into(),
                    String::new(),
                )
            } else {
                (
                    "Your phone is ready to share its connection".into(),
                    String::new(),
                )
            };
            Card {
                icon: v.icon(),
                headline: if v.failure().is_some() {
                    "Not connected"
                } else {
                    link.headline(v.paired > 0)
                },
                detail,
                vpn: false,
                waits: false,
                details,
                action: Action::Connect,
                label: if v.failure().is_some() {
                    "Try again"
                } else {
                    "Connect"
                },
                // The service looks for the phone itself.
                enabled: (link.ready() || link == Link::WifiUnseen) && v.paired > 0,
            }
        }
    }
}

/// The view as the found phone sees it: `paired` says whether that phone is paired with this
/// computer, whatever other phones are stored.
pub fn for_phone(view: &View, found: Option<&Discovery>, link: Link) -> View {
    let mut view = view.clone();
    // Nobody looked, so it may be any of the paired ones.
    if link != Link::WifiUnseen {
        view.paired = usize::from(found.is_some_and(|d| d.paired));
    }
    // Pairing is the next step, whatever the last connect said (most often that it was not paired).
    if found.is_some_and(|d| !d.paired) {
        if let Some(status) = view.status.as_mut() {
            status.error = None;
        }
    }
    view
}

/// Whether pairing goes over a cable, where nobody else can answer for the phone. A phone that adb
/// reaches over the network has its address or a service name as its serial.
pub fn by_cable(transport: &Transport) -> bool {
    matches!(transport, Transport::Usb { serial: Some(s) }
        if s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

pub fn pair_ready(view: &View, link: Link) -> bool {
    view.can_pair() && link.ready() && view.paired == 0
}

/// Whether the phone, found over WiFi, does not say that it waits for a computer. Its user has to open Kite
/// then. One that knows this computer asks for the code at once; a new one refuses, and the refusal says what
/// to do there. It cannot be told before: the probe does not say who asks.
pub fn ask_to_open_kite(wifi: bool, found: Option<&Discovery>) -> bool {
    wifi && found.is_some_and(|d| !d.paired && !d.pair_requested)
}

pub const OPEN_KITE: &str = "Open Kite on your phone, then click Pair this phone";

/// A paired phone's name in Settings, or its USB serial, when the daemon knows one of them.
pub fn phone_name(name: Option<&str>) -> &str {
    name.filter(|s| !s.trim().is_empty()).unwrap_or("Phone")
}

pub fn uptime(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = seconds / 60 % 60;
    let seconds = seconds % 60;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// The rows to pick a phone from: its name, with what tells it apart where the name does not.
pub fn choices(phones: &[kite_ipc::PairedPhone]) -> Vec<String> {
    let name = |p: &kite_ipc::PairedPhone| phone_name(p.name.as_deref()).to_owned();
    phones
        .iter()
        .map(|p| {
            let mut row = name(p);
            if phones.iter().filter(|other| name(other) == row).count() > 1 {
                row += &format!(" {}", p.fingerprint.get(..9).unwrap_or(&p.fingerprint));
            }
            if p.last_used {
                row += " (last used)";
            }
            row
        })
        .collect()
}

/// Nothing for one, which is then beside a new phone: the rows say it all.
pub fn choice_detail(phones: usize) -> String {
    let count = match phones {
        1 => return String::new(),
        2 => "Two",
        3 => "Three",
        4 => "Four",
        _ => "Several",
    };
    format!("{count} of your phones are on this WiFi")
}

/// The phone a running link goes to: its name. For one that tells none the serial for USB, else the address
/// the daemon dialled.
pub fn link_name(v: &View, serial: Option<&str>) -> String {
    if let Some(name) = v.status.as_ref().and_then(|s| s.phone.clone()) {
        return name;
    }
    match v.status.as_ref().and_then(|s| s.transport.as_deref()) {
        Some("usb") => serial.unwrap_or("Phone").into(),
        // The daemon says "wifi" when no address was typed.
        Some("wifi") => "Phone".into(),
        Some(addr) => addr.into(),
        None => String::new(),
    }
}

/// The first line of the tray menu: the state, without opening the window.
pub fn tray_line(v: &View, link: Link, rate: Option<u64>) -> String {
    if v.unreachable.is_some() {
        return "Kite service not available".into();
    }
    match v.state() {
        Some(State::Connected) => rate.map_or_else(
            || "Connected".into(),
            |r| format!("Connected \u{b7} {}", crate::worker::format_rate(r)),
        ),
        Some(State::Connecting) => "Connecting".into(),
        Some(State::Reconnecting) => "Reconnecting".into(),
        Some(State::Idle) if v.looking() => "Looking for your phone".into(),
        _ if v.limit_reached().is_some() => "Data limit reached".into(),
        _ if v.failure().is_some() => "Not connected".into(),
        _ => match link {
            Link::UsbMissing => "USB phone not found".into(),
            Link::UsbNoAdb | Link::UsbUnauthorized => "Check USB debugging".into(),
            Link::UsbNoDriver => "Phone needs a USB driver".into(),
            Link::UsbOffline => "USB phone offline".into(),
            Link::UsbNotReady => "USB phone unavailable".into(),
            Link::UsbRelay => "Waiting for Kite on USB".into(),
            Link::WifiAddress => "Phone address needs fixing".into(),
            Link::WifiRelay => "WiFi phone not reachable".into(),
            _ if v.paired == 0 => "Not paired".into(),
            Link::WifiUnseen => "Not connected".into(),
            _ => "Ready".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kite_ipc::Status;

    fn dev(serial: &str, state: &str) -> Device {
        Device {
            serial: serial.into(),
            state: state.into(),
        }
    }

    const USB: Link = Link::Ready;
    const NO_PHONE: Link = Link::UsbMissing;

    fn view(state: Option<State>, error: Option<&str>) -> View {
        View {
            status: state.map(|state| Status {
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
            }),
            paired: 1,
            ..View::default()
        }
    }

    const GB: u64 = 1_000_000_000;

    fn data(used: u64, limit: Option<u64>) -> DataUse {
        DataUse {
            used,
            since: 0,
            limit,
            mbps: None,
        }
    }

    #[test]
    fn the_data_limit_warns_and_then_takes_over_the_page() {
        let d = data(32 * GB / 10, Some(5 * GB));
        assert_eq!(
            (amount(&d).as_str(), near_note(&d).as_str()),
            ("3.2 GB of 5 GB", "")
        );
        assert_eq!(amount(&data(32 * GB / 10, None)), "3.2 GB");
        let d = data(45 * GB / 10, Some(5 * GB));
        assert_eq!(near_note(&d), "Almost at your limit. 0.5 GB left");
        // Whatever error the daemon reports, the limit is not a failure.
        let mut v = view(Some(State::Idle), Some("the data limit is reached"));
        v.status.as_mut().unwrap().data = Some(d);
        assert!(v.failure().is_some());
        v.status.as_mut().unwrap().data = Some(data(5 * GB, Some(5 * GB)));
        assert_eq!(v.failure(), None);
        let c = card(&v, Mode::Tun, USB);
        assert_eq!(c.headline, "Data limit reached");
        assert!(c.detail.contains("at 5 GB and"));
        assert_eq!(tray_line(&v, USB, None), "Data limit reached");
        v.status.as_mut().unwrap().kill_switch = true;
        assert!(card(&v, Mode::Tun, USB)
            .detail
            .contains("keeps the Internet blocked"));
        assert!(v.blocked());
        // The last bytes of a tunnel that is closing.
        v.status.as_mut().unwrap().state = State::Connected;
        assert!(!v.blocked());
        assert_eq!(card(&v, Mode::Tun, USB).headline, "Connected");
    }

    #[test]
    fn nothing_that_is_missing_is_a_dead_end() {
        for link in [
            Link::UsbMissing,
            Link::UsbNoAdb,
            Link::UsbNoDriver,
            Link::UsbUnauthorized,
            Link::UsbOffline,
            Link::UsbNotReady,
            Link::UsbRelay,
            Link::WifiAddress,
            Link::WifiRelay,
        ] {
            for automatic in [false, true] {
                let (next, other) = steps(link, automatic).unwrap();
                assert!(other != Some(next));
                let changes = [Some(next), other].contains(&Some(Step::Wifi))
                    || [Some(next), other].contains(&Some(Step::Cable));
                assert!(!(automatic && changes), "{link:?}");
            }
        }
        assert_eq!(steps(Link::Ready, false), None);
    }

    #[test]
    fn what_is_copied_says_nothing_private() {
        let known = ["Anna's Galaxy A54", "RZCTSERIAL", "myphone"];
        let said = |raw| without_private(raw, &known);
        assert_eq!(
            said("connecting to 10.1.0.7:47810: no connection (os error 10061)"),
            "connecting to … no connection (os error 10061)"
        );
        for private in [
            "Anna's Galaxy A54 refused",
            "device RZCTSERIAL",
            "no answer from myphone",
            "phone.local",
            "[fe80::1%12]:5",
            "code 482913",
            "peer 9f86d081884c7d65",
            "emulator-5554",
            "C:\\Users\\anna\\file",
            "/home/anna/file",
            "key QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo",
        ] {
            let out = said(private);
            assert!(out.contains('…'), "{out}");
            for secret in [
                "Galaxy", "RZCT", "myphone", "local", "fe80", "482913", "9f86", "5554", "sers",
                "anna", "QUJD",
            ] {
                assert!(!out.contains(secret), "{out}");
            }
        }
        assert_eq!(said("handshake timed out"), "handshake timed out");
    }

    #[test]
    fn a_notice_comes_once_for_each_step_to_the_limit() {
        let at = |used| data(used * GB / 10, Some(5 * GB));
        let near = "Almost at your data limit: 0.5 GB left of 5 GB";
        assert_eq!(data_notice(None, Some(&at(45))), None);
        assert_eq!(
            data_notice(Some(&at(44)), Some(&at(45))).as_deref(),
            Some(near)
        );
        assert_eq!(data_notice(Some(&at(45)), Some(&at(46))), None);
        let full = "Data limit reached. Kite disconnected at 5 GB";
        assert_eq!(
            data_notice(Some(&at(46)), Some(&at(50))).as_deref(),
            Some(full)
        );
        assert_eq!(data_notice(Some(&at(50)), Some(&at(50))), None);
        assert_eq!(data_notice(Some(&at(50)), Some(&at(0))), None);
        assert_eq!(
            data_notice(Some(&data(GB, None)), Some(&data(2 * GB, None))),
            None
        );
    }

    #[test]
    fn the_counter_starts_on_the_users_own_day() {
        // 21:00 on 31 December 2024 in UTC, half past midnight in Tehran.
        let at = 1_735_678_800;
        let tehran = jiff::tz::TimeZone::get("Asia/Tehran").unwrap();
        assert_eq!(since(at, &tehran), "1 January 2025");
        assert_eq!(since(at, &jiff::tz::TimeZone::UTC), "31 December 2024");
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        assert_eq!(since(now, &tehran).split(' ').count(), 2);
        assert_eq!(since(u64::MAX, &tehran), "");
    }

    #[test]
    fn a_new_limit_leaves_something_to_use() {
        for (used, limit) in [(0, 5), (32, 5), (39, 5), (41, 10), (100, 15), (1180, 120)] {
            assert_eq!(first_limit(used * GB / 10), limit * GB, "{used}");
        }
        assert_eq!(typed_limit(" 7.5 ", GB), Ok(7_500_000_000));
        assert!(typed_limit("1", GB)
            .unwrap_err()
            .starts_with("1 GB is used already"));
        for text in ["", "0", "-3", "abc", "1e9"] {
            assert!(
                typed_limit(text, 0)
                    .unwrap_err()
                    .starts_with("Type a number"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_speed_from_the_command_gets_its_own_row() {
        assert_eq!(speed_rows(None).1, 0);
        let (rows, at) = speed_rows(Some(5));
        assert_eq!((rows.len(), rows[at].as_str()), (6, "5 Mbps"));
        let (rows, at) = speed_rows(Some(8));
        assert_eq!((rows.len(), rows[at].as_str()), (7, "8 Mbps"));
    }

    #[test]
    fn a_silent_resolver_is_said_on_the_connected_card() {
        let mut v = view(Some(State::Connected), None);
        v.status.as_mut().unwrap().dns_error = Some("timed out".into());
        let c = card(&v, Mode::Tun, USB);
        assert_eq!((c.headline, c.action), ("Connected", Action::Disconnect));
        assert_eq!((c.detail.as_str(), c.vpn), (DNS_DOWN, false));
    }

    #[test]
    fn a_vpn_that_stays_away_is_asked_about() {
        let mut v = view(Some(State::Connected), None);
        let status = v.status.as_mut().unwrap();
        (status.waits_for_vpn, status.dns_error) = (true, Some("timed out".into()));
        let c = card(&v, Mode::Tun, USB);
        assert_eq!(c.headline, "Waiting for your phone's VPN");
        assert!(c.waits && !c.vpn && c.detail.is_empty());
        // The phone has no network at all: waiting for the VPN is not what helps.
        v.status.as_mut().unwrap().no_internet = true;
        assert!(!card(&v, Mode::Tun, USB).waits);
    }

    #[test]
    fn the_connected_card_says_what_the_phone_has() {
        let mut v = view(Some(State::Connected), None);
        let mut shown = |vpn, no_internet, mode| {
            let status = v.status.as_mut().unwrap();
            (status.phone_vpn, status.no_internet) = (vpn, no_internet);
            status.mode = Some(mode);
            let c = card(&v, mode, USB);
            (c.headline, c.detail, c.vpn)
        };
        let all = "All traffic goes through the phone";
        assert_eq!(
            shown(false, false, Mode::Tun),
            ("Connected", all.into(), false)
        );
        assert_eq!(
            shown(true, false, Mode::Tun),
            ("Connected", String::new(), true)
        );
        assert_eq!(
            shown(false, true, Mode::Tun),
            ("Your phone has no Internet", NO_INTERNET.into(), false)
        );
        assert_eq!(
            shown(true, true, Mode::Tun),
            (
                "No Internet through the VPN",
                NO_INTERNET_IN_VPN.into(),
                false
            )
        );
    }

    #[test]
    fn a_phone_too_old_for_the_option_is_not_said_on_the_main_page() {
        let mut v = view(Some(State::Connected), None);
        let status = v.status.as_mut().unwrap();
        (status.phone_vpn, status.steady, status.steady_cannot) = (true, true, true);
        let c = card(&v, Mode::Tun, USB);
        assert_eq!((c.detail.as_str(), c.vpn), ("", true));
    }

    #[test]
    fn picks_the_chosen_phone_or_the_first_ready_one() {
        let list = [
            dev("a", "unauthorized"),
            dev("b", "device"),
            dev("c", "device"),
        ];
        assert_eq!(pick(&list, None), Some("b"));
        assert_eq!(pick(&list, Some("c")), Some("c"));
        // Gone, or not ready: the choice falls back.
        assert_eq!(pick(&list, Some("zz")), Some("b"));
        assert_eq!(pick(&list, Some("a")), Some("b"));
        assert_eq!(pick(&[dev("a", "offline")], None), None);
        assert_eq!(pick(&[], None), None);
    }

    #[test]
    fn the_text_scale_is_a_percentage_kept_in_range() {
        assert_eq!(text_scale(None), 1.0);
        assert_eq!(text_scale(Some(100)), 1.0);
        assert_eq!(text_scale(Some(150)), 1.5);
        assert_eq!(text_scale(Some(0)), 1.0);
        assert_eq!(text_scale(Some(u32::MAX)), 3.0);
    }

    #[test]
    fn says_why_a_phone_is_not_ready() {
        assert_eq!(phone_note("device"), "");
        assert!(phone_note("unauthorized").contains("USB debugging"));
        assert!(phone_note("offline").contains("plug it in again"));
        assert_eq!(phone_note("bootloader"), "State: bootloader");
    }

    #[test]
    fn the_button_follows_the_state() {
        let c = card(&view(Some(State::Idle), None), Mode::Tun, USB);
        assert_eq!(
            (c.action, c.label, c.enabled),
            (Action::Connect, "Connect", true)
        );
        assert_eq!(c.icon, Icon::Disconnected);

        let c = card(&view(Some(State::Connecting), None), Mode::Tun, USB);
        assert_eq!((c.action, c.label), (Action::Disconnect, "Cancel"));

        // The daemon runs full mode (see `view`), whatever the window's choice says.
        let c = card(&view(Some(State::Connected), None), Mode::Proxy, USB);
        assert_eq!((c.headline, c.action), ("Connected", Action::Disconnect));
        assert!(c.detail.contains("All traffic"));

        let c = card(
            &view(Some(State::Reconnecting), Some("lost")),
            Mode::Tun,
            USB,
        );
        assert_eq!((c.headline, c.label), ("Reconnecting", "Stop"));
        assert_eq!(c.action, Action::Disconnect);

        let failed = card(&view(Some(State::Idle), Some("x")), Mode::Tun, USB);
        assert_eq!(failed.label, "Try again");
    }

    #[test]
    fn proxy_mode_says_where_the_proxy_is() {
        let mut v = view(Some(State::Connected), None);
        let s = v.status.as_mut().unwrap();
        s.mode = Some(Mode::Proxy);
        s.listen = Some("127.0.0.1:1080".parse().unwrap());
        assert!(card(&v, Mode::Proxy, USB).detail.contains("127.0.0.1:1080"));
    }

    /// Only then does Done click itself.
    #[test]
    fn a_phone_that_adb_reaches_over_the_network_is_not_on_a_cable() {
        let usb = |s: Option<&str>| {
            by_cable(&Transport::Usb {
                serial: s.map(Into::into),
            })
        };
        assert!(usb(Some("52001234abcdef")) && usb(Some("emulator-5554")));
        for serial in [
            None,
            Some("192.168.1.20:5555"),
            Some("phone.local:5555"),
            Some("adb-R5CT1234-AbCdEf._adb-tls-connect._tcp"),
        ] {
            assert!(!usb(serial), "{serial:?}");
        }
        assert!(!by_cable(&Transport::Wifi {
            addr: None,
            phone: None
        }));
        assert!(!by_cable(&Transport::Tcp { addr: "a:1".into() }));
    }

    #[test]
    fn the_kite_shows_the_same_story_as_the_icon() {
        let show = |state, error| kite_state(&view(state, error), None, false);
        assert_eq!(
            kite_state(&View::default(), None, false),
            Show::Disconnected
        );
        assert_eq!(show(Some(State::Idle), None), Show::Disconnected);
        assert_eq!(show(Some(State::Connecting), None), Show::Connecting);
        assert_eq!(show(Some(State::Connected), None), Show::Connected);
        // A link being retried is the fall of a dropped link.
        assert_eq!(show(Some(State::Reconnecting), Some("lost")), Show::Dropped);
        assert_eq!(show(Some(State::Idle), Some("not paired")), Show::Error);
        let down = View {
            unreachable: Some("gone".into()),
            ..View::default()
        };
        assert_eq!(kite_state(&down, None, false), Show::Error);
        let idle = view(Some(State::Idle), None);
        assert_eq!(
            kite_state(&idle, Some(State::Connected), false),
            Show::Dropped
        );
        assert_eq!(
            kite_state(&idle, Some(State::Connected), true),
            Show::Disconnected
        );
    }

    #[test]
    fn connect_waits_for_a_phone_and_a_pairing() {
        let c = card(&view(Some(State::Idle), None), Mode::Tun, NO_PHONE);
        assert!(!c.enabled);
        assert_eq!(c.headline, "Plug in USB cable");
        let mut v = view(Some(State::Idle), None);
        v.paired = 0;
        let c = card(&v, Mode::Tun, USB);
        assert!(!c.enabled && c.headline == "New phone found");
    }

    #[test]
    fn wifi_connects_with_no_phone_on_usb() {
        let idle = view(Some(State::Idle), None);
        // The adb error belongs to USB; a WiFi card never shows it.
        let mut v = View {
            devices_error: Some("the adb server is not running".into()),
            ..idle
        };
        let c = card(&v, Mode::Tun, wifi_link(true, true));
        assert!(c.enabled);
        assert_eq!(c.headline, "Ready to connect");
        let c = card(&v, Mode::Tun, wifi_link(false, false));
        assert!(!c.enabled && c.detail.contains("address"));
        let c = card(&v, Mode::Tun, wifi_link(true, false));
        assert!(!c.enabled && c.detail.contains("Share over WiFi"));
        // Nobody looked, as after login: the tray offers Connect all the same.
        let unseen = for_phone(&v, None, Link::WifiUnseen);
        assert!(card(&unseen, Mode::Tun, Link::WifiUnseen).enabled);
        assert_eq!(tray_line(&unseen, Link::WifiUnseen, None), "Not connected");
        let missing = for_phone(&v, None, Link::WifiRelay);
        assert!(!card(&missing, Mode::Tun, Link::WifiRelay).enabled);
        v.paired = 0;
        assert!(!card(&v, Mode::Tun, Link::WifiUnseen).enabled);
        let c = card(&v, Mode::Tun, wifi_link(true, true));
        assert!(!c.enabled && c.headline == "New phone found");
        let found = |paired, pair_requested| Discovery {
            paired,
            pair_requested,
            ..Discovery::default()
        };
        assert!(ask_to_open_kite(true, Some(&found(false, false))));
        assert!(!ask_to_open_kite(true, Some(&found(false, true))));
        assert!(
            !ask_to_open_kite(true, Some(&found(true, false))) && !ask_to_open_kite(true, None)
        );
        // A cable needs nothing opened.
        assert!(!ask_to_open_kite(false, Some(&found(false, false))));
        assert!(!pair_ready(&v, wifi_link(true, false)));
        assert!(pair_ready(&v, wifi_link(true, true)));
    }

    #[test]
    fn usb_requires_a_probe_after_the_phone_is_listed() {
        assert_eq!(usb_link(&[], None, false), Link::UsbMissing);
        for (state, link) in [
            ("no-adb", Link::UsbNoAdb),
            ("no-driver", Link::UsbNoDriver),
            ("unauthorized", Link::UsbUnauthorized),
            ("offline", Link::UsbOffline),
            ("bootloader", Link::UsbNotReady),
        ] {
            assert_eq!(usb_link(&[dev("phone", state)], None, false), link);
            assert!(!link.ready());
        }
        for state in ["device", "iPhone"] {
            let devices = [dev("phone", state)];
            assert_eq!(usb_link(&devices, None, false), Link::UsbRelay);
            assert!(usb_link(&devices, None, true).ready());
        }
    }

    #[test]
    fn a_failed_attempt_and_a_refusal_show_their_words() {
        let c = card(
            &view(Some(State::Idle), Some("not paired with a phone yet")),
            Mode::Tun,
            USB,
        );
        assert_eq!(c.icon, Icon::Error);
        assert_eq!(c.headline, "Not connected");
        assert_eq!(c.detail, "This computer is not paired with the phone yet");
        assert_eq!(c.details, "not paired with a phone yet");
        let mut v = view(Some(State::Idle), None);
        v.message = Some("already connected; disconnect first".into());
        let c = card(&v, Mode::Tun, USB);
        assert_eq!(c.detail, "Already connected; disconnect first");
        assert_eq!(c.details, "");
        for state in [State::Connected, State::Connecting] {
            v.status.as_mut().unwrap().state = state;
            let c = card(&v, Mode::Tun, USB);
            assert!(!c.detail.contains("disconnect first"));
            assert!(c.details.is_empty());
        }
    }

    #[test]
    fn a_long_error_is_cut_to_a_sentence_and_kept_whole() {
        let raw = "could not open the phone: adb failed with a very long message from the platform tools that nobody can act on";
        let (plain, whole) = explain(raw);
        assert!(plain == "Something went wrong");
        assert_eq!(whole, raw);
        let (plain, whole) = explain("error: device 'R58M1234ABC' not found");
        assert!(plain.contains("USB debugging"));
        assert!(whole.contains("R58M1234ABC"));
        assert_eq!(explain("").0, "");
        for cut in [
            "the relay closed the tunnel",
            "i/o error: broken pipe",
            "early eof",
        ] {
            let (plain, whole) = explain(cut);
            assert!(plain.starts_with("The connection to the phone was cut"));
            assert_eq!(whole, cut);
        }
        assert!(explain("handshake timed out").0.contains("did not answer"));
        // That the way out is closed comes before why the tunnel ended.
        let (plain, _) =
            explain("no phone answered; traffic stays blocked until `kite disconnect`");
        assert!(plain.starts_with("The kill switch blocks the Internet"));
    }

    #[test]
    fn connecting_gets_a_hint_only_when_it_drags_on() {
        let mut v = view(Some(State::Connecting), None);
        assert_eq!(card(&v, Mode::Tun, USB).detail, "");
        v.slow = true;
        assert_eq!(card(&v, Mode::Tun, USB).detail, SLOW_HINT);
    }

    #[test]
    fn pairing_requires_an_idle_service_and_a_discovered_phone() {
        let mut idle = view(Some(State::Idle), None);
        assert!(!pair_ready(&idle, USB));
        idle.paired = 0;
        assert!(pair_ready(&idle, USB));
        assert!(!pair_ready(&idle, NO_PHONE));
        assert!(!pair_ready(&view(Some(State::Connected), None), USB));
    }

    #[test]
    fn a_paired_phone_is_named_by_its_serial_or_phone() {
        assert_eq!(phone_name(Some("Pixel-8")), "Pixel-8");
        assert_eq!(phone_name(Some(" ")), "Phone");
        assert_eq!(phone_name(None), "Phone");
    }

    #[test]
    fn phones_to_pick_from_can_be_told_apart() {
        let phone = |name: Option<&str>, fingerprint: &str, last_used| kite_ipc::PairedPhone {
            key: String::new(),
            fingerprint: fingerprint.into(),
            name: name.map(Into::into),
            last_used,
        };
        assert_eq!(
            choices(&[
                phone(Some("Galaxy S22"), "0AEE B227 7951 ADC6", true),
                phone(Some("LG G5"), "1111 2222 3333 4444", false),
                phone(None, "AAAA BBBB CCCC DDDD", false),
                phone(None, "", false),
            ]),
            [
                "Galaxy S22 (last used)",
                "LG G5",
                "Phone AAAA BBBB",
                "Phone "
            ]
        );
        assert_eq!(choice_detail(2), "Two of your phones are on this WiFi");
        assert_eq!(choice_detail(1), "");
        let (plain, _) = explain(
            "several of your phones are on this network (Galaxy S22 at 192.168.1.7:47810, LG G5 at \
             192.168.1.8:47810); pick one with --wifi ADDRESS",
        );
        assert!(plain.contains("lets you pick"));
    }

    #[test]
    fn the_kill_switch_is_told_of_once_and_only_while_it_matters() {
        let mut v = view(Some(State::Connected), None);
        assert_eq!(kill_switch_notice(None, &v), None);
        let status = v.status.as_mut().unwrap();
        status.kill_switch = true;
        for before in [None, Some(State::Idle), Some(State::Connecting)] {
            assert!(kill_switch_notice(before, &v)
                .unwrap()
                .contains("Connected"));
        }
        for before in [State::Connected, State::Reconnecting] {
            assert_eq!(kill_switch_notice(Some(before), &v), None);
        }
        v.status.as_mut().unwrap().state = State::Reconnecting;
        assert_eq!(kill_switch_notice(None, &v), Some(BLOCKED_NOTICE));
        assert_eq!(kill_switch_notice(Some(State::Connected), &v), None);
        let blocked = card(&v, Mode::Tun, Link::Ready).detail;
        assert_eq!(blocked, BLOCKED_MEANWHILE);
        v.status.as_mut().unwrap().kill_switch = false;
        assert!(!card(&v, Mode::Tun, Link::Ready).detail.contains("blocks"));
    }

    #[test]
    fn a_new_phone_is_offered_pairing_even_with_other_phones_stored() {
        let found = |paired| Discovery {
            paired,
            ..Discovery::default()
        };
        // Three old phones stored, and the last connect failed because this one is new.
        let mut stored = view(
            Some(State::Idle),
            Some("the phone is not paired with this computer"),
        );
        stored.paired = 3;
        let v = for_phone(&stored, Some(&found(false)), USB);
        assert!(pair_ready(&v, USB));
        assert_eq!(kite_state(&v, None, false), Show::Disconnected);
        let c = card(&v, Mode::Tun, USB);
        assert_eq!(c.headline, "New phone found");
        assert_eq!(c.detail, "It is not paired with this computer yet");
        assert_eq!(c.icon, Icon::Disconnected);
        assert!(!c.enabled);

        let v = for_phone(&stored, Some(&found(true)), USB);
        assert!(!pair_ready(&v, USB));
        assert_eq!(v.failure(), stored.failure());
        // Not probed yet: the last error stays.
        let v = for_phone(&stored, None, USB);
        assert!(v.failure().is_some());
    }

    #[test]
    fn a_running_link_says_which_phone_how_and_for_how_long() {
        let mut v = view(Some(State::Connected), None);
        assert_eq!(link_name(&v, Some("R58M")), "R58M");
        assert_eq!(uptime(v.uptime), "0:00");
        assert_eq!(uptime(754), "12:34");
        assert_eq!(uptime(3 * 3600 + 5 * 60 + 9), "3:05:09");
        v.status.as_mut().unwrap().transport = Some("192.168.1.7:6000".into());
        assert_eq!(link_name(&v, Some("R58M")), "192.168.1.7:6000");
        v.status.as_mut().unwrap().phone = Some("Galaxy S22".into());
        assert_eq!(link_name(&v, Some("R58M")), "Galaxy S22");
    }

    #[test]
    fn the_tray_line_says_the_state() {
        let v = view(Some(State::Connected), None);
        assert_eq!(tray_line(&v, USB, None), "Connected");
        assert_eq!(
            tray_line(&v, USB, Some(2_400_000)),
            "Connected \u{b7} 19 Mbps"
        );
        let idle = view(Some(State::Idle), None);
        assert_eq!(tray_line(&idle, USB, None), "Ready");
        assert_eq!(tray_line(&idle, NO_PHONE, None), "USB phone not found");
        let mut v = idle;
        v.paired = 0;
        assert_eq!(tray_line(&v, USB, None), "Not paired");
        let down = View {
            unreachable: Some("gone".into()),
            ..View::default()
        };
        assert_eq!(tray_line(&down, USB, None), "Kite service not available");
    }

    #[test]
    fn no_phone_says_how_to_get_one() {
        let mut v = View::default();
        assert!(phones_note(&v).contains("USB debugging"));
        v.devices_error = Some("the adb server is not running".into());
        assert_eq!(phones_note(&v), "the adb server is not running");
        v.devices = vec![dev("a", "device")];
        assert_eq!(phones_note(&v), "");
    }
}
