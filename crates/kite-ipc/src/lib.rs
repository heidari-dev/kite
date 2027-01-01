//! The protocol between the Kite daemon and its clients (the `kite` command, the desktop app).
//!
//! One JSON object per line, in both directions. The client sends a [`Request`] and reads one
//! [`Response`]. The daemon treats every request line as untrusted: it is cut off at
//! [`MAX_REQUEST`] bytes, parsed strictly (unknown commands and unknown fields are refused) and
//! its values are checked by [`Request::parse`] before anything acts on them.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Where the daemon listens unless told otherwise: a Unix socket, or a named pipe on Windows.
#[cfg(not(any(windows, target_os = "macos")))]
pub const DEFAULT_SOCKET: &str = "/run/kite/kite.sock";
/// /run does not exist on macOS.
#[cfg(target_os = "macos")]
pub const DEFAULT_SOCKET: &str = "/var/run/kite/kite.sock";
#[cfg(windows)]
pub const DEFAULT_SOCKET: &str = r"\\.\pipe\kite";
/// Longest request line, newline included.
pub const MAX_REQUEST: usize = 4096;
/// Longest response line a client accepts.
pub const MAX_RESPONSE: usize = 64 * 1024;
/// Paired phones described in one `Peers` answer, so it stays well under `MAX_RESPONSE`.
pub const MAX_LISTED: usize = 32;

/// How to reach the phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    /// The relay at `addr` (`HOST:PORT`) over the network.
    Tcp { addr: String },
    /// A phone connected by USB, through the adb server. `serial` picks one of several.
    Usb { serial: Option<String> },
    /// The phone's relay on the local network or its hotspot: `addr` is `HOST` or `HOST:PORT`
    /// (port 47810 if left out), or None to look for the phone with mDNS. `phone` is the key of the paired
    /// phone to look for, where there are several.
    Wifi {
        addr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phone: Option<String>,
    },
}

/// What to share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// A local SOCKS5 proxy.
    Proxy,
    /// All traffic of the computer.
    Tun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// The state of the connection.
    Status {},
    /// The user quits the desktop app: a `Disconnect`, and nothing starts by itself until `Opened`.
    Quit {},
    /// The user opened the desktop app's window. Its start at sign-in, with only the icon, does not count.
    Opened {},
    /// Phones connected by USB.
    Devices {},
    /// Checks whether Kite is listening on the chosen transport without opening a tunnel.
    Probe {
        transport: Transport,
    },
    /// Opens the tunnel and returns at once; follow it with `Status`.
    Connect {
        transport: Transport,
        mode: Mode,
        /// Keep all traffic blocked while the link is down and reconnect. `Tun` only.
        #[serde(default)]
        kill_switch: bool,
        /// Proxy mode: the loopback address to serve. Default `127.0.0.1:1080`.
        #[serde(default)]
        listen: Option<SocketAddr>,
    },
    Disconnect {},
    /// Counters of the tunnel.
    Stats {},
    /// Starts pairing: the phone shows a code to send with `Pair`. Valid for two minutes.
    PairStart {
        transport: Transport,
    },
    /// Finishes the pairing started by `PairStart` with the 6-digit code from the phone.
    Pair {
        code: String,
    },
    /// Starts pairing over USB with the code shown on this computer (`display_pairing`) for the
    /// user to type on the phone. A phone that shows its own code answers without one: use
    /// `PairStart` for it.
    PairDisplayStart {
        serial: Option<String>,
    },
    /// `PairDisplayStart` over WiFi.
    PairDisplayWifiStart {
        addr: Option<String>,
    },
    /// Waits, up to the code's lifetime, until the phone of `attempt` says its user typed the
    /// code, and answers with the phone's `fingerprint`. Stores nothing. Closing the connection
    /// while it waits cancels the pairing.
    PairDisplayWait {
        attempt: u64,
    },
    /// The user's answer for `attempt`: `allow` (Done, once the phone says Code accepted) stores
    /// the phone and is refused before `PairDisplayWait` succeeded; false cancels.
    PairDisplayAnswer {
        attempt: u64,
        allow: bool,
    },
    /// The public keys of the paired phones.
    Peers {},
    /// Forgets the phone whose key starts with `key`.
    RemovePeer {
        key: String,
    },
    /// Turns "connect when the phone is plugged in" on or off. It repeats the last USB connection.
    SetAutoConnect {
        on: bool,
    },
    /// Turns "a paired phone plugged in by USB may ask to connect" on or off. Never over WiFi.
    SetAllowPhoneConnect {
        on: bool,
    },
    /// The kill switch of connections that nobody at this computer asks for at that moment: from the phone,
    /// when it is plugged in, and after a lost WiFi link. `Connect` says its own.
    SetKillSwitch {
        on: bool,
    },
    /// Turns encrypted DNS on or off, for the running tunnel too. `Tun` only: in proxy mode the phone
    /// looks names up.
    SetEncryptedDns {
        on: bool,
    },
    /// Turns "Phone VPN only" on or off, for the running tunnel too: once a VPN of the phone carried a
    /// connection, nothing of it goes out without one.
    SetSteady {
        on: bool,
    },
    /// The user does not wait for the phone's VPN any longer: the running connection goes on without one.
    GoOnWithoutVpn {},
    /// Turns "block Microsoft connections" on or off, for the running tunnel too. Windows only.
    SetBlockMicrosoft {
        on: bool,
    },
    /// Starts the counter of used data again from zero, now.
    ResetData {},
    /// Disconnects, and connects no more, once that many bytes are used; `None` turns it off.
    SetDataLimit {
        bytes: Option<u64>,
    },
    /// Goes no faster than this each way, the running tunnel too; `None` turns it off.
    SetSpeedLimit {
        mbps: Option<u32>,
    },
}

/// A data limit is from 1 MB to a million GB.
pub const DATA_LIMITS: std::ops::RangeInclusive<u64> = 1_000_000..=1_000_000_000_000_000;
/// A speed limit in Mbps.
pub const SPEED_LIMITS: std::ops::RangeInclusive<u32> = 1..=1000;

/// Reads a data limit such as `5` or `0.5`, in GB of 1000 MB as phones and operators count them.
pub fn bytes_from_gb(text: &str) -> Option<u64> {
    let text = text.trim();
    // No sign, exponent or `inf`, which `parse` would take.
    if text.len() > 16 || !text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let bytes = (text.parse::<f64>().ok()? * 1e9).round() as u64;
    Some(bytes).filter(|b| DATA_LIMITS.contains(b))
}

/// An amount of data as people read it: `0 MB`, `64 MB`, `0.6 GB`, `3.2 GB`, `118 GB`. Cut, not rounded, so that
/// a limit does not look reached before it is.
pub fn format_bytes(bytes: u64) -> String {
    let (gb, tenths) = (bytes / 1_000_000_000, bytes / 100_000_000 % 10);
    match (gb, tenths) {
        (0, 0) => format!("{} MB", bytes / 1_000_000),
        (100.., _) | (_, 0) => format!("{gb} GB"),
        _ => format!("{gb}.{tenths} GB"),
    }
}

/// A data limit as it was set: `5 GB`, `0.25 GB`.
pub fn format_limit(bytes: u64) -> String {
    format!("{} GB", bytes as f64 / 1e9)
}

impl Request {
    /// The request as one line, newline included.
    pub fn line(&self) -> Vec<u8> {
        let mut line = serde_json::to_vec(self).unwrap_or_default();
        line.push(b'\n');
        line
    }

    /// Parses and checks one request line (without its newline).
    pub fn parse(line: &[u8]) -> Result<Self, String> {
        if line.len() > MAX_REQUEST {
            return Err("request too long".into());
        }
        let req: Self = serde_json::from_slice(line).map_err(|e| format!("bad request: {e}"))?;
        req.check()?;
        Ok(req)
    }

    /// Checks the values of a request that did not come from a line.
    pub fn check(&self) -> Result<(), String> {
        let bad = |what: &str| Err(format!("bad {what}"));
        match self {
            Self::Connect {
                transport,
                mode,
                kill_switch,
                listen,
            } => {
                check_transport(transport)?;
                if *kill_switch && *mode != Mode::Tun {
                    return Err("kill_switch needs mode tun".into());
                }
                // A name would be looked up again at every redial, and with the link down that
                // lookup goes into the block.
                let named = match transport {
                    Transport::Tcp { addr } => addr.parse::<SocketAddr>().is_err(),
                    Transport::Wifi {
                        addr: Some(addr), ..
                    } => !is_ip(addr),
                    _ => false,
                };
                if *kill_switch && named {
                    return Err("kill_switch needs an IP address as the relay".into());
                }
                if let Some(listen) = listen {
                    if *mode != Mode::Proxy || !listen.ip().is_loopback() {
                        return bad("listen");
                    }
                }
            }
            Self::PairStart { transport } | Self::Probe { transport } => {
                check_transport(transport)?
            }
            Self::PairDisplayStart { serial } => {
                check_transport(&Transport::Usb {
                    serial: serial.clone(),
                })?;
            }
            Self::PairDisplayWifiStart { addr } => check_transport(&Transport::Wifi {
                addr: addr.clone(),
                phone: None,
            })?,
            Self::Pair { code } if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) => {
                return bad("code");
            }
            Self::RemovePeer { key }
                if key.is_empty()
                    || key.len() > 64
                    || !key.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                return bad("key");
            }
            Self::SetDataLimit { bytes: Some(bytes) } if !DATA_LIMITS.contains(bytes) => {
                return Err("the data limit goes from 0.001 to 1000000 GB".into());
            }
            Self::SetSpeedLimit { mbps: Some(mbps) } if !SPEED_LIMITS.contains(mbps) => {
                return Err("the speed limit goes from 1 to 1000 Mbps".into());
            }
            _ => {}
        }
        Ok(())
    }
}

/// `IP` or `IP:PORT`.
fn is_ip(addr: &str) -> bool {
    addr.parse::<SocketAddr>().is_ok() || addr.parse::<std::net::IpAddr>().is_ok()
}

fn check_transport(t: &Transport) -> Result<(), String> {
    match t {
        Transport::Wifi {
            addr,
            phone: Some(key),
        } if addr.is_some() || key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Err("bad phone".into())
        }
        Transport::Tcp { addr }
        | Transport::Wifi {
            addr: Some(addr), ..
        } if addr.is_empty() || addr.len() > 255 || addr.chars().any(char::is_control) => {
            Err("bad addr".into())
        }
        // The serial goes back into an adb request, so it keeps to what adb itself uses.
        Transport::Usb { serial: Some(s) }
            if s.is_empty()
                || s.len() > 64
                || !s
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c)) =>
        {
            Err("bad serial".into())
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Idle,
    Connecting,
    Connected,
    /// The link is down; with the kill switch everything stays blocked until it is back.
    Reconnecting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    /// The relay address, or `usb`.
    pub transport: Option<String>,
    pub mode: Option<Mode>,
    pub kill_switch: bool,
    /// Why the last connection attempt or the last link ended.
    pub error: Option<String>,
    /// What the phone of the connection calls itself.
    #[serde(default)]
    pub phone: Option<String>,
    /// Idle, but the phone is looked for: its WiFi link was lost, and the daemon connects again when it is
    /// back. Until then this computer uses its own connection. `Disconnect` ends it.
    #[serde(default)]
    pub looking: bool,
    /// How often it was looked for since the link was lost; 0 while `looking` is false.
    #[serde(default)]
    pub looks: u32,
    /// A `PairStart` is waiting for its code.
    pub pairing: bool,
    /// The daemon connects by itself when the phone is plugged in.
    #[serde(default)]
    pub auto_connect: bool,
    /// A paired phone plugged in by USB may ask the daemon to connect.
    #[serde(default)]
    pub allow_phone_connect: bool,
    /// What `SetKillSwitch` said last; None before the first. Then such a connection takes the last one's.
    #[serde(default)]
    pub kill_switch_setting: Option<bool>,
    /// Names asked through the tunnel go out encrypted.
    #[serde(default)]
    pub encrypted_dns: bool,
    /// Encrypted DNS is on and no server answers, and why; names do not resolve then.
    #[serde(default)]
    pub dns_error: Option<String>,
    /// A VPN of the phone carries this connection.
    #[serde(default)]
    pub phone_vpn: bool,
    /// The phone's Internet, or with `phone_vpn` the one behind the VPN, has not worked for a while.
    #[serde(default)]
    pub no_internet: bool,
    /// What `SetSteady` said last.
    #[serde(default)]
    pub steady: bool,
    /// The phone's VPN has been gone for a while and nothing goes out without it; `GoOnWithoutVpn` ends that.
    #[serde(default)]
    pub waits_for_vpn: bool,
    /// `steady` is on, and the phone's app is older than it.
    #[serde(default)]
    pub steady_unknown: bool,
    /// The phone is too old to keep what `steady` promises, so this connection runs as without it.
    #[serde(default)]
    pub steady_cannot: bool,
    /// All traffic should go through the tunnel, and a network card carries some of it.
    #[serde(default)]
    pub around_tunnel: bool,
    /// Windows, its updates and Microsoft's programs stay offline while connected. None where the
    /// daemon cannot do that: not on Windows, or older than it.
    #[serde(default)]
    pub block_microsoft: Option<bool>,
    /// That is on and could not be put up for this connection, and why.
    #[serde(default)]
    pub block_microsoft_error: Option<String>,
    /// Proxy mode: where the proxy listens.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// Always there, but not from a daemon that does not count yet.
    #[serde(default)]
    pub data: Option<DataUse>,
}

/// What Kite carried, over all connections, and what it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataUse {
    /// Bytes to and from the phone since `since`.
    pub used: u64,
    /// When the counter started, in seconds since 1970.
    pub since: u64,
    pub limit: Option<u64>,
    /// The speed limit, each way.
    pub mbps: Option<u32>,
}

impl DataUse {
    /// The limit is reached: the daemon has disconnected and connects no more.
    pub fn full(&self) -> bool {
        self.limit.is_some_and(|l| self.used >= l)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub streams: usize,
    pub max_streams: usize,
    /// Links lost and re-established since `Connect`.
    pub reconnects: u32,
    /// Seconds since the tunnel last came up; 0 when it is not up.
    pub uptime_secs: u64,
    /// Bytes sent to the phone since `Connect`. Two readings give a speed.
    #[serde(default)]
    pub bytes_up: u64,
    /// Bytes received from the phone since `Connect`.
    #[serde(default)]
    pub bytes_down: u64,
    /// New flows refused at the tunnel's cap since it started (TUN mode).
    #[serde(default)]
    pub refused_flows: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub serial: String,
    /// The adb state: `device`, `unauthorized`, `offline`.
    pub state: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayPairing {
    pub attempt: u64,
    pub code: String,
}

impl std::fmt::Debug for DisplayPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DisplayPairing(..)")
    }
}

/// A phone paired with this computer, as the desktop lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPhone {
    /// The hex public key; `RemovePeer` takes it.
    pub key: String,
    /// The key as both screens show it, such as `8C1D 4E70 B2A9 5F36`.
    pub fingerprint: String,
    /// What the phone calls itself. For one that does not say, the USB serial it last answered on, while the
    /// daemon runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The last connection was to this one.
    #[serde(default)]
    pub last_used: bool,
}

/// The answer to one request. Only the field that belongs to the command is set. Unknown fields are
/// ignored, so an older client keeps working with a newer daemon (requests stay strict).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<Stats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<Device>>,
    /// Set on a successful `Probe`. True when pairing is open on the phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_requested: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_paired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_requested: Option<bool>,
    /// Hex public keys: `Peers`, and the phone just paired by `Pair`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<String>>,
    /// Set on `Peers`: at most `MAX_LISTED` of the same phones, with what the desktop shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_phones: Option<Vec<PairedPhone>>,
    /// Set on a `Probe` that looks for the phone on WiFi and finds several paired ones, the last used first:
    /// `Connect` needs the `phone` then. Beside a `new_phone` also a single one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearby: Option<Vec<PairedPhone>>,
    /// The address of a new phone beside those, whose user is about to pair it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_phone: Option<String>,
    /// This computer's key as the phone shows it, from `PairStart` and `PairDisplayStart`; the
    /// phone's key from `PairDisplayWait`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_pairing: Option<DisplayPairing>,
}

impl Response {
    pub fn ok() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            error: Some(msg.into()),
            ..Self::default()
        }
    }

    /// Parses a response line (without its newline).
    pub fn parse(line: &[u8]) -> io::Result<Self> {
        serde_json::from_slice(line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad response: {e}")))
    }

    /// The response as one line, newline included.
    pub fn line(&self) -> Vec<u8> {
        let mut line = serde_json::to_vec(self).unwrap_or_else(|_| br#"{"ok":false}"#.to_vec());
        line.push(b'\n');
        line
    }
}

/// Reads one line of at most `max` bytes, newline included, without the newline. `None` at the
/// end of the stream. A longer line is an error, and the rest of the stream is not to be trusted.
pub async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let (take, found) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + take > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if found {
            line.pop();
            return Ok(Some(line));
        }
    }
}

/// `text` with 0 to 9 for the digits that Persian and Arabic keyboards write.
pub fn plain_digits(text: &str) -> String {
    let plain = |c: char| {
        let n = match c {
            '\u{6f0}'..='\u{6f9}' => c as u32 - 0x6f0,
            '\u{660}'..='\u{669}' => c as u32 - 0x660,
            _ => return c,
        };
        char::from_digit(n, 10).unwrap_or(c)
    };
    text.chars().map(plain).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Request, String> {
        Request::parse(s.as_bytes())
    }

    #[test]
    fn digits_of_other_keyboards_are_digits() {
        let typed = "\u{6f0}\u{6f1}\u{6f9}\u{660}\u{661}\u{669}";
        assert_eq!(plain_digits(typed), "019019");
        // Nothing else becomes one.
        for other in ["019", "a b", "\u{966}\u{ff11}\u{b2}"] {
            assert_eq!(plain_digits(other), other);
        }
    }

    #[test]
    fn parses_every_command() {
        assert_eq!(parse(r#"{"cmd":"status"}"#), Ok(Request::Status {}));
        assert_eq!(
            parse(r#"{"cmd":"remove_peer","key":"ab12"}"#),
            Ok(Request::RemovePeer { key: "ab12".into() })
        );
        let c = parse(
            r#"{"cmd":"connect","transport":{"type":"usb","serial":null},"mode":"tun","kill_switch":true}"#,
        );
        assert_eq!(
            c,
            Ok(Request::Connect {
                transport: Transport::Usb { serial: None },
                mode: Mode::Tun,
                kill_switch: true,
                listen: None,
            })
        );
        assert!(parse(r#"{"cmd":"pair","code":"012345"}"#).is_ok());
        assert_eq!(
            parse(r#"{"cmd":"set_auto_connect","on":true}"#),
            Ok(Request::SetAutoConnect { on: true })
        );
        assert!(parse(r#"{"cmd":"set_auto_connect"}"#).is_err());
        assert!(parse(r#"{"cmd":"set_auto_connect","on":"yes"}"#).is_err());
        assert!(
            parse(r#"{"cmd":"pair_start","transport":{"type":"tcp","addr":"10.0.0.2:7000"}}"#)
                .is_ok()
        );
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"cmd":"reboot"}"#,
            r#"{"cmd":"status","extra":1}"#,
            r#"{"cmd":"status"}{"cmd":"status"}"#,
            r#"{"cmd":"connect","mode":"tun"}"#,
            r#"{"cmd":"connect","transport":{"type":"usb","serial":null,"x":1},"mode":"tun"}"#,
            r#"{"cmd":"connect","transport":{"type":"tcp","addr":"a:1"},"mode":"tun","path":"/etc"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_values() {
        let connect = |t: &str, rest: &str| {
            parse(&format!(
                r#"{{"cmd":"connect","transport":{t},"mode":"proxy"{rest}}}"#
            ))
        };
        let tcp = r#"{"type":"tcp","addr":"a:1"}"#;
        assert!(connect(tcp, "").is_ok());
        assert!(connect(tcp, r#","listen":"127.0.0.1:9050""#).is_ok());
        assert!(connect(tcp, r#","listen":"0.0.0.0:1080""#).is_err());
        assert!(connect(tcp, r#","kill_switch":true"#).is_err());
        let tun = |addr: &str| {
            parse(&format!(
                r#"{{"cmd":"connect","transport":{{"type":"tcp","addr":"{addr}"}},"mode":"tun","kill_switch":true}}"#
            ))
        };
        assert!(tun("10.0.0.2:7000").is_ok());
        let wifi = |addr: &str, rest: &str| {
            parse(&format!(
                r#"{{"cmd":"connect","transport":{{"type":"wifi","addr":{addr}}},"mode":"tun"{rest}}}"#
            ))
        };
        let kill = r#","kill_switch":true"#;
        assert!(wifi("null", kill).is_ok());
        assert!(wifi(r#""192.168.43.1""#, kill).is_ok());
        assert!(wifi(r#""192.168.43.1:9""#, kill).is_ok());
        assert!(wifi(r#""phone.local""#, kill).is_err());
        assert!(wifi(r#""phone.local""#, "").is_ok());
        let tcp_bare = r#"{"cmd":"connect","transport":{"type":"tcp","addr":"10.0.0.2"},"mode":"tun","kill_switch":true}"#;
        assert!(parse(tcp_bare).is_err(), "--tcp needs the port");
        assert!(wifi(r#""""#, "").is_err());
        assert!(wifi(r#""a\nb""#, "").is_err());
        assert!(parse(r#"{"cmd":"pair_start","transport":{"type":"wifi","addr":null}}"#).is_ok());
        assert!(tun("relay.local:7000").is_err());
        assert!(connect(r#"{"type":"tcp","addr":""}"#, "").is_err());
        assert!(connect(r#"{"type":"tcp","addr":"a\nb"}"#, "").is_err());
        assert!(connect(r#"{"type":"usb","serial":"a b"}"#, "").is_err());
        assert!(connect(r#"{"type":"usb","serial":"R5CT.1-2:3"}"#, "").is_ok());
        for code in ["12345", "1234567", "12345a", "+12345", " 12345"] {
            assert!(
                parse(&format!(r#"{{"cmd":"pair","code":"{code}"}}"#)).is_err(),
                "{code}"
            );
        }
        for key in ["", "xy", &"a".repeat(65)] {
            assert!(
                parse(&format!(r#"{{"cmd":"remove_peer","key":"{key}"}}"#)).is_err(),
                "{key}"
            );
        }
        assert!(Request::parse(&vec![b' '; MAX_REQUEST + 1]).is_err());
    }

    #[tokio::test]
    async fn reads_bounded_lines() {
        let mut data: &[u8] = b"one\ntwo\nthree";
        assert_eq!(read_line(&mut data, 8).await.unwrap().unwrap(), b"one");
        assert_eq!(read_line(&mut data, 8).await.unwrap().unwrap(), b"two");
        assert!(
            read_line(&mut data, 8).await.is_err(),
            "no newline before the end"
        );
        let mut long: &[u8] = b"0123456789\n";
        assert!(read_line(&mut long, 8).await.is_err());
        let mut empty: &[u8] = b"";
        assert_eq!(read_line(&mut empty, 8).await.unwrap(), None);
    }

    #[test]
    fn stats_without_byte_counters_still_parse() {
        let old = br#"{"ok":true,"stats":{"streams":1,"max_streams":224,"reconnects":0,"uptime_secs":5}}"#;
        let stats = Response::parse(old).unwrap().stats.unwrap();
        assert_eq!(
            (stats.bytes_up, stats.bytes_down, stats.refused_flows),
            (0, 0, 0)
        );
    }

    #[test]
    fn responses_ignore_fields_they_do_not_know() {
        let r = Response::parse(br#"{"ok":true,"from_a_newer_daemon":{"a":1},"peers":["ab"]}"#)
            .unwrap();
        assert!(r.ok);
        assert_eq!(r.peers, Some(vec!["ab".to_string()]));
    }

    #[test]
    fn responses_round_trip() {
        let r = Response {
            ok: true,
            status: Some(Status {
                state: State::Reconnecting,
                transport: Some("usb".into()),
                mode: Some(Mode::Tun),
                kill_switch: true,
                error: None,
                pairing: false,
                auto_connect: true,
                allow_phone_connect: true,
                kill_switch_setting: None,
                encrypted_dns: true,
                dns_error: Some("timed out".into()),
                phone_vpn: true,
                no_internet: false,
                steady: true,
                waits_for_vpn: false,
                steady_unknown: false,
                steady_cannot: false,
                around_tunnel: false,
                block_microsoft: Some(true),
                block_microsoft_error: Some("the filtering engine is not running".into()),
                phone: None,
                looking: false,
                looks: 0,
                listen: None,
                data: None,
            }),
            ..Response::default()
        };
        let line = r.line();
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(Response::parse(&line[..line.len() - 1]).unwrap(), r);
        let req = Request::Connect {
            transport: Transport::Tcp { addr: "a:1".into() },
            mode: Mode::Proxy,
            kill_switch: false,
            listen: None,
        };
        assert_eq!(Request::parse(&req.line()[..req.line().len() - 1]), Ok(req));
        assert!(!String::from_utf8(Response::ok().line())
            .unwrap()
            .contains("status"));
    }

    #[test]
    fn data_and_speed_limits_are_checked() {
        let bytes = |b: &str| parse(&format!(r#"{{"cmd":"set_data_limit","bytes":{b}}}"#));
        assert_eq!(
            bytes("5000000000"),
            Ok(Request::SetDataLimit {
                bytes: Some(5_000_000_000)
            })
        );
        assert_eq!(bytes("null"), Ok(Request::SetDataLimit { bytes: None }));
        for bad in ["0", "999999", "1000000000000001", "-1", "1.5", "\"5\""] {
            assert!(bytes(bad).is_err(), "{bad}");
        }
        let mbps = |m: &str| parse(&format!(r#"{{"cmd":"set_speed_limit","mbps":{m}}}"#));
        assert_eq!(mbps("2"), Ok(Request::SetSpeedLimit { mbps: Some(2) }));
        for bad in ["0", "1001", "-1", "0.5", "99999999999"] {
            assert!(mbps(bad).is_err(), "{bad}");
        }
        assert_eq!(parse(r#"{"cmd":"reset_data"}"#), Ok(Request::ResetData {}));
        assert!(parse(r#"{"cmd":"reset_data","x":1}"#).is_err());
    }

    #[test]
    fn a_status_from_a_daemon_that_does_not_count_is_read() {
        let old = r#"{"ok":true,"status":{"state":"idle","transport":null,"mode":null,"kill_switch":false,"error":null,"pairing":false}}"#;
        assert_eq!(
            Response::parse(old.as_bytes())
                .unwrap()
                .status
                .unwrap()
                .data,
            None
        );
    }

    #[test]
    fn reads_and_writes_amounts_of_data() {
        for (text, bytes) in [
            ("5", 5_000_000_000),
            (" 0.5 ", 500_000_000),
            ("1.25", 1_250_000_000),
            ("0.001", 1_000_000),
            ("1000000", 1_000_000_000_000_000),
        ] {
            assert_eq!(bytes_from_gb(text), Some(bytes), "{text}");
        }
        for bad in [
            "",
            ".",
            "0",
            "0.0001",
            "1000001",
            "-5",
            "+5",
            "5e3",
            "inf",
            "nan",
            "1.2.3",
            "5 GB",
            "\u{6f5}",
            "00000000000000005",
        ] {
            assert_eq!(bytes_from_gb(bad), None, "{bad}");
        }
        for (bytes, text) in [
            (0, "0 MB"),
            (400_000, "0 MB"),
            (12_600_000, "12 MB"),
            (99_999_999, "99 MB"),
            (999_999_999, "0.9 GB"),
            (3_270_000_000, "3.2 GB"),
            (4_999_999_999, "4.9 GB"),
            (5_000_000_000, "5 GB"),
            (118_900_000_000, "118 GB"),
            (u64::MAX, "18446744073 GB"),
        ] {
            assert_eq!(format_bytes(bytes), text, "{bytes}");
        }
        for text in ["5", "0.25", "12.345", "1000000"] {
            let limit = format_limit(bytes_from_gb(text).unwrap());
            assert_eq!(limit, format!("{text} GB"));
        }
    }
}
