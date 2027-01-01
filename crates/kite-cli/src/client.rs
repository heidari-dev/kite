//! The `kite` commands that talk to the daemon over its socket or, on Windows, its named pipe
//! (protocol in `kite-ipc`).

use crate::{read_code, Connect, Transport};
use kite_ipc::{
    format_bytes, format_limit, read_line, Mode, Request, Response, State, MAX_RESPONSE,
};
use std::io;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{sleep, timeout};

/// The daemon answers within 30 s; this is a little more.
const REPLY_TIMEOUT: Duration = Duration::from_secs(35);
/// How long `connect` waits for the tunnel to come up.
const CONNECT_WAIT: Duration = Duration::from_secs(60);

/// How to start the daemon, and who may use it, for the errors below.
#[cfg(target_os = "macos")]
const START: &str = "sudo launchctl kickstart system/io.github.heidari-dev.kite";
#[cfg(target_os = "macos")]
const WHO: &str = "use an administrator account";
#[cfg(all(unix, not(target_os = "macos")))]
const START: &str = "systemctl start kite";
#[cfg(all(unix, not(target_os = "macos")))]
const WHO: &str = "join the kite group";

/// Connects to the daemon, with an error that says what to do when it cannot be reached.
#[cfg(unix)]
async fn open(socket: &Path) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => io::Error::new(
                e.kind(),
                format!("the kite daemon is not running; start it ({START}) or use --foreground"),
            ),
            io::ErrorKind::PermissionDenied => io::Error::new(
                e.kind(),
                format!("no permission to use the kite daemon; {WHO}, or use --foreground"),
            ),
            _ => e,
        })
}

#[cfg(windows)]
async fn open(socket: &Path) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    kite_win::pipe::connect(socket).await.map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => io::Error::new(
            e.kind(),
            "the Kite service is not running; start it (sc start Kite) or use --foreground",
        ),
        io::ErrorKind::PermissionDenied => io::Error::new(
            e.kind(),
            "no permission to use the Kite service; an administrator can add you to the local group kite (net localgroup kite %USERNAME% /add, then sign in again), or use --foreground from an administrator prompt",
        ),
        _ => e,
    })
}

/// Sends one request. An error answer becomes an `Err` with the daemon's message.
async fn call(socket: &Path, req: &Request) -> io::Result<Response> {
    let mut s = open(socket).await?;
    let answer = timeout(REPLY_TIMEOUT, async {
        s.write_all(&req.line()).await?;
        read_line(&mut BufReader::new(s), MAX_RESPONSE).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer from the kite daemon"))??
    .ok_or_else(|| io::Error::other("the kite daemon closed the connection"))?;
    let response = Response::parse(&answer)?;
    if response.ok {
        Ok(response)
    } else {
        Err(io::Error::other(
            response.error.unwrap_or_else(|| "refused".into()),
        ))
    }
}

fn transport(t: &Transport) -> kite_ipc::Transport {
    match t {
        Transport::Tcp(addr) => kite_ipc::Transport::Tcp { addr: addr.clone() },
        Transport::Usb(serial) => kite_ipc::Transport::Usb {
            serial: serial.clone(),
        },
        Transport::Wifi(addr) => kite_ipc::Transport::Wifi {
            addr: addr.clone(),
            phone: None,
        },
        Transport::WifiPhone(key) => kite_ipc::Transport::Wifi {
            addr: None,
            phone: Some(crate::store::hex(key)),
        },
    }
}

async fn state(socket: &Path) -> io::Result<kite_ipc::Status> {
    call(socket, &Request::Status {})
        .await?
        .status
        .ok_or_else(|| io::Error::other("no status in the answer"))
}

/// The first key of an answer that carries one.
fn first_key(r: Response) -> String {
    r.peers
        .and_then(|p| p.into_iter().next())
        .unwrap_or_default()
}

pub async fn connect(socket: &Path, c: &Connect) -> io::Result<()> {
    let mode = if c.tun { Mode::Tun } else { Mode::Proxy };
    let shown = if c.tun {
        "all traffic through the tunnel".to_string()
    } else {
        format!("SOCKS5 proxy on {}", c.listen)
    };
    call(
        socket,
        &Request::Connect {
            transport: transport(&c.transport),
            mode,
            kill_switch: c.kill_switch,
            listen: (!c.tun && c.listen != crate::DEFAULT_LISTEN).then_some(c.listen),
        },
    )
    .await?;
    let deadline = tokio::time::Instant::now() + CONNECT_WAIT;
    loop {
        let s = state(socket).await?;
        match s.state {
            State::Connected => {
                println!("connected to {}, {shown}", c.transport);
                return Ok(());
            }
            State::Idle => {
                return Err(io::Error::other(
                    s.error.unwrap_or_else(|| "the tunnel stopped".into()),
                ))
            }
            State::Connecting | State::Reconnecting => {}
        }
        if tokio::time::Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "still connecting; see kite status",
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

pub async fn disconnect(socket: &Path) -> io::Result<()> {
    call(socket, &Request::Disconnect {}).await.map(drop)
}

pub async fn devices(socket: &Path) -> io::Result<()> {
    let devices = call(socket, &Request::Devices {})
        .await?
        .devices
        .unwrap_or_default();
    if devices.is_empty() {
        println!("no phones connected by USB");
    }
    for d in devices {
        println!("{}\t{}", d.serial, d.state);
    }
    Ok(())
}

/// Sets "connect when the phone is plugged in" if `on` is given, and says how it stands.
pub async fn auto_connect(socket: &Path, on: Option<bool>) -> io::Result<()> {
    if let Some(on) = on {
        call(socket, &Request::SetAutoConnect { on }).await?;
    }
    println!(
        "auto-connect: {}",
        on_off(state(socket).await?.auto_connect)
    );
    Ok(())
}

/// Sets encrypted DNS if `on` is given, and says how it stands.
pub async fn encrypted_dns(socket: &Path, on: Option<bool>) -> io::Result<()> {
    if let Some(on) = on {
        call(socket, &Request::SetEncryptedDns { on }).await?;
    }
    println!(
        "encrypted DNS: {}",
        on_off(state(socket).await?.encrypted_dns)
    );
    Ok(())
}

/// Sets "Phone VPN only" if `on` is given, and says how it stands.
pub async fn steady(socket: &Path, on: Option<bool>) -> io::Result<()> {
    if let Some(on) = on {
        call(socket, &Request::SetSteady { on }).await?;
    }
    println!("phone VPN only: {}", on_off(state(socket).await?.steady));
    Ok(())
}

pub async fn go_on(socket: &Path) -> io::Result<()> {
    call(socket, &Request::GoOnWithoutVpn {}).await?;
    println!("this connection goes on without the phone's VPN");
    Ok(())
}

/// Sets "block Microsoft connections" if `on` is given, and says how it stands.
pub async fn block_microsoft(socket: &Path, on: Option<bool>) -> io::Result<()> {
    if let Some(on) = on {
        call(socket, &Request::SetBlockMicrosoft { on }).await?;
    }
    let on = state(socket).await?.block_microsoft.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the running service cannot block Microsoft connections: it is not on Windows, or older than this command",
        )
    })?;
    println!("block Microsoft connections: {}", on_off(on));
    if on {
        println!("while connected, Windows and Defender get no security updates");
    }
    Ok(())
}

/// Sends the change, if there is one, and says how the counter and the limits stand.
pub async fn data(socket: &Path, change: Option<Request>) -> io::Result<()> {
    if let Some(change) = change {
        call(socket, &change).await?;
    }
    let data = state(socket).await?.data.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the running service is older than this command; restart it",
        )
    })?;
    println!("used: {}", format_bytes(data.used));
    println!("since: {}", utc_date(data.since));
    println!(
        "data limit: {}",
        data.limit.map_or_else(|| "off".into(), format_limit)
    );
    println!(
        "speed limit: {}",
        data.mbps
            .map_or_else(|| "off".into(), |m| format!("{m} Mbps"))
    );
    if data.full() {
        println!("the data limit is reached: nothing connects until it is raised or reset");
    }
    Ok(())
}

/// The day in UTC, as `2026-12-01`.
fn utc_date(secs: u64) -> String {
    // Days to a date in the Gregorian calendar, counted from March so that leap days come last
    // (Howard Hinnant's civil_from_days). The cap is the year 9999.
    let days = (secs / 86_400).min(2_932_896) + 719_468;
    let of_era = days % 146_097;
    let year = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + days / 146_097 * 400 + u64::from(month <= 2);
    format!("{year}-{month:02}-{day:02}")
}

fn on_off(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

pub const WAITS_FOR_VPN: &str =
    "waiting for the phone's VPN: nothing goes out without it; kite phone-vpn-only go-on ends that";
pub const CANNOT_HOLD: &str = "this phone is too old for Phone VPN only, so it stays off";

/// As the window says it.
pub fn no_internet(vpn: bool) -> &'static str {
    if vpn {
        "no Internet through the VPN: the phone's VPN is on, but nothing comes back; try another server in the VPN app"
    } else {
        "the phone has no Internet: check its mobile data, data plan or WiFi"
    }
}

pub async fn status(socket: &Path) -> io::Result<()> {
    let s = state(socket).await?;
    println!("auto-connect: {}", on_off(s.auto_connect));
    println!("encrypted DNS: {}", on_off(s.encrypted_dns));
    println!("phone VPN only: {}", on_off(s.steady));
    if let Some(on) = s.block_microsoft {
        println!("block Microsoft connections: {}", on_off(on));
    }
    if let Some(data) = &s.data {
        let limit = data
            .limit
            .map_or_else(String::new, |l| format!(" of {}", format_limit(l)));
        println!("data used: {}{limit}", format_bytes(data.used));
    }
    let (Some(relay), Some(mode)) = (s.transport, s.mode) else {
        let why = s.error.unwrap_or_else(|| "not connected".into());
        return Err(io::Error::new(io::ErrorKind::NotFound, why));
    };
    let stats = call(socket, &Request::Stats {})
        .await?
        .stats
        .ok_or_else(|| io::Error::other("no stats in the answer"))?;
    let mode = match mode {
        Mode::Tun => "all traffic through the tunnel",
        Mode::Proxy => "SOCKS5 proxy",
    };
    println!("state: {}", format!("{:?}", s.state).to_lowercase());
    println!("relay: {relay}");
    println!("mode: {mode}");
    if s.kill_switch {
        println!("kill switch: on");
    }
    println!("streams: {} of {}", stats.streams, stats.max_streams);
    if stats.refused_flows > 0 {
        println!(
            "flow limit reached: {} new connections refused",
            stats.refused_flows
        );
    }
    println!("reconnects: {}", stats.reconnects);
    println!("uptime: {}s", stats.uptime_secs);
    if s.around_tunnel {
        println!("a network card carries traffic that should go through the phone; see its routes");
    }
    if s.phone_vpn {
        println!("phone VPN: detected");
    }
    if s.waits_for_vpn {
        println!("{WAITS_FOR_VPN}");
    }
    if s.steady_unknown {
        println!("phone VPN only: the Kite app on the phone does not know it; on Android, update the app");
    }
    if s.steady && s.steady_cannot {
        println!("phone VPN only: {CANNOT_HOLD}");
    }
    if s.no_internet {
        println!("{}", no_internet(s.phone_vpn));
    }
    if let Some(error) = s.dns_error {
        println!("encrypted DNS: no server answers, so names do not resolve: {error}");
    }
    if let Some(error) = s.block_microsoft_error {
        println!("Microsoft connections are not blocked: {error}");
    }
    if s.looking {
        println!("looking for the phone, to connect again; kite disconnect ends that");
    }
    if let Some(error) = s.error {
        println!("last error: {error}");
    }
    Ok(())
}

pub async fn pair(socket: &Path, t: &Transport) -> io::Result<()> {
    let started = call(
        socket,
        &Request::PairStart {
            transport: transport(t),
        },
    )
    .await?;
    if let Some(name) = started.fingerprint {
        println!("This computer is {name}.");
    }
    println!("Allow it on the phone, then type the 6-digit code the phone shows and press Enter:");
    let code = read_code().await?;
    let r = call(
        socket,
        &Request::Pair {
            code: code.trim().into(),
        },
    )
    .await?;
    println!("paired with phone {}", first_key(r));
    Ok(())
}

pub async fn peers(socket: &Path, args: &[String]) -> io::Result<()> {
    match args {
        [] => {
            let peers = call(socket, &Request::Peers {})
                .await?
                .peers
                .unwrap_or_default();
            if peers.is_empty() {
                println!("no paired phones; run kite pair");
            }
            for key in peers {
                println!("{key}");
            }
            Ok(())
        }
        [cmd, key] if cmd == "remove" => {
            let r = call(socket, &Request::RemovePeer { key: key.clone() }).await?;
            println!("removed phone {}", first_key(r));
            Ok(())
        }
        _ => Err(crate::usage("peers takes no arguments, or remove KEY")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_day_is_written_as_the_calendar_has_it() {
        for (secs, day) in [
            (0, "1970-01-01"),
            (951_782_399, "2000-02-28"),
            (951_782_400, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_796_083_200, "2026-12-01"),
            (1_798_761_599, "2026-12-31"),
            (4_107_542_400, "2100-03-01"),
            (u64::MAX, "9999-12-31"),
        ] {
            assert_eq!(super::utc_date(secs), day);
        }
    }
}
