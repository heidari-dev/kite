//! `kite`: shares a phone's connection with this computer through the Kite relay.

#![forbid(unsafe_code)]

use kite_relay::pair;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream};

/// The log is a file under the service. When its disk is full, a line is lost, not the connection: std's own
/// `eprintln!` panics then, and a release build ends at a panic.
macro_rules! eprintln {
    ($($line:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($line)*);
    }};
}

mod auto;
#[cfg(any(unix, windows))]
mod client;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod daemon;
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
mod data;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod flows;
mod microsoft;
mod nearby;
mod proxy;
#[cfg(target_os = "linux")]
mod route;
mod session;
#[cfg(unix)]
mod status;
mod store;
#[cfg(target_os = "linux")]
mod tun;
#[cfg(target_os = "macos")]
#[path = "tun_mac.rs"]
mod tun;
#[cfg(windows)]
#[path = "tun_win.rs"]
mod tun;

const USAGE: &str = "usage:
  kite daemon [--state-dir DIR]
      Run the background service that owns the tunnel (Linux, macOS and Windows). The
      commands below talk to it on /run/kite/kite.sock (/var/run/kite/kite.sock on macOS),
      or on \\\\.\\pipe\\kite on Windows.
  kite pair (--tcp HOST:PORT | --wifi [ADDR[:PORT]] | --usb [--serial SERIAL])
      Pair this computer with the phone: type the 6-digit code it shows.
  kite peers [remove KEY]
      List the paired phones, or forget the one whose key starts with KEY.
  kite connect (--tcp HOST:PORT | --wifi [ADDR[:PORT]] | --usb [--serial SERIAL]) [--listen ADDR]
      Tunnel through the relay at HOST:PORT, through the phone on the same WiFi or
      hotspot (its address, port 47810 unless given, or found with mDNS if left
      out; turn on Share over WiFi in the app), or through a phone connected by USB
      (with USB debugging on), and serve a SOCKS5 proxy on ADDR
      (a loopback address, default 127.0.0.1:1080).
  kite connect (--tcp HOST:PORT | --wifi [ADDR[:PORT]] | --usb [--serial SERIAL]) --tun [--kill-switch]
      Send all traffic and DNS of this computer through the relay (Linux, needs
      CAP_NET_ADMIN; macOS, needs root; Windows, needs an administrator). With --kill-switch, block everything while the link is down and reconnect when the phone
      is back, until kite disconnect. That does not guard against the phone's VPN going away; kite phone-vpn-only does.
  kite disconnect
      Close the tunnel and lift the kill switch.
  kite devices
      List the phones connected by USB.
  kite auto-connect [on|off]
      Connect by itself when a phone is plugged in by USB, repeating the last USB
      connection (mode, kill switch, phone). Off until turned on. Without an argument,
      show the setting.
  kite encrypted-dns [on|off]
      With --tun, look names up in DNS over TLS or HTTPS, through the phone like everything else. Off until
      turned on; a change applies at once. Without an argument, show the setting.
  kite phone-vpn-only [on|off|go-on]
      Once a VPN of the phone carried the connection, nothing goes out while that VPN is off: Kite waits for it.
      go-on: stop waiting, for this connection only. Off until turned on; a change applies at once. A phone that is
      too old for it goes on as without. Without an argument, show the setting.
  kite block-microsoft [on|off]
      Windows: while connected, keep Windows Update, the Store, Defender updates, OneDrive, Office,
      Outlook, Teams and the like offline. Security updates stop too. Edge and websites keep
      working. Off until turned on; a change applies at once. Without an argument, show the setting.
  kite data [reset | limit GB | limit off | speed MBPS | speed off]
      Show how much was sent and received through the phone, start counting again, disconnect
      when that much is used, or go no faster than MBPS each way.
  kite status
      Show the running tunnel, and whether auto-connect and encrypted DNS are on.
  kite restore
      Remove routes, rules and DNS settings left behind by a TUN mode run that was killed.
  kite allow USER
      Windows, as an administrator: let USER use the Kite service. It takes effect when the
      service starts again.

pair, peers and connect run in the daemon; add --foreground to run them in this
process instead, with this user's own key and phones. --socket PATH picks another
daemon socket. --pause keeps the window open until Enter is pressed.";

const DEFAULT_LISTEN: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1080);

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let foreground = take_flag(&mut args, "--foreground");
    // For a window the desktop app opened: keep it until the user has read the result.
    let pause = take_flag(&mut args, "--pause");
    let result = take_option(&mut args, "--socket").and_then(|socket| {
        let socket = socket.unwrap_or_else(|| PathBuf::from(kite_ipc::DEFAULT_SOCKET));
        run(&args, &socket, foreground)
    });
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kite: {e}");
            if e.kind() == io::ErrorKind::InvalidInput {
                eprintln!("{USAGE}");
            }
            ExitCode::FAILURE
        }
    };
    if pause {
        println!("Press Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    code
}

/// Removes `flag` from `args` and says whether it was there.
fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    let before = args.len();
    args.retain(|a| a != flag);
    args.len() != before
}

/// Removes `flag VALUE` from `args`.
fn take_option(args: &mut Vec<String>, flag: &str) -> io::Result<Option<PathBuf>> {
    let Some(at) = args.iter().position(|a| a == flag) else {
        return Ok(None);
    };
    if at + 1 >= args.len() {
        return Err(usage(format!("{flag} needs a value")));
    }
    let value = args.remove(at + 1);
    args.remove(at);
    Ok(Some(PathBuf::from(value)))
}

#[cfg_attr(not(any(unix, windows)), allow(unused_variables))]
fn run(args: &[String], socket: &Path, foreground: bool) -> io::Result<()> {
    match args.first().map(String::as_str) {
        Some("daemon") => daemon_command(&args[1..], socket),
        Some("connect") => parse_connect(&args[1..]).and_then(|c| {
            #[cfg(any(unix, windows))]
            if !foreground {
                return block_on(client::connect(socket, &c), false);
            }
            let tun = c.tun;
            block_on(connect(c), tun)
        }),
        Some("pair") => parse_connect(&args[1..]).and_then(|c| {
            if c.tun || c.kill_switch || c.listen != DEFAULT_LISTEN {
                return Err(usage("pair takes only --tcp, --wifi, --usb and --serial"));
            }
            #[cfg(any(unix, windows))]
            if !foreground {
                return block_on(client::pair(socket, &c.transport), false);
            }
            block_on(pair(c.transport), false)
        }),
        Some("peers") => {
            #[cfg(any(unix, windows))]
            if !foreground {
                return block_on(client::peers(socket, &args[1..]), false);
            }
            peers(&args[1..])
        }
        Some("disconnect" | "devices") => daemon_only(args, socket),
        Some("auto-connect") => auto_connect(&args[1..], socket),
        Some("encrypted-dns") => encrypted_dns(&args[1..], socket),
        Some("phone-vpn-only") => steady(&args[1..], socket),
        Some("block-microsoft") => block_microsoft(&args[1..], socket),
        Some("data") => data_command(&args[1..], socket),
        Some("status") => block_on(status(socket), false),
        Some("restore") => block_on(restore(), false),
        Some("allow") => allow(&args[1..]),
        Some("--version" | "-V") => {
            println!("kite {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(usage("expected a command")),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn daemon_command(args: &[String], socket: &Path) -> io::Result<()> {
    let mut args = args.to_vec();
    #[cfg(windows)]
    let service = take_flag(&mut args, "--service");
    let state = take_option(&mut args, "--state-dir")?.unwrap_or_else(|| {
        #[cfg(windows)]
        return kite_win::data_dir();
        #[cfg(target_os = "macos")]
        return PathBuf::from("/var/db/kite");
        #[cfg(target_os = "linux")]
        PathBuf::from("/var/lib/kite")
    });
    if !args.is_empty() {
        return Err(usage("daemon takes only --state-dir and --socket"));
    }
    let opts = daemon::Options {
        socket: socket.to_path_buf(),
        state,
    };
    #[cfg(windows)]
    if service {
        return run_service(opts);
    }
    // A tunnel that was killed leaves its DNS resolver behind (launchd starts the daemon again).
    // The kill switch's block stays, for the user to lift: that is what it is for.
    #[cfg(target_os = "macos")]
    let clean = async {
        if let Err(e) = tun::restore_keeping_block().await {
            eprintln!("kite: cleaning up after an earlier run: {e}");
        }
    };
    #[cfg(not(target_os = "macos"))]
    let clean = async {};
    block_on(
        async {
            clean.await;
            daemon::run(opts, shutdown_signal()).await
        },
        false,
    )
}

/// `kite daemon --service`: what the service manager starts. The log goes to `kite.log` in the
/// state directory, since a service has no console.
#[cfg(windows)]
fn run_service(opts: daemon::Options) -> io::Result<()> {
    kite_win::private_dir(&opts.state)?;
    let log = opts.state.join("kite.log");
    kite_win::service::run(&log, move |control| {
        let kite_win::service::Control { stop, up } = control;
        let stop = async {
            let _ = stop.await;
        };
        block_on(
            async {
                // The DNS rule of a TUN run that was killed survives a reboot; take it away. The
                // kill switch's block stays, for the user to lift: that is what it is for.
                if let Err(e) = tun::restore_keeping_block().await {
                    eprintln!("kite: cleaning up after an earlier run: {e}");
                }
                daemon::run_with(opts, stop, || {
                    let _ = up.running();
                })
                .await
            },
            false,
        )
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn daemon_command(_: &[String], _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the daemon is only available on Linux and Windows",
    ))
}

/// `kite allow USER` (Windows): the user may use the service, besides the group `kite`.
#[cfg(windows)]
fn allow(args: &[String]) -> io::Result<()> {
    let [name] = args else {
        return Err(usage("allow takes one user name"));
    };
    let sid = kite_win::user_sid(name)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no user {name}")))?;
    kite_win::allow_user(&sid)?;
    println!(
        "{name} may use the Kite service. Restart it for this to take effect: sc stop Kite, then sc start Kite"
    );
    Ok(())
}

#[cfg(not(windows))]
fn allow(_: &[String]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "allow is only available on Windows; on Linux add the user to the group kite; on macOS \
         administrators may use the daemon already",
    ))
}

/// `disconnect` and `devices` only make sense against the daemon.
#[cfg(any(unix, windows))]
fn daemon_only(args: &[String], socket: &Path) -> io::Result<()> {
    if args.len() != 1 {
        return Err(usage(format!("{} takes no arguments", args[0])));
    }
    block_on(
        async {
            if args[0] == "devices" {
                client::devices(socket).await
            } else {
                client::disconnect(socket).await
            }
        },
        false,
    )
}

/// `auto-connect [on|off]`, which the daemon keeps.
#[cfg(any(unix, windows))]
fn auto_connect(args: &[String], socket: &Path) -> io::Result<()> {
    block_on(
        client::auto_connect(socket, on_off("auto-connect", args)?),
        false,
    )
}

/// `encrypted-dns [on|off]`, which the daemon keeps.
#[cfg(any(unix, windows))]
fn encrypted_dns(args: &[String], socket: &Path) -> io::Result<()> {
    block_on(
        client::encrypted_dns(socket, on_off("encrypted-dns", args)?),
        false,
    )
}

/// `phone-vpn-only [on|off|go-on]`, which the daemon keeps, but for `go-on`.
#[cfg(any(unix, windows))]
fn steady(args: &[String], socket: &Path) -> io::Result<()> {
    if matches!(args, [a] if a == "go-on") {
        return block_on(client::go_on(socket), false);
    }
    block_on(
        client::steady(socket, on_off("phone-vpn-only", args)?),
        false,
    )
}

/// `block-microsoft [on|off]`, which the daemon keeps.
#[cfg(any(unix, windows))]
fn block_microsoft(args: &[String], socket: &Path) -> io::Result<()> {
    block_on(
        client::block_microsoft(socket, on_off("block-microsoft", args)?),
        false,
    )
}

/// `data [reset | limit GB|off | speed MBPS|off]`, which the daemon keeps.
#[cfg(any(unix, windows))]
fn data_command(args: &[String], socket: &Path) -> io::Result<()> {
    use kite_ipc::Request;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let request = match args[..] {
        [] => None,
        ["reset"] => Some(Request::ResetData {}),
        ["limit", "off"] => Some(Request::SetDataLimit { bytes: None }),
        ["limit", gb] => {
            let bytes = kite_ipc::bytes_from_gb(gb).ok_or_else(|| {
                usage("limit takes a number of GB from 0.001 to 1000000, such as 5 or 0.5, or off")
            })?;
            Some(Request::SetDataLimit { bytes: Some(bytes) })
        }
        ["speed", "off"] => Some(Request::SetSpeedLimit { mbps: None }),
        ["speed", mbps] => Some(Request::SetSpeedLimit {
            mbps: Some(
                mbps.parse()
                    .map_err(|_| usage("speed takes whole Mbps, or off"))?,
            ),
        }),
        _ => return Err(usage("data takes reset, limit GB or speed MBPS")),
    };
    if let Some(Err(why)) = request.as_ref().map(Request::check) {
        return Err(usage(why));
    }
    block_on(client::data(socket, request), false)
}

#[cfg(any(unix, windows))]
fn on_off(command: &str, args: &[String]) -> io::Result<Option<bool>> {
    match args {
        [] => Ok(None),
        [a] if a == "on" => Ok(Some(true)),
        [a] if a == "off" => Ok(Some(false)),
        _ => Err(usage(format!("{command} takes on or off"))),
    }
}

#[cfg(not(any(unix, windows)))]
fn auto_connect(args: &[String], socket: &Path) -> io::Result<()> {
    daemon_only(args, socket)
}

#[cfg(not(any(unix, windows)))]
fn data_command(args: &[String], socket: &Path) -> io::Result<()> {
    daemon_only(args, socket)
}

#[cfg(not(any(unix, windows)))]
fn block_microsoft(args: &[String], socket: &Path) -> io::Result<()> {
    daemon_only(args, socket)
}

#[cfg(not(any(unix, windows)))]
fn steady(args: &[String], socket: &Path) -> io::Result<()> {
    daemon_only(args, socket)
}

#[cfg(not(any(unix, windows)))]
fn encrypted_dns(args: &[String], socket: &Path) -> io::Result<()> {
    daemon_only(args, socket)
}

#[cfg(not(any(unix, windows)))]
fn daemon_only(_: &[String], _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the daemon is only available on Linux and Windows",
    ))
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(unused_variables)
)]
fn block_on<F: std::future::Future<Output = io::Result<()>>>(f: F, tun: bool) -> io::Result<()> {
    let mut rt = tokio::runtime::Builder::new_current_thread();
    // Name lookups; in TUN mode block_in_place also takes a thread from this pool.
    let mut blocking = 4;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if tun {
        // tun2proxy's TCP stack calls block_in_place, which a current_thread runtime refuses.
        rt = tokio::runtime::Builder::new_multi_thread();
        rt.worker_threads(1);
        // Dropping a connection there blocks its thread until the connection's task is done, and
        // that task needs a worker: the worker moves to another thread of this pool for as long
        // as the first one waits. With the pool full the only worker is stuck for good and
        // nothing runs, timers and the stop included, so a flood of connections ending together
        // (a disconnect) could freeze the tunnel. Threads are made when needed and go when idle.
        blocking = 512;
    }
    let rt = rt.enable_all().max_blocking_threads(blocking).build()?;
    let result = rt.block_on(f);
    // A task that does not stop must not keep the tunnel from ending: dropping the runtime would
    // wait for it for ever.
    rt.shutdown_timeout(Duration::from_secs(2));
    result
}

fn usage(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

/// How to reach the relay.
#[derive(Clone, Debug, PartialEq)]
enum Transport {
    Tcp(String),
    /// A phone connected by USB, found through the adb server; the serial picks one of several.
    Usb(Option<String>),
    /// The phone on the same WiFi or hotspot: its address (port 47810 if left out), or None to
    /// find it with mDNS. Becomes a `Tcp` one in [`resolve`].
    Wifi(Option<String>),
    /// As `Wifi(None)`, for the paired phone with this key.
    WifiPhone([u8; kite_relay::noise::KEY_LEN]),
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Transport::Tcp(addr) | Transport::Wifi(Some(addr)) => f.write_str(addr),
            Transport::Usb(_) => f.write_str("usb"),
            Transport::Wifi(None) | Transport::WifiPhone(_) => f.write_str("wifi"),
        }
    }
}

/// An address that dials: a `Wifi` transport becomes the phone's `HOST:PORT`, found with mDNS if
/// none was given. A name is looked up and an mDNS question is asked once, here, so a link that is
/// down later (with the kill switch) never waits on either.
async fn resolve(t: &Transport, store: &store::Store) -> io::Result<Transport> {
    let want = match t {
        Transport::Wifi(Some(addr)) => return Ok(Transport::Tcp(with_default_port(addr))),
        Transport::Wifi(None) => None,
        Transport::WifiPhone(key) => Some(*key),
        t => return Ok(t.clone()),
    };
    match nearby::look(store, want).await? {
        nearby::Nearby::One(at) => Ok(Transport::Tcp(at.to_string())),
        nearby::Nearby::Several(phones) => Err(nearby::several(&phones)),
    }
}

fn with_default_port(addr: &str) -> String {
    let port = kite_relay::wifi::PORT;
    if addr.parse::<SocketAddr>().is_ok() {
        addr.into()
    } else if let Ok(ip) = addr.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        SocketAddr::new(ip, port).to_string()
    } else if addr.contains(':') {
        addr.into()
    } else {
        format!("{addr}:{port}")
    }
}

#[derive(Debug)]
struct Connect {
    transport: Transport,
    listen: SocketAddr,
    tun: bool,
    kill_switch: bool,
}

fn parse_connect(args: &[String]) -> io::Result<Connect> {
    let mut relay = None;
    let mut usb = false;
    let mut wifi: Option<Option<String>> = None;
    let mut serial = None;
    let mut listen = DEFAULT_LISTEN;
    let mut tun = false;
    let mut kill_switch = false;
    let mut it = args.iter().peekable();
    while let Some(flag) = it.next() {
        if flag == "--kill-switch" {
            kill_switch = true;
            continue;
        }
        if flag == "--tun" {
            if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
                return Err(usage("--tun is only available on Linux, macOS and Windows"));
            }
            tun = true;
            continue;
        }
        if flag == "--usb" {
            usb = true;
            continue;
        }
        if flag == "--wifi" {
            // The address is optional: it is whatever follows that is not another option.
            wifi = Some(it.next_if(|a| !a.starts_with("--")).cloned());
            continue;
        }
        if !matches!(flag.as_str(), "--tcp" | "--serial" | "--listen") {
            return Err(usage(format!("unknown option {flag}")));
        }
        let value = it
            .next()
            .ok_or_else(|| usage(format!("{flag} needs a value")))?;
        match flag.as_str() {
            "--tcp" => relay = Some(value.clone()),
            "--serial" => serial = Some(value.clone()),
            _ => listen = value.parse().map_err(|_| usage("--listen takes IP:PORT"))?,
        }
    }
    // Anyone who can reach the proxy uses the phone's connection.
    if !listen.ip().is_loopback() {
        return Err(usage("--listen must be a loopback address"));
    }
    let transport = match (relay, usb, wifi) {
        (Some(addr), false, None) if serial.is_none() => Transport::Tcp(addr),
        (None, true, None) => Transport::Usb(serial),
        (None, false, Some(addr)) if serial.is_none() => Transport::Wifi(addr),
        (None, false, None) => return Err(usage("connect needs --tcp HOST:PORT, --wifi or --usb")),
        (Some(_), false, None) => return Err(usage("--serial only applies to --usb")),
        (None, false, Some(_)) => return Err(usage("--serial only applies to --usb")),
        _ => return Err(usage("use only one of --tcp, --wifi and --usb")),
    };
    if tun && listen != DEFAULT_LISTEN {
        return Err(usage("--listen does not apply to --tun"));
    }
    if kill_switch && !tun {
        return Err(usage("--kill-switch needs --tun"));
    }
    if kill_switch
        && match &transport {
            Transport::Tcp(a) => a.parse::<SocketAddr>().is_err(),
            Transport::Wifi(Some(a)) => {
                a.parse::<SocketAddr>().is_err() && a.parse::<std::net::IpAddr>().is_err()
            }
            _ => false,
        }
    {
        return Err(usage(
            "--kill-switch needs an IP address, not a name, for --tcp and --wifi",
        ));
    }
    Ok(Connect {
        transport,
        listen,
        tun,
        kill_switch,
    })
}

/// `kite connect --foreground`: the tunnel runs in this process, with this user's key and phones.
async fn connect(c: Connect) -> io::Result<()> {
    let store = store::Store::open()?;
    let shared = session::Shared::default();
    shared.dns.set(store.encrypted_dns());
    shared.net.set_steady(store.steady());
    // Off cannot fail, and why on failed is told once the tunnel is up.
    let _ = shared.microsoft.set(store.block_microsoft());
    let relay = c.transport.to_string();
    let params = session::Params {
        transport: c.transport,
        tun: c.tun,
        listen: c.listen,
        kill_switch: c.kill_switch,
    };
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let started = tokio::select! {
        r = session::start(&params, &store, &shared) => r?,
        () = &mut shutdown => return Ok(()),
    };
    let mode = started.mode()?;
    #[cfg(unix)]
    let _status = status::serve(status::Info {
        relay: relay.clone(),
        mode: mode.clone(),
        active: shared.active.clone(),
        started: std::time::Instant::now(),
        net: shared.net.clone(),
    })
    .map_err(|e| eprintln!("kite: status unavailable: {e}"));
    println!("connected to {relay}, {mode}");
    started.serve(&shared, shutdown).await
}

/// Connects to the relay.
async fn dial(
    transport: &Transport,
    tun: bool,
    store: &store::Store,
) -> io::Result<kite_link::Stream> {
    let s = match &resolve(transport, store).await? {
        Transport::Wifi(_) | Transport::WifiPhone(_) => {
            return Err(io::Error::other("the WiFi address was not resolved"))
        }
        Transport::Tcp(relay) => {
            let s = dial_tcp(relay, tun).await?;
            kite_relay::wifi::notice_a_lost_phone(&s)?;
            // Without it a lost phone only shows later.
            #[cfg(windows)]
            let _ = kite_win::give_up_after(&s, kite_relay::wifi::LOST);
            kite_link::Stream::Tcp(s)
        }
        // Over USB the stream is either in memory (direct USB / usbmuxd bridge) or on loopback
        // when talking to an external adb server, so no routing mark or TCP keepalive is needed.
        Transport::Usb(serial) => {
            kite_link::open(
                serial.as_deref(),
                kite_relay::wifi::PORT,
                &store.adb_key_path(),
            )
            .await?
        }
    };
    s.set_nodelay(true)?;
    Ok(s)
}

/// The relay stream after the Noise handshake. yamux runs on this.
type Tunnel = kite_relay::noise::Session<kite_link::Stream>;

/// Pairs with the phone on `transport`: the user types the code the phone shows.
async fn pair(transport: Transport) -> io::Result<()> {
    let store = store::Store::open()?;
    let key = store.key()?;
    let attempt = pair::start(dial(&transport, false, &store).await?, &key).await?;
    let name = pair::fingerprint(&key.public()?).ok_or_else(|| io::Error::other("no BLAKE2s"))?;
    println!("This computer is {name}.");
    println!("Allow it on the phone, then type the 6-digit code the phone shows and press Enter:");
    let phone = attempt.finish(&read_code().await?).await?.key;
    store.add_phone(phone)?;
    println!("paired with phone {}", store::hex(&phone));
    Ok(())
}

/// One line from stdin, within the code's lifetime. A plain thread, so a timeout does not leave
/// the runtime waiting on a blocked read at exit.
async fn read_code() -> io::Result<String> {
    use std::io::BufRead;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let read = std::io::Read::take(std::io::stdin().lock(), 64).read_line(&mut line);
        let _ = tx.send(read.map(|_| line));
    });
    match tokio::time::timeout(pair::CODE_LIFETIME, rx).await {
        Ok(Ok(line)) => line.map(|line| kite_ipc::plain_digits(&line)),
        Ok(Err(_)) => Err(io::Error::other("stdin closed")),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "the code expired")),
    }
}

fn peers(args: &[String]) -> io::Result<()> {
    let store = store::Store::open()?;
    match args {
        [] => {
            let phones = store.phones()?;
            if phones.is_empty() {
                println!("no paired phones; run kite pair");
            }
            for phone in phones {
                println!("{}", store::hex(&phone));
            }
            Ok(())
        }
        [cmd, key] if cmd == "remove" => {
            let phone = store.remove_phone(key)?;
            println!("removed phone {}", store::hex(&phone));
            Ok(())
        }
        _ => Err(usage("peers takes no arguments, or remove KEY")),
    }
}

/// In TUN mode the socket carries the routing mark that keeps it out of the tunnel it carries.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(unused_variables)
)]
async fn dial_tcp(relay: &str, tun: bool) -> io::Result<TcpStream> {
    let connect = async {
        let mut last = io::Error::new(io::ErrorKind::NotFound, "relay name did not resolve");
        for addr in tokio::net::lookup_host(relay).await? {
            let sock = if addr.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            if tun {
                // Every packet to port 53 is taken for DNS, so this socket would loop.
                if addr.port() == 53 {
                    return Err(io::Error::other("TUN mode cannot reach a relay on port 53"));
                }
                // The mark keeps this socket out of the tunnel (Windows: a host route does).
                #[cfg(target_os = "linux")]
                socket2::SockRef::from(&sock).set_mark(route::TABLE)?;
            }
            // A phone that was away for a while is found again at once. Without the rights it takes longer.
            #[cfg(windows)]
            let _ = kite_win::route::forget_neighbor(addr.ip());
            match sock.connect(addr).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(match last.kind() {
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => io::Error::new(
                last.kind(),
                format!(
                    "this computer cannot reach {relay}: it is not on the phone's network (the \
                     same WiFi, or the phone's hotspot), or a VPN on this computer takes the \
                     traffic ({last})"
                ),
            ),
            _ => last,
        })
    };
    tokio::time::timeout(Duration::from_secs(10), connect)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay did not answer"))?
}

async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn restore() -> io::Result<()> {
    tun::restore().await
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
async fn restore() -> io::Result<()> {
    Ok(())
}

/// The daemon's tunnel, or else a `kite connect --foreground` one.
#[cfg(unix)]
async fn status(socket: &Path) -> io::Result<()> {
    match client::status(socket).await {
        Err(e) if e.to_string().contains("daemon is not running") => status::query().await,
        r => r,
    }
}

/// On Windows only the service answers; a `--foreground` tunnel does not.
#[cfg(windows)]
async fn status(socket: &Path) -> io::Result<()> {
    client::status(socket).await
}

#[cfg(not(any(unix, windows)))]
async fn status(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "status is only available on Linux, macOS and Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::{parse_connect, Transport};

    /// TUN mode exists on Linux, macOS and Windows, and so does the kill switch.
    const TUN: bool = cfg!(any(target_os = "linux", target_os = "macos", windows));
    const KILL_SWITCH: bool = TUN;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_connect() {
        let c = parse_connect(&args("--tcp relay.local:7000")).unwrap();
        assert_eq!(c.transport, Transport::Tcp("relay.local:7000".into()));
        assert_eq!(c.listen, "127.0.0.1:1080".parse().unwrap());
        let c = parse_connect(&args("--listen [::1]:9050 --tcp 10.0.0.2:7000")).unwrap();
        assert_eq!(c.listen, "[::1]:9050".parse().unwrap());
        assert!(!c.tun);
        let c = parse_connect(&args("--tun --tcp 10.0.0.2:7000"));
        assert_eq!(c.is_ok_and(|c| c.tun && !c.kill_switch), TUN);
        let c = parse_connect(&args("--tun --kill-switch --usb"));
        assert_eq!(c.is_ok_and(|c| c.kill_switch), KILL_SWITCH);
    }

    #[test]
    fn a_task_that_does_not_stop_does_not_hold_the_runtime() {
        let started = std::time::Instant::now();
        super::block_on(
            async {
                tokio::task::spawn_blocking(|| {
                    std::thread::sleep(std::time::Duration::from_secs(20))
                });
                // Let the blocking task start.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                Ok(())
            },
            false,
        )
        .unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn parses_usb() {
        let c = parse_connect(&args("--usb")).unwrap();
        assert_eq!(c.transport, Transport::Usb(None));
        let c = parse_connect(&args("--usb --serial R5CT1234")).unwrap();
        assert_eq!(c.transport, Transport::Usb(Some("R5CT1234".into())));
    }

    #[test]
    fn parses_wifi() {
        let wifi = |s: &str| parse_connect(&args(s)).map(|c| c.transport);
        assert_eq!(wifi("--wifi").unwrap(), Transport::Wifi(None));
        assert_eq!(
            wifi("--wifi 192.168.43.1").unwrap(),
            Transport::Wifi(Some("192.168.43.1".into()))
        );
        // The address is only what is not another option.
        let c = parse_connect(&args("--wifi --listen 127.0.0.1:9050")).unwrap();
        assert_eq!(c.transport, Transport::Wifi(None));
        assert_eq!(c.listen, "127.0.0.1:9050".parse().unwrap());
        assert!(parse_connect(&args("--wifi --tun --kill-switch")).is_ok() == KILL_SWITCH);
        for bad in [
            "--tcp 10.0.0.2 --tun --kill-switch",
            "--wifi --usb",
            "--wifi a:1 --tcp b:2",
            "--wifi --serial X",
            "--wifi phone.local --tun --kill-switch",
        ] {
            assert!(parse_connect(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn gives_the_wifi_address_the_default_port() {
        use super::with_default_port as port;
        assert_eq!(port("192.168.43.1"), "192.168.43.1:47810");
        assert_eq!(port("192.168.43.1:9"), "192.168.43.1:9");
        assert_eq!(port("phone.local"), "phone.local:47810");
        assert_eq!(port("phone.local:9"), "phone.local:9");
        assert_eq!(port("[fd00::1]"), "[fd00::1]:47810");
        assert_eq!(port("fd00::1"), "[fd00::1]:47810");
    }

    #[test]
    fn takes_global_options_out_of_the_arguments() {
        let mut a = args("connect --socket /tmp/k.sock --foreground --usb");
        assert!(super::take_flag(&mut a, "--foreground"));
        assert_eq!(
            super::take_option(&mut a, "--socket").unwrap(),
            Some("/tmp/k.sock".into())
        );
        assert_eq!(a, args("connect --usb"));
        assert!(!super::take_flag(&mut a, "--foreground"));
        let mut a = args("status --socket");
        assert!(super::take_option(&mut a, "--socket").is_err());
    }

    #[test]
    fn refuses_bad_connect_arguments() {
        for bad in [
            "",
            "--tcp",
            "--tcp a:1 --listen 0.0.0.0:1080",
            "--tcp a:1 --listen 192.168.1.2:1080",
            "--tcp a:1 --listen localhost:1080",
            "--tcp a:1 --udp b:2",
            "--tcp a:1 --tun --listen 127.0.0.1:9050",
            "--tcp a:1 --usb",
            "--tcp a:1 --serial X",
            "--usb --serial",
            "--tcp a:1 --kill-switch",
            "--serial X",
        ] {
            assert!(parse_connect(&args(bad)).is_err(), "{bad}");
        }
        let e = parse_connect(&args("--fast")).unwrap_err().to_string();
        assert!(e.contains("unknown option --fast"), "{e}");
    }
}
