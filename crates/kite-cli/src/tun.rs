//! TUN mode (Linux): every connection and DNS query of this computer goes through the relay.
//! tun2proxy turns the TUN device's packets into streams to the proxy.

use crate::route;
use kite_link::ipfrag::{Device, STACK_MTU};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tun::AbstractDevice;
use tun2proxy::{ArgDns, Args, CancellationToken, Connector};

mod dns_guard;

pub const NAME: &str = "kite0";
const MTU: u16 = 1500;
/// 198.18.0.0/15 is reserved for benchmarking, so it does not clash with a LAN.
const ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The relay serves udpgw on this reserved address (see docs/architecture.md).
const UDPGW: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7300);
/// DNS queries to private resolvers (a LAN router, the systemd-resolved stub) are sent here,
/// as DNS over TCP through the relay.
const DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
/// An address whose route tells which link carries the default route now (a documentation range,
/// never sent anywhere).
const PROBE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
/// How often kite0 checks for a second VPN and takes DNS back after the VPN goes.
const FOLLOW: Duration = Duration::from_secs(2);
const FOLLOW_BACK: Duration = Duration::from_millis(250);
/// A network card carries traffic that the tunnel should, see [`around`].
static AROUND: AtomicBool = AtomicBool::new(false);
const RESOLVECTL: &str = "/usr/bin/resolvectl";
const BUSCTL: &str = "/usr/bin/busctl";

/// Lets the kill switch pass a lookup of the phone and a dial to `relay`. Nothing to do here: the
/// sockets carry the firewall mark that keeps them out of the tunnel and its blackhole.
pub async fn allow(_relay: Option<SocketAddr>, _discovery: bool) -> io::Result<()> {
    Ok(())
}

/// Runs TUN mode until `shutdown` completes or tun2proxy fails. `serve_link` carries the traffic
/// that comes out of `flows` through a tunnel to the relay, until the token it is given is
/// cancelled; that tunnel must bypass the routes set up here, see [`route::TABLE`].
///
/// The device and the rules live as long as this runs, whether or not a tunnel is up. Without the
/// kill switch they go away when it ends. With it they stay when it ends for any reason but
/// `shutdown`, so nothing leaks until the user runs `kite restore`.
pub async fn run<F, Fut>(
    flows: Connector,
    // The relay socket carries a firewall mark here; only Windows needs the address.
    _relay: Option<SocketAddr>,
    kill_switch: bool,
    serve_link: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let mut cfg = tun::Configuration::default();
    cfg.address(ADDR)
        .netmask(Ipv4Addr::new(255, 255, 255, 252))
        .mtu(MTU)
        .up();
    let device = claim(cfg)?;
    let link = device.tun_index().map_err(io::Error::other)?;
    let link = u32::try_from(link).map_err(io::Error::other)?;
    let device = Arc::new(Mutex::new(device));
    // Hold the netfilter socket until route cleanup has finished, including on startup errors.
    let resolver = if resolved_in_use().await? {
        Some(resolver_uid().await?)
    } else if manager_runs_dnsmasq().await? {
        return Err(io::Error::other(
            "NetworkManager's dnsmasq looks names up through the network card, not through the phone; \
             take dns=dnsmasq out of NetworkManager's settings and restart it, or use Proxy mode",
        ));
    } else {
        None
    };
    let _guard = dns_guard::install(resolver, kill_switch)
        .await
        .map_err(|e| io::Error::other(format!("guarding DNS: {e}")))?;
    // The block of a tunnel that was lost: it holds while this starts, and stays if that fails.
    let standing = kill_switch && blocked().await.unwrap_or(true);
    let mut stopped = true;
    tokio::pin!(shutdown);
    let result = async {
        tokio::select! {
            r = async {
                // With the kill switch nothing is taken away first: whatever is there blocks, and stays.
                if !kill_switch { route::restore().await?; }
                route::setup(link, kill_switch).await?;
                if route::card_beside(&route::handle()?, link).await?.is_some() {
                    return Err(io::Error::other(
                        "a network card has a route for a large part of all addresses, which wins over the \
                         tunnel's, so traffic would not enter the tunnel; take that route away or use another \
                         network",
                    ));
                }
                if resolver.is_some() { resolved(NAME, true).await?; }
                io::Result::Ok(())
            } => r?,
            () = &mut shutdown => return Ok(()),
        }
        stopped = false;
        serve(
            Pin::new(device.clone().lock_owned().await),
            link,
            resolver.is_some(),
            flows,
            serve_link,
            shutdown,
            &mut stopped,
        )
        .await
    }
    .await;
    // ipstack aborts its device task on drop. The task can still own the TUN until
    // the executor polls it again. Keep the original claim across this handoff and cleanup.
    let released = wait_for_device(&device).await;
    if kill_switch && !stopped || standing && result.is_err() {
        return result.and(Err(io::Error::other(
            "the tunnel ended; traffic stays blocked until `kite restore`",
        )));
    }
    result.and(released).and(restore_settings().await)
}

/// Whether a kill switch blocks traffic, of this run or of one that ended.
pub async fn blocked() -> io::Result<bool> {
    route::blocked().await
}

async fn wait_for_device<T>(device: &Mutex<T>) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), device.lock())
        .await
        .map(drop)
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TUN worker did not stop"))
}

/// Creates the TUN device. It is not persistent, so the kernel removes it and its routes when this
/// process ends. Creating it fails while another kite holds it, so holding it is also the lock that
/// keeps one kite from touching another one's rules.
fn claim(mut cfg: tun::Configuration) -> io::Result<tun::AsyncDevice> {
    cfg.tun_name(NAME);
    tun::create_as_async(&cfg).map_err(|e| io::Error::other(format!("creating {NAME}: {e}")))
}

/// Deletes rules left behind by a TUN mode run that was killed.
pub async fn restore() -> io::Result<()> {
    let mut cfg = tun::Configuration::default();
    cfg.platform_config(|p| {
        p.ensure_root_privileges(false); // no addresses: the device only serves as the lock
    });
    let _lock = claim(cfg)?;
    restore_settings().await
}

async fn restore_settings() -> io::Result<()> {
    let routes = route::restore().await;
    routes.and(dns_guard::restore().await)
}

async fn serve<F, Fut>(
    device: Pin<OwnedMutexGuard<tun::AsyncDevice>>,
    link: u32,
    follows_dns: bool,
    flows: Connector,
    serve_link: F,
    shutdown: impl Future<Output = ()>,
    stopped: &mut bool,
) -> io::Result<()>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    let mut args = Args::default();
    args.dns(ArgDns::OverTcp)
        .dns_addr(DNS)
        .udpgw_server(UDPGW)
        // Drops AAAA answers. Many phones have no IPv6, and programs try such a target first.
        // IPv6 still enters the tunnel; it just does not leak.
        .ipv6_enabled(false);
    // Without an MSS option in the stack's SYN-ACK the computer sends 536-byte segments.
    args.tcp_mss = Some(MTU - 40);
    crate::flows::limit(&mut args)?;
    let connects = std::sync::Arc::<kite_link::connects::Connects>::default();

    let token = CancellationToken::new();
    let (proxied, tunneled, (), (), ()) = tokio::join!(
        async {
            let r = serve_link(token.clone()).await;
            token.cancel();
            r
        },
        async {
            let r = tun2proxy::run_with(
                Device::new(device, MTU, connects.clone()),
                STACK_MTU,
                args,
                Some(flows),
                Some(crate::flows::answers(connects)),
                token.clone(),
            )
            .await;
            token.cancel();
            r
        },
        async {
            tokio::select! {
                () = shutdown => {
                    *stopped = true;
                    token.cancel();
                }
                () = token.cancelled() => {}
            }
        },
        async {
            if follows_dns {
                tokio::select! {
                    () = follow_dns(link) => {}
                    () = token.cancelled() => {}
                }
            }
        },
        async {
            tokio::select! {
                () = watch_routes(link) => {}
                () = token.cancelled() => {}
            }
        },
    );
    proxied.and(tunneled.map(drop).map_err(io::Error::from))
}

/// Whether this host resolves through systemd-resolved.
async fn resolved_in_use() -> io::Result<bool> {
    let resolv_conf = resolv_conf().await?;
    let nsswitch = tokio::fs::read_to_string("/etc/nsswitch.conf")
        .await
        .unwrap_or_default();
    Ok(uses_resolved(&resolv_conf, &nsswitch))
}

async fn resolv_conf() -> io::Result<String> {
    match tokio::fs::read_to_string("/etc/resolv.conf").await {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        r => r,
    }
}

/// Whether names go to a dnsmasq that NetworkManager runs. It ties each query to the network card, so with the
/// guard up no name would resolve. One that the user runs asks through the routes, and is no obstacle.
async fn manager_runs_dnsmasq() -> io::Result<bool> {
    if !names_servers(&resolv_conf().await?, &["127.0.0.1"]) {
        return Ok(false);
    }
    let mode = run_tool(
        BUSCTL,
        &[
            "--system",
            "--auto-start=no",
            "get-property",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/DnsManager",
            "org.freedesktop.NetworkManager.DnsManager",
            "Mode",
        ],
    )
    .await;
    // No answer: there is no NetworkManager.
    Ok(mode.is_ok_and(|out| out.stdout.trim_ascii() == b"s \"dnsmasq\""))
}

/// systemd-resolved sends each query out of the link that supplied the server (IP_UNICAST_IF), which
/// routing rules cannot redirect. With `on`, give the tunnel link a server and the "~." routing
/// domain so resolved sends every query there; without, take the domain and the default route flag
/// away again, so that resolved sends nothing there. It drops these settings with the link. Without
/// root, resolved asks polkit (see docs/architecture.md).
async fn resolved(link: &str, on: bool) -> io::Result<()> {
    let dns = DNS.to_string();
    // The domain first: until it is back, resolved may send names to the network card's link.
    let steps: &[[&str; 3]] = if on {
        &[
            ["domain", link, "~."],
            ["default-route", link, "true"],
            ["dns", link, dns.as_str()],
        ]
    } else {
        // An empty string clears the list.
        &[["domain", link, ""], ["default-route", link, "false"]]
    };
    for args in steps {
        let out = resolvectl(args).await?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "systemd-resolved refused DNS settings for {link} (run as root or add the polkit \n                 rule from docs/architecture.md): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    Ok(())
}

/// Clears the addresses that the system's resolver keeps. Without systemd-resolved nothing keeps any.
pub async fn forget_names() -> io::Result<()> {
    match resolvectl(&["flush-caches"]).await {
        Ok(out) if !out.status.success() => Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        )),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

async fn resolvectl(args: &[&str]) -> io::Result<std::process::Output> {
    run_tool(RESOLVECTL, args).await
}

async fn resolver_uid() -> io::Result<u32> {
    // Activate resolved on its system bus before asking the bus for the socket owner.
    if !resolvectl(&["dns", NAME]).await?.status.success() {
        return Err(io::Error::other(
            "systemd-resolved could not inspect the tunnel link",
        ));
    }
    let out = run_tool(
        BUSCTL,
        &[
            "--system",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixUser",
            "s",
            "org.freedesktop.resolve1",
        ],
    )
    .await?;
    let uid = std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|s| s.trim().strip_prefix("u "))
        .and_then(|s| s.parse().ok());
    uid.filter(|uid| out.status.success() && *uid != 0)
        .ok_or_else(|| {
            io::Error::other("systemd-resolved needs a dedicated user for DNS protection")
        })
}

async fn run_tool(program: &str, args: &[&str]) -> io::Result<std::process::Output> {
    let run = tokio::process::Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{program} did not answer")))?
}

/// Whether a network card carries traffic now that the tunnel should. The kill switch does not stop it: it only
/// closes the tunnel's own way.
pub fn around() -> bool {
    AROUND.load(Ordering::Relaxed)
}

/// Keeps [`around`] up to date while the tunnel runs.
async fn watch_routes(link: u32) {
    AROUND.store(false, Ordering::Relaxed);
    let Ok(h) = route::handle() else { return };
    loop {
        tokio::time::sleep(FOLLOW).await;
        // A failure to look says nothing.
        let Ok(beside) = route::card_beside(&h, link).await else {
            continue;
        };
        if !AROUND.swap(beside.is_some(), Ordering::Relaxed) && beside.is_some() {
            eprintln!("kite: a network card carries traffic instead of the tunnel");
        }
    }
}

/// While the tunnel runs on a host that resolves through systemd-resolved: while another link (a
/// second VPN) carries the default route and takes every name itself (DNS servers and the `~.`
/// routing domain), kite0 leaves DNS to it, so resolved does not also send every name around it
/// through the phone; kite0 takes DNS back when the VPN goes. A link without `~.` would share the
/// names with the network card's link once kite0 stepped aside, so kite0 keeps DNS then. resolved
/// is checked periodically even if the VPN keeps the same device and route.
async fn follow_dns(link: u32) {
    let mut ours = true;
    // The link that carries the default route and was found to be a VPN.
    let mut vpn_link: Option<(u32, tokio::time::Instant)> = None;
    let mut said = false;
    loop {
        tokio::time::sleep(if ours { FOLLOW } else { FOLLOW_BACK }).await;
        let r = async {
            // A failure to look counts as no VPN: kite0 takes DNS back rather than leave it.
            let looked = async {
                let dev = route::device_to(PROBE).await?;
                let vpn = match dev {
                    Some(d) if d == link => false,
                    Some(d) => match vpn_link {
                        Some((known, checked)) if known == d && checked.elapsed() < FOLLOW => {
                            return Ok(Some((known, checked)));
                        }
                        _ => takes_every_name(d).await?,
                    },
                    None => false,
                };
                io::Result::Ok(
                    dev.filter(|_| vpn)
                        .map(|d| (d, tokio::time::Instant::now())),
                )
            }
            .await;
            let (found, failed) = match looked {
                Ok(found) => (found, None),
                Err(e) => (None, Some(e)),
            };
            vpn_link = found;
            let vpn = found.is_some();
            if vpn == ours {
                resolved(NAME, !vpn).await?;
                ours = !vpn;
            }
            failed.map_or(Ok(()), Err)
        }
        .await;
        match r {
            Ok(()) => said = false,
            Err(e) if !said => {
                eprintln!("kite: following a second VPN's DNS: {e}");
                said = true;
            }
            Err(_) => {}
        }
    }
}

/// Whether resolved sends every name to the link with index `dev` alone: it has DNS servers and the
/// `~.` routing domain.
async fn takes_every_name(dev: u32) -> io::Result<bool> {
    let dev = dev.to_string();
    let servers = resolvectl(&["dns", &dev]).await?;
    if !servers.status.success()
        || !after_link(&String::from_utf8_lossy(&servers.stdout))
            .next()
            .is_some()
    {
        return Ok(false);
    }
    let domains = resolvectl(&["domain", &dev]).await?;
    Ok(domains.status.success()
        && after_link(&String::from_utf8_lossy(&domains.stdout)).any(|d| d == "~."))
}

/// The words after the link in what `resolvectl dns LINK` or `resolvectl domain LINK` prints:
/// `Link 5 (wg0): 10.64.0.1 fd00::1`, `Link 5 (wg0): ~.`, nothing after the colon when there are
/// none.
fn after_link(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .find_map(|l| l.split_once("):"))
        .map_or("", |(_, rest)| rest)
        .split_whitespace()
}

/// Whether name lookups go through systemd-resolved: its stub is the nameserver, or nss-resolve
/// is in the hosts line. Both describe this network namespace, unlike resolved's socket in /run.
fn uses_resolved(resolv_conf: &str, nsswitch: &str) -> bool {
    let stub = names_servers(resolv_conf, &["127.0.0.53", "127.0.0.54"]);
    let nss = nsswitch.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("hosts:") && words.any(|w| w == "resolve")
    });
    stub || nss
}

/// Whether one of `servers` is a nameserver there.
fn names_servers(resolv_conf: &str, servers: &[&str]) -> bool {
    resolv_conf.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("nameserver") && words.next().is_some_and(|s| servers.contains(&s))
    })
}

#[cfg(test)]
mod tests {
    use super::{after_link, names_servers, uses_resolved};

    #[tokio::test(flavor = "current_thread")]
    async fn aborting_the_worker_does_not_immediately_release_its_device() {
        let device = super::Arc::new(super::Mutex::new(()));
        let claim = device.clone().lock_owned().await;
        let worker = tokio::spawn(async move {
            let _claim = claim;
            std::future::pending::<()>().await;
        });
        worker.abort();
        assert!(device.try_lock().is_err());
        super::wait_for_device(&device).await.unwrap();
        assert!(worker.await.unwrap_err().is_cancelled());
    }

    #[test]
    fn reads_the_dns_settings_of_a_link() {
        let words = |text| after_link(text).collect::<Vec<_>>();
        assert_eq!(
            words("Link 5 (wg0): 10.64.0.1 fd00::1\n"),
            ["10.64.0.1", "fd00::1"]
        );
        assert_eq!(
            words("Link 5 (wg0): ~. corp.example\n"),
            ["~.", "corp.example"]
        );
        assert!(words("Link 5 (wg0):\n").is_empty());
        assert!(words("Link 5 (wg0):   \n").is_empty());
        assert!(words("").is_empty());
    }

    #[test]
    fn detects_systemd_resolved() {
        let stub = "# stub\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n";
        let lan = "nameserver 192.168.1.1\n";
        let nss = "passwd: files\nhosts: files mymachines resolve [!UNAVAIL=return] dns\n";
        assert!(uses_resolved(stub, ""));
        assert!(uses_resolved(lan, nss));
        assert!(!uses_resolved(lan, "hosts: files dns\n"));
        assert!(!uses_resolved(
            "# nameserver 127.0.0.53\n",
            "# hosts: resolve\n"
        ));
        assert!(!uses_resolved("", ""));
        assert!(names_servers(
            "search lan\nnameserver 127.0.0.1\n",
            &["127.0.0.1"]
        ));
        assert!(!names_servers(stub, &["127.0.0.1"]));
        assert!(!names_servers("#nameserver 127.0.0.1\n", &["127.0.0.1"]));
    }
}
