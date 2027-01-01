//! TUN mode on Windows: every connection and DNS query of this computer goes through the relay.
//! A Wintun adapter feeds tun2proxy, which turns its packets into streams to the proxy,
//! as on Linux.
//!
//! The adapter is set up the way a network card with the best metric would be, so that a second VPN
//! started on top of it treats it as the computer's way out and sends its own connection to its
//! server through it (see docs/architecture.md, "A second VPN"). What it changes, and `restore` takes
//! all of it back:
//!
//! - The adapter `kite0` (198.18.0.1/30, interface metric 3, DNS 1.1.1.1). It goes away with the
//!   process, or stays without routes until `restore`. Its LUID is kept in `adapter.luid`, for the
//!   GUID of the next one.
//! - A second adapter, of Ethernet type, for VPN clients that leave out virtual ones when they look for
//!   the computer's way out: `kite_win::ethernet`. It has 198.51.100.1/30 and a default route that
//!   loses to every other (with the kill switch only to `kite0`'s, since a client that takes a network card
//!   is blocked then), so only a program that binds to it sends anything on it. That enters the
//!   tunnel beside the packets of `kite0`, which brings the answers, and for that takes packets for
//!   the second address. The adapter is made in the background once the tunnel is up, and goes when
//!   it ends. Without it the tunnel works the same for everybody else.
//! - Default routes on `kite0`, `0.0.0.0/0` through 198.18.0.2 (an address in its /30, so a
//!   VPN that copies the default gateway gets one) and `::/0`, metric 0. With the interface metric of
//!   3 they win over every network card (automatic metrics start at 5) and lose to a second VPN that
//!   sets less, as WireGuard (0) and Windows' IKEv2 (1) do; LAN and other specific routes stay as they
//!   are. The network card's own default route is not touched. If a network card still wins, for
//!   IPv4 or IPv6, the start fails rather than leak.
//! - A host route for the relay when it is reached through the default route, with the next hop it
//!   had before, so the socket to the phone does not enter its own tunnel. A phone on the LAN or
//!   the phone's hotspot needs none. It is written to `tunnel.state` before it is added.
//! - The DNS guard, `kite_win::firewall::guard_dns`, up before the routes: Windows asks the DNS
//!   servers of every adapter at once, each through its own adapter, so DNS is blocked on every
//!   adapter but the tunnel's, other virtual ones (a second VPN) and the loopback, and only the
//!   tunnel's server answers. While a second VPN with DNS servers of its own carries the default
//!   route the adapter offers none, so names go to that VPN's servers alone; it gets 1.1.1.1 back
//!   within two seconds when the VPN goes. A dial-up VPN (IKEv2, SSTP, L2TP) gets its DNS through
//!   the guard while it carries the default route.
//!
//! With the kill switch (opt-in) Windows Filtering Platform filters also block every connection that
//! does not go through the adapter (or another virtual adapter: a second VPN), to this program's
//! relay or on the loopback, see `kite_win::firewall`. A dial-up VPN passes while it was dialled through
//! the tunnel. They go up before the routes do and come off
//! after them, and while the phone is away and the session redials they stay. They belong to no
//! session, so they outlive this process: after a crash or an error of the tunnel traffic stays
//! blocked until `restore`, the next connect or a reboot. Without the kill switch a crash leaves the
//! adapter's routes in place only while the adapter exists, and the DNS guard until the next start
//! or `restore`.
//!
//! Every filter Kite adds only blocks or softly permits, so a second VPN's kill switch keeps
//! blocking whatever it blocks, whether Kite runs or not.

use kite_link::ipfrag::{is_for, sent_from, Device, STACK_MTU};
use kite_win::route::{self, Route};
use kite_win::{dialup, ethernet, firewall};
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tun::AbstractDevice;
use tun2proxy::{ArgDns, Args, CancellationToken, Connector};

pub const NAME: &str = "kite0";
const MTU: u16 = 1500;
/// Bytes of packets that may wait between Windows and the tunnel, each way: a fifth of a second at 150 Mbit/s.
const RING: u32 = 4 << 20;
/// `ERROR_BUFFER_OVERFLOW`, Wintun's answer to a packet that has no room in the ring.
const RING_FULL: i32 = 111;
/// How long to wait then. Windows empties a full ring in some 30 ms at 1 Gbit/s.
const RING_WAIT: Duration = Duration::from_millis(1);
/// How often to wait for the same packet: 3 s at least, and up to 45 s where Windows' timers are coarse.
/// Not a point in time, which a computer that slept would be past.
const RING_WAITS: u32 = 3000;
/// 198.18.0.0/15 is reserved for benchmarking, so it does not clash with a LAN.
const ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The Ethernet adapter's address and its gateway, in TEST-NET-2 (RFC 5737): programs that make up
/// addresses take them from 198.18.0.0/15, where `kite0` is.
const ETHERNET: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const ETHERNET_GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
/// Packets from the Ethernet adapter that wait for the stack; past it they wait in the socket.
const ETHERNET_QUEUE: usize = 64;
/// The relay serves udpgw on this reserved address (see docs/architecture.md).
const UDPGW: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 7300);
/// The adapter's interface metric: below every network card's automatic metric (5 and up), above
/// what a VPN sets for itself (WireGuard 0, Windows' own IKEv2 connection 1), so the VPN wins.
const METRIC: u16 = 3;
/// The default route's next hop: the other address of the adapter's /30.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// DNS queries go here, as DNS over TCP through the relay.
const DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
/// The LUID the adapter had last time, for the next one's GUID. Only a hint: Windows assigns the LUID
/// when it creates the adapter. It stays after `undo`, and is used under the TUN lock.
const LUID: &str = "adapter.luid";
/// How often the adapter is created again because it got another LUID than its GUID was made for.
const REOPENS: usize = 2;
/// How often, and how long apart, an adapter that is still going away is looked at again.
const OLD_LOOKS: usize = 50;
const OLD_LOOK: Duration = Duration::from_millis(100);
/// The comment of the catch-all DNS rule that versions up to 0.1.0-rc.2 added.
const RULE: &str = "kite";
/// What `undo` needs to know: the host route for the relay.
const STATE: &str = "tunnel.state";
/// The state versions up to 0.1.0-rc.2 wrote; it also means their DNS rule may still be there.
const LEGACY_STATE: &str = "tun.state";
/// Addresses whose route tells which adapter carries the traffic now, one in each half of the address
/// space, since a route for a half wins over the default route. Nothing is sent to them. The first is the
/// one that stands for the default route.
const PROBES: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
    IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 1)),
];
/// A route with a shorter prefix than this is no local network: private ones are /8 at most.
const WIDE: u8 = 8;
/// A network card carries traffic that the tunnel should, see [`around`].
static AROUND: AtomicBool = AtomicBool::new(false);
/// How often the adapter's DNS server follows a second VPN coming and going. Most looks only ask for
/// the best route, which takes microseconds.
const FOLLOW: Duration = Duration::from_millis(250);
/// How often the kill switch looks for a network card that came since, which takes milliseconds.
const FOLLOW_CARDS: Duration = Duration::from_secs(2);
/// How often a VPN that has DNS servers is asked again whether it still does, which takes milliseconds.
const FOLLOW_SERVERS: Duration = Duration::from_secs(2);
/// Longest wait for PowerShell: DnsClient can take over 15 s to load, and Disconnect has 30 s.
const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(25);
/// How long the tunnel's tasks get to finish once the tunnel is told to end. Past it they are
/// dropped: with many open connections, or a task that does not answer, a disconnect would
/// otherwise not end.
const TEARDOWN: Duration = Duration::from_secs(4);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The default routes, IPv4 through the gateway and IPv6 on the link.
const DEFAULTS: [(IpAddr, IpAddr); 2] = [
    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V4(GATEWAY)),
    (
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ),
];

/// The routes versions up to 0.1.0-rc.2 used, each half of the address space; `undo` still deletes
/// them.
const HALVES: [(IpAddr, u8); 4] = [
    (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1),
    (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
    (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
];

/// Lets the kill switch pass a dial to `relay`, and with `discovery` this program's mDNS lookup of
/// the phone. The block is replaced in one step, so nothing leaks between the old rules and the new.
pub async fn allow(relay: Option<SocketAddr>, discovery: bool) -> io::Result<()> {
    let luid = route::luid_of_alias(NAME)?
        .ok_or_else(|| io::Error::other("the tunnel adapter is gone"))?;
    firewall::engage(luid, ADDR, relay.map(|a| a.ip().to_canonical()), discovery)
}

/// Runs TUN mode until `shutdown` completes or tun2proxy fails. `serve_link` carries the traffic
/// that comes out of `flows` through a tunnel to the relay, until the token it is given is
/// cancelled. `relay` is the address that tunnel connects to, so it can stay out of the tunnel.
///
/// With `kill_switch`, everything but the tunnel is blocked, and stays so when this ends for any
/// reason but `shutdown`, until `restore`.
pub async fn run<F, Fut>(
    flows: Connector,
    relay: Option<SocketAddr>,
    kill_switch: bool,
    serve_link: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    // A dual-stack connection reports the relay as ::ffff:a.b.c.d; it is a.b.c.d to routes and filters.
    let relay = relay.map(|a| a.ip().to_canonical());
    let _lock = lock()?;
    // tun opens and sets up whatever adapter has the name, before its identity can be checked.
    if let Some(luid) = route::luid_of_alias(NAME)? {
        // An adapter that is going away can be gone by the second question; it is no one else's then.
        let guid = match route::guid_of_luid(luid) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => adapter_guid(luid),
            guid => guid.map_err(at("looking for an old kite0"))?,
        };
        if !is_kites(guid) {
            return Err(io::Error::other(format!(
                "another program has an adapter named {NAME}; rename or remove it"
            )));
        }
    }
    // Whatever a kite that was killed left behind. A block stays for the kill switch to replace
    // atomically; without the kill switch it goes.
    undo(!kill_switch).await?;
    // An Ethernet adapter that was left goes when the new one is made, so that a slow driver does not
    // hold up the tunnel.
    let dir = dir()?;
    let last = last_luid(&dir);
    let device = create(last, open_device)?;
    if device.1.luid != last {
        // Without it the next start only creates the adapter once more.
        if let Err(e) =
            crate::store::write_private(&dir.join(LUID), device.1.luid.to_string().as_bytes())
        {
            eprintln!("kite: {NAME} is not remembered: {e}");
        }
    }
    serve(device, flows, relay, kill_switch, serve_link, shutdown).await
}

/// Windows answers with the same few numbers whatever went wrong, so the error names the step.
fn at(step: &'static str) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{step}: {e}"))
}

/// Deletes what a TUN mode run that was killed left behind. Fails while another one is running.
pub async fn restore() -> io::Result<()> {
    let _lock = lock()?;
    undo(true).await.and(remove_ethernet().await)
}

/// Whether a kill switch blocks traffic, of this run or of one that ended.
pub async fn blocked() -> io::Result<bool> {
    firewall::engaged()
}

/// As `restore`, but a kill switch's block stays: for the service that starts again after a crash,
/// which must not lift what the crashed run put up for the user.
pub async fn restore_keeping_block() -> io::Result<()> {
    let _lock = lock()?;
    undo(false).await.and(remove_ethernet().await)
}

/// Takes the Ethernet adapter away, whoever left it. It has no wire, so nothing leaks while it is
/// there, and it goes last. Another adapter may get its LUID, so it stays if the permit for it cannot
/// be taken back.
async fn remove_ethernet() -> io::Result<()> {
    tokio::task::spawn_blocking(|| {
        firewall::permit_ethernet(None)?;
        ethernet::remove()
    })
    .await?
}

/// An adapter that is closed away from the runtime's worker. Closing one takes Windows up to seconds, and the
/// only worker has the tunnel to end meanwhile: the phone would be left with half a packet. The sender goes
/// after the adapter, which tells the other end that it is closed.
struct Closing<D: Send + 'static>(Option<(D, oneshot::Sender<()>)>);

impl<D: Send + Unpin + 'static> Closing<D> {
    fn open(&mut self) -> io::Result<Pin<&mut D>> {
        self.0
            .as_mut()
            .map(|(adapter, _)| Pin::new(adapter))
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl<D: Send + 'static> Drop for Closing<D> {
    fn drop(&mut self) {
        let adapter = self.0.take();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(move || drop(adapter));
        }
    }
}

impl<D: AsyncRead + Send + Unpin + 'static> AsyncRead for Closing<D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.open()?.poll_read(cx, buf)
    }
}

impl<D: AsyncWrite + Send + Unpin + 'static> AsyncWrite for Closing<D> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.open()?.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.open()?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.open()?.poll_shutdown(cx)
    }
}

/// `kite0`, with what programs send on the Ethernet adapter. Answers go to `kite0` alone.
struct Adapters<D> {
    kite0: D,
    ethernet: Option<mpsc::Receiver<Vec<u8>>>,
    /// Whose turn it is when both have packets.
    ethernet_first: bool,
    /// Windows has not taken the packets of `kite0`'s ring yet, and there is no room for more.
    full: Option<Pin<Box<tokio::time::Sleep>>>,
    /// How often the packet that is being written has waited.
    waits: u32,
}

impl<D> Adapters<D> {
    fn poll_ethernet(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<()> {
        while let Some(packets) = &mut self.ethernet {
            match ready!(packets.poll_recv(cx)) {
                Some(p) if p.len() <= buf.remaining() => {
                    buf.put_slice(&p);
                    return Poll::Ready(());
                }
                Some(_) => {}
                None => self.ethernet = None,
            }
        }
        Poll::Pending
    }
}

impl<D: AsyncRead + Unpin> AsyncRead for Adapters<D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.ethernet_first = !this.ethernet_first;
        if this.ethernet_first && this.poll_ethernet(cx, buf).is_ready() {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(r) = Pin::new(&mut this.kite0).poll_read(cx, buf) {
            return Poll::Ready(r);
        }
        if !this.ethernet_first && this.poll_ethernet(cx, buf).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl<D: AsyncWrite + Unpin> AsyncWrite for Adapters<D> {
    /// `kite0` may take packets for other addresses of the computer, so nothing but answers to the
    /// two adapters is written to it.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !is_for(buf, &[ADDR, ETHERNET]) {
            return Poll::Ready(Ok(buf.len()));
        }
        let this = &mut *self;
        loop {
            if let Some(wait) = &mut this.full {
                ready!(wait.as_mut().poll(cx));
                this.full = None;
            }
            match Pin::new(&mut this.kite0).poll_write(cx, buf) {
                // The stack would take this error, like any other, for the end of the adapter.
                Poll::Ready(Err(e)) if e.raw_os_error() == Some(RING_FULL) => {
                    this.waits += 1;
                    if this.waits > RING_WAITS {
                        eprintln!(
                            "kite: {} Windows takes no more packets from {NAME}",
                            crate::session::stamp()
                        );
                        return Poll::Ready(Err(e));
                    }
                    this.full = Some(Box::pin(tokio::time::sleep(RING_WAIT)));
                }
                r => {
                    this.waits = 0;
                    return r;
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.kite0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.kite0).poll_shutdown(cx)
    }
}

/// Makes the Ethernet adapter and hands what programs send on it to `packets`, until `token` is
/// cancelled. Whoever cancels it removes the adapter after. A failure is said once, and the tunnel
/// goes on without.
async fn serve_ethernet(
    kite0: u64,
    kill_switch: bool,
    packets: mpsc::Sender<Vec<u8>>,
    token: CancellationToken,
) {
    let stop = token.clone();
    let made = tokio::task::spawn_blocking(move || {
        ethernet::create(ETHERNET, ETHERNET_GATEWAY, || stop.is_cancelled())
    });
    let served = async {
        let luid = made.await??;
        let tap = ethernet::Tap::open(ETHERNET)?;
        firewall::permit_ethernet(Some(firewall::Ethernet {
            luid,
            tunnel: kite0,
        }))?;
        route::set_weak_receive(kite0, true)?;
        // The kill switch blocks a client that takes a network card, so this one is to be the first it finds.
        if kill_switch {
            let route = ethernet_route(luid);
            FIRST.store(luid, Ordering::Relaxed);
            route::isolate(luid, u32::from(METRIC) + 1)?;
            route::delete(&route)?;
            route::add(&route, 0)?;
        }
        tokio::task::spawn_blocking(move || {
            let mut buf = vec![0; usize::from(STACK_MTU)];
            while !packets.is_closed() {
                let Some(n) = tap.recv(&mut buf)? else {
                    continue;
                };
                if let Some(packet) = sent_from(&mut buf[..n], ETHERNET) {
                    // An error is the end of the tunnel.
                    let _ = packets.blocking_send(packet.to_vec());
                }
            }
            Ok(())
        })
        .await?
    };
    let ended: io::Result<()> = tokio::select! {
        biased;
        () = token.cancelled() => return,
        r = served => r,
    };
    if let Err(e) = ended {
        eprintln!(
            "kite: no Ethernet adapter, so VPN clients that need one do not see the tunnel: {e}"
        );
    }
    // Nobody reads it any more.
    let _ = route::set_weak_receive(kite0, false);
    let _ = remove_ethernet().await;
}

/// Where the lock and the state live: the daemon's private directory.
fn dir() -> io::Result<PathBuf> {
    let dir = kite_win::data_dir();
    kite_win::private_dir(&dir)?;
    Ok(dir)
}

/// Held for as long as TUN mode runs; it is also what keeps one kite from undoing another one's
/// setup. The system releases it when the process ends, however it ends.
fn lock() -> io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir()?.join("tun.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(io::Error::other("another kite is already running TUN mode"))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// `wintun.dll` next to `kite.exe`, never searched for anywhere else: a program that loads a DLL
/// into an administrator's process by a search path hands that process to whoever can write there.
fn dll() -> io::Result<PathBuf> {
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    if dll.is_file() {
        Ok(dll)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "wintun.dll is not next to kite.exe ({}); the installer puts it there, or run \
                 scripts/fetch-wintun.ps1 for a build from source",
                dll.display()
            ),
        ))
    }
}

// Reusing a GUID on a different LUID can leave Windows reporting NoTraffic after a successful
// Internet probe. NET_LUID stores the type and index above 24 reserved bits.
fn adapter_guid(luid: u64) -> u128 {
    0x6b69_7465_0000_4000_8000_0000_0000_0000 | u128::from(luid >> 24)
}

/// Another GUID of Kite's for the same LUID, in bits that a LUID does not reach. For when Windows does not
/// start an adapter with the first one: it was seen to refuse one for minutes, a while after an adapter
/// that had it was removed.
fn second_guid(luid: u64) -> u128 {
    adapter_guid(luid) | 1 << 40
}

/// Whether an adapter with this GUID was made by Kite, this version or an earlier one.
fn is_kites(guid: u128) -> bool {
    guid >> 48 == adapter_guid(0) >> 48
}

#[derive(Clone, Copy)]
struct Interface {
    luid: u64,
    guid: u128,
}

/// The LUID in the file [`LUID`], or 0 if there is none that a Wintun adapter could have.
fn last_luid(dir: &Path) -> u64 {
    let mut text = String::new();
    let read =
        std::fs::File::open(dir.join(LUID)).and_then(|f| f.take(21).read_to_string(&mut text));
    if read.is_err() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    // Type 53 (proprietary virtual) in the top 16 bits, and nothing in the 24 reserved ones.
    let luid = text.parse().unwrap_or(0);
    if luid >> 48 == 53 && luid & 0xff_ffff == 0 {
        luid
    } else {
        0
    }
}

/// Opens the adapter with the GUID for the LUID it gets, `last` being the first guess. A GUID that no
/// longer fits is tried again before any route or DNS setting, at most [`REOPENS`] times: another
/// program may take the slot in between. When Windows refuses, the [`second_guid`] gets one try.
fn create<T>(
    last: u64,
    mut open: impl FnMut(u128) -> io::Result<(T, u64)>,
) -> io::Result<(T, Interface)> {
    let mut guid_for: fn(u64) -> u128 = adapter_guid;
    let mut refused = false;
    let mut guid = guid_for(last);
    let mut reopens = 0;
    let mut looks = 0;
    loop {
        let (device, luid) = match open(guid) {
            // The one just closed, or the last connection's: Windows takes it away in its own time.
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy && looks < OLD_LOOKS => {
                looks += 1;
                std::thread::sleep(OLD_LOOK);
                continue;
            }
            Err(e) if e.kind() != io::ErrorKind::ResourceBusy && !refused => {
                eprintln!(
                    "kite: {} {e}; trying again with another ID",
                    crate::session::stamp()
                );
                refused = true;
                guid_for = second_guid;
                guid = guid_for(last);
                continue;
            }
            opened => opened?,
        };
        let wanted = guid_for(luid);
        if guid != wanted && reopens < REOPENS {
            drop(device);
            guid = wanted;
            reopens += 1;
            continue;
        }
        if guid != wanted {
            eprintln!("kite: {NAME} keeps moving; Windows may show it without Internet until the next connection");
        }
        return Ok((device, Interface { luid, guid }));
    }
}

fn open_device(guid: u128) -> io::Result<(tun::AsyncDevice, u64)> {
    let dll = dll()?;
    let mut cfg = tun::Configuration::default();
    cfg.tun_name(NAME)
        .address(ADDR)
        .netmask(Ipv4Addr::new(255, 255, 255, 252))
        .mtu(MTU)
        .metric(METRIC)
        .up();
    // Both directions have a ring this size, taken at once. The library's own choice is Wintun's largest.
    cfg.ring_capacity(RING);
    // No DNS server yet: it is set after the DNS guard is up.
    cfg.platform_config(|p| {
        p.wintun_file(dll.as_os_str());
        p.device_guid(guid);
    });
    let device = tun::create_as_async(&cfg)
        .map_err(|e| io::Error::other(format!("creating {NAME}: {e}")))?;
    let index =
        u32::try_from(device.tun_index().map_err(io::Error::other)?).map_err(io::Error::other)?;
    let luid = route::luid_of_index(index).map_err(at("reading kite0's index"))?;
    // tun can open an existing adapter by name instead of creating one with the requested GUID. That
    // GUID then belongs to no adapter, which Windows calls an incorrect parameter (87).
    match route::luid_of_guid(guid) {
        Ok(found) if found == luid => Ok((device, luid)),
        Err(e) if e.kind() != io::ErrorKind::InvalidInput => Err(at("reading kite0's identity")(e)),
        _ => Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            format!("an older {NAME} is still there"),
        )),
    }
}

async fn serve<F, Fut>(
    (device, interface): (tun::AsyncDevice, Interface),
    flows: Connector,
    relay: Option<IpAddr>,
    kill_switch: bool,
    serve_link: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: FnOnce(CancellationToken) -> Fut,
    Fut: Future<Output = io::Result<()>>,
{
    // The block of a tunnel that was lost stays when this start fails: only the user lifts it.
    let standing = kill_switch && blocked().await.unwrap_or(true);
    // Polled from the start, so a signal during setup still ends in a clean restore.
    tokio::pin!(shutdown);
    tokio::select! {
        r = setup(interface, relay, kill_switch) => {
            if let Err(e) = r {
                // A failed start, not a lost tunnel: it restores what it changed.
                let _ = undo(!standing).await;
                return Err(e);
            }
        }
        () = &mut shutdown => return undo(true).await,
    }
    // Set when the user ends the tunnel; any other end leaves the kill switch's block up.
    let stopped = std::cell::Cell::new(false);

    let mut args = Args::default();
    args.dns(ArgDns::OverTcp)
        .dns_addr(DNS)
        .udpgw_server(UDPGW)
        // As on Linux: many phones have no IPv6, and programs try such a target first.
        // IPv6 still enters the tunnel; it just does not leak.
        .ipv6_enabled(false);
    // Without an MSS option in the stack's SYN-ACK the computer sends 536-byte segments.
    args.tcp_mss = Some(MTU - 40);
    crate::flows::limit(&mut args)?;
    let connects = std::sync::Arc::<kite_link::connects::Connects>::default();

    let (packets, ethernet) = mpsc::channel(ETHERNET_QUEUE);
    let (closing, closed) = oneshot::channel();
    let device = Adapters {
        kite0: Closing(Some((device, closing))),
        ethernet: Some(ethernet),
        ethernet_first: false,
        full: None,
        waits: 0,
    };
    let token = CancellationToken::new();
    let work = async {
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
                    stopped.set(true);
                    token.cancel();
                }
                    () = token.cancelled() => {}
                }
            },
            async {
                tokio::select! {
                    // First: once the tunnel ends, nothing may give a VPN its permit back.
                    biased;
                    () = token.cancelled() => {}
                    () = follow_vpn(interface, kill_switch) => {}
                }
            },
            serve_ethernet(interface.luid, kill_switch, packets, token.clone()),
        );
        proxied.and(tunneled.map(drop).map_err(io::Error::from))
    };
    let mut work = Box::pin(work);
    // From the moment the tunnel is told to end, the routes, the DNS rule and the block come off at
    // once, beside the tasks winding down, so the computer is back on its own network whatever
    // those tasks do. The tasks get TEARDOWN, then they are dropped.
    let (result, cleaned) = tokio::join!(
        async {
            tokio::select! {
                r = &mut work => r,
                () = async {
                    token.cancelled().await;
                    tokio::time::sleep(TEARDOWN).await;
                } => Err(io::Error::other("the tunnel did not stop in time and was dropped")),
            }
        },
        async {
            token.cancelled().await;
            let undone = undo(stopped.get() || !kill_switch).await;
            // The network is back by now, so a slow driver is not waited for: the removal goes on by
            // itself, and whatever it leaves goes at the next start.
            if let Ok(Err(e)) = tokio::time::timeout(TEARDOWN, remove_ethernet()).await {
                eprintln!("kite: {e}");
            }
            undone
        },
    );
    // The next tunnel must not find the adapter while it closes: it would take it for its own, and lose it.
    drop(work);
    let _ = tokio::time::timeout(TEARDOWN, closed).await;
    if kill_switch && !stopped.get() {
        return result.and(cleaned).and(Err(io::Error::other(
            "the tunnel ended; traffic stays blocked until `kite restore`",
        )));
    }
    result.and(cleaned)
}

/// The default routes of the tunnel on the adapter with `luid`.
fn tunnel_routes(luid: u64) -> impl Iterator<Item = Route> {
    DEFAULTS.into_iter().map(move |(dest, next_hop)| Route {
        luid,
        dest,
        prefix: 0,
        next_hop,
    })
}

/// The Ethernet adapter while its default route wins over every network card's.
static FIRST: AtomicU64 = AtomicU64::new(0);

/// The default route of the Ethernet adapter with `luid`.
fn ethernet_route(luid: u64) -> Route {
    Route {
        luid,
        dest: Ipv4Addr::UNSPECIFIED.into(),
        prefix: 0,
        next_hop: ETHERNET_GATEWAY.into(),
    }
}

/// The routes of versions up to 0.1.0-rc.2, on-link.
fn legacy_routes(luid: u64) -> impl Iterator<Item = Route> {
    HALVES.into_iter().map(move |(dest, prefix)| Route {
        luid,
        dest,
        prefix,
        next_hop: if dest.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
    })
}

async fn setup(
    Interface { luid, guid }: Interface,
    relay: Option<IpAddr>,
    kill_switch: bool,
) -> io::Result<()> {
    // Before the routes change, so nothing leaks between the two.
    if kill_switch {
        firewall::engage(luid, ADDR, relay, false).map_err(at("turning the kill switch on"))?;
    }
    firewall::guard_dns(luid, None).map_err(at("guarding DNS"))?;
    // The relay's way out, before the tunnel's routes change it. A more specific route (a LAN)
    // keeps winning on its own; a default route, or the halves another VPN put over it, need a host
    // route beside them.
    let bypass = match relay.filter(|ip| !ip.is_loopback()) {
        Some(ip) => {
            let best = route::best_to(ip).map_err(at("finding the way to the phone"))?;
            (best.prefix < 2).then(|| Route {
                luid: best.luid,
                dest: ip,
                prefix: if ip.is_ipv4() { 32 } else { 128 },
                next_hop: best.next_hop,
            })
        }
        None => None,
    };
    State { bypass }.save(STATE)?;
    if let Some(r) = &bypass {
        route::add(r, 1).map_err(at("adding the route to the phone"))?;
    }
    for r in tunnel_routes(luid) {
        match route::add(&r, 0) {
            // No IPv6 on this adapter or this host is the usual reason; the check below fails the
            // start if a network card still carries IPv6.
            Err(e) if r.dest.is_ipv6() => {
                eprintln!("kite: IPv6 is not taken into the tunnel: {e}");
            }
            r => r.map_err(at("adding the tunnel's route"))?,
        }
    }
    if let Err(e) = route::tune_tunnel_interface(luid, GATEWAY) {
        eprintln!("kite: NUD tuning on {NAME} skipped: {e}");
    }
    if let Some((probe, prefix)) = card_beside(luid).map_err(at("checking the tunnel's route"))? {
        let version = if probe.is_ipv4() { "IPv4" } else { "IPv6" };
        return Err(io::Error::other(if prefix == 0 {
            format!(
                "a network card's default route for {version} has a better metric than the tunnel's, so \
                 traffic would not enter the tunnel; set that card's interface metric to automatic \
                 or above {METRIC}"
            )
        } else {
            format!(
                "a network card has a route for a large part of all {version} addresses, which wins over the \
                 tunnel's, so traffic would not enter the tunnel; take that route away or use another network"
            )
        }));
    }
    route::set_dns(guid, &DNS.to_string()).map_err(at("setting kite0's DNS server"))
}

/// The first of [`PROBES`] that a network card carries instead of the tunnel, and its route's prefix.
fn card_beside(tunnel: u64) -> io::Result<Option<(IpAddr, u8)>> {
    for probe in PROBES {
        let best = match route::best_to(probe) {
            Ok(best) => best,
            // No IPv6 route at all: there is no IPv6 to carry.
            Err(_) if probe.is_ipv6() => continue,
            Err(e) => return Err(e),
        };
        if best.luid != tunnel && takes_traffic(best.prefix, route::if_type(best.luid)?) {
            return Ok(Some((probe, best.prefix)));
        }
    }
    Ok(None)
}

/// Whether a route of this prefix takes the tunnel's traffic to the network. On a virtual adapter it is a
/// second VPN's, whose own way out is the tunnel, and an adapter that went away has no type.
fn takes_traffic(prefix: u8, kind: Option<u32>) -> bool {
    prefix < WIDE && kind.is_some_and(|t| route::CARDS.contains(&t))
}

/// Whether a network card carries traffic now that the tunnel should. The kill switch blocks it there.
pub fn around() -> bool {
    AROUND.load(Ordering::Relaxed)
}

/// Who carries the default route, as far as DNS is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    /// The tunnel, a network card or something else: the tunnel's DNS server answers.
    Tunnel,
    /// A second VPN with DNS servers of its own, on a virtual adapter.
    Vpn,
    /// A dial-up VPN (IKEv2, SSTP, L2TP) with this LUID: its DNS passes the guard, and its own DNS
    /// servers, if it has any, answer instead of the tunnel's.
    DialUp(u64, bool),
}

impl Carrier {
    /// What the adapter `best` that carries the default route is, with its IANA type `kind` and
    /// whether it has DNS servers.
    fn of(tunnel: u64, best: u64, kind: Option<u32>, has_dns: bool) -> Self {
        match kind {
            _ if best == tunnel => Self::Tunnel,
            Some(route::DIAL_UP) => Self::DialUp(best, has_dns),
            Some(t) if !route::CARDS.contains(&t) && has_dns => Self::Vpn,
            _ => Self::Tunnel,
        }
    }

    fn offers_dns(self) -> bool {
        matches!(self, Self::Tunnel | Self::DialUp(_, false))
    }

    fn dial_up(self) -> Option<u64> {
        match self {
            Self::DialUp(luid, _) => Some(luid),
            _ => None,
        }
    }
}

/// While the tunnel runs: the adapter offers no DNS server while a second VPN that has DNS servers
/// of its own carries the default route, so that names go to that VPN's servers, not around it; a
/// dial-up VPN's DNS passes the DNS guard while it carries the default route. Such a VPN also passes the
/// kill switch, as long as its own connection goes through the tunnel. A failure to look
/// leaves the DNS settings as they are, takes that permit back, and is said once. It also keeps [`around`] up to date.
async fn follow_vpn(Interface { luid, guid }: Interface, kill_switch: bool) {
    let mut now = Carrier::Tunnel;
    // The adapter last seen to have DNS servers, and when.
    let mut served: Option<(u64, tokio::time::Instant)> = None;
    let mut said = false;
    let mut cards = tokio::time::Instant::now();
    AROUND.store(false, Ordering::Relaxed);
    loop {
        tokio::time::sleep(FOLLOW).await;
        if kill_switch && cards.elapsed() >= FOLLOW_CARDS {
            cards = tokio::time::Instant::now();
            // Tried again next time.
            let _ = firewall::follow_cards(luid, ADDR);
        }
        if let Ok(beside) = card_beside(luid) {
            let was = AROUND.swap(beside.is_some(), Ordering::Relaxed);
            if let (Some((probe, _)), false) = (beside, was) {
                eprintln!(
                    "kite: a network card carries {} traffic instead of the tunnel",
                    if probe.is_ipv4() { "IPv4" } else { "IPv6" }
                );
            }
        }
        let next = route::best_to(PROBES[0]).and_then(|best| {
            let kind = route::if_type(best.luid)?;
            if best.luid == luid || kind.is_none_or(|t| route::CARDS.contains(&t)) {
                served = None;
            } else if !served.is_some_and(|(l, at)| l == best.luid && at.elapsed() < FOLLOW_SERVERS)
            {
                served = route::has_dns_servers(best.luid)?
                    .then(|| (best.luid, tokio::time::Instant::now()));
            }
            Ok(Carrier::of(luid, best.luid, kind, served.is_some()))
        });
        let passed = if kill_switch {
            let through = match next.as_ref().ok().and_then(|n| n.dial_up()) {
                Some(vpn) => dialup::is_vpn_from(vpn, ADDR).map(|yes| yes.then_some(vpn)),
                None => Ok(None),
            };
            let permit = firewall::permit_dial_up(*through.as_ref().unwrap_or(&None));
            through.and(permit)
        } else {
            Ok(())
        };
        let r = match next {
            Ok(next) if next == now => Ok(()),
            Ok(next) => {
                let mut r = Ok(());
                if next.dial_up() != now.dial_up() {
                    r = firewall::guard_dns(luid, next.dial_up());
                }
                if r.is_ok() && next.offers_dns() != now.offers_dns() {
                    let servers = if next.offers_dns() {
                        let _ = route::tune_tunnel_interface(luid, GATEWAY);
                        DNS.to_string()
                    } else {
                        String::new()
                    };
                    r = route::set_dns(guid, &servers);
                }
                if r.is_ok() {
                    now = next;
                }
                r
            }
            Err(e) => Err(e),
        };
        match r.and(passed) {
            Ok(()) => said = false,
            Err(e) if !said => {
                eprintln!("kite: following a second VPN: {e}");
                said = true;
            }
            Err(_) => {}
        }
    }
}

/// Everything TUN mode adds, taken away; what is not there is skipped, so this runs again and
/// again. The first error is returned after the rest has been tried. The kill switch's block, if
/// there is one, is lifted last, and only with `lift`.
async fn undo(lift: bool) -> io::Result<()> {
    let mut first = Ok(());
    let mut note = |r: io::Result<()>| {
        if first.is_ok() {
            first = r;
        }
    };
    // Before the routes: without them the VPN would look for another way to its server.
    note(firewall::permit_dial_up(None));
    // Before the tunnel's, or everything would go to an adapter that nobody reads.
    match FIRST.swap(0, Ordering::Relaxed) {
        0 => {}
        luid => note(route::delete(&ethernet_route(luid))),
    }
    match route::luid_of_alias(NAME) {
        Ok(Some(luid)) => tunnel_routes(luid)
            .chain(legacy_routes(luid))
            .for_each(|r| note(route::delete(&r))),
        Ok(None) => {}
        Err(e) => note(Err(e)),
    }
    for name in [STATE, LEGACY_STATE] {
        match State::load(name) {
            Ok(State { bypass: Some(r) }) => note(route::delete(&r)),
            Ok(_) => {}
            Err(e) => note(Err(e)),
        }
    }
    // Only an earlier version adds the catch-all DNS rule, after it writes its state, and its state
    // goes only once the rule is gone: without the file there is no rule, and no reason to start
    // PowerShell. If the file cannot be checked, look anyway.
    let legacy = dir().and_then(|d| d.join(LEGACY_STATE).try_exists());
    if legacy.unwrap_or(true) {
        note(
            powershell(&format!(
                "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{RULE}' }} | \
                 Remove-DnsClientNrptRule -Force"
            ))
            .await,
        );
    }
    note(firewall::permit_ethernet(None));
    note(firewall::unguard_dns());
    if lift {
        note(firewall::lift());
    }
    if first.is_ok() {
        let dir = dir()?;
        for name in [STATE, LEGACY_STATE] {
            let _ = std::fs::remove_file(dir.join(name));
        }
    }
    first
}

/// What `undo` cannot work out from the system: the host route for the relay. One line,
/// `bypass LUID DESTINATION NEXT_HOP`, or an empty file.
#[derive(Debug, Default, PartialEq)]
struct State {
    bypass: Option<Route>,
}

impl State {
    fn text(&self) -> String {
        self.bypass.map_or_else(String::new, |r| {
            format!("bypass {} {} {}\n", r.luid, r.dest, r.next_hop)
        })
    }

    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let Some(line) = lines.next() else {
            return Some(Self::default());
        };
        let mut words = line.split(' ');
        let ("bypass", Some(luid), Some(dest), Some(hop), None) = (
            words.next()?,
            words.next(),
            words.next(),
            words.next(),
            words.next(),
        ) else {
            return None;
        };
        let (dest, next_hop): (IpAddr, IpAddr) = (dest.parse().ok()?, hop.parse().ok()?);
        if lines.next().is_some() || dest.is_ipv4() != next_hop.is_ipv4() {
            return None;
        }
        Some(Self {
            bypass: Some(Route {
                luid: luid.parse().ok()?,
                dest,
                prefix: if dest.is_ipv4() { 32 } else { 128 },
                next_hop,
            }),
        })
    }

    fn save(&self, name: &str) -> io::Result<()> {
        std::fs::write(dir()?.join(name), self.text())
    }

    /// A missing file is no state; a damaged one is an error, not a guess.
    fn load(name: &str) -> io::Result<Self> {
        match std::fs::read_to_string(dir()?.join(name)) {
            Ok(text) => Self::parse(&text)
                .ok_or_else(|| io::Error::other(format!("{name} is damaged; remove it"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
}

fn system_root() -> io::Result<PathBuf> {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("SystemRoot is not set"))
}

/// Clears the addresses that Windows keeps.
pub async fn forget_names() -> io::Result<()> {
    let run = tokio::process::Command::new(system_root()?.join(r"System32\ipconfig.exe"))
        .arg("/flushdns")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true)
        .status();
    let status = tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ipconfig did not answer"))??;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ipconfig: {status}")))
    }
}

/// Runs a PowerShell command, with the path of the system's own copy and the default module path,
/// so nothing in this process's environment decides what code runs.
async fn powershell(script: &str) -> io::Result<()> {
    let root = system_root()?;
    let exe = root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    // Imported by path: finding a command by name first scans every installed module, which on a
    // fresh profile (a new runner, the service's account) can take longer than POWERSHELL_TIMEOUT.
    let module = root.join(r"System32\WindowsPowerShell\v1.0\Modules\DnsClient");
    let module = module.to_string_lossy().replace('\'', "''");
    let run = tokio::process::Command::new(exe)
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "$ErrorActionPreference = 'Stop'; Import-Module -Name '{module}'; {script}; \
             Clear-DnsClientCache"
        ))
        .env_remove("PSModulePath")
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(POWERSHELL_TIMEOUT, run)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PowerShell did not answer"))??;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "changing the DNS settings failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn only_a_wide_route_of_a_network_card_takes_the_traffic() {
        for card in route::CARDS {
            assert!(takes_traffic(0, Some(card)));
            assert!(takes_traffic(1, Some(card)));
            assert!(!takes_traffic(8, Some(card)), "10.0.0.0/8 is a LAN");
            assert!(!takes_traffic(24, Some(card)));
        }
        // OpenVPN's halves on a virtual adapter, a dial-up VPN, an adapter that is gone.
        for other in [Some(53), Some(route::DIAL_UP), None] {
            assert!(!takes_traffic(1, other));
        }
    }

    /// An adapter that has `left` packets and keeps what is written.
    struct Fake {
        left: usize,
        written: Vec<Vec<u8>>,
        /// How it refuses the next writes, last first.
        refuses: Vec<i32>,
    }

    impl AsyncRead for Fake {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.left == 0 {
                return Poll::Pending;
            }
            self.left -= 1;
            buf.put_slice(b"kite0");
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Fake {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(code) = self.refuses.pop() {
                return Poll::Ready(Err(io::Error::from_raw_os_error(code)));
            }
            self.written.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_slow_close_does_not_hold_up_the_only_worker() {
        use std::sync::mpsc::{channel, Receiver, Sender};

        /// Takes as long to close as another task needs to get its turn.
        struct Slow(Receiver<()>, Sender<bool>);
        impl Drop for Slow {
            fn drop(&mut self) {
                let other_ran = self.0.recv_timeout(Duration::from_secs(5)).is_ok();
                self.1.send(other_ran).unwrap();
            }
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let (other, waits) = channel();
        let (closed, other_ran) = channel();
        let (closing, gone) = oneshot::channel();
        let adapter = Closing(Some((Slow(waits, closed), closing)));
        runtime.spawn(async move {
            tokio::spawn(async move { other.send(()) });
            drop(adapter);
        });
        assert!(other_ran.recv_timeout(Duration::from_secs(10)).unwrap());
        assert!(gone.blocking_recv().is_err());
    }

    #[tokio::test]
    async fn both_adapters_are_read_in_turn_and_either_alone() {
        let (packets, ethernet) = mpsc::channel(8);
        let mut both = Adapters {
            kite0: Fake {
                left: 4,
                written: Vec::new(),
                refuses: Vec::new(),
            },
            ethernet: Some(ethernet),
            ethernet_first: false,
            full: None,
            waits: 0,
        };
        for _ in 0..4 {
            packets.send(b"ether".to_vec()).await.unwrap();
        }
        let mut seen = Vec::new();
        for _ in 0..8 {
            let mut buf = [0; 5];
            both.read_exact(&mut buf).await.unwrap();
            seen.push(buf);
        }
        for pair in seen.chunks(2) {
            assert_ne!(pair[0], pair[1]);
        }
        // The Ethernet adapter went away: that is not the end of the tunnel.
        drop(packets);
        both.kite0.left = 1;
        let mut buf = [0; 5];
        both.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"kite0");
        let more = tokio::time::timeout(Duration::from_millis(50), both.read(&mut buf));
        assert!(more.await.is_err(), "an end of stream");
    }

    #[tokio::test]
    async fn only_answers_to_the_two_adapters_are_written() {
        let mut both = Adapters {
            kite0: Fake {
                left: 0,
                written: Vec::new(),
                refuses: Vec::new(),
            },
            ethernet: None,
            ethernet_first: false,
            full: None,
            waits: 0,
        };
        let to = |ip: [u8; 4]| {
            let mut p = [0u8; 20];
            p[0] = 0x45;
            p[16..].copy_from_slice(&ip);
            p
        };
        for ip in [[192, 168, 1, 5], [127, 0, 0, 1], [198, 51, 100, 2], [0; 4]] {
            both.write_all(&to(ip)).await.unwrap();
        }
        assert!(both.kite0.written.is_empty());
        both.write_all(&to(ADDR.octets())).await.unwrap();
        both.write_all(&to(ETHERNET.octets())).await.unwrap();
        assert_eq!(both.kite0.written.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_ring_is_waited_for_and_a_dead_adapter_is_not() {
        let mut both = Adapters {
            kite0: Fake {
                left: 0,
                written: Vec::new(),
                refuses: Vec::new(),
            },
            ethernet: None,
            ethernet_first: false,
            full: None,
            waits: 0,
        };
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[16..].copy_from_slice(&ADDR.octets());
        // Full for a while, twice: each packet is written once.
        for n in 1..=2 {
            both.kite0.refuses = vec![RING_FULL; RING_WAITS as usize];
            both.write_all(&packet).await.unwrap();
            assert_eq!(both.kite0.written.len(), n);
        }
        // Whoever waits can be told to stop.
        both.kite0.refuses = vec![RING_FULL; 1000];
        let stopped = tokio::time::timeout(Duration::from_millis(20), both.write_all(&packet));
        assert!(stopped.await.is_err());
        // Full for ever.
        both.kite0.refuses = vec![RING_FULL; 2 * RING_WAITS as usize];
        let end = both.write_all(&packet).await.unwrap_err();
        assert_eq!(end.raw_os_error(), Some(RING_FULL));
        // Gone while it waits (ERROR_HANDLE_EOF), last first.
        (both.full, both.waits) = (None, 0);
        both.kite0.refuses = vec![38, RING_FULL];
        let end = both.write_all(&packet).await.unwrap_err();
        assert_eq!(end.raw_os_error(), Some(38));
        assert_eq!(both.kite0.written.len(), 2);
    }

    /// With a real adapter and the smallest ring that Wintun has, which is full all the time.
    #[tokio::test]
    #[ignore = "needs an administrator and the path of wintun.dll in WINTUN_DLL; CI runs it"]
    async fn wintuns_full_ring_does_not_end_the_tunnel() {
        let dll = std::env::var_os("WINTUN_DLL").unwrap();
        let mut cfg = tun::Configuration::default();
        cfg.tun_name("kite-ring")
            .address(ADDR)
            .netmask(Ipv4Addr::new(255, 255, 255, 252))
            .mtu(MTU)
            .up();
        cfg.ring_capacity(128 << 10);
        cfg.platform_config(|p| {
            p.wintun_file(&dll);
        });
        let mut both = Adapters {
            kite0: tun::create_as_async(&cfg).unwrap(),
            ethernet: None,
            ethernet_first: false,
            full: None,
            waits: 0,
        };
        // UDP to the adapter's own address, to a port where nobody listens.
        let mut packet = vec![0u8; 1400];
        packet[..4].copy_from_slice(&[0x45, 0, 0x05, 0x78]);
        (packet[8], packet[9]) = (64, 17);
        packet[12..16].copy_from_slice(&GATEWAY.octets());
        packet[16..20].copy_from_slice(&ADDR.octets());
        packet[23] = 9;
        packet[24..26].copy_from_slice(&1380u16.to_be_bytes());
        let mut refused = None;
        for _ in 0..100_000 {
            if let Err(e) = both.kite0.write_all(&packet).await {
                refused = e.raw_os_error();
                break;
            }
        }
        assert_eq!(refused, Some(RING_FULL), "the ring was never full");
        for _ in 0..50_000 {
            both.write_all(&packet).await.unwrap();
        }
    }

    const A: u64 = 0x0035_0080_0400_0000;
    const B: u64 = 0x0035_0080_0300_0000;
    const C: u64 = 0x0035_0080_0200_0000;

    /// Creates the adapter while Windows hands out `slots`; the GUIDs asked for, and the result.
    fn created(last: u64, slots: &[u64]) -> (Vec<u128>, Interface) {
        let mut asked = Vec::new();
        let mut slots = slots.iter();
        let (device, interface) = create(last, |guid| {
            asked.push(guid);
            Ok((guid, *slots.next().expect("one open too many")))
        })
        .unwrap();
        assert!(slots.next().is_none());
        // DNS goes to the adapter that is open.
        assert_eq!(interface.guid, device);
        (asked, interface)
    }

    #[test]
    fn a_foreign_adapter_is_not_taken_for_kites() {
        assert!(is_kites(adapter_guid(A)) && is_kites(adapter_guid(u64::MAX)));
        // The one GUID of versions up to 0.1.0-rc.2.
        assert!(is_kites(0x6b69_7465_0000_4000_8000_0a11_2233_4455));
        for other in [0, 0x6b69_7465_0000_4000_8001_0000_3500_8004, u128::MAX] {
            assert!(!is_kites(other), "{other:x}");
        }
    }

    #[test]
    fn the_guid_follows_the_slot_the_adapter_gets() {
        let (none, a, b, c) = (
            adapter_guid(0),
            adapter_guid(A),
            adapter_guid(B),
            adapter_guid(C),
        );
        assert!(none != a && a != b && b != c);
        for (last, slots, guids) in [
            // The first start, and one where the slot was remembered.
            (0, &[A, A][..], &[none, a][..]),
            (A, &[A], &[a]),
            // The slot moved once, and twice.
            (A, &[B, B], &[a, b]),
            (A, &[B, C, C], &[a, b, c]),
        ] {
            let (asked, interface) = created(last, slots);
            assert_eq!(asked, guids);
            assert_eq!(interface.luid, *slots.last().unwrap());
            assert_eq!(interface.guid, adapter_guid(interface.luid));
        }
    }

    #[test]
    fn an_adapter_that_keeps_moving_is_used_as_it_is() {
        let (asked, interface) = created(A, &[B, C, A]);
        assert_eq!(asked.len(), 1 + REOPENS);
        assert_eq!((interface.luid, interface.guid), (A, adapter_guid(C)));
    }

    #[test]
    fn an_older_adapter_is_waited_for() {
        let mut asked = Vec::new();
        let (_, interface) = create(B, |guid| {
            asked.push(guid);
            match asked.len() {
                1 => Ok(((), A)),
                2 | 3 => Err(io::ErrorKind::ResourceBusy.into()),
                _ => Ok(((), A)),
            }
        })
        .unwrap();
        // Asked again for the same GUID, not for another one.
        assert_eq!(asked[1..], [adapter_guid(A); 3]);
        assert_eq!((interface.luid, interface.guid), (A, adapter_guid(A)));
    }

    #[test]
    fn a_refused_guid_is_replaced_by_the_second_one() {
        assert!(is_kites(second_guid(A)) && is_kites(second_guid(u64::MAX)));
        // Refused at the first open, and at the reopen for the slot it got. The slot moves in between.
        for (last, free) in [(A, 0), (0, 1)] {
            let mut asked = Vec::new();
            let (device, interface) = create(last, |guid| {
                asked.push(guid);
                match asked.len() {
                    n if n <= free => Ok((guid, A)),
                    n if n == free + 1 => Err(io::Error::other("refused")),
                    _ => Ok((guid, B)),
                }
            })
            .unwrap();
            assert_eq!(asked[free], adapter_guid(A));
            assert_eq!(asked[free + 1..], [second_guid(last), second_guid(B)]);
            assert_eq!((device, interface.guid), (second_guid(B), second_guid(B)));
            assert_eq!(interface.luid, B);
        }
    }

    #[test]
    fn a_guid_that_is_refused_twice_is_an_error() {
        let mut opens = 0;
        let result = create(0, |_| {
            opens += 1;
            if opens == 1 {
                Ok(((), A))
            } else {
                Err(io::Error::other("adapter unavailable"))
            }
        });
        assert!(result.is_err());
        assert_eq!(opens, 3);
    }

    #[test]
    fn only_a_wintun_luid_is_taken_from_the_file() {
        let dir = std::env::temp_dir().join(format!("kite-luid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(LUID);
        assert_eq!(last_luid(&dir), 0, "no file");
        crate::store::write_private(&file, A.to_string().as_bytes()).unwrap();
        assert_eq!(last_luid(&dir), A, "kept across a restart");
        crate::store::write_private(&file, B.to_string().as_bytes()).unwrap();
        assert_eq!(last_luid(&dir), B, "replaced");
        let wifi = (71u64 << 48).to_string();
        let reserved = (A | 1).to_string();
        let huge = "9".repeat(1 << 20);
        let padded = format!("{A}\n");
        let signed = format!("+{A}");
        for bad in [
            "",
            "0",
            "1",
            "x",
            " ",
            "99999999999999999999",
            "-1",
            &wifi,
            &reserved,
            &huge,
            &padded,
            &signed,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(last_luid(&dir), 0, "{:.30}", bad);
        }
        std::fs::write(&file, [0xff; 8]).unwrap();
        assert_eq!(last_luid(&dir), 0, "not text");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(last_luid(&dir), 0, "a directory");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_state_survives_a_round_trip() {
        let v4 = Route {
            luid: 1_689_399_632_855_040,
            dest: "203.0.113.9".parse().unwrap(),
            prefix: 32,
            next_hop: "192.168.1.1".parse().unwrap(),
        };
        let v6 = Route {
            dest: "2001:db8::9".parse().unwrap(),
            prefix: 128,
            next_hop: "fe80::1".parse().unwrap(),
            ..v4
        };
        for r in [v4, v6] {
            let state = State { bypass: Some(r) };
            assert_eq!(State::parse(&state.text()), Some(state));
        }
        assert_eq!(State::parse(""), Some(State::default()));
        assert_eq!(State::default().text(), "");
    }

    #[test]
    fn a_damaged_state_is_refused() {
        for bad in [
            "bypass",
            "bypass 1 203.0.113.9",
            "bypass x 203.0.113.9 192.168.1.1",
            "bypass 1 not-an-ip 192.168.1.1",
            "bypass 1 203.0.113.9 fe80::1",
            "bypass 1 203.0.113.9 192.168.1.1 extra",
            "bypass 1 203.0.113.9 192.168.1.1\nbypass 2 203.0.113.9 192.168.1.1\n",
            "route 1 203.0.113.9 192.168.1.1",
        ] {
            assert_eq!(State::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn dns_follows_the_adapter_that_carries_the_default_route() {
        let (tunnel, other) = (7, 9);
        let of = |kind, dns| Carrier::of(tunnel, other, Some(kind), dns);
        assert_eq!(Carrier::of(tunnel, tunnel, Some(53), true), Carrier::Tunnel);
        // A VPN's adapter with its own DNS servers takes DNS over; without them the tunnel keeps it.
        assert_eq!(of(53, true), Carrier::Vpn);
        assert_eq!(of(53, false), Carrier::Tunnel);
        // A network card never does, whatever DNS servers it has.
        for card in route::CARDS {
            assert_eq!(of(card, true), Carrier::Tunnel);
        }
        assert_eq!(Carrier::of(tunnel, other, None, true), Carrier::Tunnel);
        // A dial-up VPN gets its DNS through the guard, and answers if it has servers.
        assert_eq!(of(23, true), Carrier::DialUp(other, true));
        assert!(!of(23, true).offers_dns() && of(23, false).offers_dns());
        assert_eq!(of(23, false).dial_up(), Some(other));
        assert!(Carrier::Tunnel.offers_dns() && !Carrier::Vpn.offers_dns());
        assert_eq!(Carrier::Vpn.dial_up(), None);
    }

    #[test]
    fn the_tunnel_is_the_default_route_of_each_family() {
        let routes: Vec<_> = tunnel_routes(7).collect();
        assert_eq!(routes.len(), 2);
        assert!(routes
            .iter()
            .all(|r| r.prefix == 0 && r.luid == 7 && r.dest.is_unspecified()));
        // A VPN that copies the default gateway for its server's host route needs an address, and
        // one that is on the adapter's /30.
        let v4 = routes.iter().find(|r| r.dest.is_ipv4()).unwrap();
        assert_eq!(v4.next_hop, IpAddr::V4(GATEWAY));
        assert_eq!(GATEWAY.octets()[..3], ADDR.octets()[..3]);
        assert_eq!(GATEWAY.octets()[3] & !3, ADDR.octets()[3] & !3);
        assert_ne!(GATEWAY, ADDR);
        let v6 = routes.iter().find(|r| r.dest.is_ipv6()).unwrap();
        assert!(v6.next_hop.is_unspecified() && v6.next_hop.is_ipv6());
        // The routes of earlier versions are still known, for `undo`.
        assert!(legacy_routes(7).all(|r| r.prefix == 1));
    }
}
