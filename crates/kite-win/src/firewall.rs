//! Windows Filtering Platform filters of TUN mode, in two sets with a sublayer each.
//!
//! The kill switch blocks everything the tunnel does not carry. Its sublayer (`Kite kill switch`,
//! the highest weight) holds, on the ALE connect and receive layers for IPv4 and IPv6, a block
//! filter for everything and permit filters on top of it. The outbound transport layers, which see each
//! packet, have those of the connect layers without the program. The permits are for:
//!
//! - loopback, where the proxy that feeds the tunnel listens;
//! - the tunnel adapter itself, and any other virtual adapter: a second VPN started on top of the
//!   tunnel hands its packets to its own adapter, and its own connection to its server then goes
//!   through the tunnel (or is blocked here, if it tries the network card);
//! - Kite's Ethernet adapter while there is one ([`permit_ethernet`]): it has no wire, and what is
//!   sent on it enters the tunnel. It is of the type that is blocked, so it is named by its LUID;
//! - a dial-up VPN that was dialled through the tunnel ([`permit_dial_up`]), also by its LUID: PPPoE, the
//!   computer's own Internet, has the same type;
//! - this program's own connection to the relay, by application and address;
//! - DHCP and, for IPv6, neighbour discovery, so the link to the router or the phone stays up.
//!
//! What this computer passes on for others (devices that share its Internet, virtual machines) goes through
//! none of these layers. On the forwarding layers a block names the network cards, so that it does not leave
//! past the tunnel; what comes from the tunnel passes, and so does what goes anywhere else.
//!
//! The DNS guard blocks DNS (UDP and TCP port 53) on every adapter but the loopback, the tunnel
//! adapter, Kite's Ethernet adapter, other virtual adapters (a second VPN) and, while it carries the
//! default route, a dial-up VPN: Windows asks the DNS servers of every adapter, each through its own adapter, so without it
//! a LAN or ISP resolver (a network card's, a PPPoE connection's) would see the names the computer
//! looks up. Its sublayer has the lowest weight.
//!
//! Every permit is a soft one (no `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`), so a block of another
//! program, a second VPN's kill switch say, still blocks what Kite permits; Kite only ever adds
//! blocks to what others decide.
//!
//! The filters belong to no session and are not persistent: they stay when this process ends, a
//! crash included, so the block holds until [`lift`] deletes it (`kite disconnect`, `kite restore`,
//! the next connect), and the system drops them when the filtering engine stops, so a reboot never
//! leaves the computer offline. Only the permit for a dial-up VPN ends with this process: nobody would
//! see any more where that VPN goes.
//!
//! Connections that were already open when the block went up are blocked too: WFP decides on them again,
//! with their next packet, when the filters change.

pub mod microsoft;

use crate::{check, wide};
use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, MutexGuard, PoisonError};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_INTERFACE_TYPE, FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
    FWPM_CONDITION_IP_FORWARD_INTERFACE, FWPM_CONDITION_IP_LOCAL_INTERFACE,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
    FWPM_CONDITION_IP_PHYSICAL_ARRIVAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6, FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6, FWPM_SESSION0, FWPM_SUBLAYER0, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_RANGE,
    FWP_RANGE0, FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_VALUE0,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

/// `RPC_S_SERVER_UNAVAILABLE`, `EPT_S_NOT_REGISTERED`: the filtering engine is not running.
const ENGINE_DOWN: [i32; 2] = [1722, 1753];

/// A set of filters in a sublayer of its own, put up and taken down in one transaction.
struct Set {
    /// The sublayer is `base | 0xffff`, the filters `base | index`. Fixed so that a later run finds
    /// what an earlier one left.
    base: u128,
    name: &'static str,
    weight: u16,
    /// The filters that let Kite's Ethernet adapter pass.
    ethernet: fn(Ethernet) -> Vec<Spec>,
}

const KILL_SWITCH: Set = Set {
    base: 0x6b69_7465_0000_4000_8000_6b69_6c6c_0000,
    name: "Kite kill switch",
    weight: u16::MAX,
    ethernet: |ethernet| ethernet_specs(ethernet, &LAYERS, &[]),
};

const DNS_GUARD: Set = Set {
    base: 0x6b69_7465_0000_4000_8000_646e_7300_0000,
    name: "Kite DNS guard",
    // Last: a program that permits its own DNS with a hard permit is not overridden.
    weight: 1,
    ethernet: |ethernet| {
        let dns = [
            Cond::Protocol(UDP),
            Cond::Protocol(TCP),
            Cond::RemotePort(DNS_PORT),
        ];
        ethernet_specs(ethernet, &[Layer::Connect4, Layer::Connect6], &dns)
    },
};

/// More than [`specs`] ever returns; removing a set tries this many keys.
const MAX_FILTERS: u32 = 64;
/// The filters for the Ethernet adapter are numbered from here, behind all others.
const ETHERNET_FILTERS: u32 = 56;

/// The filters for what is passed on are numbered from here up to [`ETHERNET_FILTERS`].
const FORWARD_FILTERS: u32 = 52;
/// More network cards than a computer has.
const MAX_CARDS: usize = 32;

static ETHERNET: Mutex<Option<Ethernet>> = Mutex::new(None);

/// The network cards that the kill switch names. One that was there stays until the switch is lifted, a dialled
/// connection until it ends.
static CARDS_NAMED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The LUIDs of Kite's Ethernet adapter and of the tunnel adapter, which brings its answers.
#[derive(Clone, Copy)]
pub struct Ethernet {
    pub luid: u64,
    pub tunnel: u64,
}

/// The dial-up VPN that passes the kill switch, and the session that owns its filters: they go when it is
/// closed. No other session may delete them, nor the sublayer they are in, so this is empty while the kill
/// switch is replaced or lifted.
static DIAL_UP: Mutex<Option<(u64, Engine)>> = Mutex::new(None);

const TCP: u8 = 6;
const UDP: u8 = 17;
const DNS_PORT: u16 = 53;
/// `IF_TYPE_PROP_VIRTUAL`: the kind of adapter a VPN or a TUN proxy makes (Wintun, WireGuard,
/// TAP-Windows, OpenVPN DCO).
const VIRTUAL: u32 = 53;
const MDNS_PORT: u16 = 5353;
const ICMPV6: u8 = 58;
/// ICMPv6 that keeps an IPv6 link up: multicast listener discovery (130 to 132, 143) and neighbour
/// discovery (133 to 137: router and neighbour solicitation and advertisement, redirect).
const LINK_TYPES: [(u16, u16); 2] = [(130, 137), (143, 143)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layer {
    Connect4,
    Connect6,
    Recv4,
    Recv6,
    /// Every packet that goes out, not only the first of a connection.
    Send4,
    Send6,
    /// What is passed on for others.
    Forward4,
    Forward6,
}

impl Layer {
    fn key(self) -> GUID {
        match self {
            Self::Connect4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Self::Connect6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Self::Recv4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Self::Recv6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            Self::Send4 => FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            Self::Send6 => FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            Self::Forward4 => FWPM_LAYER_IPFORWARD_V4,
            Self::Forward6 => FWPM_LAYER_IPFORWARD_V6,
        }
    }
}

/// What a filter matches on; all of a filter's conditions must hold.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Cond {
    Loopback,
    /// Traffic on the adapter with this LUID.
    Interface(u64),
    /// Traffic on an adapter of this IANA type. Several of these in one filter mean any of them.
    InterfaceType(u32),
    /// What comes in on the adapter with this LUID, when Windows judges a connection again at an answer.
    ArrivesOn(u64),
    /// The same, for an adapter of this IANA type.
    ArrivesOnType(u32),
    /// Passed on to any of the adapters with these LUIDs.
    PassedTo(Vec<u64>),
    /// Passed on from the adapter with this LUID.
    PassedFrom(u64),
    /// This executable.
    Program,
    Remote(IpAddr),
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    /// For ICMP the local port holds the message type.
    IcmpType(u16, u16),
}

impl Cond {
    /// The adapter rule for the answers to what goes out on it. For those Windows names no way out.
    fn answers(&self) -> Option<[Self; 2]> {
        match *self {
            Self::Interface(luid) => Some([self.clone(), Self::ArrivesOn(luid)]),
            Self::InterfaceType(t) => Some([self.clone(), Self::ArrivesOnType(t)]),
            _ => None,
        }
    }

    fn is_answer(&self) -> bool {
        matches!(self, Self::ArrivesOn(_) | Self::ArrivesOnType(_))
    }
}

const LAYERS: [Layer; 6] = [
    Layer::Connect4,
    Layer::Connect6,
    Layer::Recv4,
    Layer::Recv6,
    Layer::Send4,
    Layer::Send6,
];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Spec {
    layer: Layer,
    permit: bool,
    conds: Vec<Cond>,
}

/// Every filter, in the order their keys are numbered.
fn specs(tunnel: u64, relay: Option<IpAddr>, discovery: bool) -> Vec<Spec> {
    // WFP sees a connection to ::ffff:a.b.c.d on the IPv4 layers, as a.b.c.d.
    let relay = relay.map(|ip| ip.to_canonical());
    let mut out = Vec::new();
    let mut add = |layer, permit, conds: Vec<Cond>| {
        out.push(Spec {
            layer,
            permit,
            conds,
        });
    };
    for (connect, recv, v6) in [
        (Layer::Connect4, Layer::Recv4, false),
        (Layer::Connect6, Layer::Recv6, true),
    ] {
        for layer in [connect, recv] {
            add(layer, false, vec![]);
            add(layer, true, vec![Cond::Loopback]);
            add(layer, true, vec![Cond::Interface(tunnel)]);
            add(layer, true, vec![Cond::InterfaceType(VIRTUAL)]);
        }
        for adapter in [Cond::Interface(tunnel), Cond::InterfaceType(VIRTUAL)] {
            add(
                connect,
                true,
                adapter.answers().into_iter().flatten().collect(),
            );
        }
        if let Some(ip) = relay.filter(|ip| ip.is_ipv6() == v6 && !ip.is_loopback()) {
            add(connect, true, vec![Cond::Program, Cond::Remote(ip)]);
        }
        // Looking the phone up again: this program's mDNS question to the group and the direct
        // answers, which come from port 5353. Nothing else of this program passes on these.
        if discovery && !v6 {
            let group = IpAddr::from([224, 0, 0, 251]);
            add(
                connect,
                true,
                vec![
                    Cond::Program,
                    Cond::Protocol(UDP),
                    Cond::Remote(group),
                    Cond::RemotePort(MDNS_PORT),
                ],
            );
            add(
                recv,
                true,
                vec![
                    Cond::Program,
                    Cond::Protocol(UDP),
                    Cond::RemotePort(MDNS_PORT),
                ],
            );
        }
        // DHCP: the client sends from port 68 (546) to port 67 (547) and is answered the other way.
        let (client, server) = if v6 { (546, 547) } else { (68, 67) };
        add(
            connect,
            true,
            vec![
                Cond::Protocol(UDP),
                Cond::LocalPort(client),
                Cond::RemotePort(server),
            ],
        );
        add(
            recv,
            true,
            vec![
                Cond::Protocol(UDP),
                Cond::LocalPort(client),
                Cond::RemotePort(server),
            ],
        );
        if v6 {
            for layer in [connect, recv] {
                for (low, high) in LINK_TYPES {
                    add(
                        layer,
                        true,
                        vec![Cond::Protocol(ICMPV6), Cond::IcmpType(low, high)],
                    );
                }
            }
        }
    }
    // The same once more for each packet that goes out. It does not say which program it is from.
    let sent: Vec<_> = out
        .iter()
        .filter_map(|spec| {
            let layer = match spec.layer {
                Layer::Connect4 => Layer::Send4,
                Layer::Connect6 => Layer::Send6,
                _ => return None,
            };
            if spec.conds.iter().any(Cond::is_answer) {
                return None;
            }
            let mut conds = spec.conds.clone();
            conds.retain(|c| *c != Cond::Program);
            Some(Spec {
                layer,
                conds,
                ..*spec
            })
        })
        .collect();
    out.extend(sent);
    out
}

/// Lets the Ethernet adapter pass on `layers`, for what matches `more`. The answers to what it
/// sends come in on the tunnel adapter.
fn ethernet_specs(ethernet: Ethernet, layers: &[Layer], more: &[Cond]) -> Vec<Spec> {
    let mut out = Vec::new();
    for &layer in layers {
        let mut add = |conds: &[Cond]| {
            out.push(Spec {
                layer,
                permit: true,
                conds: [conds, more].concat(),
            });
        };
        add(&[Cond::Interface(ethernet.luid)]);
        if matches!(layer, Layer::Connect4 | Layer::Connect6) {
            add(&[
                Cond::Interface(ethernet.luid),
                Cond::ArrivesOn(ethernet.tunnel),
            ]);
        }
    }
    out
}

/// Nothing is passed on to `cards`, except what came out of the tunnel (someone who shares the tunnel itself).
fn forward_specs(tunnel: u64, cards: &[u64]) -> Vec<Spec> {
    if cards.is_empty() {
        return Vec::new();
    }
    let spec = |layer, permit, cond| Spec {
        layer,
        permit,
        conds: vec![cond],
    };
    [Layer::Forward4, Layer::Forward6]
        .into_iter()
        .flat_map(|layer| {
            [
                spec(layer, false, Cond::PassedTo(cards.to_vec())),
                spec(layer, true, Cond::PassedFrom(tunnel)),
            ]
        })
        .collect()
}

/// The DNS guard: a block for DNS on each layer, and permits for DNS on the loopback, the tunnel
/// adapter `tunnel`, virtual adapters and the dial-up adapter `dial_up`. Conditions on the same
/// field are alternatives, on different fields all must hold.
fn dns_specs(tunnel: u64, dial_up: Option<u64>) -> Vec<Spec> {
    let dns = [
        Cond::Protocol(UDP),
        Cond::Protocol(TCP),
        Cond::RemotePort(DNS_PORT),
    ];
    let mut out = Vec::new();
    for layer in [Layer::Connect4, Layer::Connect6] {
        let mut adapters = vec![Cond::Interface(tunnel), Cond::InterfaceType(VIRTUAL)];
        adapters.extend(dial_up.map(Cond::Interface));
        let mut ways = vec![vec![Cond::Loopback]];
        for adapter in adapters {
            ways.extend(adapter.answers().map(|a| a.to_vec()));
            ways.push(vec![adapter]);
        }
        out.push(Spec {
            layer,
            permit: false,
            conds: dns.to_vec(),
        });
        for way in ways {
            let mut conds = way;
            conds.extend(dns.clone());
            out.push(Spec {
                layer,
                permit: true,
                conds,
            });
        }
    }
    out
}

/// Lets the adapter of a dial-up VPN pass. It brings its own answers.
fn dial_up_specs(luid: u64) -> Vec<Spec> {
    ethernet_specs(Ethernet { luid, tunnel: luid }, &LAYERS, &[])
}

impl Set {
    fn sublayer(&self) -> GUID {
        GUID::from_u128(self.base | 0xffff)
    }

    fn filter_key(&self, index: u32) -> GUID {
        GUID::from_u128(self.base | u128::from(index))
    }

    /// Replaces what the set holds with `specs` and `forward`, all at once.
    fn install(&self, specs: &[Spec], forward: &[Spec]) -> io::Result<()> {
        let program = if specs.iter().any(|s| s.conds.contains(&Cond::Program)) {
            Some(AppId::of_current_exe()?)
        } else {
            None
        };
        let name = wide(self.name);
        Engine::open()
            .map_err(|e| io::Error::new(e.kind(), format!("opening the Windows firewall: {e}")))?
            .transaction(|engine| {
                self.delete_all(engine)?;
                // SAFETY: plain data; all zeroes is the documented default.
                let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
                sublayer.subLayerKey = self.sublayer();
                sublayer.displayData.name = name.as_ptr().cast_mut();
                sublayer.weight = self.weight;
                // SAFETY: a valid engine and sublayer; `name` outlives the call.
                check(unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) })?;
                for (i, spec) in specs.iter().enumerate() {
                    let key = self.filter_key(i as u32);
                    add_filter(engine, &name, self.sublayer(), key, spec, program.as_ref())?;
                }
                self.add_forward(engine, &name, forward)?;
                self.add_ethernet(engine, &name)
            })
    }

    fn add_forward(&self, engine: HANDLE, name: &[u16], specs: &[Spec]) -> io::Result<()> {
        for (key, spec) in (FORWARD_FILTERS..ETHERNET_FILTERS).zip(specs) {
            let key = self.filter_key(key);
            add_filter(engine, name, self.sublayer(), key, spec, None)?;
        }
        Ok(())
    }

    fn add_ethernet(&self, engine: HANDLE, name: &[u16]) -> io::Result<()> {
        let Some(ethernet) = *ETHERNET.lock().unwrap_or_else(PoisonError::into_inner) else {
            return Ok(());
        };
        for (key, spec) in (ETHERNET_FILTERS..).zip((self.ethernet)(ethernet)) {
            let key = self.filter_key(key);
            add_filter(engine, name, self.sublayer(), key, &spec, None)?;
        }
        Ok(())
    }

    /// Replaces the filters for the Ethernet adapter, if the set is up.
    fn renew_ethernet(&self) -> io::Result<()> {
        self.renew(ETHERNET_FILTERS..MAX_FILTERS, |engine, name| {
            self.add_ethernet(engine, name)
        })
    }

    /// Replaces the filters with these numbers by what `add` puts there, if the set is up.
    fn renew(
        &self,
        numbers: std::ops::Range<u32>,
        add: impl FnOnce(HANDLE, &[u16]) -> io::Result<()>,
    ) -> io::Result<()> {
        let engine = match Engine::open() {
            Err(e) if e.raw_os_error().is_some_and(|c| ENGINE_DOWN.contains(&c)) => return Ok(()),
            engine => engine?,
        };
        let renewed = engine.transaction(|engine| {
            self.delete_filters(engine, numbers)?;
            add(engine, &wide(self.name))
        });
        match renewed {
            Err(e) if e.raw_os_error() == Some(FWP_E_SUBLAYER_NOT_FOUND) => Ok(()),
            r => r,
        }
    }

    fn is_up(&self) -> io::Result<bool> {
        let engine = match Engine::open() {
            Err(e) if e.raw_os_error().is_some_and(|c| ENGINE_DOWN.contains(&c)) => {
                return Ok(false)
            }
            engine => engine?,
        };
        let mut found = null_mut();
        // SAFETY: a valid engine and key; `found` receives memory freed below.
        match unsafe { FwpmSubLayerGetByKey0(engine.0, &self.sublayer(), &mut found) } {
            0 => {}
            code if code == FWP_E_SUBLAYER_NOT_FOUND as u32 => return Ok(false),
            code => check(code)?,
        }
        // SAFETY: the sublayer came from the call above and is freed once, here.
        unsafe { FwpmFreeMemory0(std::ptr::from_mut(&mut found).cast::<*mut c_void>()) };
        Ok(true)
    }

    /// Removes the set; there is nothing to do when it is not there, or when the filtering engine is
    /// not running.
    fn remove(&self) -> io::Result<()> {
        match Engine::open() {
            Err(e) if e.raw_os_error().is_some_and(|c| ENGINE_DOWN.contains(&c)) => Ok(()),
            Err(e) => Err(e),
            Ok(engine) => engine.transaction(|h| self.delete_all(h)),
        }
    }

    fn delete_filters(&self, engine: HANDLE, numbers: std::ops::Range<u32>) -> io::Result<()> {
        for i in numbers {
            let key = self.filter_key(i);
            // SAFETY: a valid engine and key.
            match unsafe { FwpmFilterDeleteByKey0(engine, &key) } {
                0 => {}
                code if code == FWP_E_FILTER_NOT_FOUND as u32 => {}
                code => return check(code),
            }
        }
        Ok(())
    }

    /// Deletes the filters and then the sublayer; what is not there is skipped.
    fn delete_all(&self, engine: HANDLE) -> io::Result<()> {
        self.delete_filters(engine, 0..MAX_FILTERS)?;
        // SAFETY: a valid engine and key.
        match unsafe { FwpmSubLayerDeleteByKey0(engine, &self.sublayer()) } {
            code if code == FWP_E_SUBLAYER_NOT_FOUND as u32 => Ok(()),
            code => check(code),
        }
    }
}

/// An open connection to the filtering engine, closed on drop.
struct Engine(HANDLE);

// SAFETY: a handle to the filtering engine belongs to the process, and any thread may use and close it.
unsafe impl Send for Engine {}

impl Engine {
    fn open() -> io::Result<Self> {
        // SAFETY: plain data; all zeroes is the documented default (not dynamic).
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        // Another program's open transaction must not hold up this one (and the tunnel) for long.
        session.txnWaitTimeoutInMSec = 5000;
        let mut engine: HANDLE = null_mut();
        // SAFETY: the local engine (null server), the default authentication, a valid session and
        // a writable out value.
        check(unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &session,
                &mut engine,
            )
        })?;
        Ok(Self(engine))
    }

    /// Runs `f` in a transaction: all of it or none.
    fn transaction(&self, f: impl FnOnce(HANDLE) -> io::Result<()>) -> io::Result<()> {
        // SAFETY: a valid engine handle.
        check(unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        match f(self.0) {
            // SAFETY: a valid engine with an open transaction.
            Ok(()) => check(unsafe { FwpmTransactionCommit0(self.0) }),
            Err(e) => {
                // SAFETY: as above.
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from FwpmEngineOpen0 and is closed once, here.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Blocks everything except what the tunnel needs, until [`lift`] runs. `tunnel` is the LUID of the
/// tunnel adapter and `ours` its address, `relay` the address this program reaches the relay at (none for a
/// phone on a direct USB link). Any filters of an earlier run are replaced, all at once, so calling this again
/// with another relay address never opens a gap. With `discovery` the program may also ask the
/// network for the phone with mDNS.
pub fn engage(
    tunnel: u64,
    ours: Ipv4Addr,
    relay: Option<IpAddr>,
    discovery: bool,
) -> io::Result<()> {
    let mut dial_up = dial_up();
    let luid = dial_up.take().map(|(luid, _)| luid);
    // Without a list now, `follow_cards` comes back to it.
    let cards = cards(ours).unwrap_or_else(|_| cards_named().clone());
    KILL_SWITCH.install(
        &specs(tunnel, relay, discovery),
        &forward_specs(tunnel, &cards),
    )?;
    *cards_named() = cards;
    // Without it the VPN is blocked, and the next `permit_dial_up` tries again.
    *dial_up = luid.and_then(|luid| let_dial_up_pass(luid).ok());
    Ok(())
}

fn cards_named() -> MutexGuard<'static, Vec<u64>> {
    CARDS_NAMED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the kill switch has to name now: the ways out, and those that were named and may come back.
fn cards(ours: Ipv4Addr) -> io::Result<Vec<u64>> {
    let mut cards = crate::route::ways_out(ours)?;
    let own = *ETHERNET.lock().unwrap_or_else(PoisonError::into_inner);
    cards.retain(|&luid| own.is_none_or(|own| own.luid != luid));
    for &luid in cards_named().iter() {
        // The LUID of a dialled connection may be a VPN's the next time.
        let dialled = crate::route::if_type(luid)? == Some(crate::route::DIAL_UP);
        if !dialled && !cards.contains(&luid) {
            cards.push(luid);
        }
    }
    cards.truncate(MAX_CARDS);
    Ok(cards)
}

/// While the kill switch is up: names a network card that came since too, so that nothing is passed on to it.
pub fn follow_cards(tunnel: u64, ours: Ipv4Addr) -> io::Result<()> {
    let cards = cards(ours)?;
    if *cards_named() == cards {
        return Ok(());
    }
    let specs = forward_specs(tunnel, &cards);
    KILL_SWITCH.renew(FORWARD_FILTERS..ETHERNET_FILTERS, |engine, name| {
        KILL_SWITCH.add_forward(engine, name, &specs)
    })?;
    *cards_named() = cards;
    Ok(())
}

fn dial_up() -> MutexGuard<'static, Option<(u64, Engine)>> {
    DIAL_UP.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lets the adapter of the dial-up VPN with this LUID pass the kill switch, or none. The VPN's own packets
/// to its server are not covered: those have to go through the tunnel. The caller makes sure that they do,
/// and that it is no PPPoE connection.
pub fn permit_dial_up(luid: Option<u64>) -> io::Result<()> {
    let mut now = dial_up();
    if now.as_ref().map(|(luid, _)| *luid) != luid {
        *now = None;
        *now = luid.map(let_dial_up_pass).transpose()?;
    }
    Ok(())
}

fn let_dial_up_pass(luid: u64) -> io::Result<(u64, Engine)> {
    let engine = microsoft::open_dynamic()?;
    let name = wide(KILL_SWITCH.name);
    engine.transaction(|h| {
        dial_up_specs(luid).iter().try_for_each(|spec| {
            // Windows picks the key.
            let key = GUID::from_u128(0);
            add_filter(h, &name, KILL_SWITCH.sublayer(), key, spec, None)
        })
    })?;
    Ok((luid, engine))
}

/// Lets Kite's Ethernet adapter with this LUID pass both sets, now and whenever they are put up
/// again, or no adapter. A LUID can go to another adapter later, so this has to be taken back before
/// the adapter goes away; None also takes back what a run that was killed left.
pub fn permit_ethernet(adapter: Option<Ethernet>) -> io::Result<()> {
    *ETHERNET.lock().unwrap_or_else(PoisonError::into_inner) = adapter;
    KILL_SWITCH.renew_ethernet().and(DNS_GUARD.renew_ethernet())
}

/// Whether the kill switch of this run or of one that ended is up.
pub fn engaged() -> io::Result<bool> {
    KILL_SWITCH.is_up()
}

/// Removes the kill switch of this run or of one that ended.
pub fn lift() -> io::Result<()> {
    *dial_up() = None;
    cards_named().clear();
    KILL_SWITCH.remove()
}

/// Blocks DNS on every adapter but the loopback, the tunnel adapter with LUID `tunnel`, virtual
/// adapters and the dial-up VPN `dial_up`, until [`unguard_dns`] runs. Calling it again replaces
/// the filters all at once.
pub fn guard_dns(tunnel: u64, dial_up: Option<u64>) -> io::Result<()> {
    DNS_GUARD.install(&dns_specs(tunnel, dial_up), &[])
}

/// Removes the DNS guard of this run or of one that ended.
pub fn unguard_dns() -> io::Result<()> {
    DNS_GUARD.remove()
}

/// The application identity WFP matches a program by, for this executable.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn of_current_exe() -> io::Result<Self> {
        let path = wide(std::env::current_exe()?.as_os_str());
        let mut blob = null_mut();
        // SAFETY: `path` is zero-terminated; `blob` receives memory freed in `drop`.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob) })?;
        Ok(Self(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: the blob came from FwpmGetAppIdFromFileName0 and is freed once, here.
        unsafe { FwpmFreeMemory0(std::ptr::from_mut(&mut self.0).cast::<*mut c_void>()) };
    }
}

/// Memory a condition's value points to; it must outlive the call that adds the filter. A filter
/// has at most one condition of each kind that points here, so one slot each is enough.
#[derive(Default)]
struct Held {
    luid: u64,
    arrives_on: u64,
    cards: Vec<u64>,
    v6: FWP_BYTE_ARRAY16,
    range: FWP_RANGE0,
}

fn word(v: u16) -> FWP_VALUE0 {
    // SAFETY: plain data; the type and member are set right after.
    let mut w: FWP_VALUE0 = unsafe { std::mem::zeroed() };
    w.r#type = FWP_UINT16;
    w.Anonymous.uint16 = v;
    w
}

/// The conditions of a filter. An adapter is the one that has the local address, and on the way out also the
/// one that the packet leaves on.
fn conditions(
    spec: &Spec,
    held: &mut Held,
    program: Option<&AppId>,
) -> Vec<FWPM_FILTER_CONDITION0> {
    let out = matches!(spec.layer, Layer::Connect4 | Layer::Connect6)
        && !spec.conds.iter().any(Cond::is_answer);
    let mut conds = Vec::new();
    for cond in &spec.conds {
        if let Cond::PassedTo(cards) = cond {
            // Several of one field mean any of them. The list is not touched any more once they point to it.
            held.cards.clone_from(cards);
            conds.extend(held.cards.iter_mut().map(passed_to));
            continue;
        }
        let c = condition(cond, held, program);
        let leaves_on = match cond {
            Cond::Interface(_) => Some(FWPM_CONDITION_IP_NEXTHOP_INTERFACE),
            Cond::InterfaceType(_) => Some(FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE),
            _ => None,
        };
        if let Some(key) = leaves_on.filter(|_| out) {
            conds.push(FWPM_FILTER_CONDITION0 { fieldKey: key, ..c });
        }
        conds.push(c);
    }
    conds
}

/// The adapter that a packet is passed on to. The condition points to `luid`.
fn passed_to(luid: &mut u64) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: plain data; all zeroes is a valid value and the fields are set below.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.fieldKey = FWPM_CONDITION_IP_FORWARD_INTERFACE;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT64;
    c.conditionValue.Anonymous.uint64 = luid;
    c
}

fn condition(cond: &Cond, held: &mut Held, program: Option<&AppId>) -> FWPM_FILTER_CONDITION0 {
    // SAFETY: plain data; all zeroes is a valid value and the fields are set below.
    let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    c.matchType = FWP_MATCH_EQUAL;
    // The pointers below stay valid as long as `held` is not moved.
    match cond {
        Cond::Loopback => {
            c.fieldKey = FWPM_CONDITION_FLAGS;
            c.matchType = FWP_MATCH_FLAGS_ALL_SET;
            c.conditionValue.r#type = FWP_UINT32;
            c.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        }
        Cond::InterfaceType(t) => {
            c.fieldKey = FWPM_CONDITION_INTERFACE_TYPE;
            c.conditionValue.r#type = FWP_UINT32;
            c.conditionValue.Anonymous.uint32 = *t;
        }
        Cond::Interface(luid) => {
            c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            held.luid = *luid;
            c.conditionValue.r#type = FWP_UINT64;
            c.conditionValue.Anonymous.uint64 = &mut held.luid;
        }
        Cond::ArrivesOn(luid) => {
            c.fieldKey = FWPM_CONDITION_IP_ARRIVAL_INTERFACE;
            held.arrives_on = *luid;
            c.conditionValue.r#type = FWP_UINT64;
            c.conditionValue.Anonymous.uint64 = &mut held.arrives_on;
        }
        Cond::PassedFrom(luid) => {
            c.fieldKey = FWPM_CONDITION_IP_PHYSICAL_ARRIVAL_INTERFACE;
            held.arrives_on = *luid;
            c.conditionValue.r#type = FWP_UINT64;
            c.conditionValue.Anonymous.uint64 = &mut held.arrives_on;
        }
        // Several conditions, made by `conditions`.
        Cond::PassedTo(_) => unreachable!(),
        Cond::ArrivesOnType(t) => {
            c.fieldKey = FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE;
            c.conditionValue.r#type = FWP_UINT32;
            c.conditionValue.Anonymous.uint32 = *t;
        }
        Cond::Program => {
            c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            // Without an identity the filter is refused when it is added.
            c.conditionValue.Anonymous.byteBlob = program.map_or(null_mut(), |p| p.0);
        }
        Cond::Remote(IpAddr::V4(ip)) => {
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c.conditionValue.r#type = FWP_UINT32;
            // WFP keeps IPv4 addresses in host byte order.
            c.conditionValue.Anonymous.uint32 = u32::from(*ip);
        }
        Cond::Remote(IpAddr::V6(ip)) => {
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            held.v6.byteArray16 = ip.octets();
            c.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
            c.conditionValue.Anonymous.byteArray16 = &mut held.v6;
        }
        Cond::Protocol(p) => {
            c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            c.conditionValue.r#type = FWP_UINT8;
            c.conditionValue.Anonymous.uint8 = *p;
        }
        Cond::LocalPort(p) => {
            c.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            c.conditionValue.r#type = FWP_UINT16;
            c.conditionValue.Anonymous.uint16 = *p;
        }
        Cond::RemotePort(p) => {
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            c.conditionValue.r#type = FWP_UINT16;
            c.conditionValue.Anonymous.uint16 = *p;
        }
        Cond::IcmpType(low, high) => {
            c.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            c.matchType = FWP_MATCH_RANGE;
            held.range = FWP_RANGE0 {
                valueLow: word(*low),
                valueHigh: word(*high),
            };
            c.conditionValue.r#type = FWP_RANGE_TYPE;
            c.conditionValue.Anonymous.rangeValue = &mut held.range;
        }
    }
    c
}

fn add_filter(
    engine: HANDLE,
    name: &[u16],
    sublayer: GUID,
    key: GUID,
    spec: &Spec,
    program: Option<&AppId>,
) -> io::Result<()> {
    let mut held = Held::default();
    let mut conds = conditions(spec, &mut held, program);
    // SAFETY: plain data; all zeroes is the documented default.
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.filterKey = key;
    filter.displayData.name = name.as_ptr().cast_mut();
    filter.layerKey = spec.layer.key();
    filter.subLayerKey = sublayer;
    // Weight ranges 0 to 15: a permit (12) is tried before the block (0) in the same sublayer.
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = if spec.permit { 12 } else { 0 };
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = if conds.is_empty() {
        null_mut()
    } else {
        conds.as_mut_ptr()
    };
    // `filter.flags` stays 0: no permit here is a hard one that would override another program's
    // block (see the module documentation).
    filter.action.r#type = if spec.permit {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    };
    // SAFETY: `filter` and everything it points to (`conds`, `held`, `program`, `name`) live until
    // the call returns; the system copies them.
    check(unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::CARDS;
    use std::net::Ipv6Addr;

    const BOTH: Ethernet = Ethernet { luid: 8, tunnel: 7 };

    #[test]
    fn every_layer_gets_one_block_for_everything() {
        let all = specs(7, None, false);
        for layer in LAYERS {
            let blocks: Vec<_> = all
                .iter()
                .filter(|s| s.layer == layer && !s.permit)
                .collect();
            assert_eq!(blocks.len(), 1, "{layer:?}");
            assert!(blocks[0].conds.is_empty());
        }
    }

    #[test]
    fn what_is_passed_on_is_kept_from_the_cards_only() {
        // All numbers are taken once.
        let relay = Some("203.0.113.9".parse().unwrap());
        assert!(specs(7, relay, true).len() <= FORWARD_FILTERS as usize);
        let specs = forward_specs(7, &[3, 4]);
        assert_eq!(specs.len(), (ETHERNET_FILTERS - FORWARD_FILTERS) as usize);
        for spec in specs {
            let mut held = Held::default();
            let conds = conditions(&spec, &mut held, None);
            let luids: Vec<_> = conds
                .iter()
                // SAFETY: both kinds of condition set this member, and `held` is alive.
                .map(|c| unsafe { *c.conditionValue.Anonymous.uint64 })
                .collect();
            assert_eq!(luids, if spec.permit { vec![7] } else { vec![3, 4] });
        }
        // Without a card nothing is named, and a block that names nothing would stop everything.
        assert!(forward_specs(7, &[]).is_empty());
        assert!(crate::route::ways_out([198, 18, 0, 1].into()).is_ok());
    }

    #[test]
    fn a_permit_always_names_what_it_lets_through() {
        for spec in specs(7, Some("203.0.113.9".parse().unwrap()), false) {
            assert_eq!(spec.permit, !spec.conds.is_empty(), "{spec:?}");
        }
    }

    #[test]
    fn loopback_and_the_tunnel_pass_on_every_layer() {
        let all = specs(7, None, false);
        for layer in LAYERS {
            for want in [Cond::Loopback, Cond::Interface(7)] {
                assert!(
                    all.iter()
                        .any(|s| s.layer == layer && s.permit && s.conds == [want.clone()]),
                    "{layer:?} {want:?}"
                );
            }
        }
    }

    #[test]
    fn the_relay_is_reached_by_this_program_on_the_layer_of_its_family_only() {
        let ip4: IpAddr = "203.0.113.9".parse().unwrap();
        let ip6: IpAddr = "2001:db8::9".parse().unwrap();
        for (ip, layer) in [(ip4, Layer::Connect4), (ip6, Layer::Connect6)] {
            let want = vec![Cond::Program, Cond::Remote(ip)];
            let found: Vec<_> = specs(7, Some(ip), false)
                .into_iter()
                .filter(|s| s.conds == want)
                .collect();
            assert_eq!(found.len(), 1, "{ip}");
            assert_eq!(found[0].layer, layer);
        }
    }

    #[test]
    fn conditions_carry_the_values_wfp_expects() {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_DATA_TYPE;
        let mut held = Held::default();
        let mut one = |cond: Cond| condition(&cond, &mut held, None);
        let v4 = one(Cond::Remote("203.0.113.9".parse().unwrap()));
        assert_eq!(v4.conditionValue.r#type, FWP_UINT32 as FWP_DATA_TYPE);
        // SAFETY: the type says which member was set.
        assert_eq!(unsafe { v4.conditionValue.Anonymous.uint32 }, 0xcb00_7109);
        let port = one(Cond::RemotePort(67));
        assert_eq!(port.conditionValue.r#type, FWP_UINT16);
        // SAFETY: as above.
        assert_eq!(unsafe { port.conditionValue.Anonymous.uint16 }, 67);
        let proto = one(Cond::Protocol(UDP));
        assert_eq!(proto.conditionValue.r#type, FWP_UINT8);
        let loopback = one(Cond::Loopback);
        assert_eq!(loopback.matchType, FWP_MATCH_FLAGS_ALL_SET);
        let icmp = one(Cond::IcmpType(133, 137));
        assert_eq!(icmp.matchType, FWP_MATCH_RANGE);
        // SAFETY: the type says which member was set; the range lives in `held`.
        let range = unsafe { &*icmp.conditionValue.Anonymous.rangeValue };
        assert_eq!(unsafe { range.valueLow.Anonymous.uint16 }, 133);
        assert_eq!(unsafe { range.valueHigh.Anonymous.uint16 }, 137);
    }

    #[test]
    fn what_goes_out_on_an_adapter_also_leaves_on_it() {
        let id = |g: GUID| (g.data1, g.data2, g.data3, g.data4);
        let sets = [specs(7, None, true), dns_specs(7, Some(9))].concat();
        for spec in &sets {
            let mut held = Held::default();
            let keys: Vec<_> = conditions(spec, &mut held, None)
                .iter()
                .map(|c| id(c.fieldKey))
                .collect();
            let out = matches!(spec.layer, Layer::Connect4 | Layer::Connect6);
            for (local, leaves_on) in [
                (
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                ),
                (
                    FWPM_CONDITION_INTERFACE_TYPE,
                    FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE,
                ),
            ] {
                let has = |key| keys.contains(&id(key));
                let answer = spec.conds.iter().any(Cond::is_answer);
                assert_eq!(has(leaves_on), out && has(local) && !answer, "{spec:?}");
            }
        }
        // The Ethernet adapter's LUID is the value of both.
        let spec = &(KILL_SWITCH.ethernet)(BOTH)[0];
        let mut held = Held::default();
        let luids = |spec: &Spec, held: &mut Held| -> Vec<_> {
            conditions(spec, held, None)
                .iter()
                // SAFETY: these hold a LUID, which lives in `held`.
                .map(|c| {
                    (id(c.fieldKey), unsafe {
                        *c.conditionValue.Anonymous.uint64
                    })
                })
                .collect()
        };
        let local = id(FWPM_CONDITION_IP_LOCAL_INTERFACE);
        let leaves_on = id(FWPM_CONDITION_IP_NEXTHOP_INTERFACE);
        assert_eq!(luids(spec, &mut held), [(leaves_on, 8), (local, 8)]);
        let answers = &(KILL_SWITCH.ethernet)(BOTH)[1];
        let arrives_on = id(FWPM_CONDITION_IP_ARRIVAL_INTERFACE);
        assert_eq!(luids(answers, &mut held), [(local, 8), (arrives_on, 7)]);
        let virtual_ones = Spec {
            layer: Layer::Connect4,
            permit: true,
            conds: Cond::InterfaceType(VIRTUAL).answers().unwrap().to_vec(),
        };
        let types: Vec<_> = conditions(&virtual_ones, &mut held, None)
            .iter()
            // SAFETY: these hold a type.
            .map(|c| (id(c.fieldKey), unsafe { c.conditionValue.Anonymous.uint32 }))
            .collect();
        let want = [
            FWPM_CONDITION_INTERFACE_TYPE,
            FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,
        ];
        assert_eq!(types, want.map(|key| (id(key), VIRTUAL)));
    }

    #[test]
    fn a_mapped_relay_address_is_the_ipv4_one() {
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        let want = vec![Cond::Program, Cond::Remote("203.0.113.9".parse().unwrap())];
        let all = specs(7, Some(mapped), false);
        assert!(all
            .iter()
            .any(|s| s.layer == Layer::Connect4 && s.conds == want));
        let loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(!specs(7, Some(loopback), false)
            .iter()
            .any(|s| s.conds.contains(&Cond::Program)));
    }

    #[test]
    fn a_packet_goes_out_where_its_connection_may() {
        for relay in ["203.0.113.9", "2001:db8::9"] {
            let all = specs(7, relay.parse().ok(), true);
            for (connect, send) in [
                (Layer::Connect4, Layer::Send4),
                (Layer::Connect6, Layer::Send6),
            ] {
                let of = |layer| -> Vec<_> {
                    all.iter()
                        .filter(|s| s.layer == layer)
                        .filter(|s| !s.conds.iter().any(Cond::is_answer))
                        .map(|s| {
                            let conds = s.conds.iter().filter(|c| **c != Cond::Program);
                            (s.permit, conds.cloned().collect::<Vec<_>>())
                        })
                        .collect()
                };
                assert_eq!(of(connect), of(send));
            }
            let sent = |s: &&Spec| matches!(s.layer, Layer::Send4 | Layer::Send6);
            assert!(!all
                .iter()
                .filter(sent)
                .any(|s| s.conds.contains(&Cond::Program)));
        }
    }

    #[test]
    fn an_answer_comes_in_on_the_adapter_of_its_connection() {
        let all = specs(7, None, false);
        for layer in LAYERS {
            let answers: Vec<_> = all
                .iter()
                .filter(|s| s.layer == layer && s.conds.iter().any(Cond::is_answer))
                .map(|s| (s.permit, s.conds.clone()))
                .collect();
            let want = [
                (true, vec![Cond::Interface(7), Cond::ArrivesOn(7)]),
                (
                    true,
                    vec![Cond::InterfaceType(VIRTUAL), Cond::ArrivesOnType(VIRTUAL)],
                ),
            ];
            let connects = matches!(layer, Layer::Connect4 | Layer::Connect6);
            assert_eq!(answers, if connects { &want[..] } else { &[] }, "{layer:?}");
        }
    }

    #[test]
    fn there_is_no_relay_rule_without_a_relay_or_for_loopback() {
        for relay in [
            None,
            Some(IpAddr::from([127, 0, 0, 1])),
            Some(IpAddr::from(Ipv6Addr::LOCALHOST)),
        ] {
            assert!(!specs(7, relay, false)
                .iter()
                .any(|s| s.conds.contains(&Cond::Program)));
        }
    }

    #[test]
    fn dhcp_and_neighbour_discovery_keep_the_link_up() {
        let all = specs(7, None, false);
        let has = |layer, want: &[Cond]| all.iter().any(|s| s.layer == layer && s.conds == want);
        let dhcp = |client, server| {
            vec![
                Cond::Protocol(UDP),
                Cond::LocalPort(client),
                Cond::RemotePort(server),
            ]
        };
        assert!(has(Layer::Connect4, &dhcp(68, 67)));
        assert!(has(Layer::Recv4, &dhcp(68, 67)));
        assert!(has(Layer::Connect6, &dhcp(546, 547)));
        for layer in [Layer::Connect6, Layer::Recv6] {
            for (low, high) in [(130, 137), (143, 143)] {
                assert!(has(
                    layer,
                    &[Cond::Protocol(ICMPV6), Cond::IcmpType(low, high)]
                ));
            }
        }
        assert!(!all.iter().any(|s| !matches!(
            s.layer,
            Layer::Connect6 | Layer::Recv6 | Layer::Send6
        ) && s.conds.contains(&Cond::Protocol(ICMPV6))));
    }

    #[test]
    fn the_keys_are_distinct_and_cover_every_filter() {
        let n = specs(7, Some("203.0.113.9".parse().unwrap()), true).len();
        assert!(
            n <= ETHERNET_FILTERS as usize,
            "{n} filters reach into those for the Ethernet adapter"
        );
        assert!(dns_specs(7, Some(9)).len() <= ETHERNET_FILTERS as usize);
        for set in [&KILL_SWITCH, &DNS_GUARD] {
            let last = ETHERNET_FILTERS as usize + (set.ethernet)(BOTH).len();
            assert!(last <= MAX_FILTERS as usize, "{last}");
        }
        let id = |g: GUID| (g.data1, g.data2, g.data3, g.data4);
        let mut keys = Vec::new();
        for set in [&KILL_SWITCH, &DNS_GUARD] {
            keys.extend((0..MAX_FILTERS).map(|i| id(set.filter_key(i))));
            keys.push(id(set.sublayer()));
        }
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 2 * (MAX_FILTERS as usize + 1));
    }

    #[test]
    fn a_second_vpn_on_a_virtual_adapter_passes_the_kill_switch() {
        let all = specs(7, None, false);
        for layer in LAYERS {
            assert!(all.iter().any(|s| s.layer == layer
                && s.permit
                && s.conds == [Cond::InterfaceType(VIRTUAL)]));
        }
        // No network card is let through by its type.
        assert!(!all.iter().any(|s| s
            .conds
            .iter()
            .any(|c| matches!(c, Cond::InterfaceType(t) if CARDS.contains(t)))));
    }

    #[test]
    fn a_dial_up_vpn_passes_by_its_luid_alone() {
        let specs = dial_up_specs(9);
        for layer in LAYERS {
            assert!(specs
                .iter()
                .any(|s| s.layer == layer && s.conds == [Cond::Interface(9)]));
        }
        for spec in &specs {
            assert!(spec.permit && spec.conds.contains(&Cond::Interface(9)));
            assert!(spec.conds[1..].iter().all(|c| *c == Cond::ArrivesOn(9)));
        }
        // PPPoE is a dial-up connection too, so the type alone lets nothing through.
        let kind = Cond::InterfaceType(crate::route::DIAL_UP);
        let relay = "203.0.113.9".parse().ok();
        assert!(super::specs(7, relay, true)
            .iter()
            .all(|s| !s.permit || !s.conds.contains(&kind)));
    }

    #[test]
    fn the_ethernet_adapter_passes_by_its_luid_alone() {
        let kill_switch = (KILL_SWITCH.ethernet)(BOTH);
        assert!(kill_switch.iter().all(|s| s.permit));
        let has: Vec<_> = kill_switch
            .iter()
            .map(|s| (s.layer, &s.conds[..]))
            .collect();
        let alone: &[Cond] = &[Cond::Interface(8)];
        // Its answers come in on the tunnel adapter.
        let answers: &[Cond] = &[Cond::Interface(8), Cond::ArrivesOn(7)];
        let want = [
            (Layer::Connect4, alone),
            (Layer::Connect4, answers),
            (Layer::Connect6, alone),
            (Layer::Connect6, answers),
            (Layer::Recv4, alone),
            (Layer::Recv6, alone),
            (Layer::Send4, alone),
            (Layer::Send6, alone),
        ];
        assert_eq!(has, want);
        let guard = (DNS_GUARD.ethernet)(BOTH);
        assert_eq!(guard.len(), 4);
        for (spec, (layer, ways)) in guard.iter().zip(&want) {
            assert!(spec.permit && spec.layer == *layer);
            assert_eq!(spec.conds[..ways.len()], **ways);
            assert!(spec.conds.contains(&Cond::RemotePort(DNS_PORT)));
        }
        // No permit for its type: that is every network card.
        let all = [specs(7, None, true), dns_specs(7, None), kill_switch, guard].concat();
        assert!(!all
            .iter()
            .any(|s| s.conds.contains(&Cond::InterfaceType(6))));
    }

    #[test]
    fn the_dns_guard_blocks_dns_everywhere_but_the_tunnel_and_vpns() {
        let dns = [
            Cond::Protocol(UDP),
            Cond::Protocol(TCP),
            Cond::RemotePort(DNS_PORT),
        ];
        for dial_up in [None, Some(9)] {
            let all = dns_specs(7, dial_up);
            for layer in [Layer::Connect4, Layer::Connect6] {
                let here: Vec<_> = all.iter().filter(|s| s.layer == layer).collect();
                let blocks: Vec<_> = here.iter().filter(|s| !s.permit).collect();
                assert_eq!(blocks.len(), 1);
                // A block without the port would take the whole network away.
                assert_eq!(blocks[0].conds, dns);
                let ways: Vec<_> = here
                    .iter()
                    .filter(|s| s.permit)
                    .map(|s| {
                        // Every permit is for DNS only.
                        let (way, rest) = s.conds.split_at(s.conds.len() - dns.len());
                        assert_eq!(rest, dns);
                        way.to_vec()
                    })
                    .collect();
                let mut want = vec![
                    vec![Cond::Loopback],
                    vec![Cond::Interface(7), Cond::ArrivesOn(7)],
                    vec![Cond::Interface(7)],
                    vec![Cond::InterfaceType(VIRTUAL), Cond::ArrivesOnType(VIRTUAL)],
                    vec![Cond::InterfaceType(VIRTUAL)],
                ];
                if let Some(luid) = dial_up {
                    want.push(vec![Cond::Interface(luid), Cond::ArrivesOn(luid)]);
                    want.push(vec![Cond::Interface(luid)]);
                }
                assert_eq!(ways, want);
            }
            // No network card, and no other dial-up connection (PPPoE), is let through.
            assert!(!all.iter().any(|s| s
                .conds
                .iter()
                .any(|c| matches!(c, Cond::InterfaceType(t) if *t != VIRTUAL))));
        }
    }

    #[test]
    fn discovery_lets_only_this_program_ask_for_the_phone() {
        let without = specs(7, None, false);
        let with = specs(7, None, true);
        assert_eq!(with.len(), without.len() + 3);
        let extra: Vec<_> = with.iter().filter(|s| !without.contains(s)).collect();
        for spec in extra {
            assert!(spec.permit);
            // A packet does not say which program it is from, but the connect before it did.
            assert_eq!(
                spec.conds.contains(&Cond::Program),
                spec.layer != Layer::Send4
            );
            assert!(spec.conds.contains(&Cond::Protocol(UDP)));
            assert!(spec.conds.contains(&Cond::RemotePort(MDNS_PORT)));
        }
    }
}
