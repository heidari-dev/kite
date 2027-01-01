//! The IP Helper calls TUN mode needs: find the route a destination takes now, add and delete
//! routes on an interface, and turn an interface name or index into the LUID the calls use.
//!
//! A route here is the destination prefix, the interface (by LUID) and the next hop; an
//! unspecified next hop means on-link.

use crate::check;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null;
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceGuidToLuid, ConvertInterfaceIndexToLuid,
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateIpNetEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, DeleteIpNetEntry2, FreeMibTable,
    GetAdaptersAddresses, GetBestRoute2, GetIfEntry2, GetIfTable2, GetIpForwardTable2,
    GetIpInterfaceEntry, GetIpNetTable2, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, SetInterfaceDnsSettings, SetIpInterfaceEntry,
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, NlnsPermanent, NlnsReachable, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN6,
    SOCKADDR_INET, SOCKET_ADDRESS,
};

use windows_sys::Win32::System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE};

/// `MIB_IPPROTO_NETMGMT`: a route set by a program, as `route add` does.
const NETMGMT: i32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub luid: u64,
    pub dest: IpAddr,
    pub prefix: u8,
    pub next_hop: IpAddr,
}

/// The route the system uses to reach a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Best {
    pub luid: u64,
    pub next_hop: IpAddr,
    /// Length of the matching prefix: 0 for the default route, 24 for a typical LAN.
    pub prefix: u8,
}

fn inet(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: SOCKADDR_INET is plain data and all zeroes is a valid value.
    let mut a: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            a.Ipv4.sin_family = AF_INET;
            a.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            a.Ipv6.sin6_family = AF_INET6;
            a.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    a
}

fn ip_of(a: &SOCKADDR_INET) -> io::Result<IpAddr> {
    // SAFETY: `si_family` tells which member of the union the system filled.
    unsafe {
        match a.si_family {
            AF_INET => Ok(Ipv4Addr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Ok(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).into()),
            _ => Err(io::Error::other("an address of an unknown family")),
        }
    }
}

fn row(r: &Route) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: plain data; the call below fills it with defaults.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is a valid, writable row.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: r.luid };
    row.DestinationPrefix.Prefix = inet(r.dest);
    row.DestinationPrefix.PrefixLength = r.prefix;
    row.NextHop = inet(r.next_hop);
    row.Protocol = NETMGMT;
    row
}

/// Adds the route with `metric` (added to the interface's own).
pub fn add(r: &Route, metric: u32) -> io::Result<()> {
    let mut row = row(r);
    row.Metric = metric;
    // SAFETY: `row` is a fully initialised row.
    check(unsafe { CreateIpForwardEntry2(&row) })
}

/// Deletes the route. One that is not there is not an error, so this can run again and again.
pub fn delete(r: &Route) -> io::Result<()> {
    let row = row(r);
    // SAFETY: `row` is a fully initialised row.
    match unsafe { DeleteIpForwardEntry2(&row) } {
        ERROR_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

/// The route `dest` takes right now.
pub fn best_to(dest: IpAddr) -> io::Result<Best> {
    best_on(0, dest)
}

/// The route `dest` would take on the interface with this index; 0 is any interface.
pub fn best_on(index: u32, dest: IpAddr) -> io::Result<Best> {
    let dest = inet(dest);
    // SAFETY: plain data, filled by the call below.
    let mut best: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    // SAFETY: a zeroed SOCKADDR_INET for the source address is allowed (the system picks).
    let mut source: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    // SAFETY: no LUID or source is given; `dest` is valid; the outputs are writable.
    check(unsafe { GetBestRoute2(null(), index, null(), &dest, 0, &mut best, &mut source) })?;
    Ok(Best {
        // SAFETY: a union of a u64 and a struct of the same size, filled either way.
        luid: unsafe { best.InterfaceLuid.Value },
        next_hop: ip_of(&best.NextHop)?,
        prefix: best.DestinationPrefix.PrefixLength,
    })
}

/// IANA interface types that carry traffic off the computer: Ethernet (also USB tethering,
/// Bluetooth and the virtual switches of Hyper-V and VMware), Wi-Fi and mobile broadband. A VPN's or
/// a TUN proxy's adapter (Wintun, WireGuard, TAP-Windows 9, OpenVPN DCO) is `IF_TYPE_PROP_VIRTUAL`
/// (53), a dialled one (IKEv2, SSTP, L2TP, also PPPoE) [`DIAL_UP`].
pub const CARDS: [u32; 4] = [6, 71, 243, 244];

/// `IF_TYPE_PPP`: a dial-up connection, which is a VPN (IKEv2, SSTP, L2TP) or PPPoE.
pub const DIAL_UP: u32 = 23;

/// The IANA type of the interface, or None when it is gone.
pub fn if_type(luid: u64) -> io::Result<Option<u32>> {
    // SAFETY: plain data; the call fills it for the LUID set here.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    // SAFETY: `row` is writable and names the interface.
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
        code => check(code).map(|()| Some(row.Type)),
    }
}

/// The LUIDs of what leads to the Internet beside the tunnel, or may: the network cards, connected or not, and
/// whatever adapter of their kind has a default route, as the one of a Hyper-V switch that took a card over. Also a
/// dialled connection that has one (PPPoE), unless it is a VPN whose own connection starts at `ours`.
pub fn ways_out(ours: Ipv4Addr) -> io::Result<Vec<u64>> {
    let mut found = Vec::new();
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: a writable out value; the table is freed below.
    check(unsafe { GetIfTable2(&mut table) })?;
    let Some(table) = std::ptr::NonNull::new(table) else {
        return Err(io::Error::other("no table"));
    };
    // SAFETY: the system filled the table, and it lives until the call to free it.
    let count = unsafe { table.as_ref() }.NumEntries as usize;
    // SAFETY: as above; `count` rows follow each other from `Table` on.
    let rows = unsafe {
        let first = std::ptr::addr_of!((*table.as_ptr()).Table);
        std::slice::from_raw_parts(first.cast::<MIB_IF_ROW2>(), count)
    };
    for row in rows {
        // The lowest bit: a real card, not one that software makes.
        let real = row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
        if real && CARDS.contains(&row.Type) {
            // SAFETY: both members of the union are the same 64 bits.
            found.push(unsafe { row.InterfaceLuid.Value });
        }
    }
    // SAFETY: the table came from the call above and is freed once, here.
    unsafe { FreeMibTable(table.as_ptr().cast()) };
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: as above.
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    let Some(table) = std::ptr::NonNull::new(table) else {
        return Err(io::Error::other("no table"));
    };
    // SAFETY: the system filled the table, and it lives until the call to free it.
    let count = unsafe { table.as_ref() }.NumEntries as usize;
    // SAFETY: as above; `count` rows follow each other from `Table` on.
    let rows = unsafe {
        let first = std::ptr::addr_of!((*table.as_ptr()).Table);
        std::slice::from_raw_parts(first.cast::<MIB_IPFORWARD_ROW2>(), count)
    };
    let defaults: Vec<u64> = rows
        .iter()
        .filter(|row| row.DestinationPrefix.PrefixLength == 0)
        // SAFETY: as above.
        .map(|row| unsafe { row.InterfaceLuid.Value })
        .collect();
    // SAFETY: as above.
    unsafe { FreeMibTable(table.as_ptr().cast()) };
    for luid in defaults {
        let leads_out = match if_type(luid)? {
            // One that cannot be told counts as a way out until it can.
            Some(DIAL_UP) => !crate::dialup::is_vpn_from(luid, ours).unwrap_or(false),
            Some(t) => CARDS.contains(&t),
            None => false,
        };
        if leads_out {
            found.push(luid);
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// Whether the interface has DNS servers, set by hand or by DHCP.
pub fn has_dns_servers(luid: u64) -> io::Result<bool> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME;
    // u64s, so the list the system writes in it is aligned.
    let mut buf = vec![0u64; 2048];
    loop {
        let mut size = u32::try_from(buf.len() * 8).map_err(io::Error::other)?;
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `first` points to `size` writable, aligned bytes.
        match unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), first, &mut size) }
        {
            ERROR_BUFFER_OVERFLOW if size as usize <= 1 << 20 => {
                buf = vec![0u64; (size as usize).div_ceil(8)];
            }
            code => {
                check(code)?;
                let mut at = first.cast_const();
                while !at.is_null() {
                    // SAFETY: the system filled a list of entries in `buf`, which is still alive;
                    // each `Next` is null or the next entry.
                    let entry = unsafe { &*at };
                    // SAFETY: see `best_to`.
                    if unsafe { entry.Luid.Value } == luid {
                        let mut server = entry.FirstDnsServerAddress.cast_const();
                        while !server.is_null() {
                            // SAFETY: as above, for the entry's list of servers.
                            let s = unsafe { &*server };
                            if !placeholder(&s.Address) {
                                return Ok(true);
                            }
                            server = s.Next;
                        }
                        return Ok(false);
                    }
                    at = entry.Next;
                }
                return Ok(false);
            }
        }
    }
}

/// Windows lists `fec0:0:0:ffff::1` to `::3`, long deprecated, on an interface that has no DNS
/// server but IPv6.
fn placeholder(a: &SOCKET_ADDRESS) -> bool {
    if a.lpSockaddr.is_null() || (a.iSockaddrLength as usize) < size_of::<SOCKADDR_IN6>() {
        return false;
    }
    // SAFETY: the system points it to an address of `iSockaddrLength` bytes, checked above to hold
    // a SOCKADDR_IN6, whose family is read first.
    let v6 = unsafe { &*a.lpSockaddr.cast::<SOCKADDR_IN6>() };
    // SAFETY: the union holds the 16 bytes of the address either way.
    v6.sin6_family == AF_INET6
        && unsafe { v6.sin6_addr.u.Byte }[..8] == [0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff]
}

/// Sets the IPv4 DNS servers of the adapter with `guid` (comma separated; empty for none).
pub fn set_dns(guid: u128, servers: &str) -> io::Result<()> {
    let mut servers = crate::wide(servers);
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER),
        NameServer: servers.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: `settings` and the string it points to live until the call returns.
    check(unsafe { SetInterfaceDnsSettings(windows_sys::core::GUID::from_u128(guid), &settings) })
}

pub fn luid_of_guid(guid: u128) -> io::Result<u64> {
    let guid = windows_sys::core::GUID::from_u128(guid);
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: both values live through the call, which writes the LUID on success.
    check(unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) })?;
    // SAFETY: the Value field covers all 64 bits of the initialized union.
    Ok(unsafe { luid.Value })
}

pub fn guid_of_luid(luid: u64) -> io::Result<u128> {
    let mut guid = windows_sys::core::GUID::from_u128(0);
    // SAFETY: both values live through the call, which writes the GUID on success.
    check(unsafe { ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid) })?;
    Ok(guid_number(&guid))
}

pub(crate) fn guid_number(guid: &windows_sys::core::GUID) -> u128 {
    let head = [
        u128::from(guid.data1) << 96,
        u128::from(guid.data2) << 80,
        u128::from(guid.data3) << 64,
    ];
    head.into_iter().sum::<u128>() | u128::from(u64::from_be_bytes(guid.data4))
}

/// The LUID of the interface with index `index`.
pub fn luid_of_index(index: u32) -> io::Result<u64> {
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `luid` is a writable out value.
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
    // SAFETY: see `best_to`.
    Ok(unsafe { luid.Value })
}

/// The LUID of the interface called `alias` (the name Windows shows), or None if there is none.
pub fn luid_of_alias(alias: &str) -> io::Result<Option<u64>> {
    let alias = crate::wide(alias);
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `alias` is zero-terminated; `luid` is a writable out value.
    match unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } {
        0 => Ok(Some(unsafe { luid.Value })), // SAFETY: see `best_to`
        _ => Ok(None),
    }
}

fn tunnel_interface_row(luid: u64, family: u16) -> MIB_IPINTERFACE_ROW {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: `InitializeIpInterfaceEntry` fills untouched members with NO_CHANGE sentinels.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    if family == AF_INET {
        // IPv4 rejects `SitePrefixLength` above 32, including the NO_CHANGE sentinel.
        row.SitePrefixLength = 0;
    }
    row.DadTransmits = 0;
    row
}

fn disable_dad(luid: u64, family: u16, optional: bool) -> io::Result<()> {
    if optional {
        let mut probe = MIB_IPINTERFACE_ROW {
            InterfaceLuid: NET_LUID_LH { Value: luid },
            Family: family,
            ..Default::default()
        };
        // SAFETY: `probe` names the interface family and LUID to query.
        match unsafe { GetIpInterfaceEntry(&mut probe) } {
            ERROR_NOT_FOUND => return Ok(()),
            code => check(code)?,
        }
    }
    let mut row = tunnel_interface_row(luid, family);
    // SAFETY: `row` was initialized with `InitializeIpInterfaceEntry` and valid keys.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// `hardware` is the gateway's hardware address, empty on an adapter that has none.
pub fn set_permanent_neighbor(luid: u64, gateway: Ipv4Addr, hardware: &[u8]) -> io::Result<()> {
    // SAFETY: `MIB_IPNET_ROW2` is plain data and all zeroes is valid before filling fields.
    let mut net: MIB_IPNET_ROW2 = unsafe { std::mem::zeroed() };
    net.Address = inet(gateway.into());
    net.InterfaceLuid = NET_LUID_LH { Value: luid };
    net.PhysicalAddress[..hardware.len()].copy_from_slice(hardware);
    net.PhysicalAddressLength = hardware.len() as u32;
    net.State = NlnsPermanent;
    // SAFETY: `net` identifies the neighbor entry by address and interface LUID.
    match unsafe { DeleteIpNetEntry2(&net) } {
        0 | ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => {}
        code => check(code)?,
    }
    // SAFETY: `net` is fully initialized with a permanent entry for the gateway.
    check(unsafe { CreateIpNetEntry2(&net) })
}

/// Makes Windows ask anew for the hardware address of `dest` on the local network. After six questions without
/// an answer it asks no more for a minute, and until then no connection gets through to a phone that is back.
/// Meanwhile it also names the router as the way there, so the entry is looked for on every card.
/// An entry that works or was set by hand stays. Needs administrator rights.
pub fn forget_neighbor(dest: IpAddr) -> io::Result<()> {
    let family = if dest.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: `table` is writable; on success it points to a table that is freed below.
    check(unsafe { GetIpNetTable2(family, &mut table) })?;
    let Some(table) = std::ptr::NonNull::new(table) else {
        return Ok(());
    };
    // SAFETY: the system filled the table, and it lives until the call to free it.
    let count = unsafe { table.as_ref() }.NumEntries as usize;
    // SAFETY: as above; `count` rows follow each other from `Table` on.
    let rows = unsafe {
        let first = std::ptr::addr_of!((*table.as_ptr()).Table);
        std::slice::from_raw_parts(first.cast::<MIB_IPNET_ROW2>(), count)
    };
    let mut result = Ok(());
    for row in rows {
        let stays = [NlnsPermanent, NlnsReachable].contains(&row.State);
        if stays || ip_of(&row.Address).ok() != Some(dest) {
            continue;
        }
        // SAFETY: `row` is an entry the system filled in.
        match unsafe { DeleteIpNetEntry2(row) } {
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => {}
            code => result = result.and(check(code)),
        }
    }
    // SAFETY: the table came from `GetIpNetTable2` and nothing refers to it any more.
    unsafe { FreeMibTable(table.as_ptr().cast()) };
    result
}

/// Disables DAD on `luid` and installs a permanent neighbor entry for `gateway`, so Windows NCSI
/// does not mark an L3 Wintun tunnel unreachable with ARP probes.
pub fn tune_tunnel_interface(luid: u64, gateway: Ipv4Addr) -> io::Result<()> {
    let mut first = Ok(());
    let mut note = |r: io::Result<()>| {
        if first.is_ok() {
            first = r;
        }
    };
    note(disable_dad(luid, AF_INET, false));
    note(disable_dad(luid, AF_INET6, true));
    note(set_permanent_neighbor(luid, gateway, &[]));
    first
}

/// Whether the interface is up and has IPv4.
pub fn is_up(luid: u64) -> io::Result<bool> {
    // SAFETY: plain data; the call fills it for the LUID set here.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    // SAFETY: `row` is writable and names the interface.
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => return Ok(false),
        code => check(code)?,
    }
    let mut ip = MIB_IPINTERFACE_ROW {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        Family: AF_INET,
        ..Default::default()
    };
    // SAFETY: `ip` names the interface family and LUID to query.
    match unsafe { GetIpInterfaceEntry(&mut ip) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(false),
        code => check(code).map(|()| row.OperStatus == IfOperStatusUp),
    }
}

/// Keeps an interface to itself: nothing is forwarded from or to it, it takes and sends only its own
/// addresses. `metric` is added to that of its routes.
pub fn isolate(luid: u64, metric: u32) -> io::Result<()> {
    for family in [AF_INET, AF_INET6] {
        let mut row = tunnel_interface_row(luid, family);
        row.UseAutomaticMetric = false;
        row.Metric = metric;
        row.ForwardingEnabled = false;
        row.AdvertisingEnabled = false;
        row.WeakHostSend = false;
        row.WeakHostReceive = false;
        // SAFETY: `row` was initialized with `InitializeIpInterfaceEntry` and valid keys.
        match unsafe { SetIpInterfaceEntry(&mut row) } {
            // IPv6 can be turned off.
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND if family == AF_INET6 => {}
            code => check(code)?,
        }
    }
    Ok(())
}

/// Whether the interface takes IPv4 packets for addresses of the computer's other interfaces.
pub fn set_weak_receive(luid: u64, on: bool) -> io::Result<()> {
    let mut row = tunnel_interface_row(luid, AF_INET);
    row.WeakHostReceive = on;
    // SAFETY: as in `isolate`.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Gives the interface an address until Windows restarts.
pub fn add_address(luid: u64, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
    // SAFETY: plain data; the call below fills it with defaults.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is a valid, writable row.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    row.Address = inet(ip.into());
    row.OnLinkPrefixLength = prefix;
    row.DadState = IpDadStatePreferred;
    // SAFETY: `row` is a fully initialised row.
    check(unsafe { CreateUnicastIpAddressEntry(&row) })
}

/// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`
fn braced(guid: u128) -> String {
    let hex = format!("{guid:032X}");
    let (a, b, c, d, e) = (
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    );
    format!("{{{a}-{b}-{c}-{d}-{e}}}")
}

/// Where Windows keeps the IPv4 settings of the interface with `guid`.
pub fn settings(guid: u128) -> String {
    let guid = braced(guid);
    format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}")
}

/// Deletes the settings Windows keeps for an interface that is gone for good.
pub fn forget(guid: u128) {
    let id = braced(guid);
    for key in [
        settings(guid),
        format!(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{id}"),
        format!(r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{id}"),
    ] {
        // SAFETY: the path lives through the call. A key that is not there is fine.
        unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, crate::wide(key).as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_reached_through_a_specific_route() {
        let best = best_to(Ipv4Addr::LOCALHOST.into()).unwrap();
        // The system lists 127.0.0.1/32; a default route (0) is what must not show up here.
        assert!(best.prefix >= 8, "{best:?}");
        // The interface the route names is a real one.
        assert!(best.luid != 0);
        let guid = guid_of_luid(best.luid).unwrap();
        assert_eq!(luid_of_guid(guid).unwrap(), best.luid);
        // And it is no network card.
        assert!(!CARDS.contains(&if_type(best.luid).unwrap().unwrap()));
        assert_eq!(if_type(u64::MAX).unwrap(), None);
    }

    #[test]
    fn an_address_without_a_neighbor_entry_is_no_error() {
        // Kept for documentation (RFC 5737), so nobody on the network has it.
        forget_neighbor(Ipv4Addr::new(192, 0, 2, 1).into()).unwrap();
    }

    #[test]
    fn an_interfaces_settings_are_one_key_below_the_list() {
        let path = settings(0x6b69_7465_0000_4000_8000_0000_3500_8004);
        assert!(path.ends_with(r"\Interfaces\{6B697465-0000-4000-8000-000035008004}"));
        assert!(settings(0).ends_with("{00000000-0000-0000-0000-000000000000}"));
    }

    #[test]
    fn addresses_survive_the_round_trip() {
        for ip in [
            IpAddr::from([192, 168, 43, 1]),
            IpAddr::from([0, 0, 0, 0]),
            IpAddr::from(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::from(Ipv6Addr::UNSPECIFIED),
        ] {
            assert_eq!(ip_of(&inet(ip)).unwrap(), ip);
        }
    }

    #[test]
    fn the_dns_servers_of_an_interface_are_found() {
        // Loopback has none; an interface that is not there has none either.
        let lo = best_to(Ipv4Addr::LOCALHOST.into()).unwrap().luid;
        assert!(!has_dns_servers(lo).unwrap());
        assert!(!has_dns_servers(u64::MAX).unwrap());
    }

    #[test]
    fn an_interface_that_is_not_there_is_none() {
        assert_eq!(luid_of_alias("kite-no-such-interface").unwrap(), None);
        assert!(luid_of_guid(0).is_err());
    }

    #[test]
    fn tunnel_interface_row_clears_dad_and_keeps_ipv6_prefix_sentinel() {
        let v4 = tunnel_interface_row(1, AF_INET);
        assert_eq!(v4.Family, AF_INET);
        // SAFETY: `Value` is a plain `u64` view of `NET_LUID_LH` initialized in `tunnel_interface_row`.
        assert_eq!(unsafe { v4.InterfaceLuid.Value }, 1);
        assert_eq!(v4.SitePrefixLength, 0);
        assert_eq!(v4.DadTransmits, 0);
        assert_eq!(v4.MaxReassemblySize, u32::MAX);

        let v6 = tunnel_interface_row(2, AF_INET6);
        assert_eq!(v6.Family, AF_INET6);
        // SAFETY: `Value` is a plain `u64` view of `NET_LUID_LH` initialized in `tunnel_interface_row`.
        assert_eq!(unsafe { v6.InterfaceLuid.Value }, 2);
        assert_eq!(v6.SitePrefixLength, u32::MAX);
        assert_eq!(v6.DadTransmits, 0);
        assert_eq!(v6.MaxReassemblySize, u32::MAX);
    }
}
