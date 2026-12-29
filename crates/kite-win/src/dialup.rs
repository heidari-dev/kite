//! What Windows knows about a dialled connection: IKEv2, SSTP and L2TP VPNs, but PPPoE too, which is the
//! computer's own Internet. Their adapters are all of the same type.

use crate::{check, route};
use std::io;
use std::net::Ipv4Addr;
use windows_sys::Win32::NetworkManagement::Rras::{
    RASTUNNELENDPOINT_IPv4, RasEnumConnectionsW, RasGetConnectStatusW, RASCONNSTATUSW, RASCONNW,
    RASTUNNELENDPOINT,
};

/// Room for the connections asked for. With more of them the answer is an error.
const MOST: usize = 16;

/// Whether the adapter with this LUID is a VPN whose own connection to its server starts at `local`.
pub fn is_vpn_from(luid: u64, local: Ipv4Addr) -> io::Result<bool> {
    // The phone book entry and the adapter share their GUID.
    let guid = route::guid_of_luid(luid)?;
    let empty = RASCONNW {
        dwSize: size_of::<RASCONNW>() as u32,
        ..Default::default()
    };
    let mut all = vec![empty; MOST];
    let mut bytes = size_of_val(&all[..]) as u32;
    let mut count = 0;
    // SAFETY: `all` is `bytes` long, its first entry carries the size of one, and both numbers are writable.
    check(unsafe { RasEnumConnectionsW(all.as_mut_ptr(), &mut bytes, &mut count) })?;
    let Some(found) = all.iter().take(count as usize).find(|c| {
        let entry = c.guidEntry;
        route::guid_number(&entry) == guid
    }) else {
        return Ok(false);
    };
    let mut status = RASCONNSTATUSW {
        dwSize: size_of::<RASCONNSTATUSW>() as u32,
        ..Default::default()
    };
    // SAFETY: a handle from the list, whose connection may have ended since, which is an error; `status`
    // carries its size.
    check(unsafe { RasGetConnectStatusW(found.hrasconn, &mut status) })?;
    Ok(is_vpn(&status.szDeviceType) && starts_at(&status.localEndPoint, local))
}

/// `RASDT_Vpn`, without regard to case. PPPoE is `PPPoE`.
fn is_vpn(device_type: &[u16]) -> bool {
    let end = device_type.iter().position(|&c| c == 0);
    String::from_utf16_lossy(&device_type[..end.unwrap_or(device_type.len())])
        .eq_ignore_ascii_case("vpn")
}

fn starts_at(end: &RASTUNNELENDPOINT, local: Ipv4Addr) -> bool {
    // SAFETY: the type says that the IPv4 address is the one that is filled in.
    end.dwType == RASTUNNELENDPOINT_IPv4 as u32
        && unsafe { end.Anonymous.ipv4.S_un.S_addr }.to_ne_bytes() == local.octets()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KITE0: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

    fn device(name: &str) -> [u16; 17] {
        let mut text = [0; 17];
        text.iter_mut()
            .zip(name.encode_utf16())
            .for_each(|(t, c)| *t = c);
        text
    }

    #[test]
    fn only_a_vpn_counts() {
        assert!(is_vpn(&device("vpn")) && is_vpn(&device("VPN")));
        for other in ["PPPoE", "modem", "vpn2", ""] {
            assert!(!is_vpn(&device(other)), "{other}");
        }
    }

    #[test]
    fn only_one_that_starts_at_the_tunnel_counts() {
        let mut end = RASTUNNELENDPOINT::default();
        assert!(!starts_at(&end, KITE0), "no address known");
        end.dwType = RASTUNNELENDPOINT_IPv4 as u32;
        end.Anonymous.ipv4.S_un.S_addr = u32::from_ne_bytes(KITE0.octets());
        assert!(starts_at(&end, KITE0));
        assert!(!starts_at(&end, Ipv4Addr::new(192, 168, 1, 2)));
        end.dwType = 2;
        assert!(!starts_at(&end, KITE0), "an IPv6 address");
    }

    #[test]
    fn an_adapter_nobody_dialled_is_no_vpn() {
        let loopback = route::luid_of_index(1).unwrap();
        assert!(!is_vpn_from(loopback, KITE0).unwrap());
    }
}
