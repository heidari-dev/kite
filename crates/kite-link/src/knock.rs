//! Finding the phone when it cannot answer mDNS. With a VPN on, older Android sends its mDNS answer
//! into the VPN, not back to the computer, while a TCP connection still comes through. So the
//! addresses the phone is likely to have are tried directly: the gateway (a phone's hotspot is the
//! gateway of its network) and the one it had last time.
//!
//! An address that accepts is only a candidate. The Noise handshake decides whether it is the phone.

use std::io;
#[cfg(windows)]
use std::net::IpAddr;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpSocket;

const WAIT: Duration = Duration::from_secs(1);
const MAX_GATEWAYS: usize = 8;

/// Those of `candidates` that accept a connection within a second, in their order. `mark` is as for
/// [`crate::mdns::discover`].
pub async fn knock(candidates: &[SocketAddr], mark: Option<u32>) -> Vec<SocketAddr> {
    let tasks: Vec<_> = candidates
        .iter()
        .map(|&at| tokio::spawn(tokio::time::timeout(WAIT, connect(at, mark))))
        .collect();
    let mut open = Vec::new();
    for (&at, task) in candidates.iter().zip(tasks) {
        if matches!(task.await, Ok(Ok(Ok(())))) {
            open.push(at);
        }
    }
    open
}

async fn connect(at: SocketAddr, mark: Option<u32>) -> io::Result<()> {
    let sock = if at.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    if let Some(mark) = mark {
        socket2::SockRef::from(&sock).set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    sock.connect(at).await.map(drop)
}

/// The private IPv4 gateways of this computer's default routes, one for each network it is on.
pub fn gateways() -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    for ip in default_gateways() {
        if ip.is_private() && !found.contains(&ip) && found.len() < MAX_GATEWAYS {
            found.push(ip);
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn default_gateways() -> Vec<Ipv4Addr> {
    // Not `/proc/net`: the service does not see that (`ProcSubset=pid` in its unit).
    parse_routes(&std::fs::read_to_string("/proc/self/net/route").unwrap_or_default())
}

/// The gateways of the default routes in `/proc/net/route`: the second, third and eighth columns
/// are destination, gateway and mask, each a hex number in the machine's byte order.
#[cfg(any(target_os = "linux", test))]
fn parse_routes(table: &str) -> Vec<Ipv4Addr> {
    table
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace().skip(1);
            let dest = columns.next()?;
            let gateway = u32::from_str_radix(columns.next()?, 16).ok()?;
            let mask = columns.nth(4)?;
            (dest == "00000000" && mask == "00000000" && gateway != 0)
                .then(|| Ipv4Addr::from(gateway.to_ne_bytes()))
        })
        .collect()
}

#[cfg(windows)]
fn default_gateways() -> Vec<Ipv4Addr> {
    // Any public address: the route to it on an interface is that interface's default route.
    let public = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .iter()
        .filter(|i| i.is_oper_up() && i.ip().is_ipv4())
        .filter_map(|i| kite_win::route::best_on(i.index?, public).ok())
        .filter_map(|best| match best.next_hop {
            IpAddr::V4(ip) if best.prefix == 0 => Some(ip),
            _ => None,
        })
        .collect()
}

// shortcut: no gateways on macOS, read them from the routing socket when work on it resumes.
#[cfg(not(any(target_os = "linux", windows)))]
fn default_gateways() -> Vec<Ipv4Addr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_only_what_accepts() {
        let open = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = (open.local_addr().unwrap(), open);
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        assert_eq!(knock(&[closed, open.0], None).await, vec![open.0]);
        assert!(knock(&[], None).await.is_empty());
    }

    #[test]
    fn reads_the_default_gateways() {
        let hex = |ip: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(ip));
        let line = |dest, gateway, mask| {
            format!(
                "wlan0\t{}\t{}\t0003\t0\t0\t600\t{}\t0\t0\t0\n",
                hex(dest),
                hex(gateway),
                hex(mask)
            )
        };
        let table =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                .to_owned()
                + &line([0; 4], [192, 168, 43, 1], [0; 4])
                + &line([192, 168, 43, 0], [0; 4], [255, 255, 255, 0])
                + &line([0; 4], [0; 4], [128, 0, 0, 0])
                + &line([10, 0, 0, 0], [192, 168, 43, 9], [255, 0, 0, 0])
                + "cut off\t0000";
        assert_eq!(parse_routes(&table), vec![Ipv4Addr::new(192, 168, 43, 1)]);
    }

    #[test]
    fn gateways_are_private() {
        assert!(gateways().iter().all(Ipv4Addr::is_private));
    }
}
