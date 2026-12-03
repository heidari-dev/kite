//! Stands in for a second VPN in the Windows TUN test (scripts/tun-smoke.ps1): a Wintun adapter
//! `vpn2` set up the way WireGuard sets up a full tunnel, with a default route through it, interface
//! metric 0 and a DNS server of its own. It carries no traffic; it only shows what Kite's routes and
//! DNS settings do while such a VPN is up. It stays until it is killed.
//!
//!     fake-vpn path\to\wintun.dll
//!
//! With `--ipv6-peer` it instead answers the smoke test's UDP probes on a separate local link.

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use std::net::{IpAddr, Ipv4Addr};
    let dll = std::env::args_os()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("usage: fake-vpn path\\to\\wintun.dll"))?;
    let mut cfg = tun::Configuration::default();
    if std::env::args_os().nth(2).as_deref() == Some(std::ffi::OsStr::new("--ipv6-peer")) {
        cfg.tun_name("kite-test-peer").up();
        cfg.platform_config(|p| {
            p.wintun_file(&dll);
        });
        return echo_ipv6(tun::create(&cfg).map_err(std::io::Error::other)?);
    }
    cfg.tun_name("vpn2")
        .address(Ipv4Addr::new(10, 99, 0, 2))
        .netmask(Ipv4Addr::new(255, 255, 255, 0))
        // The tun crate adds 0.0.0.0/0 through the destination.
        .destination(Ipv4Addr::new(10, 99, 0, 1))
        .metric(0)
        .up();
    cfg.platform_config(|p| {
        p.wintun_file(&dll);
        p.dns_servers(&[IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1))]);
    });
    let _device = tun::create(&cfg).map_err(std::io::Error::other)?;
    println!("vpn2 is up");
    loop {
        std::thread::park();
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("fake-vpn is for the Windows test only");
}

#[cfg(windows)]
fn echo_ipv6(device: tun::Device) -> std::io::Result<()> {
    use std::net::Ipv6Addr;
    let host = Ipv6Addr::new(0xfd42, 0x192, 0, 0, 0, 0, 0, 1).octets();
    let peer = Ipv6Addr::new(0xfd42, 0x192, 0, 0, 0, 0, 0, 2).octets();
    let mut buffer = [0; 2048];
    loop {
        let size = device.recv(&mut buffer)?;
        // IPv6, UDP and the test's 16-byte nonce, without extension headers.
        if size != 64
            || buffer[0] >> 4 != 6
            || buffer[6] != 17
            || buffer[8..24] != host
            || buffer[24..40] != peer
            || buffer[42..44] != 4192u16.to_be_bytes()
        {
            continue;
        }
        buffer[8..24].copy_from_slice(&peer);
        buffer[24..40].copy_from_slice(&host);
        // Swapping both endpoints leaves the UDP checksum unchanged.
        buffer.swap(40, 42);
        buffer.swap(41, 43);
        device.send(&buffer[..size])?;
    }
}
