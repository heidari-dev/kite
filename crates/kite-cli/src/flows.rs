//! Limits for tun2proxy's flows, the same on every OS, and how the daemon learns the cap was hit.

use std::sync::atomic::{AtomicU64, Ordering};
use tun2proxy::Args;

/// Idle seconds before a UDP flow ends. tun2proxy's 10 s drops replies to a nested WireGuard
/// (25 s keepalive) or OpenVPN; the relay keeps idle UDP for 60 s, so the two now agree.
const UDP_TIMEOUT: u64 = 60;
/// Streams to the relay that carry all UDP except DNS (tun2proxy's own default).
const UDPGW_CONNECTIONS: usize = 5;
/// Each TCP flow and each DNS query takes one proxy stream; udpgw and the proxy's keepalive take
/// the rest. Kept under the proxy's cap so a new flow is refused here, where it is counted.
const MAX_SESSIONS: usize = crate::proxy::MAX_STREAMS - UDPGW_CONNECTIONS - 1;

/// Flows refused at the cap since the tunnel started.
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// Catches tun2proxy's warning for a refused flow; it is the only sign it gives.
struct Watch;

impl log::Log for Watch {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Warn && m.target().starts_with("tun2proxy")
    }

    fn log(&self, r: &log::Record) {
        if self.enabled(r.metadata())
            && r.args().to_string().starts_with("Too many sessions")
            && REFUSED.fetch_add(1, Ordering::Relaxed) == 0
        {
            eprintln!("kite: flow limit reached ({MAX_SESSIONS}); new connections wait for old ones to close");
        }
    }

    fn flush(&self) {}
}

/// Sets the limits on a tunnel about to start and clears the count.
pub fn limit(args: &mut Args) {
    args.udpgw_connections(UDPGW_CONNECTIONS);
    args.udp_timeout = UDP_TIMEOUT;
    args.max_sessions = MAX_SESSIONS;
    REFUSED.store(0, Ordering::Relaxed);
    // Fails only when a logger is already set, which is then this one.
    if log::set_logger(&Watch).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
}

pub fn refused() -> u64 {
    REFUSED.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_flows_are_counted() {
        let mut args = Args::default();
        limit(&mut args);
        assert_eq!((args.udp_timeout, args.max_sessions), (60, 218));
        log::warn!(target: "tun2proxy", "Too many sessions that over 218, dropping new session");
        log::warn!(target: "tun2proxy", "something else");
        log::warn!(target: "other", "Too many sessions");
        assert_eq!(refused(), 1);
        limit(&mut args);
        assert_eq!(refused(), 0);
    }
}
