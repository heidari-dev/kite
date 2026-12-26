//! Answers a program's TCP connect only once the phone has reached the target.
//!
//! The userspace stack completes every handshake at once, before anything was dialled. A program that
//! connects to see whether a server is there, or which one is fastest, would always hear from Kite
//! alone. So the stack's SYN-ACK waits here until somebody says how the connect went, by way of
//! [`Connect`]:
//!
//! - connected: the SYN-ACK goes out;
//! - refused, or the flow is dropped for any reason: the program gets a reset;
//! - no answer: it gets nothing, and times out by its own clock.
//!
//! The stack also ends every connection in order, whatever became of it. When the target's data was cut off
//! ([`Connect::broken`]), its FIN goes out as a reset, so that the program does not take what it has for
//! everything.
//!
//! The entry is made when the program's SYN comes in, since the stack may answer before anyone else has
//! seen the flow. The stack repeats its SYN-ACK and ignores a repeated SYN, so one connect stays one
//! flow however long it takes.

use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// Connections followed at once, several times the flow limit. Past it a new SYN is dropped; the program
/// sends it again.
const MAX: usize = 4096;
/// How long a SYN may wait for its flow to begin, and how long the stack's late answers to a finished
/// one are dropped.
const SHORT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    program: SocketAddr,
    target: SocketAddr,
}

struct Entry {
    /// What acknowledges the program's SYN. It tells this connection from an earlier or later one
    /// between the same ports.
    ack: u32,
    since: Instant,
    /// The flow that will settle it.
    owner: Option<u64>,
    answer: Answer,
}

enum Answer {
    /// With the stack's SYN-ACK, once there is one.
    Waiting(Option<Vec<u8>>),
    Open,
    /// Was open and broke off: the stack's end of it is a reset.
    Broken,
    /// Reset or given up.
    Gone,
}

impl Entry {
    fn expired(&self, now: Instant) -> bool {
        let age = now.saturating_duration_since(self.since);
        match self.answer {
            // Its flow settles it.
            Answer::Waiting(_) | Answer::Broken if self.owner.is_some() => false,
            Answer::Waiting(_) | Answer::Broken | Answer::Gone => age > SHORT,
            Answer::Open => false,
        }
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    /// Packets for the program.
    out: VecDeque<Vec<u8>>,
    /// The task that writes them.
    writer: Option<Waker>,
    next_owner: u64,
    cleaned: Option<Instant>,
}

/// The connects of one tunnel.
#[derive(Default)]
pub struct Connects(Mutex<State>);

impl Connects {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes note of a packet from the program. False if the stack must not see it.
    pub fn sent(&self, packet: &[u8], now: Instant) -> bool {
        let Some(syn) = Syn::of(packet).filter(|s| !s.answer) else {
            return true;
        };
        // No system sends this, but the stack would open a connection for it.
        if syn.fin {
            return false;
        }
        let key = Key {
            program: syn.from,
            target: syn.to,
        };
        let mut state = self.state();
        let state = &mut *state;
        state.clean(now);
        if let Some(old) = state.entries.get_mut(&key).filter(|e| !e.expired(now)) {
            match &mut old.answer {
                Answer::Gone => {}
                // Sent again.
                _ if old.ack == syn.ack => return true,
                // Whoever begins next between these ports is the old connection.
                Answer::Waiting(_) if old.owner.is_none() => return false,
                // The program gave the old one up. The old SYN-ACK makes it say so to the stack.
                Answer::Waiting(held) => state.out.extend(held.take()),
                Answer::Open | Answer::Broken => {}
            }
        } else if state.entries.len() >= MAX {
            return false;
        }
        let entry = Entry {
            ack: syn.ack,
            since: now,
            owner: None,
            answer: Answer::Waiting(None),
        };
        state.entries.insert(key, entry);
        state.wake();
        true
    }

    /// Takes note of a packet from the stack. False if the program must not see it (yet).
    pub fn answered(&self, packet: &[u8]) -> bool {
        if flags(packet).is_some_and(|f| f & (FIN | SYN) == FIN) {
            return self.ended(packet);
        }
        let Some(syn) = Syn::of(packet).filter(|s| s.answer) else {
            return true;
        };
        let key = Key {
            program: syn.to,
            target: syn.from,
        };
        let mut state = self.state();
        // One for another connection between these ports passes: the program refuses it, which ends
        // whatever the stack still keeps of it.
        let Some(entry) = state.entries.get_mut(&key).filter(|e| e.ack == syn.ack) else {
            return true;
        };
        match &mut entry.answer {
            Answer::Waiting(held) => {
                *held = Some(packet.to_vec());
                false
            }
            Answer::Open | Answer::Broken => true,
            Answer::Gone => false,
        }
    }

    /// The stack ends a connection. False if a reset goes out in the place of its packet.
    fn ended(&self, packet: &[u8]) -> bool {
        let Ok(parsed) = SlicedPacket::from_ip(packet) else {
            return true;
        };
        let (Some((target, program)), Some(TransportSlice::Tcp(tcp))) =
            (ends(&parsed), &parsed.transport)
        else {
            return true;
        };
        // ipstack (1.1.1) sends its end only once the program has all data, and never puts data in that packet.
        // Data is not to be lost if that changes.
        if !tcp.payload().is_empty() || tcp.rst() {
            return true;
        }
        let key = Key { program, target };
        let mut state = self.state();
        let state = &mut *state;
        let broken = |e: &Entry| matches!(e.answer, Answer::Broken);
        if !state.entries.get(&key).is_some_and(broken) {
            return true;
        }
        state.out.extend(reset(
            key,
            tcp.sequence_number(),
            tcp.acknowledgment_number(),
        ));
        state.wake();
        false
    }

    /// The next packet for the program. The task that asks is woken when there is another.
    pub fn poll_packet(&self, cx: &mut Context<'_>) -> Poll<Vec<u8>> {
        let mut state = self.state();
        match state.out.pop_front() {
            Some(packet) => Poll::Ready(packet),
            None => {
                state.writer = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Gives back a packet that could not be written yet.
    pub fn put_back(&self, packet: Vec<u8>) {
        self.state().out.push_front(packet);
    }

    /// A flow from `program` to `target` begins and will say how its connect went.
    pub fn begin(self: &Arc<Self>, program: SocketAddr, target: SocketAddr) -> Connect {
        let key = Key { program, target };
        let mut state = self.state();
        let state = &mut *state;
        let owner = state
            .entries
            .get_mut(&key)
            .filter(|e| e.owner.is_none() && matches!(e.answer, Answer::Waiting(_)))
            .map(|entry| {
                state.next_owner += 1;
                entry.owner = Some(state.next_owner);
                state.next_owner
            });
        Connect {
            connects: self.clone(),
            key,
            owner,
        }
    }
}

impl State {
    fn wake(&mut self) {
        if !self.out.is_empty() {
            if let Some(writer) = self.writer.take() {
                writer.wake();
            }
        }
    }

    /// Once a second, or more often when there are too many, but not at every SYN of a flood.
    fn clean(&mut self, now: Instant) {
        let every = Duration::from_millis(if self.entries.len() < MAX { 1000 } else { 100 });
        if self
            .cleaned
            .is_some_and(|at| now.saturating_duration_since(at) < every)
        {
            return;
        }
        self.cleaned = Some(now);
        self.entries.retain(|_, e| !e.expired(now));
        if self.entries.len() >= MAX {
            self.entries
                .retain(|_, e| !matches!(e.answer, Answer::Gone));
        }
    }
}

/// One flow's say in how its connect is answered. Dropped without a word it was refused; dropped after
/// [`connected`](Self::connected), the connection is over.
pub struct Connect {
    connects: Arc<Connects>,
    key: Key,
    /// None if the connect is not followed: the stack's answer went out already, or goes out as it is.
    owner: Option<u64>,
}

enum Verdict {
    Connected,
    Refused,
    Silent,
    Broken,
    Over,
}

impl Connect {
    pub fn connected(&mut self) {
        self.settle(Verdict::Connected);
    }

    pub fn refused(&mut self) {
        self.settle(Verdict::Refused);
    }

    /// The target said nothing, and neither does the computer.
    pub fn unanswered(&mut self) {
        self.settle(Verdict::Silent);
    }

    /// The target's data was cut off after [`connected`](Self::connected).
    pub fn broken(&mut self) {
        self.settle(Verdict::Broken);
    }

    fn settle(&self, verdict: Verdict) {
        let Some(owner) = self.owner else { return };
        let mut state = self.connects.state();
        let state = &mut *state;
        let Some(entry) = state.entries.get_mut(&self.key) else {
            return;
        };
        // Another connection has these ports now.
        if entry.owner != Some(owner) {
            return;
        }
        match (&mut entry.answer, verdict) {
            (Answer::Waiting(held), Verdict::Connected) => {
                state.out.extend(held.take());
                entry.answer = Answer::Open;
            }
            (Answer::Waiting(_), Verdict::Refused | Verdict::Broken | Verdict::Over) => {
                state.out.extend(reset(self.key, 0, entry.ack));
                entry.answer = Answer::Gone;
                entry.since = Instant::now();
            }
            (Answer::Waiting(_), Verdict::Silent) => {
                entry.answer = Answer::Gone;
                entry.since = Instant::now();
            }
            (Answer::Open, Verdict::Over) => {
                state.entries.remove(&self.key);
            }
            (Answer::Open, Verdict::Broken) => entry.answer = Answer::Broken,
            // The stack's end may still come, and come again.
            (Answer::Broken, Verdict::Over) => {
                entry.owner = None;
                entry.since = Instant::now();
            }
            (Answer::Open | Answer::Broken | Answer::Gone, _) => {}
        }
        state.wake();
    }
}

impl Drop for Connect {
    fn drop(&mut self) {
        self.settle(Verdict::Over);
    }
}

/// A segment that opens a connection, or the answer to one.
struct Syn {
    from: SocketAddr,
    to: SocketAddr,
    answer: bool,
    fin: bool,
    /// The number that acknowledges the opening segment.
    ack: u32,
}

impl Syn {
    fn of(packet: &[u8]) -> Option<Self> {
        if flags(packet).is_none_or(|f| f & SYN == 0) {
            return None;
        }
        let parsed = SlicedPacket::from_ip(packet).ok()?;
        let Some(TransportSlice::Tcp(tcp)) = &parsed.transport else {
            return None;
        };
        if !tcp.syn() || tcp.rst() {
            return None;
        }
        let (from, to) = ends(&parsed)?;
        let ack = if tcp.ack() {
            tcp.acknowledgment_number()
        } else {
            // The stack leaves data that came with the SYN for the program to send again.
            tcp.sequence_number().wrapping_add(1)
        };
        Some(Self {
            from,
            to,
            answer: tcp.ack(),
            fin: tcp.fin(),
            ack,
        })
    }
}

/// Where a TCP packet comes from and goes to.
fn ends(parsed: &SlicedPacket<'_>) -> Option<(SocketAddr, SocketAddr)> {
    let Some(TransportSlice::Tcp(tcp)) = &parsed.transport else {
        return None;
    };
    let (from, to) = match parsed.net.as_ref()? {
        etherparse::NetSlice::Ipv4(ip) => (
            IpAddr::from(ip.header().source_addr()),
            IpAddr::from(ip.header().destination_addr()),
        ),
        etherparse::NetSlice::Ipv6(ip) => (
            IpAddr::from(ip.header().source_addr()),
            IpAddr::from(ip.header().destination_addr()),
        ),
        etherparse::NetSlice::Arp(_) => return None,
    };
    Some((
        SocketAddr::new(from, tcp.source_port()),
        SocketAddr::new(to, tcp.destination_port()),
    ))
}

const FIN: u8 = 1;
const SYN: u8 = 2;

/// A look at the flags, so that all other packets cost next to nothing. IPv6 with extension headers is
/// left to the parser: it has all of them. None for what is not TCP.
fn flags(packet: &[u8]) -> Option<u8> {
    let tcp = match packet.first() {
        Some(first) if first >> 4 == 4 && packet.get(9) == Some(&6) => usize::from(first & 0xf) * 4,
        Some(first) if first >> 4 == 6 => match packet.get(6) {
            Some(6) => 40,
            Some(17) => return None,
            _ => return Some(SYN),
        },
        _ => return None,
    };
    packet.get(tcp + 13).copied()
}

/// The reset that makes a connect fail at once, or ends a connection at `seq`: it acknowledges what the
/// program sent, or it would be ignored.
fn reset(key: Key, seq: u32, ack: u32) -> Option<Vec<u8>> {
    let builder = match (key.target.ip(), key.program.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => PacketBuilder::ipv4(from.octets(), to.octets(), 64),
        (IpAddr::V6(from), IpAddr::V6(to)) => PacketBuilder::ipv6(from.octets(), to.octets(), 64),
        _ => return None,
    };
    let mut packet = Vec::new();
    builder
        .tcp(key.target.port(), key.program.port(), seq, 0)
        .rst()
        .ack(ack)
        .write(&mut packet, &[])
        .ok()?;
    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::TcpHeader;

    const V4: (&str, &str) = ("198.18.0.1:40000", "203.0.113.5:443");
    const V6: (&str, &str) = ("[fd00::1]:40000", "[2001:db8::5]:443");

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn segment(from: SocketAddr, to: SocketAddr, header: TcpHeader, data: &[u8]) -> Vec<u8> {
        let ip = match (from.ip(), to.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => PacketBuilder::ipv4(a.octets(), b.octets(), 64),
            (IpAddr::V6(a), IpAddr::V6(b)) => PacketBuilder::ipv6(a.octets(), b.octets(), 64),
            _ => unreachable!(),
        };
        let mut tcp = header;
        tcp.source_port = from.port();
        tcp.destination_port = to.port();
        let mut p = Vec::new();
        ip.tcp_header(tcp).write(&mut p, data).unwrap();
        p
    }

    fn syn((program, target): (&str, &str), seq: u32) -> Vec<u8> {
        let mut h = TcpHeader::new(0, 0, seq, 1000);
        h.syn = true;
        segment(addr(program), addr(target), h, &[])
    }

    /// The stack's answer to the SYN numbered `seq`.
    fn syn_ack((program, target): (&str, &str), seq: u32) -> Vec<u8> {
        let mut h = TcpHeader::new(0, 0, 7777, 1000);
        (h.syn, h.ack) = (true, true);
        h.acknowledgment_number = seq.wrapping_add(1);
        segment(addr(target), addr(program), h, &[])
    }

    fn next(c: &Connects) -> Option<Vec<u8>> {
        match c.poll_packet(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(p) => Some(p),
            Poll::Pending => None,
        }
    }

    fn begin(c: &Arc<Connects>, (program, target): (&str, &str)) -> Connect {
        c.begin(addr(program), addr(target))
    }

    /// That `packet` is a reset a program takes for the SYN numbered `seq`.
    fn assert_reset(packet: &[u8], (program, target): (&str, &str), seq: u32) {
        let p = SlicedPacket::from_ip(packet).unwrap();
        let Some(TransportSlice::Tcp(t)) = &p.transport else {
            panic!("not TCP")
        };
        assert!(t.rst() && t.ack() && !t.syn());
        assert_eq!(t.acknowledgment_number(), seq.wrapping_add(1));
        assert_eq!(t.source_port(), addr(target).port());
        assert_eq!(t.destination_port(), addr(program).port());
        let sum = match p.net.as_ref().unwrap() {
            etherparse::NetSlice::Ipv4(ip) => {
                let h = ip.header().to_header();
                assert_eq!(h.header_checksum, h.calc_header_checksum());
                t.to_header().calc_checksum_ipv4(&h, t.payload())
            }
            etherparse::NetSlice::Ipv6(ip) => t
                .to_header()
                .calc_checksum_ipv6(&ip.header().to_header(), t.payload()),
            _ => unreachable!(),
        };
        assert_eq!(t.checksum(), sum.unwrap());
    }

    #[test]
    fn the_answer_waits_for_the_connect() {
        for ends in [V4, V6] {
            // The stack may answer before the flow begins, or after the connect is through.
            for early in [true, false] {
                let c = Arc::new(Connects::default());
                let now = Instant::now();
                assert!(c.sent(&syn(ends, 100), now));
                if early {
                    assert!(!c.answered(&syn_ack(ends, 100)));
                }
                let mut connect = begin(&c, ends);
                assert_eq!(next(&c), None);
                // Sent again, by the program and by the stack.
                assert!(c.sent(&syn(ends, 100), now));
                if early {
                    assert!(!c.answered(&syn_ack(ends, 100)));
                }
                connect.connected();
                if early {
                    assert_eq!(next(&c), Some(syn_ack(ends, 100)));
                }
                assert_eq!(next(&c), None);
                assert!(c.answered(&syn_ack(ends, 100)), "late answer held back");
                drop(connect);
                assert_eq!(next(&c), None, "a reset for an open connection");
                assert!(c.state().entries.is_empty());
            }
        }
    }

    #[test]
    fn a_failed_connect_is_reset_or_silent_and_never_answered() {
        type End = fn(Connect);
        let ends: [(End, bool); 3] = [
            (|mut c| c.refused(), true),
            (drop, true),
            (|mut c| c.unanswered(), false),
        ];
        for ports in [V4, V6] {
            for (end, reset) in ends {
                for early in [true, false] {
                    let c = Arc::new(Connects::default());
                    let now = Instant::now();
                    // The sequence number wraps around.
                    c.sent(&syn(ports, u32::MAX), now);
                    if early {
                        assert!(!c.answered(&syn_ack(ports, u32::MAX)));
                    }
                    end(begin(&c, ports));
                    match next(&c) {
                        Some(p) => assert_reset(&p, ports, u32::MAX),
                        None => assert!(!reset, "no reset"),
                    }
                    assert_eq!(next(&c), None, "more than one answer");
                    assert!(!c.answered(&syn_ack(ports, u32::MAX)));
                    // Windows sends the same SYN again after a reset: a connect of its own.
                    assert!(c.sent(&syn(ports, u32::MAX), now));
                    let mut again = begin(&c, ports);
                    assert!(!c.answered(&syn_ack(ports, u32::MAX)));
                    again.connected();
                    assert_eq!(next(&c), Some(syn_ack(ports, u32::MAX)));
                }
            }
        }
    }

    #[test]
    fn reused_ports_do_not_get_the_old_connections_answer() {
        for verdict in [Connect::connected, Connect::refused, Connect::unanswered] {
            let c = Arc::new(Connects::default());
            let now = Instant::now();
            c.sent(&syn(V4, 100), now);
            // The old flow has not begun, so the new SYN has to wait: the next flow is the old one.
            assert!(!c.sent(&syn(V4, 900), now));
            let mut old = begin(&c, V4);
            assert!(!c.answered(&syn_ack(V4, 100)));
            // Now it is told apart. The old answer goes out, for the program to reset.
            assert!(c.sent(&syn(V4, 900), now));
            assert_eq!(next(&c), Some(syn_ack(V4, 100)));
            verdict(&mut old);
            drop(old);
            assert_eq!(next(&c), None, "the old verdict reached the new connection");
            assert!(!c.answered(&syn_ack(V4, 900)));
            assert!(c.answered(&syn_ack(V4, 100)));
            let mut new = begin(&c, V4);
            new.connected();
            assert_eq!(next(&c), Some(syn_ack(V4, 900)));
            // And the new one's end is its own.
            let late = begin(&c, V4);
            drop(late);
            assert!(c.answered(&syn_ack(V4, 900)));
        }
    }

    #[test]
    fn a_connection_that_broke_off_ends_with_a_reset() {
        for flow in [V4, V6] {
            let c = Arc::new(Connects::default());
            let fin = |data: &[u8]| {
                let mut h = TcpHeader::new(0, 0, 777, 1000);
                (h.fin, h.ack, h.acknowledgment_number) = (true, true, 101);
                segment(addr(flow.1), addr(flow.0), h, data)
            };
            assert!(c.answered(&fin(b"")), "a connection nobody follows");
            assert!(c.sent(&syn(flow, 100), Instant::now()));
            let mut connect = begin(&c, flow);
            connect.connected();
            assert!(c.answered(&fin(b"")), "an orderly end");
            connect.broken();
            assert!(c.answered(&fin(b"rest")), "data is not dropped");
            // The stack sends its end again until the program answers, which it does not.
            for over in [false, true] {
                if over {
                    drop(connect);
                    connect = begin(&c, flow);
                }
                assert!(!c.answered(&fin(b"")));
                let packet = next(&c).unwrap();
                assert_reset(&packet, flow, 100);
                let p = SlicedPacket::from_ip(&packet).unwrap();
                let Some(TransportSlice::Tcp(t)) = &p.transport else {
                    panic!("not TCP")
                };
                assert_eq!(t.sequence_number(), 777);
            }
            // A new connection between these ports is not concerned.
            assert!(c.sent(&syn(flow, 900), Instant::now()));
            begin(&c, flow).connected();
            assert!(c.answered(&fin(b"")));
        }
    }

    #[test]
    fn other_packets_and_unknown_connections_pass() {
        let c = Arc::new(Connects::default());
        let now = Instant::now();
        assert!(c.answered(&syn_ack(V4, 1)), "no SYN was seen");
        let mut h = TcpHeader::new(0, 0, 5, 1000);
        h.ack = true;
        let data = segment(addr(V4.0), addr(V4.1), h, b"hello");
        assert!(c.sent(&data, now) && c.answered(&data));
        let full = syn(V6, 5);
        for n in 0..full.len() {
            assert!(c.sent(&full[..n], now) && c.answered(&full[..n]));
        }
        assert!(c.state().entries.is_empty());
        // Nobody asked to follow this one: nothing happens at its end.
        drop(begin(&c, V4));
        assert_eq!(next(&c), None);
    }

    #[test]
    fn entries_are_bounded_and_expire() {
        let c = Arc::new(Connects::default());
        let start = Instant::now();
        let program = |n: usize| format!("198.18.0.1:{}", 1024 + n);
        for n in 0..MAX {
            assert!(c.sent(&syn((&program(n), V4.1), 1), start));
        }
        assert!(
            !c.sent(&syn((&program(MAX), V4.1), 1), start),
            "past the limit"
        );
        // One that was settled makes room.
        drop(begin(&c, (&program(0), V4.1)));
        let soon = start + Duration::from_millis(100);
        assert!(c.sent(&syn((&program(MAX), V4.1), 1), soon));
        assert!(next(&c).is_some());
        // A flow that never began is forgotten. One that did stays until it ends: without its entry
        // the stack's next SYN-ACK would go out.
        let flow = (&*program(1), V4.1);
        let kept = begin(&c, flow);
        assert!(c.sent(&syn(V4, 1), start + Duration::from_secs(3600)));
        assert_eq!(c.state().entries.len(), 2);
        assert!(!c.answered(&syn_ack(flow, 1)));
        drop(kept);
        assert_reset(&next(&c).unwrap(), flow, 1);
    }

    #[test]
    fn unusual_syns_are_no_way_around() {
        let c = Arc::new(Connects::default());
        let now = Instant::now();
        let mut h = TcpHeader::new(0, 0, 100, 1000);
        h.syn = true;
        // With data, as TCP Fast Open sends it. The stack acknowledges the SYN alone.
        let data = segment(addr(V4.0), addr(V4.1), h.clone(), b"hello");
        assert!(c.sent(&data, now));
        assert!(!c.answered(&syn_ack(V4, 100)));
        drop(begin(&c, V4));
        assert_reset(&next(&c).unwrap(), V4, 100);
        // The stack would open a connection for this one.
        h.fin = true;
        assert!(!c.sent(&segment(addr(V6.0), addr(V6.1), h, &[]), now));
    }

    #[test]
    fn the_writer_is_woken() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Flag(AtomicBool);
        impl std::task::Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let c = Arc::new(Connects::default());
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(flag.clone());
        assert!(c.poll_packet(&mut Context::from_waker(&waker)).is_pending());
        c.sent(&syn(V4, 1), Instant::now());
        let connect = begin(&c, V4);
        assert!(!flag.0.load(Ordering::Relaxed));
        drop(connect);
        assert!(flag.0.load(Ordering::Relaxed));
    }
}
