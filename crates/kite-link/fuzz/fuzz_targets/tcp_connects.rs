#![no_main]

use kite_link::connects::Connects;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

// Packets from either side between flows that begin and end, each led by a byte that says which and a
// 2-byte length. Few addresses, so that they meet.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let connects = Arc::new(Connects::default());
    let now = Instant::now();
    let mut flows = Vec::new();
    while let [op, hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
        let (packet, tail) = rest.split_at(len);
        match op % 8 {
            0 | 1 => drop(connects.sent(packet, now)),
            2 | 3 => drop(connects.answered(packet)),
            4 => {
                let ip = |at: usize| packet.get(at..at + 4)?.first_chunk::<4>().copied();
                if let (Some(a), Some(b)) = (ip(12), ip(16)) {
                    let port = |at: usize| {
                        let b = packet.get(at..at + 2).and_then(|p| p.first_chunk::<2>());
                        b.map_or(0, |b| u16::from_be_bytes(*b))
                    };
                    let ends = (SocketAddr::from((a, port(20))), SocketAddr::from((b, port(22))));
                    flows.push(connects.begin(ends.0, ends.1));
                }
            }
            5 => drop(flows.pop()),
            6 => {
                if let Some(flow) = flows.last_mut() {
                    flow.connected();
                }
            }
            _ => {
                if let Some(flow) = flows.last_mut() {
                    flow.unanswered();
                }
            }
        }
        data = tail;
    }
    drop(flows);
    while let Poll::Ready(p) = connects.poll_packet(&mut Context::from_waker(Waker::noop())) {
        assert!(p.len() >= 40);
    }
});
