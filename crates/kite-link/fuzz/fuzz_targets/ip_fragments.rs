#![no_main]

use kite_link::ipfrag::{fragment, Reassembler};
use std::time::Instant;

// Packets from the adapter, each led by a 2-byte length; every one is also split as if written.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let mut r = Reassembler::default();
    let now = Instant::now();
    while let [hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(rest.len());
        let (packet, tail) = rest.split_at(len);
        let _ = r.push(packet, now);
        let _ = fragment(packet, 1280, 1);
        data = tail;
    }
});
