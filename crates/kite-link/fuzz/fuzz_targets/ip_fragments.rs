#![no_main]

use kite_link::ipfrag::{fragment, is_for, sent_from, Reassembler};
use std::net::Ipv4Addr;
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
        // What a raw socket reads; the source is the packet's own, so it gets past that check.
        if let Some(source) = packet.get(12..16).and_then(|b| b.first_chunk::<4>()) {
            let source = Ipv4Addr::from(*source);
            let mut sent = packet.to_vec();
            if let Some(sent) = sent_from(&mut sent, source) {
                assert!(sent.len() >= 20 && sent.len() <= packet.len());
                let _ = is_for(sent, &[source]);
                let _ = r.push(sent, now);
            }
        }
        data = tail;
    }
});
