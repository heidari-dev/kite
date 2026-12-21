#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| kite_link::dot::fuzz(data));
