#![no_main]
//! A file of somebody else.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    let _ = tunnelrow_openvpn::import::read("a".parse().unwrap(), None, text, &|_| None);
});
