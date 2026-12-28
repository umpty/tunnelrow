#![no_main]
//! A packet that an old server compressed.

use libfuzzer_sys::fuzz_target;

const MOST: usize = 2000;

fuzz_target!(|data: &[u8]| {
    let packet = tunnelrow_openvpn::lab::unpacked(data, MOST);
    assert!(packet.is_none_or(|packet| packet.len() <= MOST));
});
