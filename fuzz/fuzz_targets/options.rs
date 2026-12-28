#![no_main]
//! What a server pushes.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|options: &str| {
    let offer = tunnelrow_openvpn::lab::pushed(options);
    if offer.check().is_ok() {
        assert!(!offer.addresses.is_empty());
    }
});
