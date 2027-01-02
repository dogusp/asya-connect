//! Reads arbitrary bytes as everything a security key can send: HID reports, CTAP2 answers, authenticator
//! data, key agreement keys, and a HID report descriptor. Never a panic, and never a value outside its
//! limits. The first byte says as which (`asya_connect_fido::fuzzing::answer`).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    asya_connect_fido::fuzzing::answer(bytes);
});
