//! Decodes arbitrary bytes as what a later start tells the running Asya Connect on Windows and macOS
//! (crates/platform, `instance::direct`). Any program of the user can connect there, so it is hostile
//! input. Never a panic; what is accepted keeps to the limits and survives being sent again.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Err(broken) = asya_connect_platform::instance::fuzz_request(bytes) {
        panic!("{broken}");
    }
});
