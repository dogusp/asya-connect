//! A key file is the user's own and may come from anywhere (docs/SSH.md 5.3): OpenSSH's form, PEM, PKCS#1,
//! PKCS#8, SEC1 and PuTTY's. Never a panic, and never more memory than the file's size and the bounds of its
//! costs allow. A key that is cheap to open is tried with a passphrase too.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &[u8]| {
    asya_connect_credentials::fuzzing::key_file(text);
});
