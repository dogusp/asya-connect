//! What a server wants the user's agent to sign (docs/SSH.md 10.5). The question to the user may say less than
//! the bytes do and never more: what it names is in them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    asya_connect_credentials::fuzzing::signed_data(data);
});
