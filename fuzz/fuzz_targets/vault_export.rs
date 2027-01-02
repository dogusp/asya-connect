//! Reads arbitrary bytes as an export of credentials with a right checksum, and as what an export encrypts
//! (docs/VAULT-FORMAT.md, section 14): whoever made the file knows its password, so both parts are theirs.
//! Nothing panics, and what is accepted encodes back to the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    assert!(asya_connect_vault::fuzzing::export_is_sound(bytes));
});
