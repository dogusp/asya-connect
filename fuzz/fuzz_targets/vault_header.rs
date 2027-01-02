//! Reads arbitrary bytes as a vault file whose checksum is right, so that the fuzzer reaches the slots
//! behind it (docs/VAULT-FORMAT.md, section 3.2). What a locked vault then says about its security keys is
//! within the limits whatever the bytes were.

#![no_main]

use asya_connect_vault::{MAX_CREDENTIAL_ID_BYTES, MAX_SECURITY_KEY_NAME_CHARS, MAX_SECURITY_KEYS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(info) = asya_connect_vault::fuzzing::inspect_resealed(bytes) else {
        return;
    };
    assert!(info.security_keys.len() <= MAX_SECURITY_KEYS);
    for (at, slot) in info.security_keys.iter().enumerate() {
        assert!((1..=MAX_CREDENTIAL_ID_BYTES).contains(&slot.credential_id().len()));
        assert!((1..=MAX_SECURITY_KEY_NAME_CHARS).contains(&slot.name().chars().count()));
        assert!(!slot.name().chars().any(char::is_control));
        assert!(
            info.security_keys[..at]
                .iter()
                .all(|other| other.id() != slot.id())
        );
    }
});
