//! Puts two arbitrary entries of Windows' Credential Manager together as a secret (crates/platform,
//! `secrets::parts`): every program of the user can write them. Never a panic; what is accepted is a
//! secret that splits into the same parts. The first byte says where the second entry begins, or that
//! there is none.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Some((&at, entries)) = bytes.split_first() else {
        return;
    };
    let (first, second) = match usize::from(at) {
        0 => (entries, None),
        // In steps of 16, so that one byte reaches past a full entry (2,560 bytes).
        at => {
            let (first, second) = entries.split_at((at * 16).min(entries.len()));
            (first, Some(second))
        }
    };
    if let Err(broken) = asya_connect_platform::secrets::fuzz_join_parts(first, second) {
        panic!("{broken}");
    }
});
