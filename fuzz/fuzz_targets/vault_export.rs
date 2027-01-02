//! Reads arbitrary bytes as an export of credentials with a right checksum, and as what an export encrypts
//! (docs/VAULT-FORMAT.md, section 14): whoever made the file knows its password, so both parts are theirs.
//! Nothing panics, and what is accepted encodes back to the same bytes. What is in it is then listed beside a
//! small fixed vault, taken over into it, and taken back.

#![no_main]

use std::cell::RefCell;

use asya_connect_vault::fuzzing::{Importing, export_is_sound};
use libfuzzer_sys::fuzz_target;

thread_local! {
    /// Made once: that derives a key.
    static VAULT: RefCell<Importing> = RefCell::new(vault());
}

fn vault() -> Importing {
    let folder = std::env::temp_dir().join(format!("asya-connect-fuzz-{}", std::process::id()));
    // Fails if an earlier process with this number left one: nothing of somebody else's is used.
    std::fs::create_dir(&folder).expect("a folder of its own");
    let vault = Importing::new(&folder.join("data").join("vault.asyc")).expect("the vault is made");
    // It is only in memory from here on.
    let _ = std::fs::remove_dir_all(&folder);
    vault
}

fuzz_target!(|bytes: &[u8]| {
    assert!(export_is_sound(bytes));
    VAULT.with_borrow_mut(|vault| {
        for beside in [false, true] {
            assert!(vault.is_sound(bytes, beside));
        }
    });
});
