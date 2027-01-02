//! An imported mRemoteNG file is written by whoever sent it (ARCHITECTURE 3.3): reading and
//! decrypting it must never panic, hang or grow without bound (no DTD, no entity, bounded
//! depth and key derivation work), and what it gives must hold together through all that is done
//! with an import ([`import_common::settle`]). Inputs of odd length are read with a made-up user
//! password, the others with mRemoteNG's built-in one.
//!
//! No fuzzer can make a valid AES-GCM tag, so each input that is text is also read as the inside
//! of a file that is encrypted as a whole: the target encrypts it itself.
#![no_main]

#[path = "import_common.rs"]
mod import_common;

use asya_connect_import::{fuzzing, mremoteng};
use libfuzzer_sys::fuzz_target;
use secrecy::SecretString;

fuzz_target!(|data: &[u8]| {
    let choice = import_common::choice(data);
    let password = (data.len() % 2 == 1).then(|| SecretString::from("fuzz-password"));
    import_common::settle(|| mremoteng::import(data, password.as_ref()).ok(), choice);
    if let Ok(nodes) = std::str::from_utf8(data) {
        let file = fuzzing::mremoteng_full_file(nodes).expect("any text can be encrypted");
        import_common::settle(|| mremoteng::import(file.as_bytes(), None).ok(), choice);
    }
});
