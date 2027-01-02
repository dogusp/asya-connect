//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`, which the product never enables).
//! Nothing here relaxes a check.

use std::sync::OnceLock;

use asya_connect_hostkeys::PublicKey;

use crate::key::{self, ReadKey};
use crate::signed_data::{self, Purpose};

/// Reads a key file, and tries a passphrase on one that has one.
pub fn key_file(text: &[u8]) {
    match key::read(text) {
        Ok(ReadKey::Open(key)) => assert!(key.public.to_wire().is_ok()),
        // What opening costs is bounded, and those bounds are still seconds: too slow to fuzz through.
        Ok(ReadKey::Locked(key)) if key.is_cheap() => {
            let _ = key.open(b"hunter42");
        }
        Ok(ReadKey::Locked(_)) | Err(_) => {}
    }
}

/// Reads an agent's answer as each of those it could be.
pub fn agent_answers(answer: &[u8]) {
    crate::agent::read_answer(answer);
}

/// The published key that the seeds are for.
const KEY: &str = include_str!("key/vectors/id_ed25519.pub");

/// Says what signing `data` would be for.
///
/// # Panics
/// When it says more than is in the bytes: a bug.
pub fn signed_data(data: &[u8]) {
    static PUBLIC: OnceLock<Option<PublicKey>> = OnceLock::new();
    let Some(key) = PUBLIC.get_or_init(|| PublicKey::from_openssh(KEY).ok()) else {
        return;
    };
    let has = |text: &[u8]| data.windows(text.len()).any(|part| part == text);
    match signed_data::purpose(data, key) {
        Purpose::SignIn {
            user, session_id, ..
        } => assert!(has(user.as_bytes()) && data[4..].starts_with(&session_id)),
        Purpose::File { namespace } => {
            assert!(data.starts_with(b"SSHSIG") && has(namespace.as_bytes()));
        }
        Purpose::Unknown => {}
    }
}
