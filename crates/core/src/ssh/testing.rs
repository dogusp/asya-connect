//! What the tests of this module share. Keys are made from a seed while a test runs; none is in a file.

use std::path::Path;

use asya_connect_broker::Target;
use asya_connect_credentials::SignInBy;
use asya_connect_model::{HostKeySettings, KeepAlive, UserName};
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;

use super::hostkey::KnownHostsFiles;
use super::resolved::ResolvedHop;

pub(crate) fn host_key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

/// A server that is signed in to with what the user types.
pub(crate) fn hop(name: &str) -> ResolvedHop {
    ResolvedHop {
        of: None,
        name: name.to_owned(),
        target: Target::parse(&format!("{name}.example.internal"), 22).expect("a target"),
        typed: name.to_owned(),
        user: Some(UserName::new("deploy").expect("a user")),
        sign_in: SignInBy::Ask,
        host_keys: HostKeySettings::default(),
        keep_alive: KeepAlive::default(),
        proxy_command: None,
    }
}

/// Our own file alone, in `folder`.
pub(crate) fn known_hosts_files(folder: &Path) -> KnownHostsFiles {
    KnownHostsFiles {
        own: folder.join("known_hosts"),
        user: Vec::new(),
        system: Vec::new(),
    }
}
