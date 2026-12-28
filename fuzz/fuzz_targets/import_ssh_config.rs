//! An imported `ssh_config` is written by whoever sent it (ARCHITECTURE 3.3): turning it into
//! connections must never panic, hang or grow without bound, and what it gives must hold
//! together ([`asya_connect_import::Import::check`]): jump chains one connection per hop, implied
//! jump hosts, `ProxyCommand` kept switched off. The reader itself is fuzzed by `ssh_config_parse`;
//! this target fuzzes the import on top of it. Nothing on this computer is read.
#![no_main]

use asya_connect_import::ssh_config;
use asya_connect_ssh_config::{LocalContext, SshConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let local = LocalContext::new("alice", 1000, "/home/alice", "desk.example.org");
    if let Ok(config) = SshConfig::from_text(&String::from_utf8_lossy(data), local.clone()) {
        let import = ssh_config::import(&config, &local);
        assert_eq!(import.check(), Ok(()));
    }
});
