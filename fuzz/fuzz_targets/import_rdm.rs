//! An imported Remote Desktop Manager export (XML or JSON) is written by whoever sent it
//! (ARCHITECTURE 3.3): reading it must never panic, hang or grow without bound, and what it
//! gives must hold together ([`asya_connect_import::Import::check`]).
#![no_main]

use asya_connect_import::rdm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(import) = rdm::import(data) {
        assert_eq!(import.check(), Ok(()));
    }
});
