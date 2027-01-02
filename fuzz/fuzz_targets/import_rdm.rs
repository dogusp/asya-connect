//! An imported Remote Desktop Manager export (XML or JSON) is written by whoever sent it
//! (ARCHITECTURE 3.3): reading it must never panic, hang or grow without bound, and what it
//! gives must hold together through all that is done with an import
//! ([`import_common::settle`]).
#![no_main]

#[path = "import_common.rs"]
mod import_common;

use asya_connect_import::rdm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    import_common::settle(|| rdm::import(data).ok(), import_common::choice(data));
});
