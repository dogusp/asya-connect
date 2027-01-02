//! Imported `.rdp` files are written by whoever sent them (ARCHITECTURE 3.3): reading them must
//! never panic, hang or grow without bound, and what they give must hold together through all
//! that is done with an import ([`import_common::settle`]). The input is up to eight files,
//! split at the byte 0x1E.
#![no_main]

#[path = "import_common.rs"]
mod import_common;

use asya_connect_import::{InputFile, rdp};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let files: Vec<InputFile<'_>> = data
        .split(|&b| b == 0x1e)
        .take(8)
        .map(|bytes| InputFile {
            name: "fuzz.rdp",
            bytes,
        })
        .collect();
    if let Ok(import) = rdp::import(&files) {
        assert_eq!(import.connections.len() + import.skipped.len(), files.len());
    }
    import_common::settle(|| rdp::import(&files).ok(), import_common::choice(data));
});
