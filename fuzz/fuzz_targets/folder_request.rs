//! Checks arbitrary bytes as a worker's request for its session's folders, as the main process does on
//! Windows before it opens anything (crates/broker, docs/PORT.md 3.3): never a panic, and what is
//! allowed names something inside the folder and changes nothing in a read-only one. The same bytes
//! are also read as Windows' listing of a folder, which a network share's server writes.

#![no_main]

use asya_connect_broker::fuzzing::{check_folder_request, read_folder_listing};
use asya_connect_ipc::FromWorker;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(FromWorker::FolderRequest(request)) = FromWorker::decode(bytes) {
        check_folder_request(&request);
    }
    if let Some(entries) = read_folder_listing(bytes) {
        assert!(entries <= bytes.len());
    }
});
