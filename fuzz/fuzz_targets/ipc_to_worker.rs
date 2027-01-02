//! Decodes arbitrary bytes as a message from the main process to a worker: never a panic, and a
//! message that decodes encodes back to the same message, within one packet.

#![no_main]

use asya_connect_ipc::{MAX_HANDLES_PER_PACKET, MAX_PACKET_BYTES, MAX_PROTOCOL_BYTES, ToWorker};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(message) = ToWorker::decode(bytes) {
        // Re-encoding gives the same message. Not necessarily the same bytes: postcard also
        // accepts varints with redundant continuation bytes, which encode the same value.
        let encoded = message.encode();
        assert!(matches!(&encoded, Ok(e) if e.len() <= bytes.len() && e.len() <= MAX_PACKET_BYTES));
        let decoded = encoded.ok().map(|e| ToWorker::decode(&e).ok());
        assert_eq!(decoded, Some(Some(message.clone())));
        assert!(message.handle_count() <= MAX_HANDLES_PER_PACKET);
        if let ToWorker::Protocol { carries, message } = &message {
            assert!(message.len() <= MAX_PROTOCOL_BYTES && carries.handle_count() <= 1);
        }
    }
});
