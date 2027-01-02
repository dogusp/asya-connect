//! Decodes arbitrary bytes as a command to the worker of an SSH session: never a panic, and a message
//! that decodes encodes back to the same one.

#![no_main]

use asya_connect_ssh_wire::{SshCommand, WireError};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(command) = SshCommand::decode(bytes) else {
        return;
    };
    // Neither panics, whatever the message says.
    let _ = command.companion();
    let _ = format!("{command:?}");
    // Not necessarily the same bytes: postcard also takes numbers with needless bytes at their end, and
    // the comment of an agent's key is made plain, which puts three bytes for one control character.
    // That alone can take a message that was full over the limit.
    let encoded = match command.encode() {
        Ok(encoded) => encoded,
        Err(WireError::TooLarge { len, .. }) => {
            assert!(len > bytes.len());
            return;
        }
        Err(error) => panic!("what was decoded cannot be sent: {error}"),
    };
    let again = SshCommand::decode(&encoded).expect("what was encoded is a message");
    assert!(again == command);
});
