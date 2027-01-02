//! Decodes arbitrary bytes as an event from the worker of an SSH session, which a server may have
//! taken over: never a panic, a server's text is plain, and a message that decodes encodes back to the
//! same one.

#![no_main]

use asya_connect_ssh_wire::{Lost, SshEvent, WireError};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(event) = SshEvent::decode(bytes) else {
        return;
    };
    let _ = format!("{event:?}");
    let plain = |text: &str| assert!(!text.chars().any(char::is_control));
    match &event {
        SshEvent::Server { version, .. } => plain(version),
        SshEvent::Banner { text, .. } => plain(text),
        SshEvent::Asked { questions, .. } => {
            plain(&questions.name);
            plain(&questions.text);
            questions.prompts.iter().for_each(|one| plain(&one.text));
        }
        SshEvent::Lost {
            why: Lost::ByServer { text, .. },
            ..
        } => plain(text),
        _ => {}
    }
    // It can be longer than what came: making a text plain puts three bytes for one control character.
    // That alone can take a message that was full over the limit.
    let encoded = match event.encode() {
        Ok(encoded) => encoded,
        Err(WireError::TooLarge { len, .. }) => {
            assert!(len > bytes.len());
            return;
        }
        Err(error) => panic!("what was decoded cannot be sent: {error}"),
    };
    let again = SshEvent::decode(&encoded).expect("what was encoded is a message");
    assert!(again == event);
});
