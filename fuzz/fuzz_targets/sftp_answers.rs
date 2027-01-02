//! Reads arbitrary bytes as one answer of an SFTP server, for every kind of request (crates/sftp,
//! `wire::decode`): never a panic, and what is accepted keeps what its types promise, as everything after
//! it builds on that.

#![no_main]

use asya_connect_sftp::wire::{
    Answer, Expects, MAX_HANDLE, MAX_MESSAGE, MAX_NAME, MAX_PATH, answer_id, decode, status,
};
use libfuzzer_sys::fuzz_target;

const MOST: u32 = 1024;

fuzz_target!(|packet: &[u8]| {
    let _ = answer_id(packet);
    for expects in [
        Expects::Version,
        Expects::Done,
        Expects::Handle,
        Expects::Data { most: MOST },
        Expects::Items,
        Expects::Path,
        Expects::Attributes,
        Expects::Limits,
        Expects::Room,
    ] {
        let Ok(answer) = decode(packet, expects) else {
            continue;
        };
        let _ = format!("{answer:?}");
        match (answer, expects) {
            (Answer::Version(_), Expects::Version)
            | (Answer::Attributes(_), Expects::Attributes)
            | (Answer::Limits(_), Expects::Limits) => {}
            (Answer::Status(found), _) => {
                assert!(expects != Expects::Version);
                // Success alone is an answer only where nothing else was asked for.
                assert!(found.code != status::OK || expects == Expects::Done);
                assert!(found.message.len() <= MAX_MESSAGE);
            }
            (Answer::Handle(handle), Expects::Handle) => {
                assert!((1..=MAX_HANDLE).contains(&handle.len()));
            }
            (Answer::Data(data), Expects::Data { .. }) => assert!(data.0.len() <= MOST as usize),
            (Answer::Items(items), Expects::Items) => {
                // An entry takes 12 bytes at least, so a count that lies costs nothing.
                let mut count = 0;
                for item in items {
                    count += 1;
                    assert!((1..=MAX_NAME).contains(&item.name.len()));
                    assert!(!item.name.contains(&b'/') && !item.name.contains(&0));
                }
                assert!(count <= packet.len() / 12);
            }
            (Answer::Path(path), Expects::Path) => {
                assert!((1..=MAX_PATH).contains(&path.len()));
                assert!(!path.contains(&0));
            }
            (Answer::Room(room), Expects::Room) => {
                let _ = room.bytes();
            }
            (answer, _) => panic!("{answer:?} for {expects:?}"),
        }
    }
});
