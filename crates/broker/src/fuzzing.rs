//! Entry points for the cargo-fuzz targets in `fuzz/`, behind the `fuzzing` feature. Not part of
//! the API.

use std::net::SocketAddr;

use asya_connect_ipc::{FolderOp, FolderRequest};

use crate::error::Family;
use crate::folder::check::{Asked, Grant, Make, check};
use crate::folder::listing::entries_in;
use crate::helper::{decode_answer, encode_answer};
use crate::program::{Tokens, words};

/// What a resolver helper's answer to a request for `family` decodes to: `None` if it is refused,
/// `Some(None)` for "no address" or a failure, `Some(Some(addresses))` for addresses.
pub fn decode_resolver_answer(bytes: &[u8], family: Family) -> Option<Option<Vec<SocketAddr>>> {
    decode_answer(bytes, family).map(Result::ok)
}

/// Whether an answer that decodes encodes back to exactly the same bytes (every accepted answer
/// has one encoding); true for bytes that do not decode.
pub fn resolver_answer_round_trips(bytes: &[u8], family: Family) -> bool {
    match decode_answer(bytes, family) {
        None => true,
        Some(answer) => encode_answer(&answer) == bytes,
    }
}

/// Checks a worker's request as the broker does before it opens anything in the session's folders (one
/// that may be changed, one that may only be read), and holds what is allowed to the rules.
///
/// # Panics
///
/// If something was allowed that must not be.
pub fn check_folder_request(request: &FolderRequest) {
    let grants = [Grant { read_only: false }, Grant { read_only: true }];
    let Ok(asked) = check(request, &grants) else {
        return;
    };
    let (places, entries, changes) = match &asked {
        Asked::Open { file, how } => {
            let changes = how.write || how.make != Make::Never;
            (vec![&file.parent], vec![file], changes)
        }
        Asked::List { place, after } => {
            assert_eq!(request.what, FolderOp::List { after: *after });
            (vec![place], vec![], false)
        }
        Asked::Look { place } => (vec![place], vec![], false),
        Asked::MakeFolder { entry } | Asked::Remove { entry } => {
            (vec![&entry.parent], vec![entry], true)
        }
        Asked::Rename { from, to, replace } => {
            assert!(
                matches!(&request.what, FolderOp::Rename { replace: asked, .. } if asked == replace)
            );
            (vec![&from.parent, &to.parent], vec![from, to], true)
        }
    };
    for place in &places {
        assert_eq!(place.folder, usize::from(request.folder));
        assert!(!(changes && grants[place.folder].read_only));
    }
    let names = places.iter().flat_map(|place| &place.names);
    for name in names.chain(entries.iter().map(|entry| &entry.name)) {
        let name = name.as_str();
        assert!(!name.is_empty() && name.encode_utf16().count() <= 255);
        assert!(!name.ends_with(['.', ' ']), "{name:?}");
        assert!(
            !name.contains(|c: char| c < ' ' || "\\/:*?\"<>|".contains(c)),
            "{name:?}"
        );
    }
}

/// Reads bytes as Windows' listing of a folder, which may come from a server: how many entries it has,
/// or `None` if it is damaged.
pub fn read_folder_listing(bytes: &[u8]) -> Option<usize> {
    entries_in(bytes, false).ok().map(|entries| entries.len())
}

/// Reads a proxy command with these values: whatever they are, they change no word but the one they stand
/// in, and make no option of it.
pub fn check_proxy_command(command: &str, tokens: &Tokens<'_>) {
    let Ok(read) = words(command, tokens) else {
        return;
    };
    let harmless = Tokens {
        host: "x",
        typed: "x",
        port: 1,
        user: "x",
        alias: tokens.alias.map(|_| "x"),
    };
    let written = words(command, &harmless).unwrap_or_default();
    assert_eq!(read.len(), written.len());
    assert_eq!(read.first(), written.first());
    let pieces = command.split([' ', '\t']).filter(|piece| !piece.is_empty());
    assert!(read.len() <= pieces.count());
    for (word, written) in read.iter().zip(&written) {
        assert_eq!(word.starts_with('-'), written.starts_with('-'));
        assert!(!word.contains(|c: char| c.is_control() && c != '\t'));
    }
}
