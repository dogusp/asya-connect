//! Feeds arbitrary bytes, in pieces, to the reader of the frames that keep messages apart on macOS
//! and Windows (`asya_connect_ipc::framed`), on every system: never a panic; it asks for no more
//! than one payload and never past the current frame; after an error it stays broken; a frame it
//! gives can be written again and reads back the same.
//!
//! The first byte chooses how handles travel (its low two bits) and how many come beside each frame
//! (the rest); the second is the size of the pieces.

#![no_main]

use asya_connect_ipc::framed::{
    Carried, Frame, FramingError, HandlesIn, MAX_WAITING_BYTES, Progress, Reader, Writer,
};
use asya_connect_ipc::{MAX_HANDLES_PER_PACKET, MAX_PACKET_BYTES};
use libfuzzer_sys::fuzz_target;

/// Stands for a handle.
#[derive(Debug, PartialEq, Eq)]
struct Handle;

impl Carried for Handle {
    fn delivered(self) {}
}

/// Puts up to `piece` bytes of `rest` into the reader, with `beside` at a frame's first byte.
fn feed(
    reader: &mut Reader<Handle>,
    rest: &mut &[u8],
    piece: usize,
    beside: usize,
) -> Result<Progress<Handle>, FramingError> {
    let room = reader.room()?;
    assert!(!room.is_empty() && room.len() <= MAX_PACKET_BYTES);
    let count = piece.min(room.len()).min(rest.len());
    let (now, later) = rest.split_at(count);
    room[..count].copy_from_slice(now);
    *rest = later;
    reader.took(count, (0..beside).map(|_| Handle).collect())
}

/// Writes a frame again and reads it back.
fn again(frame: &Frame<Handle>, handles_in: HandlesIn, piece: usize) {
    let count = frame.beside.len().max(frame.numbers.len());
    let handles = (0..count).map(|_| Handle).collect();
    let mut writer = Writer::default();
    assert_eq!(
        writer.push(&frame.payload, handles, &frame.numbers),
        Ok(true)
    );
    let mut bytes = Vec::new();
    let done = writer.flush(|next, _| {
        let now = next.len().min(piece);
        bytes.extend_from_slice(&next[..now]);
        Ok(Some(now))
    });
    assert!(matches!(done, Ok(true)) && bytes.len() <= MAX_WAITING_BYTES);
    let mut reader = Reader::new(handles_in);
    let mut rest = bytes.as_slice();
    let mut beside = frame.beside.len();
    loop {
        match feed(&mut reader, &mut rest, piece, beside) {
            Ok(Progress::More) => beside = 0,
            Ok(Progress::Frame(same)) => {
                assert_eq!(&same, frame);
                assert!(rest.is_empty());
                return;
            }
            other => panic!("a frame that was written again gave {other:?}"),
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let [how, piece, rest @ ..] = input else {
        return;
    };
    let handles_in = match how & 3 {
        0 => HandlesIn::Refused,
        1 => HandlesIn::Numbers,
        _ => HandlesIn::Beside,
    };
    let piece = usize::from(*piece) + 1;
    // Handles can come beside bytes only where the system carries them so.
    let each = if handles_in == HandlesIn::Beside {
        usize::from(how >> 2)
    } else {
        0
    };
    let mut reader = Reader::new(handles_in);
    let mut rest = rest;
    let mut first = true;
    loop {
        let ended = rest.is_empty();
        let beside = if first && !ended { each } else { 0 };
        match feed(&mut reader, &mut rest, piece, beside) {
            Ok(Progress::More) => first = false,
            Ok(Progress::Frame(frame)) => {
                assert!((1..=MAX_PACKET_BYTES).contains(&frame.payload.len()));
                assert!(frame.beside.len() <= MAX_HANDLES_PER_PACKET);
                assert!(frame.numbers.len() <= MAX_HANDLES_PER_PACKET);
                assert!(handles_in != HandlesIn::Refused || frame.numbers.is_empty());
                again(&frame, handles_in, piece);
                first = true;
            }
            Ok(Progress::End) => {
                assert!(ended && first);
                return;
            }
            Err(error) => {
                assert_eq!(error == FramingError::EndInside, ended);
                assert_eq!(reader.room(), Err(FramingError::Broken));
                return;
            }
        }
    }
});
