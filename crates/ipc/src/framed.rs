//! The frame that keeps messages apart where the system does not: macOS' stream sockets and
//! Windows' byte pipes (ARCHITECTURE section 2.4). Linux' sequenced packets need none.
//!
//! Pure code, the same on every system and fuzzed on every system (`ipc_framed`): it is told what
//! came and says what to read next; it makes no system call.
//!
//! ```text
//! 0  u16  0xA5C0          anything else: the channel is broken, for good
//! 2  u8   handles         0..=4
//! 3  u8   0               anything else: broken
//! 4  u32  payload bytes   1..=65536
//! 8  handles × u64        only where handles travel as numbers (Windows)
//!    payload
//! ```
//!
//! All numbers are little-endian. A [`Reader`] asks for exactly the header, then for exactly what
//! the header says, and checks the header before it allocates, so the other side can neither make
//! it allocate more than one payload nor make it read into the next frame. After any error the
//! reader stays broken: where the next frame would start is not known any more.

use std::collections::VecDeque;
use std::io;

use zeroize::Zeroizing;

use crate::MAX_PACKET_BYTES;
use crate::channel::MAX_HANDLES_PER_PACKET;

/// The first two bytes of every frame.
pub const MAGIC: u16 = 0xA5C0;

/// The size of a header.
pub const HEADER_BYTES: usize = 8;

/// The size of one handle's number.
const NUMBER_BYTES: usize = size_of::<u64>();

/// The largest frame.
pub const MAX_FRAME_BYTES: usize =
    HEADER_BYTES + MAX_HANDLES_PER_PACKET * NUMBER_BYTES + MAX_PACKET_BYTES;

/// What may wait in a [`Writer`]: four of the largest frames. Enough that a full-size message
/// always fits beside small ones, and little enough that a peer that stops reading is noticed.
pub const MAX_WAITING_BYTES: usize = 4 * MAX_FRAME_BYTES;

/// Why what came is not a frame, or a frame cannot be sent. The channel is broken for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    /// The header does not start as a header does, or its unused byte is not 0.
    #[error("what came is not a frame header")]
    NotAHeader,
    /// The header states more handles than a frame may carry.
    #[error("a frame that states {0} handles")]
    TooManyHandles(u8),
    /// A frame with handles came where none may.
    #[error("a frame with {0} handles, where none may come")]
    HandlesRefused(u8),
    /// The header states an empty payload, or one larger than a packet.
    #[error("a frame that states {0} bytes")]
    PayloadSize(u32),
    /// Another number of handles came beside the header than it states.
    #[error("{came} handles came with a frame that states {stated}")]
    HandleCount {
        /// What the header states.
        stated: u8,
        /// What came.
        came: usize,
    },
    /// Handles came beside bytes that carry none: after a frame's first byte, or with no byte.
    #[error("handles came in the middle of a frame")]
    LooseHandles,
    /// A handle's number is none a handle can have, or the frame names one twice.
    #[error("a frame names a handle that cannot be")]
    BadHandleNumber,
    /// The other side closed its end inside a frame.
    #[error("the channel ended in the middle of a frame")]
    EndInside,
    /// The channel broke earlier and is not read or written any more.
    #[error("the channel is broken")]
    Broken,
}

/// The header of a frame with `handles` handles and `payload` bytes, as it is told: true or not,
/// allowed or not. Needs no allocation, for the panic hook's last message.
pub const fn header(handles: u8, payload: u32) -> [u8; HEADER_BYTES] {
    let [m0, m1] = MAGIC.to_le_bytes();
    let [p0, p1, p2, p3] = payload.to_le_bytes();
    [m0, m1, handles, 0, p0, p1, p2, p3]
}

/// How handles reach the reading side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlesIn {
    /// Not at all: this is the main process, which takes a handle from nobody.
    Refused,
    /// Beside the frame's first byte (`SCM_RIGHTS`, macOS).
    Beside,
    /// As numbers inside the frame (Windows).
    Numbers,
}

/// A whole frame.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<H> {
    /// The payload, 1 to [`MAX_PACKET_BYTES`] bytes.
    pub payload: Vec<u8>,
    /// The handles that came beside it, as many as its header states.
    pub beside: Vec<H>,
    /// The numbers of the handles it names, as many as its header states, all different.
    pub numbers: Vec<u64>,
}

/// What [`Reader::took`] made of what came.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress<H> {
    /// The frame is not whole yet: read on.
    More,
    /// A whole frame. The next [`Reader::room`] starts the next one.
    Frame(Frame<H>),
    /// The other side closed its end between two frames.
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Header,
    Numbers,
    Payload,
}

/// Puts frames together from whatever pieces come. Its state survives between two reads, so giving
/// up waiting in between loses nothing.
#[derive(Debug)]
pub struct Reader<H> {
    handles: HandlesIn,
    stage: Stage,
    header: [u8; HEADER_BYTES],
    numbers: [u8; MAX_HANDLES_PER_PACKET * NUMBER_BYTES],
    /// Wiped when it is given up: it can hold what the user typed.
    payload: Zeroizing<Vec<u8>>,
    /// How much of the stage's bytes came.
    got: usize,
    /// The handles the header states.
    stated: u8,
    beside: Vec<H>,
    broken: bool,
}

impl<H> Reader<H> {
    /// A reader at the start of a channel.
    pub fn new(handles: HandlesIn) -> Self {
        Self {
            handles,
            stage: Stage::Header,
            header: [0; HEADER_BYTES],
            numbers: [0; MAX_HANDLES_PER_PACKET * NUMBER_BYTES],
            payload: Zeroizing::default(),
            got: 0,
            stated: 0,
            beside: Vec::new(),
            broken: false,
        }
    }

    /// Where the next bytes go: never empty, and never reaching past the current frame.
    ///
    /// # Errors
    ///
    /// [`FramingError::Broken`] after an error.
    pub fn room(&mut self) -> Result<&mut [u8], FramingError> {
        if self.broken {
            return Err(FramingError::Broken);
        }
        let whole: &mut [u8] = match self.stage {
            Stage::Header => &mut self.header,
            Stage::Numbers => self
                .numbers
                .get_mut(..usize::from(self.stated) * NUMBER_BYTES)
                .unwrap_or_default(),
            Stage::Payload => &mut self.payload,
        };
        whole.get_mut(self.got..).ok_or(FramingError::Broken)
    }

    /// Takes note that `count` bytes were put into [`room`](Self::room), 0 meaning that the other
    /// side closed its end, and that `came` came beside them.
    ///
    /// # Errors
    ///
    /// Every kind of [`FramingError`]. The handles that came, now or earlier, are dropped (and so
    /// closed), and the reader stays broken.
    pub fn took(&mut self, count: usize, came: Vec<H>) -> Result<Progress<H>, FramingError> {
        let result = self.advance(count, came);
        if result.is_err() {
            self.give_up();
        }
        result
    }

    /// Breaks the reader: the other side did what no channel allows, and what it sent was left
    /// where it is.
    pub fn give_up(&mut self) {
        self.broken = true;
        self.beside = Vec::new();
        self.payload = Zeroizing::default();
    }

    fn advance(&mut self, count: usize, came: Vec<H>) -> Result<Progress<H>, FramingError> {
        let room = self.room()?.len();
        let first = self.stage == Stage::Header && self.got == 0;
        if !came.is_empty() {
            if count == 0 || !first || self.handles != HandlesIn::Beside {
                return Err(FramingError::LooseHandles);
            }
            self.beside = came;
        }
        if count == 0 {
            return if first {
                Ok(Progress::End)
            } else {
                Err(FramingError::EndInside)
            };
        }
        if count > room {
            // Not something the other side can do: the caller read into another buffer.
            return Err(FramingError::Broken);
        }
        self.got += count;
        if count < room {
            return Ok(Progress::More);
        }
        self.got = 0;
        match self.stage {
            Stage::Header => {
                self.read_header()?;
                Ok(Progress::More)
            }
            Stage::Numbers => {
                self.read_numbers()?;
                self.stage = Stage::Payload;
                Ok(Progress::More)
            }
            Stage::Payload => {
                let numbers = if self.handles == HandlesIn::Numbers {
                    self.read_numbers()?
                } else {
                    Vec::new()
                };
                self.stage = Stage::Header;
                Ok(Progress::Frame(Frame {
                    payload: std::mem::take(&mut *self.payload),
                    beside: std::mem::take(&mut self.beside),
                    numbers,
                }))
            }
        }
    }

    /// Checks a whole header and makes room for what it says.
    fn read_header(&mut self) -> Result<(), FramingError> {
        let [m0, m1, handles, zero, p0, p1, p2, p3] = self.header;
        if u16::from_le_bytes([m0, m1]) != MAGIC || zero != 0 {
            return Err(FramingError::NotAHeader);
        }
        if usize::from(handles) > MAX_HANDLES_PER_PACKET {
            return Err(FramingError::TooManyHandles(handles));
        }
        match self.handles {
            HandlesIn::Refused if handles > 0 => return Err(FramingError::HandlesRefused(handles)),
            HandlesIn::Beside if self.beside.len() != usize::from(handles) => {
                return Err(FramingError::HandleCount {
                    stated: handles,
                    came: self.beside.len(),
                });
            }
            HandlesIn::Refused | HandlesIn::Beside | HandlesIn::Numbers => {}
        }
        let stated = u32::from_le_bytes([p0, p1, p2, p3]);
        let bytes = usize::try_from(stated)
            .ok()
            .filter(|bytes| (1..=MAX_PACKET_BYTES).contains(bytes))
            .ok_or(FramingError::PayloadSize(stated))?;
        self.stated = handles;
        self.payload = Zeroizing::new(vec![0; bytes]);
        self.stage = if self.handles == HandlesIn::Numbers && handles > 0 {
            Stage::Numbers
        } else {
            Stage::Payload
        };
        Ok(())
    }

    /// The numbers that came: each one a handle can have, and none twice (two owners of one
    /// handle would close it twice).
    fn read_numbers(&self) -> Result<Vec<u64>, FramingError> {
        let mut numbers = Vec::with_capacity(usize::from(self.stated));
        let (words, _) = self.numbers.as_chunks::<NUMBER_BYTES>();
        for word in words.iter().take(usize::from(self.stated)) {
            let number = u64::from_le_bytes(*word);
            if number == 0 || number == u64::MAX || numbers.contains(&number) {
                return Err(FramingError::BadHandleNumber);
            }
            numbers.push(number);
        }
        Ok(numbers)
    }
}

/// Something a frame carries. Dropped without [`delivered`](Self::delivered), it was never sent.
pub trait Carried {
    /// The first byte of its frame was written: it is the other side's now.
    fn delivered(self);
}

#[derive(Debug)]
struct Waiting<H> {
    /// Wiped once it was written, or given up.
    bytes: Zeroizing<Vec<u8>>,
    sent: usize,
    handles: Vec<H>,
}

/// Frames that wait to be written, at most [`MAX_WAITING_BYTES`]. It never waits itself: it writes
/// what goes and keeps the rest.
#[derive(Debug)]
pub struct Writer<H> {
    queue: VecDeque<Waiting<H>>,
    waiting: usize,
    dead: bool,
}

impl<H> Default for Writer<H> {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            waiting: 0,
            dead: false,
        }
    }
}

impl<H: Carried> Writer<H> {
    /// Whether a frame of `payload` bytes that names `numbers` handles may join the queue.
    pub fn has_room(&self, payload: usize, numbers: usize) -> bool {
        let frame = HEADER_BYTES + numbers * NUMBER_BYTES + payload;
        self.waiting
            .checked_add(frame)
            .is_some_and(|all| all <= MAX_WAITING_BYTES)
    }

    /// Whether writing failed: nothing more goes out.
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Whether everything was written.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Puts a frame behind the others; `false`, and nothing taken but `handles` dropped, when
    /// there is no room. `numbers` are the handles' numbers where they travel inside the frame,
    /// empty where they travel beside it.
    ///
    /// # Errors
    ///
    /// A payload or a number of handles no frame may have; [`FramingError::Broken`] after writing
    /// failed.
    pub fn push(
        &mut self,
        payload: &[u8],
        handles: Vec<H>,
        numbers: &[u64],
    ) -> Result<bool, FramingError> {
        if self.dead {
            return Err(FramingError::Broken);
        }
        let stated = u8::try_from(handles.len())
            .ok()
            .filter(|count| usize::from(*count) <= MAX_HANDLES_PER_PACKET)
            .ok_or(FramingError::TooManyHandles(u8::MAX))?;
        if !numbers.is_empty() && numbers.len() != handles.len() {
            return Err(FramingError::HandleCount {
                stated,
                came: numbers.len(),
            });
        }
        let size = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        if payload.is_empty() || payload.len() > MAX_PACKET_BYTES {
            return Err(FramingError::PayloadSize(size));
        }
        if !self.has_room(payload.len(), numbers.len()) {
            return Ok(false);
        }
        // Room for all of it at once: memory that grows leaves copies behind.
        let size_of_frame = HEADER_BYTES + numbers.len() * NUMBER_BYTES + payload.len();
        let mut bytes = Zeroizing::new(Vec::with_capacity(size_of_frame));
        bytes.extend_from_slice(&header(stated, size));
        for number in numbers {
            bytes.extend_from_slice(&number.to_le_bytes());
        }
        bytes.extend_from_slice(payload);
        self.waiting += bytes.len();
        self.queue.push_back(Waiting {
            bytes,
            sent: 0,
            handles,
        });
        Ok(true)
    }

    /// Writes what goes, in order; `true` once nothing is left. `write` gets the next bytes and
    /// the handles that go with their first one (none when that byte went already), and says how
    /// many bytes it wrote, or `None` when none go now.
    ///
    /// # Errors
    ///
    /// Those of `write`. Nothing is written after one: the queue is dropped with its handles.
    pub fn flush(
        &mut self,
        mut write: impl FnMut(&[u8], &[H]) -> io::Result<Option<usize>>,
    ) -> io::Result<bool> {
        while let Some(frame) = self.queue.front_mut() {
            let rest = frame.bytes.get(frame.sent..).unwrap_or_default();
            // Emptied below as soon as the first byte went.
            let wrote = match write(rest, &frame.handles) {
                Ok(None) => return Ok(false),
                Ok(Some(0)) => Err(io::ErrorKind::WriteZero.into()),
                Ok(Some(count)) => Ok(count.min(rest.len())),
                Err(error) => Err(error),
            };
            let count = match wrote {
                Ok(count) => count,
                Err(error) => {
                    self.give_up();
                    return Err(error);
                }
            };
            for handle in frame.handles.drain(..) {
                handle.delivered();
            }
            frame.sent += count;
            self.waiting -= count;
            if frame.sent == frame.bytes.len() {
                self.queue.pop_front();
            }
        }
        Ok(true)
    }

    /// Drops everything that waits; nothing is taken or written any more.
    pub fn give_up(&mut self) {
        self.dead = true;
        self.queue.clear();
        self.waiting = 0;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use proptest::prelude::*;

    use super::*;

    /// A handle that says what became of it.
    #[derive(Debug)]
    struct Probe {
        delivered: Rc<Cell<u32>>,
        dropped: Rc<Cell<u32>>,
        sent: bool,
    }

    #[derive(Debug, Default)]
    struct Counts {
        delivered: Rc<Cell<u32>>,
        dropped: Rc<Cell<u32>>,
    }

    impl Counts {
        fn probes(&self, count: usize) -> Vec<Probe> {
            (0..count)
                .map(|_| Probe {
                    delivered: Rc::clone(&self.delivered),
                    dropped: Rc::clone(&self.dropped),
                    sent: false,
                })
                .collect()
        }
    }

    impl Carried for Probe {
        fn delivered(mut self) {
            self.sent = true;
            self.delivered.set(self.delivered.get() + 1);
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            if !self.sent {
                self.dropped.set(self.dropped.get() + 1);
            }
        }
    }

    /// Feeds `bytes` in pieces of at most `piece` bytes, `beside` with the first one; gives the
    /// frames and how it ended.
    fn read_all(
        reader: &mut Reader<u32>,
        mut bytes: &[u8],
        piece: usize,
        mut beside: Vec<u32>,
    ) -> (Vec<Frame<u32>>, Result<(), FramingError>) {
        let mut frames = Vec::new();
        loop {
            let count = match reader.room() {
                Ok(room) => {
                    let count = room.len().min(piece).min(bytes.len());
                    if let (Some(to), Some(from)) = (room.get_mut(..count), bytes.get(..count)) {
                        to.copy_from_slice(from);
                    }
                    count
                }
                Err(error) => return (frames, Err(error)),
            };
            bytes = bytes.get(count..).unwrap_or_default();
            match reader.took(count, std::mem::take(&mut beside)) {
                Ok(Progress::More) => {}
                Ok(Progress::Frame(frame)) => frames.push(frame),
                Ok(Progress::End) => return (frames, Ok(())),
                Err(error) => return (frames, Err(error)),
            }
        }
    }

    fn frame(handles: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = header(handles, payload.len() as u32).to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn the_header_is_written_as_it_is_documented() {
        assert_eq!(header(2, 0x0001_0203), [0xC0, 0xA5, 2, 0, 3, 2, 1, 0]);
    }

    #[test]
    fn a_frame_one_byte_at_a_time_and_an_end_between_two() {
        let mut bytes = frame(0, b"one");
        bytes.extend(frame(0, b"two!"));
        let mut reader = Reader::new(HandlesIn::Refused);
        let (frames, end) = read_all(&mut reader, &bytes, 1, Vec::new());
        let payloads: Vec<&[u8]> = frames.iter().map(|f| f.payload.as_slice()).collect();
        assert_eq!(payloads, [b"one".as_slice(), b"two!"]);
        assert_eq!(end, Ok(()));
    }

    #[test]
    fn a_peer_that_stops_in_the_middle_is_an_error_wherever_it_stops() {
        let bytes = frame(0, b"payload");
        for cut in 1..bytes.len() {
            let mut reader = Reader::new(HandlesIn::Refused);
            let (frames, end) = read_all(&mut reader, &bytes[..cut], 64, Vec::new());
            assert!(frames.is_empty());
            assert_eq!(end, Err(FramingError::EndInside), "cut at {cut}");
            assert_eq!(reader.room().err(), Some(FramingError::Broken));
            assert_eq!(reader.took(1, Vec::new()), Err(FramingError::Broken));
        }
    }

    #[test]
    fn a_header_that_lies_is_refused_before_anything_is_allocated() {
        let most = MAX_PACKET_BYTES as u32;
        let cases: [(HandlesIn, [u8; 8], FramingError); 9] = [
            (HandlesIn::Beside, [0; 8], FramingError::NotAHeader),
            (
                HandlesIn::Beside,
                [0xA5, 0xC0, 0, 0, 1, 0, 0, 0],
                FramingError::NotAHeader,
            ),
            (
                HandlesIn::Beside,
                [0xC0, 0xA5, 0, 1, 1, 0, 0, 0],
                FramingError::NotAHeader,
            ),
            (
                HandlesIn::Numbers,
                header(5, 1),
                FramingError::TooManyHandles(5),
            ),
            (
                HandlesIn::Refused,
                header(1, 1),
                FramingError::HandlesRefused(1),
            ),
            (
                HandlesIn::Beside,
                header(1, 1),
                FramingError::HandleCount { stated: 1, came: 0 },
            ),
            (
                HandlesIn::Beside,
                header(0, 0),
                FramingError::PayloadSize(0),
            ),
            (
                HandlesIn::Beside,
                header(0, most + 1),
                FramingError::PayloadSize(most + 1),
            ),
            (
                HandlesIn::Beside,
                header(0, u32::MAX),
                FramingError::PayloadSize(u32::MAX),
            ),
        ];
        for (handles, bytes, expected) in cases {
            let mut reader = Reader::<u32>::new(handles);
            let (_, end) = read_all(&mut reader, &bytes, 8, Vec::new());
            assert_eq!(end, Err(expected));
            assert_eq!(reader.payload.capacity(), 0);
        }
        // The largest that is allowed.
        let mut reader = Reader::<u32>::new(HandlesIn::Refused);
        let (_, end) = read_all(&mut reader, &header(0, most), 8, Vec::new());
        assert_eq!(end, Err(FramingError::EndInside));
    }

    #[test]
    fn handles_come_with_the_first_byte_or_not_at_all() {
        let bytes = frame(2, b"x");
        let mut reader = Reader::new(HandlesIn::Beside);
        let (frames, end) = read_all(&mut reader, &bytes, 3, vec![7, 8]);
        assert_eq!(end, Ok(()));
        assert_eq!(frames.first().map(|f| f.beside.clone()), Some(vec![7, 8]));
        // More than the header says; a great many; some where the main process reads.
        for (handles, came) in [(HandlesIn::Beside, 3), (HandlesIn::Beside, 254)] {
            let mut reader = Reader::new(handles);
            let (_, end) = read_all(&mut reader, &bytes, 8, vec![0; came]);
            assert_eq!(end, Err(FramingError::HandleCount { stated: 2, came }));
        }
        let mut reader = Reader::new(HandlesIn::Refused);
        let (_, end) = read_all(&mut reader, &frame(0, b"x"), 8, vec![1]);
        assert_eq!(end, Err(FramingError::LooseHandles));
        // After the first byte of a header, and without any byte.
        let mut reader = Reader::new(HandlesIn::Beside);
        assert_eq!(reader.took(1, Vec::new()), Ok(Progress::More));
        assert_eq!(reader.took(1, vec![1]), Err(FramingError::LooseHandles));
        let mut reader = Reader::new(HandlesIn::Beside);
        assert_eq!(reader.took(0, vec![1]), Err(FramingError::LooseHandles));
    }

    #[test]
    fn handles_that_come_during_a_payload_are_dropped_with_those_before() {
        let counts = Counts::default();
        let mut reader = Reader::new(HandlesIn::Beside);
        if let Ok(room) = reader.room() {
            room.copy_from_slice(&header(1, 4));
        }
        assert!(matches!(
            reader.took(HEADER_BYTES, counts.probes(1)),
            Ok(Progress::More)
        ));
        assert!(matches!(
            reader.took(2, counts.probes(3)),
            Err(FramingError::LooseHandles)
        ));
        assert_eq!(counts.dropped.get(), 4);
    }

    #[test]
    fn numbers_are_read_and_checked() {
        let with = |numbers: &[u64]| {
            let mut bytes = header(numbers.len() as u8, 1).to_vec();
            for number in numbers {
                bytes.extend(number.to_le_bytes());
            }
            bytes.push(b'x');
            bytes
        };
        for piece in [1, 5, 64] {
            let mut reader = Reader::new(HandlesIn::Numbers);
            let mut bytes = with(&[0x1_0000_0004, 8]);
            // A frame without numbers behind it does not keep those of the one before.
            bytes.extend(frame(0, b"y"));
            let (frames, end) = read_all(&mut reader, &bytes, piece, Vec::new());
            assert_eq!(end, Ok(()));
            let numbers: Vec<Vec<u64>> = frames.into_iter().map(|f| f.numbers).collect();
            assert_eq!(numbers, [vec![0x1_0000_0004, 8], vec![]]);
        }
        for bad in [[0, 4], [u64::MAX, 4], [4, 4]] {
            let mut reader = Reader::new(HandlesIn::Numbers);
            let (_, end) = read_all(&mut reader, &with(&bad), 64, Vec::new());
            assert_eq!(end, Err(FramingError::BadHandleNumber));
        }
    }

    #[test]
    fn a_writer_keeps_handles_until_the_first_byte_went() -> Result<(), FramingError> {
        let counts = Counts::default();
        let mut writer = Writer::default();
        assert!(writer.push(b"abc", counts.probes(2), &[])?);
        assert!(matches!(writer.flush(|_, _| Ok(None)), Ok(false)));
        assert_eq!((counts.delivered.get(), counts.dropped.get()), (0, 0));
        // One byte: the handles went with it, and are not offered again.
        let mut calls = Vec::new();
        let done = writer.flush(|bytes, handles| {
            calls.push((bytes.len(), handles.len()));
            Ok((calls.len() == 1).then_some(1))
        });
        assert!(matches!(done, Ok(false)));
        assert_eq!(calls, [(11, 2), (10, 0)]);
        assert_eq!((counts.delivered.get(), counts.dropped.get()), (2, 0));
        // A frame behind it that is never written gives its handles back.
        assert!(writer.push(b"d", counts.probes(1), &[])?);
        let failed = writer.flush(|_, _| Err(io::ErrorKind::BrokenPipe.into()));
        assert!(failed.is_err() && writer.is_dead() && writer.is_empty());
        assert_eq!((counts.delivered.get(), counts.dropped.get()), (2, 1));
        assert_eq!(
            writer.push(b"e", counts.probes(1), &[]),
            Err(FramingError::Broken)
        );
        assert_eq!(counts.dropped.get(), 2);
        Ok(())
    }

    #[test]
    fn a_writer_is_full_after_four_of_the_largest() -> Result<(), FramingError> {
        let counts = Counts::default();
        let mut writer = Writer::default();
        let big = vec![1u8; MAX_PACKET_BYTES];
        let numbers = [4, 8, 12, 16];
        for _ in 0..4 {
            assert!(writer.push(&big, counts.probes(4), &numbers)?);
        }
        assert!(!writer.push(b"x", counts.probes(1), &[4])?);
        assert_eq!(counts.dropped.get(), 1);
        // Room comes back with what was written.
        let mut once = true;
        let _ = writer.flush(|bytes, _| Ok(std::mem::take(&mut once).then_some(bytes.len())));
        assert!(writer.push(b"x", Vec::new(), &[])?);
        assert_eq!(
            writer.push(&[], Vec::new(), &[]),
            Err(FramingError::PayloadSize(0))
        );
        assert!(
            writer
                .push(&vec![0; MAX_PACKET_BYTES + 1], Vec::new(), &[])
                .is_err()
        );
        assert!(writer.push(b"x", counts.probes(5), &[]).is_err());
        assert!(writer.push(b"x", counts.probes(2), &[4]).is_err());
        Ok(())
    }

    proptest! {
        #[test]
        fn what_a_writer_writes_a_reader_reads(
            payloads in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..200), 1..6),
            numbers in proptest::collection::btree_set(1..u64::MAX, 0..=MAX_HANDLES_PER_PACKET),
            written in 1..50usize,
            read in 1..50usize,
        ) {
            let counts = Counts::default();
            let numbers: Vec<u64> = numbers.into_iter().collect();
            let mut writer = Writer::default();
            for payload in &payloads {
                prop_assert_eq!(writer.push(payload, counts.probes(numbers.len()), &numbers), Ok(true));
            }
            let mut wire = Vec::new();
            let done = writer.flush(|bytes, _| {
                let count = bytes.len().min(written);
                wire.extend_from_slice(bytes.get(..count).unwrap_or_default());
                Ok(Some(count))
            });
            prop_assert!(matches!(done, Ok(true)));
            let mut reader = Reader::new(HandlesIn::Numbers);
            let (frames, end) = read_all(&mut reader, &wire, read, Vec::new());
            prop_assert_eq!(end, Ok(()));
            prop_assert_eq!(frames.len(), payloads.len());
            for (frame, payload) in frames.iter().zip(&payloads) {
                prop_assert_eq!(&frame.payload, payload);
                prop_assert_eq!(&frame.numbers, &numbers);
            }
            prop_assert_eq!(counts.dropped.get(), 0);
        }

        #[test]
        fn arbitrary_bytes_give_frames_within_their_bounds_or_an_error(
            bytes in proptest::collection::vec(any::<u8>(), 0..300),
            start in any::<bool>(),
            piece in 1..40usize,
            way in prop::sample::select(vec![HandlesIn::Refused, HandlesIn::Beside, HandlesIn::Numbers]),
        ) {
            let mut wire = if start { frame(0, b"ok") } else { Vec::new() };
            wire.extend(bytes);
            let (frames, _) = read_all(&mut Reader::new(way), &wire, piece, Vec::new());
            prop_assert!(!start || !frames.is_empty());
            for frame in frames {
                prop_assert!((1..=wire.len()).contains(&frame.payload.len()));
                prop_assert!(frame.numbers.len() <= MAX_HANDLES_PER_PACKET);
            }
        }
    }
}
