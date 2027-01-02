//! One secret in memory of its own, used once: how a credential reaches a worker and how the
//! vault-client helper's answer comes back. Never in a message, a file or a command line.
//!
//! The main process makes the memory for both directions (ARCHITECTURE section 2.4):
//!
//! - **to a worker**: [`SecretMemory::holding`] writes the secret; its handle and its length go with
//!   a message; the worker's [`ReceivedSecret::read_and_wipe`] copies it once into wiped memory,
//!   overwrites it and closes it. The main process keeps its [`OutgoingSecret`] until the worker
//!   has read it or is gone, and overwrites it once more: a worker that was ended before it read
//!   anything leaves no secret behind;
//! - **back**: [`SecretMemory::empty`] makes the room; the helper's [`AnswerRoom::fill`] writes and
//!   says how much; the main process's [`ExpectedSecret::take`] checks the length, copies **once**,
//!   overwrites the whole room, whatever length was said, and only the copy is looked at, as the
//!   helper could still be writing.
//!
//! Every type here overwrites what it is responsible for when it is dropped, whatever happened
//! before. What a process holds of the memory is closed then too, and the last one to close gives it
//! back to the system, which fills it with zeros before anybody else gets it. While it exists it is
//! kept out of the swap as far as the system allows; how far is in `memory/<system>.rs`.
//!
//! These calls copy up to 8 MiB and make system calls: inside a runtime, anything larger than a
//! password belongs into `spawn_blocking`.

use zeroize::Zeroizing;

use crate::error::Error;
use crate::handle::OwnedRaw;
use crate::memory::SecretPages;

/// The largest secret: the vault-client helper's largest answer.
pub const MAX_SECRET_BYTES: usize = 8 * 1024 * 1024;

/// Refuses a secret that is empty or larger than `max`.
fn check_size(len: usize, max: usize) -> Result<(), Error> {
    if (1..=max).contains(&len) {
        Ok(())
    } else {
        Err(Error::SecretSize { len, max })
    }
}

/// Makes the memory for a secret, in the main process.
#[derive(Debug)]
pub struct SecretMemory;

impl SecretMemory {
    /// Memory that holds `bytes`, for a worker. The caller wipes its own copy.
    ///
    /// # Errors
    ///
    /// [`Error::SecretSize`] for none or more than [`MAX_SECRET_BYTES`]; [`Error::Io`].
    pub fn holding(bytes: &[u8]) -> Result<OutgoingSecret, Error> {
        check_size(bytes.len(), MAX_SECRET_BYTES)?;
        let secret = OutgoingSecret {
            pages: SecretPages::create(bytes.len())?,
            len: bytes.len(),
        };
        // If this fails halfway, the drop wipes what was written.
        secret.pages.write(bytes)?;
        Ok(secret)
    }

    /// Empty memory for an answer of at most `capacity` bytes, and the helper's handle of it.
    ///
    /// # Errors
    ///
    /// As [`holding`](Self::holding).
    pub fn empty(capacity: usize) -> Result<(ExpectedSecret, OwnedRaw), Error> {
        check_size(capacity, MAX_SECRET_BYTES)?;
        let pages = SecretPages::create(capacity)?;
        let handle = pages.for_worker()?;
        Ok((ExpectedSecret { pages, capacity }, handle))
    }
}

/// A secret on its way to a worker. Overwritten when dropped, always: **keep it until the worker
/// has read the secret**, which the worker's next message shows that needs it (an answer, a result,
/// a failure), or until the worker ended. Dropped earlier, the worker reads zeros; forgotten, and
/// the worker ended before it read, the secret would stay in memory that was given back.
#[derive(Debug)]
pub struct OutgoingSecret {
    pages: SecretPages,
    len: usize,
}

impl OutgoingSecret {
    /// The secret's length, for its message.
    pub fn size(&self) -> usize {
        self.len
    }

    /// The worker's handle, to send with the message.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the system refuses one.
    pub fn handle(&self) -> Result<OwnedRaw, Error> {
        Ok(self.pages.for_worker()?)
    }
}

impl Drop for OutgoingSecret {
    fn drop(&mut self) {
        self.pages.wipe(self.len);
    }
}

/// The room for an answer, in the main process.
#[derive(Debug)]
pub struct ExpectedSecret {
    pages: SecretPages,
    capacity: usize,
}

impl ExpectedSecret {
    /// Takes the answer the helper says is `len` bytes long: copies it once and overwrites the room.
    /// The length comes from the helper and is checked; what the bytes are, is for the caller to
    /// find out from the copy.
    ///
    /// # Errors
    ///
    /// [`Error::SecretSize`]; [`Error::Io`].
    pub fn take(self, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        check_size(len, self.capacity)?;
        let mut copy = Zeroizing::new(vec![0; len]);
        self.pages.read(&mut copy)?;
        // The drop overwrites the room.
        Ok(copy)
    }
}

impl Drop for ExpectedSecret {
    fn drop(&mut self) {
        // All of it: the helper may have written more than it said, or said nothing.
        self.pages.wipe(self.capacity);
    }
}

/// A secret that came to a worker. Overwritten when it was read, or dropped unread.
#[derive(Debug)]
pub struct ReceivedSecret {
    place: Place,
    len: usize,
}

/// Where a received secret is.
#[derive(Debug)]
enum Place {
    /// Still in what it came in.
    Pages(SecretPages),
    /// In wiped memory of this process; what it came in is overwritten and closed.
    Copied(Zeroizing<Vec<u8>>),
}

impl ReceivedSecret {
    /// Takes the handle that came with a message that says the secret is `len` bytes long.
    ///
    /// # Errors
    ///
    /// [`Error::SecretSize`]; [`Error::HandleRejected`] or [`Error::Io`] when it is no memory of
    /// this size.
    pub fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        check_size(len, MAX_SECRET_BYTES)?;
        Ok(Self {
            place: Place::Pages(SecretPages::receive(handle, len)?),
            len,
        })
    }

    /// The secret's length.
    pub fn size(&self) -> usize {
        self.len
    }

    /// Copies the secret once into wiped memory, and overwrites and closes what it came in.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn read_and_wipe(mut self) -> Result<Zeroizing<Vec<u8>>, Error> {
        match &mut self.place {
            Place::Pages(pages) => {
                let mut copy = Zeroizing::new(vec![0; self.len]);
                pages.read(&mut copy)?;
                // The drop overwrites it.
                Ok(copy)
            }
            Place::Copied(copy) => Ok(std::mem::take(copy)),
        }
    }

    /// Reads the secret now, so that whoever sent it may let go of it, and keeps it here until it is
    /// asked for.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub(crate) fn copied(self) -> Result<Self, Error> {
        let len = self.len;
        Ok(Self {
            place: Place::Copied(self.read_and_wipe()?),
            len,
        })
    }
}

impl Drop for ReceivedSecret {
    fn drop(&mut self) {
        match &self.place {
            Place::Pages(pages) => pages.wipe(self.len),
            // Wipes itself.
            Place::Copied(_) => {}
        }
    }
}

/// The room for an answer, in the helper.
#[derive(Debug)]
pub struct AnswerRoom {
    pages: SecretPages,
    capacity: usize,
}

impl AnswerRoom {
    /// Takes the handle that came with the request. `capacity` is what the protocol says the main
    /// process made.
    ///
    /// # Errors
    ///
    /// As [`ReceivedSecret::receive`].
    pub fn receive(handle: OwnedRaw, capacity: usize) -> Result<Self, Error> {
        check_size(capacity, MAX_SECRET_BYTES)?;
        Ok(Self {
            pages: SecretPages::receive(handle, capacity)?,
            capacity,
        })
    }

    /// Writes the answer, and gives the length to say in the message. The caller wipes its own
    /// copy.
    ///
    /// # Errors
    ///
    /// [`Error::SecretSize`] when it is empty or does not fit; [`Error::Io`], and then what was
    /// written is overwritten.
    pub fn fill(self, bytes: &[u8]) -> Result<usize, Error> {
        check_size(bytes.len(), self.capacity)?;
        if let Err(error) = self.pages.write(bytes) {
            self.pages.wipe(bytes.len());
            return Err(error.into());
        }
        Ok(bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// A second look at the same memory, as the other process could have.
    fn observer(pages: &SecretPages, len: usize) -> Result<SecretPages, Error> {
        SecretPages::receive(pages.for_worker()?, len)
    }

    fn seen(observer: &SecretPages, len: usize) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0xaa; len];
        observer.read(&mut bytes)?;
        Ok(bytes)
    }

    const TOKEN: &[u8] = b"hvs.a-token";

    #[test]
    fn a_secret_crosses_once_and_nothing_stays_behind() -> Result<(), Error> {
        let sent = SecretMemory::holding(TOKEN)?;
        assert_eq!(sent.size(), TOKEN.len());
        let look = observer(&sent.pages, TOKEN.len())?;
        let received = ReceivedSecret::receive(sent.handle()?, TOKEN.len())?;
        assert_eq!(seen(&look, TOKEN.len())?, TOKEN);
        assert_eq!(received.read_and_wipe()?.as_slice(), TOKEN);
        assert_eq!(seen(&look, TOKEN.len())?, [0; 11]);
        Ok(())
    }

    #[test]
    fn a_secret_that_was_copied_on_arrival_outlives_its_sender() -> Result<(), Error> {
        let sent = SecretMemory::holding(TOKEN)?;
        let look = observer(&sent.pages, TOKEN.len())?;
        let received = ReceivedSecret::receive(sent.handle()?, TOKEN.len())?.copied()?;
        // Overwritten by the one who read it, before the sender lets go.
        assert_eq!(seen(&look, TOKEN.len())?, [0; 11]);
        drop(sent);
        assert_eq!(received.size(), TOKEN.len());
        assert!(!format!("{received:?}").contains("104"));
        assert_eq!(received.copied()?.read_and_wipe()?.as_slice(), TOKEN);
        Ok(())
    }

    #[test]
    fn a_secret_that_is_not_sent_or_not_read_is_wiped() -> Result<(), Error> {
        let large = vec![7; 200_003];
        for bytes in [TOKEN, large.as_slice()] {
            let sent = SecretMemory::holding(bytes)?;
            let look = observer(&sent.pages, bytes.len())?;
            drop(sent);
            assert!(seen(&look, bytes.len())?.iter().all(|byte| *byte == 0));

            let sent = SecretMemory::holding(bytes)?;
            let look = observer(&sent.pages, bytes.len())?;
            let received = ReceivedSecret::receive(sent.handle()?, bytes.len())?;
            drop(received);
            assert!(seen(&look, bytes.len())?.iter().all(|byte| *byte == 0));
            drop(sent);
        }
        Ok(())
    }

    #[test]
    fn a_secret_whose_worker_ended_before_it_read_is_wiped() -> Result<(), Error> {
        let sent = SecretMemory::holding(TOKEN)?;
        let look = observer(&sent.pages, TOKEN.len())?;
        // A worker that is ended runs no destructor: its handle is closed and nothing else.
        drop(sent.handle()?);
        assert_eq!(seen(&look, TOKEN.len())?, TOKEN);
        drop(sent);
        assert_eq!(seen(&look, TOKEN.len())?, [0; 11]);
        Ok(())
    }

    #[test]
    fn what_the_helper_wrote_beyond_the_length_it_said_is_wiped_too() -> Result<(), Error> {
        let (expected, handle) = SecretMemory::empty(200_000)?;
        let helper = SecretPages::receive(handle, 200_000)?;
        helper.write(&[9; 200_000])?;
        assert_eq!(expected.take(7)?.as_slice(), [9; 7]);
        assert!(seen(&helper, 200_000)?.iter().all(|byte| *byte == 0));
        Ok(())
    }

    #[test]
    fn an_answer_comes_back_and_nothing_stays_behind() -> Result<(), Error> {
        let (expected, handle) = SecretMemory::empty(64)?;
        let look = observer(&expected.pages, 64)?;
        let room = AnswerRoom::receive(handle, 64)?;
        let len = room.fill(TOKEN)?;
        assert_eq!(expected.take(len)?.as_slice(), TOKEN);
        assert_eq!(seen(&look, 64)?, [0; 64]);
        Ok(())
    }

    #[test]
    fn an_answer_that_was_never_announced_is_wiped() -> Result<(), Error> {
        let (expected, handle) = SecretMemory::empty(64)?;
        let look = observer(&expected.pages, 64)?;
        AnswerRoom::receive(handle, 64)?.fill(&[9; 64])?;
        drop(expected);
        assert_eq!(seen(&look, 64)?, [0; 64]);
        // The same when the helper lies about the length.
        let (expected, handle) = SecretMemory::empty(64)?;
        let look = observer(&expected.pages, 64)?;
        AnswerRoom::receive(handle, 64)?.fill(&[9; 64])?;
        assert!(matches!(
            expected.take(65),
            Err(Error::SecretSize { len: 65, max: 64 })
        ));
        assert_eq!(seen(&look, 64)?, [0; 64]);
        Ok(())
    }

    #[test]
    fn what_was_taken_does_not_change_when_the_helper_writes_on() -> Result<(), Error> {
        let (expected, handle) = SecretMemory::empty(16)?;
        let helper = observer(&expected.pages, 16)?;
        AnswerRoom::receive(handle, 16)?.fill(b"checked")?;
        let taken = expected.take(7)?;
        helper.write(b"changed")?;
        assert_eq!(taken.as_slice(), b"checked");
        Ok(())
    }

    #[test]
    fn sizes_are_checked_on_every_side() -> Result<(), Error> {
        let too_large = MAX_SECRET_BYTES + 1;
        assert!(matches!(
            SecretMemory::holding(&[]),
            Err(Error::SecretSize { len: 0, .. })
        ));
        assert!(SecretMemory::holding(&vec![0; too_large]).is_err());
        assert!(SecretMemory::empty(0).is_err());
        assert!(SecretMemory::empty(too_large).is_err());
        let sent = SecretMemory::holding(TOKEN)?;
        for len in [0, too_large] {
            assert!(matches!(
                ReceivedSecret::receive(sent.handle()?, len),
                Err(Error::SecretSize { .. })
            ));
            assert!(AnswerRoom::receive(sent.handle()?, len).is_err());
        }
        // A length the memory does not have, by more than a page.
        assert!(ReceivedSecret::receive(sent.handle()?, 100_000).is_err());
        let (expected, handle) = SecretMemory::empty(8)?;
        assert!(AnswerRoom::receive(handle, 8)?.fill(b"nine byte").is_err());
        assert!(expected.take(0).is_err());
        Ok(())
    }

    #[test]
    fn the_largest_answer_fits() -> Result<(), Error> {
        let (expected, handle) = SecretMemory::empty(MAX_SECRET_BYTES)?;
        let bytes = vec![5; MAX_SECRET_BYTES];
        let len = AnswerRoom::receive(handle, MAX_SECRET_BYTES)?.fill(&bytes)?;
        assert!(expected.take(len)?.as_slice() == bytes.as_slice());
        Ok(())
    }

    #[test]
    fn debug_shows_no_byte_of_a_secret() -> Result<(), Error> {
        let sent = SecretMemory::holding(b"abcdefgh")?;
        assert!(!format!("{sent:?}").contains("abc"));
        assert!(!format!("{sent:?}").contains("97, 98"));
        Ok(())
    }

    proptest! {
        #[test]
        fn any_secret_round_trips(bytes in proptest::collection::vec(any::<u8>(), 1..4096)) {
            let crossed = (|| {
                let sent = SecretMemory::holding(&bytes)?;
                ReceivedSecret::receive(sent.handle()?, bytes.len())?.read_and_wipe()
            })();
            let crossed = crossed.map_err(|e: Error| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(crossed.as_slice(), bytes.as_slice());
        }
    }
}
