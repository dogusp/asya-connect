//! Shared memory, always made by the main process (ARCHITECTURE section 2.4): [`PixelMemory`] for
//! framebuffers, which stays mapped, and [`SecretPages`] for one secret, which is mapped for a
//! moment or, on Linux, only to keep it out of the swap. Each has a size that can never change, so
//! that reading it cannot fail; how, is in the file of each system.

#[cfg_attr(target_os = "linux", path = "memory/linux.rs")]
#[cfg_attr(target_os = "macos", path = "memory/macos.rs")]
#[cfg_attr(windows, path = "memory/windows.rs")]
mod sys;

pub(crate) use sys::{PixelMemory, SecretPages};

/// The zeros written at a time when a secret is overwritten.
const WIPE_CHUNK: usize = 64 * 1024;

/// Writes zeros over `len` bytes with `write`, which says whether its piece went.
fn wipe_with(len: usize, mut write: impl FnMut(usize, &[u8]) -> bool) {
    static ZEROS: [u8; WIPE_CHUNK] = [0; WIPE_CHUNK];
    let mut done = 0;
    while done < len {
        let piece = ZEROS.get(..(len - done).min(WIPE_CHUNK)).unwrap_or(&ZEROS);
        if !write(done, piece) {
            return;
        }
        done += piece.len();
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;
    use crate::error::Error;
    use crate::mapping::{Access, Mapping};
    use crate::raw;

    #[test]
    fn what_the_worker_writes_the_main_process_reads() -> Result<(), Error> {
        let (ours, handle) = PixelMemory::create(70_000)?;
        let mut theirs = PixelMemory::receive(handle, 70_000)?;
        let mut all = vec![1; 70_000];
        assert!(ours.map().copy_out(0, &mut all));
        assert!(all.iter().all(|byte| *byte == 0), "new memory is zeros");
        assert!(theirs.map_mut().copy_in(69_999, b"z"));
        let mut last = [0];
        assert!(ours.map().copy_out(69_999, &mut last));
        assert_eq!(&last, b"z");
        // The main process's view is for reading only.
        let mut ours = ours;
        assert!(!ours.map_mut().copy_in(0, b"x"));
        Ok(())
    }

    #[test]
    fn a_receiver_that_is_told_a_larger_size_gets_an_error_not_a_fault() -> io::Result<()> {
        // A page more, as macOS rounds the size up.
        let (_ours, handle) = PixelMemory::create(100)?;
        assert!(PixelMemory::receive(handle, 100 + 64 * 1024).is_err());
        let pages = SecretPages::create(100)?;
        let received = SecretPages::receive(pages.for_worker()?, 100 + 64 * 1024);
        assert!(
            received
                .and_then(|pages| pages.read(&mut vec![0; 100 + 64 * 1024]).map_err(Error::Io))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn a_secret_is_written_read_and_wiped() -> Result<(), Error> {
        let len = 2 * WIPE_CHUNK + 3;
        let pages = SecretPages::create(len)?;
        let secret = vec![7; len];
        pages.write(&secret)?;
        let received = SecretPages::receive(pages.for_worker()?, len)?;
        let mut copy = vec![0; len];
        received.read(&mut copy)?;
        assert_eq!(copy, secret);
        received.wipe(len);
        pages.read(&mut copy)?;
        assert!(copy.iter().all(|byte| *byte == 0));
        // More than it holds is refused.
        assert!(pages.write(&vec![0; len + 64 * 1024]).is_err());
        Ok(())
    }

    #[test]
    fn the_worker_s_handle_can_be_mapped_for_writing() -> io::Result<()> {
        let (_ours, handle) = PixelMemory::create(10)?;
        assert!(Mapping::new(raw::borrow(&handle), 10, Access::Write).is_ok());
        Ok(())
    }

    #[test]
    fn no_memory_is_made_for_nothing() {
        assert!(PixelMemory::create(0).is_err());
        assert!(SecretPages::create(0).is_err());
    }
}
