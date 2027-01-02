//! A piece of shared memory mapped into this process, and the only code that touches its bytes.
//!
//! The other process may write the same bytes at any moment. So in the main process nothing here
//! forms a Rust reference to them: they are copied with raw pointers, and only the copy is looked
//! at. Only a worker, which alone writes its framebuffers, gets a slice.

use std::io;
use std::ptr::NonNull;

use crate::handle::BorrowedRaw;
use crate::raw;

/// What a mapping is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Reading only: the main process's view of a framebuffer.
    Read,
    /// Reading and writing.
    Write,
}

/// A mapping of `len` bytes, undone when dropped.
#[derive(Debug)]
pub(crate) struct Mapping {
    start: NonNull<u8>,
    len: usize,
    access: Access,
}

// SAFETY: a `Mapping` owns its pages like a `Box<[u8]>` owns its allocation; it is an address and a
// length, and nothing about it is tied to the thread that made it.
unsafe impl Send for Mapping {}
// SAFETY: through a shared reference the bytes can only be copied out or read; writing them from
// this process needs `&mut`.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Maps the first `len` bytes of `memory`, shared.
    pub(crate) fn new(memory: BorrowedRaw<'_>, len: usize, access: Access) -> io::Result<Self> {
        if len == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            start: raw::map(memory, len, access)?,
            len,
            access,
        })
    }

    /// The size in bytes, at least 1.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The first byte, for a reader that copies.
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.start.as_ptr().cast_const()
    }

    /// Asks that the pages stay out of the swap or page file while they are mapped, for a secret;
    /// whether the system does. A refusal (a limit) is no error of the secret's: it goes on without,
    /// and what the systems promise about their swap is written in ARCHITECTURE section 10.5.
    pub(crate) fn keep_in_memory(&self) -> bool {
        raw::keep_in_memory(self.start, self.len).is_ok()
    }

    /// Copies the bytes from `offset` into `to`; `false`, and nothing copied, when they are not
    /// all inside the mapping.
    pub(crate) fn copy_out(&self, offset: usize, to: &mut [u8]) -> bool {
        if !self.holds(offset, to.len()) {
            return false;
        }
        // SAFETY: `holds` proved that `offset..offset + to.len()` lies inside the mapping, which
        // is readable and alive for `&self`; `to` is memory of this process alone, so the two do
        // not overlap. Said plainly: this is a formally racy read. Another process may write
        // these bytes while they are copied, and Rust's memory model does not define such a race.
        // It is the accepted practice for shared memory (Wayland's compositors read their
        // clients' buffers the same way): the read goes through a raw pointer, no reference to
        // the shared bytes is formed, and any interleaving is still valid bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(self.as_ptr().add(offset), to.as_mut_ptr(), to.len());
        }
        true
    }

    /// Copies `from` to `offset`; `false`, and nothing copied, when it does not fit inside the
    /// mapping or the mapping is for reading only. Linux writes its secrets without a mapping.
    #[cfg(any(target_os = "macos", windows, test))]
    pub(crate) fn copy_in(&mut self, offset: usize, from: &[u8]) -> bool {
        if self.access != Access::Write || !self.holds(offset, from.len()) {
            return false;
        }
        // SAFETY: as in `copy_out`, the other way round; the mapping is writable, and `&mut self`
        // excludes another use of it in this process.
        unsafe {
            std::ptr::copy_nonoverlapping(
                from.as_ptr(),
                self.start.as_ptr().add(offset),
                from.len(),
            );
        }
        true
    }

    /// The bytes, for the one process that writes them: a worker with a framebuffer of its own.
    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: `len` readable bytes that live as long as `self`. Only a worker calls this, on
        // a framebuffer: the main process, which it trusts, maps that read-only, and `&self`
        // excludes a `&mut` in this process, so nothing writes the bytes while this is alive. The
        // same memory can come a second time, for another size of the screen; the worker's
        // `FrameSender` writes into no buffer from the moment it asks for that until the new
        // mappings have replaced the old ones.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    /// The bytes to write into, for the same one process; `None` for a mapping that is for
    /// reading only.
    pub(crate) fn bytes_mut(&mut self) -> Option<&mut [u8]> {
        // SAFETY: as in `bytes`; the mapping is writable, and `&mut self` makes this the only
        // reference in this process.
        (self.access == Access::Write)
            .then(|| unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.len) })
    }

    fn holds(&self, offset: usize, len: usize) -> bool {
        offset.checked_add(len).is_some_and(|end| end <= self.len)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: exactly what `raw::map` returned for this length, undone once; the slices handed
        // out borrow `self`, so none is left.
        unsafe { raw::unmap(self.start, self.len) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PixelMemory;

    #[test]
    fn nothing_outside_a_mapping_is_copied() -> io::Result<()> {
        let (_ours, handle) = PixelMemory::create(100)?;
        let mut map = Mapping::new(raw::borrow(&handle), 100, Access::Write)?;
        assert!(map.copy_in(96, b"last"));
        let mut four = [0; 4];
        assert!(map.copy_out(96, &mut four));
        assert_eq!(&four, b"last");
        for offset in [97, 100, usize::MAX] {
            assert!(!map.copy_out(offset, &mut four));
            assert!(!map.copy_in(offset, b"past"));
        }
        assert_eq!(map.bytes().len(), 100);
        assert!(map.bytes_mut().is_some());
        // An empty piece at the very end is inside.
        assert!(map.copy_out(100, &mut []));
        assert!(Mapping::new(raw::borrow(&handle), 0, Access::Read).is_err());
        Ok(())
    }

    #[test]
    fn a_mapping_for_reading_is_never_written() -> io::Result<()> {
        let (_ours, handle) = PixelMemory::create(8)?;
        let mut map = Mapping::new(raw::borrow(&handle), 8, Access::Read)?;
        assert!(!map.copy_in(0, b"x"));
        assert!(map.bytes_mut().is_none());
        Ok(())
    }
}
