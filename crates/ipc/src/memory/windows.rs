//! Windows: a section of the page file without a name.
//!
//! It keeps the size it was made with, its memory is taken from the system when it is made, and its
//! empty access list lets nobody raise the rights of the worker's handle, which are to map it and
//! nothing else. It can only be mapped, so a secret is mapped for the moment it is copied.

use std::io;
use std::os::windows::io::{AsHandle, OwnedHandle};

use crate::error::Error;
use crate::handle::OwnedRaw;
use crate::mapping::{Access, Mapping};
use crate::raw;

/// Makes `len` bytes of zeros.
fn create(len: usize) -> io::Result<OwnedHandle> {
    if len == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    raw::section(len)
}

/// A framebuffer's memory, mapped.
#[derive(Debug)]
pub(crate) struct PixelMemory(Mapping);

impl PixelMemory {
    /// Makes `len` bytes of zeros: a view for reading, and the handle for the worker.
    pub(crate) fn create(len: usize) -> io::Result<(Self, OwnedRaw)> {
        let section = create(len)?;
        let map = Mapping::new(section.as_handle(), len, Access::Read)?;
        Ok((Self(map), raw::for_worker(&section)?))
    }

    /// The worker's side: maps what it was handed for writing. The system refuses a length above
    /// the section's.
    pub(crate) fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        Ok(Self(Mapping::new(handle.as_handle(), len, Access::Write)?))
    }

    pub(crate) fn map(&self) -> &Mapping {
        &self.0
    }

    pub(crate) fn map_mut(&mut self) -> &mut Mapping {
        &mut self.0
    }
}

/// The memory of one secret, mapped only while it is written, read or wiped.
#[derive(Debug)]
pub(crate) struct SecretPages {
    section: OwnedHandle,
    len: usize,
}

impl SecretPages {
    /// Makes room for `len` bytes.
    pub(crate) fn create(len: usize) -> io::Result<Self> {
        Ok(Self {
            section: create(len)?,
            len,
        })
    }

    /// Takes what the main process handed over.
    pub(crate) fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        let pages = Self {
            section: handle,
            len,
        };
        // The system says here whether it is a section of this size.
        pages.map()?;
        Ok(pages)
    }

    fn map(&self) -> io::Result<Mapping> {
        let map = Mapping::new(self.section.as_handle(), self.len, Access::Write)?;
        // Mapped for a moment only: a refusal changes nothing else.
        map.keep_in_memory();
        Ok(map)
    }

    /// Another handle for the worker.
    pub(crate) fn for_worker(&self) -> io::Result<OwnedRaw> {
        raw::for_worker(&self.section)
    }

    /// Writes `bytes` at the start.
    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if self.map()?.copy_in(0, bytes) {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        }
    }

    /// Copies the first `to.len()` bytes out.
    pub(crate) fn read(&self, to: &mut [u8]) -> io::Result<()> {
        if self.map()?.copy_out(0, to) {
            Ok(())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }

    /// Overwrites the first `len` bytes with zeros, as far as that is possible.
    pub(crate) fn wipe(&self, len: usize) {
        if let Ok(mut map) = self.map() {
            super::wipe_with(len.min(self.len), |offset, zeros| {
                map.copy_in(offset, zeros)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rights_of_the_worker_s_handle_cannot_be_raised() -> io::Result<()> {
        let (_ours, handle) = PixelMemory::create(4096)?;
        // With the same rights it can be duplicated; with more, or all, it cannot.
        assert!(raw::duplicate_for_test(&handle, raw::WORKER_RIGHTS).is_ok());
        assert!(raw::duplicate_for_test(&handle, raw::ALL_SECTION_RIGHTS).is_err());
        assert!(raw::duplicate_for_test(&handle, raw::WRITE_DAC_RIGHT).is_err());
        Ok(())
    }

    #[test]
    fn what_is_no_section_is_refused() -> io::Result<()> {
        let (one, other) = raw::pipe_pair()?;
        assert!(PixelMemory::receive(one, 4).is_err());
        assert!(SecretPages::receive(other, 4).is_err());
        Ok(())
    }
}
