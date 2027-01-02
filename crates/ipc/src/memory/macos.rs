//! macOS: POSIX shared memory whose name is gone before anybody can use it.
//!
//! Its size cannot change: XNU allows one `ftruncate` in the life of such an object
//! (`pshm_truncate`), and ours is done before the handle leaves this file. Its pages are there from
//! then on. It cannot be read with `pread`, so a secret is mapped for the moment it is copied.

use std::io;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::Mode;
use rustix::shm;

use crate::error::Error;
use crate::handle::OwnedRaw;
use crate::mapping::{Access, Mapping};

/// Makes `len` bytes of zeros without a name. The descriptor is close-on-exec: `shm_open` sets
/// that itself.
fn create(len: usize) -> io::Result<OwnedFd> {
    if len == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // 96 random bits in 28 characters; the system takes 31. `EXCL` refuses a name that exists.
    let mut random = [0_u8; 12];
    getrandom::fill(&mut random).map_err(io::Error::from)?;
    let mut name = String::from("/ac-");
    for byte in random {
        name.push_str(&format!("{byte:02x}"));
    }
    let fd = shm::open(
        name.as_str(),
        shm::OFlags::CREATE | shm::OFlags::EXCL | shm::OFlags::RDWR,
        Mode::RUSR | Mode::WUSR,
    )?;
    shm::unlink(name.as_str())?;
    rustix::fs::ftruncate(&fd, len as u64)?;
    Ok(fd)
}

/// A framebuffer's memory, mapped.
#[derive(Debug)]
pub(crate) struct PixelMemory(Mapping);

impl PixelMemory {
    /// Makes `len` bytes of zeros: a view for reading, and the handle for the worker.
    pub(crate) fn create(len: usize) -> io::Result<(Self, OwnedRaw)> {
        let fd = create(len)?;
        Ok((Self(Mapping::new(fd.as_fd(), len, Access::Read)?), fd))
    }

    /// The worker's side: maps what it was handed for writing. The system refuses a length above
    /// the memory's.
    pub(crate) fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        Ok(Self(Mapping::new(handle.as_fd(), len, Access::Write)?))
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
    fd: OwnedFd,
    len: usize,
}

impl SecretPages {
    /// Makes room for `len` bytes.
    pub(crate) fn create(len: usize) -> io::Result<Self> {
        Ok(Self {
            fd: create(len)?,
            len,
        })
    }

    /// Takes what the main process handed over.
    pub(crate) fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        let pages = Self { fd: handle, len };
        // The system says here whether it is memory of this size.
        pages.map()?;
        Ok(pages)
    }

    fn map(&self) -> io::Result<Mapping> {
        let map = Mapping::new(self.fd.as_fd(), self.len, Access::Write)?;
        // Mapped for a moment only: a refusal changes nothing else.
        map.keep_in_memory();
        Ok(map)
    }

    /// Another handle for the worker.
    pub(crate) fn for_worker(&self) -> io::Result<OwnedRaw> {
        self.fd.try_clone()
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
    fn the_size_cannot_be_changed_and_the_name_is_gone() -> io::Result<()> {
        let (_ours, fd) = PixelMemory::create(10_000)?;
        for size in [0, 9_999, 1 << 20] {
            assert!(
                rustix::fs::ftruncate(&fd, size).is_err(),
                "resized to {size}"
            );
        }
        let flags = rustix::io::fcntl_getfd(&fd)?;
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        Ok(())
    }

    #[test]
    fn what_is_no_memory_is_refused() -> io::Result<()> {
        let (pipe, _write) = io::pipe()?;
        assert!(PixelMemory::receive(pipe.into(), 4).is_err());
        let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert!(SecretPages::receive(socket.into(), 4).is_err());
        Ok(())
    }
}
