//! Linux: a `memfd`, sealed against shrinking, growing and further sealing.
//!
//! Whoever holds a `memfd` may change its size, a worker too, and reading a mapping past the end
//! of its file raises `SIGBUS`; the seals rule that out. A second way to `SIGBUS` is a page that was
//! never allocated, which strict overcommit (`vm.overcommit_memory = 2`) may refuse at the
//! moment it is read: so the main process allocates every page of a framebuffer before it maps it.
//! Seals do not stop a worker from punching holes into it (`fallocate(FALLOC_FL_PUNCH_HOLE)`,
//! `madvise(MADV_REMOVE)`); its seccomp filter does.
//!
//! A secret is written and read with `pwrite` and `pread`, which cannot fault, and never through a
//! mapping. But a `memfd` can be swapped out like any other memory, and only mapped pages can be
//! locked. So the main process maps its first [`LOCKED_BYTES`], locks them (`mlock`, which takes the
//! pages too), and never looks at that mapping. A locked page is never written to the swap, whoever
//! else uses it: the worker's reading is covered as well, which is why a worker, whose seccomp
//! filter has no `mlock`, does not do it again.
//!
//! What is not locked can reach the swap, and stays there until the system writes over it: a secret
//! beyond its first [`LOCKED_BYTES`] (only an answer listing thousands of entries is that large),
//! and every secret when the limit is used up (`RLIMIT_MEMLOCK`, 8 MiB for each process since
//! Linux 5.16, 64 KiB before, shared with whatever else locks) or refused. That is no error, as
//! the user could do nothing about it but give up the connection; ARCHITECTURE section 10.5
//! says it, and that an encrypted swap is the cure. Hibernation writes locked pages too.

use std::io;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{FallocateFlags, FileType, MemfdFlags, SealFlags};
use rustix::io::Errno;

use crate::error::{Error, HandleRejection};
use crate::handle::OwnedRaw;
use crate::mapping::{Access, Mapping};

/// What keeps the size as it is.
const SEALS: SealFlags = SealFlags::SHRINK
    .union(SealFlags::GROW)
    .union(SealFlags::SEAL);

/// How much of a secret is kept out of the swap: more than every credential, and every answer of a
/// key-value store (Vault's own limit for an entry is 1 MiB), and little enough that several fit
/// into the limit at once.
const LOCKED_BYTES: usize = 1024 * 1024;

/// Makes a file of `len` bytes that are not allocated yet, asking for `MFD_NOEXEC_SEAL` and doing
/// without it on kernels older than 6.3, which refuse the unknown flag with `EINVAL`.
fn create(name: &str, len: usize) -> io::Result<OwnedFd> {
    if len == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let base = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    let fd = match rustix::fs::memfd_create(name, base | MemfdFlags::NOEXEC_SEAL) {
        Err(Errno::INVAL) => rustix::fs::memfd_create(name, base)?,
        other => other?,
    };
    rustix::fs::ftruncate(&fd, len as u64)?;
    Ok(fd)
}

/// Checks that what came is a file whose size `fits`, for `len` bytes. It comes from the main
/// process, which a worker trusts; this finds a mistake before it becomes a fault in the middle of a
/// frame.
fn check_size(fd: &OwnedFd, len: usize, fits: impl Fn(u64, u64) -> bool) -> Result<(), Error> {
    let stat = rustix::fs::fstat(fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(HandleRejection::NotMemory.into());
    }
    let actual = u64::try_from(stat.st_size).unwrap_or(0);
    if !fits(actual, len as u64) {
        return Err(HandleRejection::WrongSize {
            expected: len as u64,
            actual,
        }
        .into());
    }
    Ok(())
}

/// A framebuffer's memory, mapped.
#[derive(Debug)]
pub(crate) struct PixelMemory(Mapping);

impl PixelMemory {
    /// Makes `len` bytes of zeros: a view for reading, and the handle for the worker.
    pub(crate) fn create(len: usize) -> io::Result<(Self, OwnedRaw)> {
        let fd = create("asya-connect-framebuffer", len)?;
        rustix::fs::fallocate(&fd, FallocateFlags::empty(), 0, len as u64)?;
        rustix::fs::fcntl_add_seals(&fd, SEALS)?;
        Ok((Self(Mapping::new(fd.as_fd(), len, Access::Read)?), fd))
    }

    /// The worker's side: maps the first `len` bytes of what it was handed for writing. There may
    /// be more: memory is used again for smaller screens.
    pub(crate) fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        check_size(&handle, len, |actual, len| actual >= len)?;
        Ok(Self(Mapping::new(handle.as_fd(), len, Access::Write)?))
    }

    pub(crate) fn map(&self) -> &Mapping {
        &self.0
    }

    pub(crate) fn map_mut(&mut self) -> &mut Mapping {
        &mut self.0
    }
}

/// The memory of one secret.
#[derive(Debug)]
pub(crate) struct SecretPages {
    fd: OwnedFd,
    /// Holds the lock on the pages, and is used for nothing else. `None` in a worker, and where
    /// the system refused.
    _locked: Option<Mapping>,
}

impl SecretPages {
    /// Makes room for `len` bytes. What can be locked is locked before anything is written into
    /// it; other pages are taken as they are written.
    pub(crate) fn create(len: usize) -> io::Result<Self> {
        let fd = create("asya-connect-secret", len)?;
        rustix::fs::fcntl_add_seals(&fd, SEALS)?;
        let locked = Mapping::new(fd.as_fd(), len.min(LOCKED_BYTES), Access::Read)
            .ok()
            .filter(Mapping::keep_in_memory);
        Ok(Self {
            fd,
            _locked: locked,
        })
    }

    /// Takes what the main process handed over.
    pub(crate) fn receive(handle: OwnedRaw, len: usize) -> Result<Self, Error> {
        check_size(&handle, len, |actual, len| actual == len)?;
        Ok(Self {
            fd: handle,
            _locked: None,
        })
    }

    /// Another handle for the worker.
    pub(crate) fn for_worker(&self) -> io::Result<OwnedRaw> {
        self.fd.try_clone()
    }

    /// Writes `bytes` at the start.
    pub(crate) fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.write_at(0, bytes)
    }

    fn write_at(&self, offset: usize, bytes: &[u8]) -> io::Result<()> {
        let mut written = 0;
        while let Some(rest) = bytes.get(written..).filter(|rest| !rest.is_empty()) {
            match rustix::io::pwrite(&self.fd, rest, (offset + written) as u64) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => written += count,
                Err(Errno::INTR) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(())
    }

    /// Copies the first `to.len()` bytes out.
    pub(crate) fn read(&self, to: &mut [u8]) -> io::Result<()> {
        let mut read = 0;
        while let Some(rest) = to.get_mut(read..).filter(|rest| !rest.is_empty()) {
            match rustix::io::pread(&self.fd, rest, read as u64) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => read += count,
                Err(Errno::INTR) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
        Ok(())
    }

    /// Overwrites the first `len` bytes with zeros, as far as that is possible.
    pub(crate) fn wipe(&self, len: usize) {
        super::wipe_with(len, |offset, zeros| self.write_at(offset, zeros).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// How many framebuffers this process has mapped. Other tests map some at the same time, so
    /// this one names its own.
    fn mapped(inode: u64) -> io::Result<usize> {
        let inode = inode.to_string();
        Ok(std::fs::read_to_string("/proc/self/maps")?
            .lines()
            .filter(|line| line.split_whitespace().nth(4) == Some(inode.as_str()))
            .count())
    }

    #[test]
    fn a_framebuffer_is_allocated_and_its_size_is_sealed() -> TestResult {
        let (_ours, fd) = PixelMemory::create(10_000)?;
        assert!(rustix::fs::fcntl_get_seals(&fd)?.contains(SEALS));
        for size in [0, 9_999, 10_001, 1 << 20] {
            assert!(
                rustix::fs::ftruncate(&fd, size).is_err(),
                "resized to {size}"
            );
        }
        assert!(rustix::fs::fcntl_add_seals(&fd, SealFlags::WRITE).is_err());
        let stat = rustix::fs::fstat(&fd)?;
        assert!(u64::try_from(stat.st_blocks)? * 512 >= 10_000);
        Ok(())
    }

    #[test]
    fn a_secret_s_size_is_sealed_too() -> TestResult {
        let fd = SecretPages::create(64)?.for_worker()?;
        assert!(rustix::fs::ftruncate(&fd, 0).is_err());
        assert!(rustix::fs::ftruncate(&fd, 65).is_err());
        Ok(())
    }

    /// What the kernel says of this process' mapping of a file: `Size` and `Locked`, in KiB.
    fn size_and_locked(inode: u64) -> Result<Option<(u64, u64)>, Box<dyn std::error::Error>> {
        let inode = inode.to_string();
        let smaps = std::fs::read_to_string("/proc/self/smaps")?;
        let mut lines = smaps
            .lines()
            .skip_while(|line| line.split_whitespace().nth(4) != Some(inode.as_str()))
            .skip(1);
        let mut value = |name: &str| -> Result<Option<u64>, std::num::ParseIntError> {
            lines
                .find_map(|line| line.strip_prefix(name))
                .and_then(|rest| rest.split_whitespace().next())
                .map(str::parse)
                .transpose()
        };
        Ok(value("Size:")?.zip(value("Locked:")?))
    }

    #[test]
    fn a_secret_is_locked_where_the_limit_allows_and_works_where_it_does_not() -> TestResult {
        // The limit is this whole process', and other tests lock at the same time: the system may
        // refuse. What it did is seen from outside, and the secret is the same either way.
        for len in [11, 100_000, LOCKED_BYTES + 5000] {
            let pages = SecretPages::create(len)?;
            let inode = rustix::fs::fstat(&pages.fd)?.st_ino;
            let seen = size_and_locked(inode)?;
            if pages._locked.is_some() {
                let (size, locked) = seen.ok_or("no mapping")?;
                assert_eq!(size, locked);
                assert!(size * 1024 >= len.min(LOCKED_BYTES) as u64, "{size} KiB");
            } else {
                assert_eq!(seen, None, "a mapping without its lock is of no use");
            }
            let secret = vec![3; len];
            pages.write(&secret)?;
            let received = SecretPages::receive(pages.for_worker()?, len)?;
            let mut copy = vec![0; len];
            received.read(&mut copy)?;
            assert_eq!(copy, secret);
            drop(pages);
            assert_eq!(size_and_locked(inode)?, None);
        }
        Ok(())
    }

    #[test]
    fn a_framebuffer_is_mapped_once_and_unmapped_when_dropped() -> TestResult {
        let (ours, fd) = PixelMemory::create(4096)?;
        let inode = rustix::fs::fstat(&fd)?.st_ino;
        assert_eq!(mapped(inode)?, 1);
        let theirs = PixelMemory::receive(fd, 4096)?;
        assert_eq!(mapped(inode)?, 2);
        drop(theirs);
        drop(ours);
        assert_eq!(mapped(inode)?, 0);
        Ok(())
    }

    #[test]
    fn what_is_no_memory_of_the_right_size_is_refused() -> TestResult {
        let (pipe, _write) = io::pipe()?;
        assert!(matches!(
            PixelMemory::receive(pipe.into(), 4),
            Err(Error::HandleRejected(HandleRejection::NotMemory))
        ));
        let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
        assert!(matches!(
            SecretPages::receive(socket.into(), 4),
            Err(Error::HandleRejected(HandleRejection::NotMemory))
        ));
        let (_ours, fd) = PixelMemory::create(48)?;
        assert!(matches!(
            PixelMemory::receive(fd, 64),
            Err(Error::HandleRejected(HandleRejection::WrongSize {
                expected: 64,
                actual: 48
            }))
        ));
        Ok(())
    }

    #[test]
    fn a_descriptor_that_only_names_the_file_gives_no_bytes() -> TestResult {
        // O_PATH: it has the right kind and size, and can be neither mapped nor read.
        let only_a_name = |fd: &OwnedFd| {
            rustix::fs::open(
                format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(fd)),
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
        };
        let (_ours, fd) = PixelMemory::create(48)?;
        assert!(matches!(
            PixelMemory::receive(only_a_name(&fd)?, 48),
            Err(Error::Io(_))
        ));
        let pages = SecretPages::create(4)?;
        let received = SecretPages::receive(only_a_name(&pages.fd)?, 4)?;
        assert!(received.read(&mut [0; 4]).is_err());
        Ok(())
    }

    #[test]
    fn a_descriptor_for_reading_cannot_be_mapped_for_writing() -> TestResult {
        let (_ours, fd) = PixelMemory::create(48)?;
        let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd));
        let reading: OwnedFd = std::fs::File::open(path)?.into();
        assert!(Mapping::new(raw::borrow(&reading), 48, Access::Write).is_err());
        assert!(Mapping::new(raw::borrow(&reading), 48, Access::Read).is_ok());
        Ok(())
    }
}
