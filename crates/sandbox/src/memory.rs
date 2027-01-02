//! How much memory a worker may take, so that one that was taken over ends and not the user's other
//! programs. The numbers are the same on every system; what the system counts is not.
//!
//! | | What is limited | Counted from | Set by |
//! | --- | --- | --- | --- |
//! | Linux | the address space (`RLIMIT_AS`), shared memory included; a worker can make no memory that is outside it (`memfd_create` is refused) | the size at the lock | the worker, in [`lock`](crate::lock) |
//! | macOS | the address space (`RLIMIT_AS`, which the kernel looks at for every new mapping) | the size at the lock | the worker, in [`lock`](crate::lock) |
//! | Windows | the memory that the worker had committed (`ProcessMemoryLimit` of its job) | nothing | the main process, before it runs |
//!
//! What a worker asks for beyond it, it does not get, and a program of ours ends then. What the
//! limits do not reach is in docs/PORT.md section 10.

use crate::LockRole;

const MIB: u64 = 1024 * 1024;

/// What the heaviest honest session needs, in MiB. One with pictures:
///
/// - 1,024: four framebuffers of the largest size (256 each, ARCHITECTURE 2.4). Two are in use, and
///   at a change of size the two old ones may still be there. Windows does not count them, as the
///   main process made them;
/// - 256: the picture as the server described it, which the framebuffers are filled from;
/// - 1,024: what the decoders keep: reference pictures, surfaces, caches;
/// - 512: everything else: the program's own data, the threads' stacks, what the memory allocator
///   holds back.
///
/// A terminal needs less. 100,000 lines of scrollback, the most there is, on a screen of 3,840 pixels
/// (480 columns of 8) take 24 bytes a cell: 1,099 MiB, and the 512 from above.
const HEAVIEST_SESSION: u64 = 1024 + 256 + 1024 + 512;

/// The limit of a session: the 2,816 MiB from above and something over, as an address space also has
/// holes.
const SESSION: u64 = 4096 * MIB;

/// The limit of a helper. The import needs the most, about 700 MiB if every one of its bounds is
/// reached (ARCHITECTURE 3.3).
pub(crate) const HELPER: u64 = 1024 * MIB;

const _: () = assert!(HEAVIEST_SESSION * MIB < SESSION);

impl LockRole {
    /// How many bytes of memory such a process may take after it locked itself in; on Windows, in
    /// all.
    pub fn memory(self) -> u64 {
        match self {
            Self::Session => SESSION,
            Self::VaultClient | Self::Import => HELPER,
        }
    }
}
