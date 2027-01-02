//! How much memory a worker may take, so that one that was taken over ends and not the user's other
//! programs. The numbers are the same on every system; what the system counts is not.
//!
//! | | What is limited | Counted from | Set by |
//! | --- | --- | --- | --- |
//! | Linux | the address space (`RLIMIT_AS`), shared memory included | the size at the lock | the worker, in [`lock`](crate::lock) |
//! | macOS | the address space (`RLIMIT_AS`, which the kernel looks at for every new mapping) | the size at the lock | the worker, in [`lock`](crate::lock) |
//! | Windows | the memory that the worker had committed (`ProcessMemoryLimit` of its job) | nothing | the main process, before it runs |
//!
//! What a worker asks for beyond it, it does not get, and a program of ours ends then. What the
//! limits do not reach is in docs/PORT.md section 10. On Linux that is what is never mapped. Files in
//! memory without a name are refused (`memfd_create`), but two things are left:
//!
//! - files in a folder that the session may write, where that folder is in memory itself (a `tmpfs`, as
//!   `/tmp` is on many systems): they take memory up to the size of that file system;
//! - what the kernel keeps for the worker: sent and not yet received bytes of its sockets and pipes,
//!   each bounded by the system and their number by the 128 open files.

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
/// A terminal needs less: 1,975 MiB at most, for a moment while its width changes, and the 512 from
/// above. Its scrollback is bounded by cells as well as by lines (`MAX_SCROLLBACK_CELLS` and
/// `memory_estimate` of `asya-connect-terminal`), or 100,000 lines at 2,048 columns would take
/// 4,688 MiB.
///
/// **Threads are not in the sum**, as a session has one today. Whoever gives a decoder threads adds
/// them here: under glibc the first allocation of each new thread reserves 64 MiB of addresses, which
/// `RLIMIT_AS` counts whether they are used or not (`HEAP_MAX_SIZE` in `malloc/arena.c`, twice
/// `DEFAULT_MMAP_THRESHOLD_MAX`; 128 MiB for a moment, as it has to be aligned). That goes on up to
/// eight times as many threads as there are processors, and each has its stack besides (2 MiB from
/// Rust). Eight threads are 528 MiB.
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
