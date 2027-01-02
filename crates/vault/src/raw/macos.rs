//! The kernel's count of memory pages (`host_statistics64`, `<mach/mach_host.h>`).

use std::ffi::c_int;
use std::mem::MaybeUninit;

// The `libc` crate has these too, but deprecated in favour of another crate; the declarations are
// those of `<mach/mach_init.h>` and `<mach/mach_port.h>`. `mach_port_t` is 32 bits without a sign.
unsafe extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn mach_host_self() -> libc::mach_port_t;
    fn mach_port_deallocate(task: libc::mach_port_t, name: libc::mach_port_t) -> c_int;
}

/// Pages of memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pages {
    /// Nobody uses them.
    pub(crate) free: u32,
    /// Not used lately.
    pub(crate) inactive: u32,
    /// The size of one, in bytes.
    pub(crate) size: u64,
}

/// How the computer's memory is used now; `None` when the kernel does not say.
pub(crate) fn pages() -> Option<Pages> {
    // SAFETY: takes nothing; the right to the port it returns is given back below.
    let host = unsafe { mach_host_self() };
    let mut statistics = MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `statistics` is a place for `count` integers, which is the size of the structure as
    // `HOST_VM_INFO64_COUNT` counts it, and is aligned for them; the kernel writes at most that
    // many and says in `count` how many it wrote.
    let result = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            statistics.as_mut_ptr().cast(),
            &raw mut count,
        )
    };
    // SAFETY: `mach_task_self_` is set before the program starts and never changed; `host` is the
    // right that was just given to this process, given back once.
    unsafe { mach_port_deallocate(mach_task_self_, host) };
    if result != libc::KERN_SUCCESS {
        return None;
    }
    // SAFETY: the structure holds only numbers, for which zero is a value, and was zeroed, so it is
    // whole even where an older kernel wrote fewer of them.
    let statistics = unsafe { statistics.assume_init() };
    // SAFETY: set before the program starts and never changed.
    let size = unsafe { libc::vm_page_size };
    Some(Pages {
        free: statistics.free_count,
        inactive: statistics.inactive_count,
        size: u64::try_from(size).ok()?,
    })
}
