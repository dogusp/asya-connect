//! How much memory the system can give this process now, asked before a key derivation takes up to
//! a gibibyte of it. One file per system.

#[cfg_attr(target_os = "linux", path = "memory/linux.rs")]
#[cfg_attr(target_os = "macos", path = "memory/macos.rs")]
#[cfg_attr(windows, path = "memory/windows.rs")]
mod sys;

/// The memory the system can give this process now, in bytes; `None` when it does not say.
///
/// - Linux: what the kernel counts as available without swapping (`MemAvailable`), lowered to what
///   the process's control groups still allow.
/// - macOS: the pages that are free and those not used lately, which the system gives away first.
/// - Windows: the free physical memory, or what the process may still commit if that is less (the
///   page file counts there, and a limit on the process's job).
///
/// It is a look at one moment: another program can take the memory right after it. The derivation's
/// memory is therefore also allocated so that a refusal is an error and not the end of the program.
///
/// The vault checks it before every key derivation; [`crate::KdfParams::for_available_memory`]
/// takes it to choose the parameters of a new password.
#[must_use]
pub fn available_memory() -> Option<u64> {
    sys::available()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On every system the tests run on: it says something, and no computer has a pebibyte.
    #[test]
    fn this_computer_says_how_much_it_can_give() {
        let available = available_memory().unwrap();
        assert!(available > 0);
        assert!(available < 1 << 50, "{available}");
    }
}
