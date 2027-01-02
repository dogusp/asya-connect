//! Linux and macOS: the limit of open files that this process was started with. The application raises its
//! own, as it holds the connections and files of every session. What it starts inherits the limit, and a
//! program of the user's gets back the one it would have had from a terminal: some programs go through every
//! number up to the limit, and `select(2)` cannot take one above 1,023.

use std::io;
use std::sync::OnceLock;

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The soft limit before the first raise, if there was one. `None` inside: there was no limit.
static BEFORE: OnceLock<Option<u64>> = OnceLock::new();

/// Raises this process's soft limit of open files to `most`, or to the hard limit if that is lower. A higher
/// one is left as it is. The one before is remembered for the programs that [`run_proxy`](crate::run_proxy)
/// starts.
///
/// # Errors
///
/// The system's error when it refuses; the old limit then stays.
pub fn raise_open_files(most: u64) -> io::Result<()> {
    let now = getrlimit(Resource::Nofile);
    let Some(raised) = raised(now.current, now.maximum, most) else {
        return Ok(());
    };
    // First, so that a program that starts at the same moment gets the right one.
    BEFORE.get_or_init(|| now.current);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(raised),
            maximum: now.maximum,
        },
    )?;
    Ok(())
}

/// The new soft limit, if the one there is lower. `None` in a limit means that there is none.
fn raised(current: Option<u64>, maximum: Option<u64>, most: u64) -> Option<u64> {
    let wanted = maximum.map_or(most, |maximum| maximum.min(most));
    current
        .is_some_and(|current| current < wanted)
        .then_some(wanted)
}

/// The limit for a program of the user's; `None` if this process's own was never raised.
pub(crate) fn for_a_program() -> Option<Rlimit> {
    BEFORE.get().map(|before| Rlimit {
        current: *before,
        maximum: getrlimit(Resource::Nofile).maximum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOST: u64 = 10_240;

    #[test]
    fn the_limit_is_raised_and_never_lowered() {
        assert_eq!(raised(Some(1024), Some(524_288), MOST), Some(MOST));
        assert_eq!(raised(Some(256), None, MOST), Some(MOST));
        assert_eq!(raised(Some(1024), Some(4096), MOST), Some(4096));
        for enough in [Some(MOST), Some(65_536), None] {
            assert_eq!(raised(enough, None, MOST), None);
        }
        assert_eq!(raised(Some(4096), Some(4096), MOST), None);
    }

    /// That a program gets it is in `tests/program.rs`.
    #[test]
    fn the_first_limit_is_remembered() {
        let first = getrlimit(Resource::Nofile);
        raise_open_files(MOST).unwrap();
        let now = getrlimit(Resource::Nofile);
        assert_eq!(raised(now.current, now.maximum, MOST), None);
        assert_eq!(now.maximum, first.maximum);
        // Nothing is left to raise, so this changes nothing.
        raise_open_files(MOST).unwrap();
        let was_raised = now.current != first.current;
        assert_eq!(for_a_program(), was_raised.then_some(first));
    }
}
