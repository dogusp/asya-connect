//! Windows: free physical memory, and what the process may still commit.

use crate::raw::{self, Memory};

pub(super) fn available() -> Option<u64> {
    raw::memory().map(least)
}

/// The least of the three: a derivation that fits in the page file but not in the memory would take
/// minutes, and one that may not be committed fails.
fn least(memory: Memory) -> u64 {
    memory.physical.min(memory.commit).min(memory.addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tightest_limit_counts() {
        let memory = |physical, commit, addresses| {
            least(Memory {
                physical,
                commit,
                addresses,
            })
        };
        assert_eq!(memory(1, 2, 3), 1);
        assert_eq!(memory(3, 1, 2), 1);
        assert_eq!(memory(3, 2, 1), 1);
    }
}
