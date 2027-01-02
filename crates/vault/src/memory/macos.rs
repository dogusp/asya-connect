//! macOS: the pages that are free, and the inactive ones, which the system gives away first.

use crate::raw::{self, Pages};

pub(super) fn available() -> Option<u64> {
    raw::pages().and_then(in_bytes)
}

fn in_bytes(pages: Pages) -> Option<u64> {
    (u64::from(pages.free) + u64::from(pages.inactive)).checked_mul(pages.size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_and_inactive_pages_count() {
        let pages = Pages {
            free: 3,
            inactive: 4,
            size: 16_384,
        };
        assert_eq!(in_bytes(pages), Some(7 * 16_384));
        let absurd = Pages {
            free: u32::MAX,
            inactive: u32::MAX,
            size: u64::MAX,
        };
        assert_eq!(in_bytes(absurd), None);
    }
}
