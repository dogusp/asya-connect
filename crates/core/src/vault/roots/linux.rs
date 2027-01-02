//! Linux: a file that the helper reads itself (`asya_connect_hashivault::Trust::system`).

use std::collections::BTreeSet;
use std::io;

/// None: the helper reads them.
pub(super) fn certificates() -> io::Result<Option<BTreeSet<Vec<u8>>>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::super::{Roots, system_roots};

    #[test]
    fn the_helper_reads_them() {
        assert_eq!(system_roots().unwrap(), Roots::ReadByHelper);
    }
}
