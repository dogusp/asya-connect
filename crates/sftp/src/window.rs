//! How much of a transfer is under way at a time: at most 64 requests or 4 MiB, whichever is less,
//! beginning with 4 and doubled while answers come, so that an old server with a slow disk is not
//! flooded (docs/SSH.md section 9.1).

/// The requests a transfer begins with.
const FIRST: usize = 4;

#[derive(Debug)]
pub(crate) struct Window {
    now: usize,
    most: usize,
    bytes: u64,
    /// Answers since it last grew.
    answers: usize,
}

impl Window {
    pub(crate) fn new(most: usize, bytes: u64) -> Self {
        Window {
            now: FIRST.min(most),
            most,
            bytes,
            answers: 0,
        }
    }

    /// Whether one more of `next` bytes has room beside `requests` with `bytes` in all. The first always
    /// has.
    pub(crate) fn has_room(&self, requests: usize, bytes: u64, next: u64) -> bool {
        requests == 0 || (requests < self.now && bytes.saturating_add(next) <= self.bytes)
    }

    /// An answer came.
    pub(crate) fn answered(&mut self) {
        self.answers += 1;
        if self.answers >= self.now {
            self.now = self.now.saturating_mul(2).min(self.most);
            self.answers = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_begins_small_and_doubles_up_to_its_bounds() {
        let mut window = Window::new(64, 4 * 1024 * 1024);
        let size = 32 * 1024;
        let mut sizes = Vec::new();
        for _ in 0..200 {
            let fits = (0..200)
                .take_while(|count: &usize| window.has_room(*count, *count as u64 * size, size))
                .count();
            if sizes.last() != Some(&fits) {
                sizes.push(fits);
            }
            window.answered();
        }
        assert_eq!(sizes, [4, 8, 16, 32, 64]);
        // With large pieces it is the bytes that count: 16 × 255 KiB.
        let size = 255 * 1024;
        assert!(window.has_room(15, 15 * size, size));
        assert!(!window.has_room(16, 16 * size, size));
    }

    #[test]
    fn one_request_always_has_room() {
        assert!(Window::new(1, 1).has_room(0, 0, 255 * 1024));
        assert!(!Window::new(1, 1).has_room(1, 1, 1));
    }
}
