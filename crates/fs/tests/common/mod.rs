//! What the integration tests share.

#![allow(dead_code, reason = "every test file uses another part of it")]

use std::ops::ControlFlow;
use std::path::Path;
use std::time::{Duration, Instant};

use asya_connect_fs::{FileName, Folder, Privacy};

/// More than any file here is long.
pub(crate) const MAX: u64 = 1 << 20;

pub(crate) fn name(name: &str) -> FileName {
    FileName::new(name).unwrap()
}

pub(crate) fn private(path: &Path) -> Folder {
    Folder::open(path, Privacy::Private).unwrap()
}

/// What `name` holds, read through the crate.
pub(crate) fn text(folder: &Folder, name: &FileName) -> Option<String> {
    let (bytes, _) = folder.read(name, MAX).unwrap()?;
    Some(String::from_utf8(bytes).unwrap())
}

/// Every name in the folder, sorted.
pub(crate) fn names(folder: &Folder) -> Vec<String> {
    let mut names = Vec::new();
    folder
        .names(|name| {
            names.push(name.to_lossy());
            ControlFlow::Continue(())
        })
        .unwrap();
    names.sort();
    names
}

/// Waits until `done`, and says whether that came.
pub(crate) fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(30) {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}
