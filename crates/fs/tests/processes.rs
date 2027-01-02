//! Two programs and one lock: this test binary starts itself once more.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

mod common;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use asya_connect_fs::{Folder, Mode};
use common::{name, private, wait_until};

const FOLDER: &str = "ASYA_CONNECT_FS_TEST_FOLDER";
const MODE: &str = "ASYA_CONNECT_FS_TEST_MODE";

/// Not a test by itself: the other program. It takes the lock, says so by a file, and holds it until
/// its input ends or it is killed.
#[test]
fn child_that_holds_the_lock() {
    let (Some(path), Ok(mode)) = (std::env::var_os(FOLDER), std::env::var(MODE)) else {
        return;
    };
    let folder = private(Path::new(&path));
    let lock = folder.lock(&name("lock")).unwrap();
    assert!(match mode.as_str() {
        "shared" => lock.try_shared().unwrap(),
        _ => lock.try_exclusive().unwrap(),
    });
    std::fs::write(Path::new(&path).join("ready"), b"").unwrap();
    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
}

/// The other program, which ends with this one.
struct Other(Child);

impl Other {
    fn holding(folder: &Folder, mode: &str) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_that_holds_the_lock"])
            .env(FOLDER, folder.path())
            .env(MODE, mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let other = Self(child);
        let ready = name("ready");
        assert!(wait_until(|| folder.look(&ready).unwrap().is_some()));
        assert!(folder.remove_file(&ready).unwrap());
        other
    }

    /// Lets it end by itself.
    fn finish(&mut self) {
        drop(self.0.stdin.take());
        assert!(self.0.wait().unwrap().success());
    }

    /// Ends it as a crash would.
    fn kill(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        // It may have ended already.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_lock_keeps_another_program_out_until_that_ends() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let mut other = Other::holding(&folder, "exclusive");
    let lock = folder.lock(&name("lock")).unwrap();
    assert!(!lock.try_shared().unwrap());
    assert!(!lock.try_exclusive().unwrap());
    assert_eq!(lock.held(), None);
    other.finish();
    assert!(wait_until(|| lock.try_exclusive().unwrap()));
}

#[test]
fn a_lock_does_not_outlive_a_program_that_crashed() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let mut other = Other::holding(&folder, "exclusive");
    let lock = folder.lock(&name("lock")).unwrap();
    assert!(!lock.try_exclusive().unwrap());
    other.kill();
    assert!(wait_until(|| lock.try_exclusive().unwrap()));
}

#[test]
fn two_programs_share_a_lock_and_neither_has_it_alone() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let mut other = Other::holding(&folder, "shared");
    let lock = folder.lock(&name("lock")).unwrap();
    assert!(lock.try_shared().unwrap());
    // Asking for it alone gives back the shared one.
    assert!(!lock.try_exclusive().unwrap());
    assert_eq!(lock.held(), Some(Mode::Shared));
    other.finish();
    assert!(wait_until(|| lock.try_exclusive().unwrap()));
}

#[test]
fn waiting_ends_when_the_other_program_does() {
    let root = tempfile::tempdir().unwrap();
    let folder = private(root.path());
    let mut other = Other::holding(&folder, "exclusive");
    let lock = folder.lock(&name("lock")).unwrap();
    let has_it = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            lock.exclusive().unwrap();
            has_it.store(true, Ordering::SeqCst);
        });
        // Long enough for a wait that does not wait to be seen.
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!has_it.load(Ordering::SeqCst));
        // Asking does not wait with it.
        let (done, is_done) = std::sync::mpsc::channel();
        let lock = &lock;
        scope.spawn(move || {
            assert_eq!(lock.held(), None);
            assert!(!lock.try_shared().unwrap());
            lock.release().unwrap();
            done.send(()).unwrap();
        });
        let in_time = is_done.recv_timeout(std::time::Duration::from_secs(20));
        // A second thread that wants it gets the same lock.
        scope.spawn(move || lock.exclusive().unwrap());
        other.finish();
        in_time.expect("asking waited for the other program");
    });
    assert_eq!(lock.held(), Some(Mode::Exclusive));
}
