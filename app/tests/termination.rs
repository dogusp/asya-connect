//! Being asked to end closes the window (`asya_connect::desktop::Termination`), and being asked again
//! while quitting ends the process at once. The handlers stay installed for the rest of a process,
//! so each case runs in a child process of its own: this test executable again, with
//! `ASYA_CONNECT_TERMINATION_CHILD` naming the test to run there.

#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "a test stops at the line that failed; a child process reports on stdout"
)]

#[cfg_attr(unix, path = "termination/unix.rs")]
#[cfg_attr(windows, path = "termination/windows.rs")]
mod sys;

use std::io::{BufRead, BufReader, Lines};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use asya_connect::desktop::Termination;

/// Names the test a child process runs.
const CHILD: &str = "ASYA_CONNECT_TERMINATION_CHILD";
const PROMPTLY: Duration = Duration::from_secs(10);

/// Whether this process is the child for `test`.
fn is_child_for(test: &str) -> bool {
    std::env::var(CHILD).is_ok_and(|name| name == test)
}

/// Runs `test` again in a child process; its stdout comes back line by line.
fn spawn_child(test: &str) -> (Child, Lines<BufReader<ChildStdout>>) {
    let mut command = Command::new(std::env::current_exe().expect("the test executable"));
    command
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, test)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    sys::prepare(&mut command);
    let mut child = command.spawn().expect("the child process");
    let lines = BufReader::new(child.stdout.take().expect("its stdout")).lines();
    (child, lines)
}

/// Waits for a line ending in `wanted` (the test runner may have started the line with the
/// test's name).
fn wait_for(lines: &mut Lines<BufReader<ChildStdout>>, wanted: &str) {
    for line in lines.by_ref() {
        if line.expect("a line").ends_with(wanted) {
            return;
        }
    }
    panic!("the child never said {wanted:?}");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime")
}

fn until_requested(termination: &Termination) {
    let deadline = Instant::now() + PROMPTLY;
    while !termination.requested() {
        assert!(Instant::now() < deadline, "the request was not noticed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn asked_before_there_is_a_window_it_closes_once_it_is_there() {
    const TEST: &str = "asked_before_there_is_a_window_it_closes_once_it_is_there";
    if !is_child_for(TEST) {
        let (mut child, mut lines) = spawn_child(TEST);
        wait_for(&mut lines, "ready");
        sys::ask(&child, sys::WAYS[0]);
        let status = child.wait().expect("the child's status");
        assert!(status.success(), "{status}");
        return;
    }
    let runtime = runtime();
    let termination = Termination::install(runtime.handle()).expect("installing the handlers");
    assert!(!termination.requested());
    println!("ready");
    until_requested(&termination);

    let (closes, closed) = mpsc::channel();
    termination.on_close(move || closes.send(()).is_ok());
    closed
        .recv_timeout(PROMPTLY)
        .expect("the earlier request closes the window once it is there");
    // Still running: the request was handled, not fatal.
}

#[test]
fn every_way_of_asking_closes_the_window() {
    const TEST: &str = "every_way_of_asking_closes_the_window";
    if !is_child_for(TEST) {
        for way in sys::WAYS {
            let (mut child, mut lines) = spawn_child(TEST);
            wait_for(&mut lines, "ready");
            sys::ask(&child, way);
            let status = child.wait().expect("the child's status");
            assert!(status.success(), "{status}");
        }
        return;
    }
    let runtime = runtime();
    let termination = Termination::install(runtime.handle()).expect("installing the handlers");
    let (closes, closed) = mpsc::channel();
    termination.on_close(move || closes.send(()).is_ok());
    println!("ready");
    closed
        .recv_timeout(PROMPTLY)
        .expect("the request closes the window");
}

#[test]
fn asked_again_while_quitting_the_process_ends_at_once() {
    const TEST: &str = "asked_again_while_quitting_the_process_ends_at_once";
    if !is_child_for(TEST) {
        let (mut child, mut lines) = spawn_child(TEST);
        wait_for(&mut lines, "ready");
        sys::ask(&child, sys::WAYS[0]);
        wait_for(&mut lines, "quitting");
        sys::ask(&child, sys::WAYS[0]);
        let status = child.wait().expect("the child's status");
        assert_eq!(status.code(), Some(sys::ENDED_AT_ONCE), "{status}");
        return;
    }
    // Quits so slowly that only the second request can end it.
    let runtime = runtime();
    let termination = Termination::install(runtime.handle()).expect("installing the handlers");
    println!("ready");
    until_requested(&termination);
    println!("quitting");
    std::thread::sleep(Duration::from_secs(30));
    panic!("the second request did not end the process");
}
