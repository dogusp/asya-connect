//! Linux: read back from the kernel.

use std::io::{BufRead as _, BufReader, ErrorKind, Write as _};
use std::process::{Command, Stdio};

use asya_connect::process;

/// One line of `/proc/self/limits`: the soft and hard values of a limit.
fn limit(name: &str) -> (String, String) {
    let limits = std::fs::read_to_string("/proc/self/limits").expect("/proc/self/limits");
    let line = limits
        .lines()
        .find(|line| line.starts_with(name))
        .unwrap_or_else(|| panic!("{name} in /proc/self/limits"));
    let mut values = line[name.len()..].split_whitespace();
    (
        values.next().expect("a soft limit").to_owned(),
        values.next().expect("a hard limit").to_owned(),
    )
}

/// Names the child that is to harden itself and then wait.
const CHILD: &str = "ASYA_CONNECT_PROCESS_CHILD";

/// Another process of the same user, which is what the protection is about.
#[test]
fn another_process_of_the_user_reads_nothing_of_its_memory() {
    const TEST: &str = "another_process_of_the_user_reads_nothing_of_its_memory";
    if std::env::var_os(CHILD).is_some() {
        println!("ready");
        std::io::stdin().read_line(&mut String::new()).expect("go");
        process::harden().expect("hardening");
        println!("hardened");
        std::io::stdin().read_line(&mut String::new()).expect("end");
        return;
    }
    if rustix::process::geteuid().is_root() {
        // Nobody keeps the administrator out.
        return;
    }
    let mut child = Command::new(std::env::current_exe().expect("the test executable"))
        .args([TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the child process");
    let mut input = child.stdin.take().expect("its stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("its stdout")).lines();
    let mut wait_for = |wanted: &str| {
        // The test runner may have begun the line with the test's name.
        let found = lines
            .by_ref()
            .any(|line| line.expect("a line").ends_with(wanted));
        assert!(found, "the child never said {wanted:?}");
    };
    let maps = format!("/proc/{}/maps", child.id());
    let memory = format!("/proc/{}/mem", child.id());

    wait_for("ready");
    assert!(
        std::fs::read_to_string(&maps).is_ok(),
        "before, the user's other programs may look"
    );
    input.write_all(b"go\n").expect("the child reads");
    wait_for("hardened");
    for path in [maps, memory] {
        let error = std::fs::read(&path).expect_err(&path);
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{path}: {error}");
    }
    input.write_all(b"end\n").expect("the child reads");
    assert!(child.wait().expect("its status").success());
}

#[test]
fn hardening_makes_the_process_private() {
    assert!(process::harden().expect("hardening").is_empty());
    assert_eq!(
        rustix::process::dumpable_behavior().expect("PR_GET_DUMPABLE"),
        rustix::process::DumpableBehavior::NotDumpable
    );
    assert_eq!(
        limit("Max core file size"),
        ("0".to_owned(), "0".to_owned())
    );
    // The hard limit is zero too: nothing in the process can turn core dumps back on.
    assert!(
        rustix::process::setrlimit(
            rustix::process::Resource::Core,
            rustix::process::Rlimit {
                current: Some(4096),
                maximum: Some(4096)
            }
        )
        .is_err()
    );
}
