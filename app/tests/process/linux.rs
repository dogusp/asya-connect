//! Linux: read back from the kernel.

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
