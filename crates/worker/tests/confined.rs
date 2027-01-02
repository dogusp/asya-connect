//! What the Linux kernel says of a session's worker, read from the main process's side. (What an attack
//! from inside finds on each system is tested in `asya-connect-sandbox`.)
#![cfg(target_os = "linux")]
// Failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use asya_connect_ipc::{NamespaceStatus, SandboxReport};
use asya_connect_sandbox::UserNamespaceSupport;
use common::{ended, fast_timeouts, manager, start, status_field};

const LIMIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn the_kernel_says_that_the_worker_is_confined() {
    let manager = manager(fast_timeouts());
    let (session, mut events) = start(&manager).await;
    let pid = session.pid();

    // What the kernel says about the worker, read from this side.
    assert_eq!(status_field(pid, "NoNewPrivs"), "1");
    assert_eq!(status_field(pid, "Seccomp"), "2", "seccomp filter mode");
    assert_eq!(status_field(pid, "CapEff"), "0000000000000000");
    assert_eq!(status_field(pid, "CapPrm"), "0000000000000000");
    // One thread: the current-thread runtime.
    assert_eq!(status_field(pid, "Threads"), "1");
    // Not dumpable: the kernel gives its /proc files to root, so no other program of the user
    // can read its memory or attach to it. And no core dump, ever.
    let environ = std::fs::metadata(format!("/proc/{pid}/environ")).expect("the worker's environ");
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&environ), 0);
    let limits =
        std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("the worker's limits");
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .expect("a core size limit");
    assert_eq!(
        core.split_whitespace().skip(4).take(2).collect::<Vec<_>>(),
        vec!["0", "0"],
        "{core}"
    );

    let namespaces_possible =
        asya_connect_sandbox::linux::probe().user_namespaces == UserNamespaceSupport::Available;
    let SandboxReport::Linux { namespaces, .. } = session.isolation().report() else {
        panic!("another system's report: {:?}", session.isolation());
    };
    assert_eq!(
        *namespaces == NamespaceStatus::Full,
        namespaces_possible,
        "{namespaces:?}"
    );
    if namespaces_possible {
        assert_eq!(status_field(pid, "CapBnd"), "0000000000000000");
        // Its own user namespace: seen from here, it maps only this user's ID.
        let uid = rustix::process::getuid().as_raw();
        let theirs = std::fs::read_to_string(format!("/proc/{pid}/uid_map"))
            .expect("reading the worker's uid_map");
        let ours = std::fs::read_to_string("/proc/self/uid_map").expect("reading our uid_map");
        assert_ne!(theirs, ours);
        let fields: Vec<&str> = theirs.split_whitespace().collect();
        assert_eq!(
            fields,
            vec![uid.to_string(), uid.to_string(), "1".to_owned()]
        );
        // Its own network namespace: loopback, plus only the fallback tunnel devices the kernel
        // adds to every new network namespace while a tunnel module is loaded on the host
        // (`net.core.fb_tunnels_only_for_init_net` = 0); none of them has an address or route.
        let devices = std::fs::read_to_string(format!("/proc/{pid}/net/dev"))
            .expect("reading the worker's network devices");
        let interfaces: Vec<&str> = devices
            .lines()
            .skip(2)
            .filter_map(|line| line.split(':').next())
            .map(str::trim)
            .collect();
        assert!(interfaces.contains(&"lo"), "{interfaces:?}");
        assert!(
            interfaces
                .iter()
                .all(|name| *name == "lo" || FALLBACK_TUNNELS.contains(name)),
            "{interfaces:?}"
        );
        // No IPv4 route (the file is empty, or a header only once a table exists) and no IPv6
        // address: nothing can be reached.
        let routes = std::fs::read_to_string(format!("/proc/{pid}/net/route"))
            .expect("reading the worker's routes");
        assert!(routes.lines().count() <= 1, "{routes}");
        let addresses =
            std::fs::read_to_string(format!("/proc/{pid}/net/if_inet6")).unwrap_or_default();
        assert!(addresses.trim().is_empty(), "{addresses}");
    }

    session.close();
    ended(&mut events, LIMIT).await;
}

/// The devices the kernel creates in every new network namespace while the matching tunnel
/// module is loaded on the host (`ip_tunnel` fallback devices, Linux `net/ipv4` and `net/ipv6`).
const FALLBACK_TUNNELS: &[&str] = &[
    "tunl0", "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "ip6gre0",
];
