//! Linux: `MemAvailable` from `/proc/meminfo`, lowered to what the process's control group
//! (cgroup v2) and each of its ancestors still allow (`memory.max` minus `memory.current`).

use std::path::Path;

pub(super) fn available() -> Option<u64> {
    let system = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| mem_available(&text));
    let group = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|text| cgroup_headroom(&text));
    match (system, group) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// `MemAvailable` from the text of `/proc/meminfo`, in bytes.
fn mem_available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kib = line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

/// The cgroup v2 path of the process from the text of `/proc/self/cgroup` (`0::/path`).
fn cgroup_path(cgroup: &str) -> Option<&str> {
    cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| path.trim_end())
        .filter(|path| path.starts_with('/'))
}

/// What a group with limit `max` (`max` for none) and usage `current` still allows.
fn headroom(max: &str, current: &str) -> Option<u64> {
    let max = max.trim();
    if max == "max" {
        return None;
    }
    let max = max.parse::<u64>().ok()?;
    let current = current.trim().parse::<u64>().ok()?;
    Some(max.saturating_sub(current))
}

/// The least headroom of the process's cgroup and its ancestors, from `/sys/fs/cgroup`.
fn cgroup_headroom(cgroup: &str) -> Option<u64> {
    let root = Path::new("/sys/fs/cgroup");
    let path = cgroup_path(cgroup)?;
    let mut group = root.join(path.trim_start_matches('/'));
    let mut least: Option<u64> = None;
    while group.starts_with(root) && group != root {
        let read = |name: &str| std::fs::read_to_string(group.join(name)).ok();
        if let (Some(max), Some(current)) = (read("memory.max"), read("memory.current"))
            && let Some(room) = headroom(&max, &current)
        {
            least = Some(least.map_or(room, |least| least.min(room)));
        }
        if !group.pop() {
            break;
        }
    }
    least
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_memory_is_read_from_the_system_and_the_cgroup() {
        let meminfo =
            "MemTotal:       32000000 kB\nMemFree:  100 kB\nMemAvailable:   20000000 kB\n";
        assert_eq!(mem_available(meminfo), Some(20_000_000 * 1024));
        assert_eq!(mem_available("MemTotal: 1 kB\n"), None);
        assert_eq!(mem_available("MemAvailable: lots\n"), None);
        assert_eq!(
            cgroup_path("0::/user.slice/user-1000.slice/app.scope\n"),
            Some("/user.slice/user-1000.slice/app.scope")
        );
        assert_eq!(cgroup_path("1:name=systemd:/x\n"), None);
        assert_eq!(headroom("max\n", "123\n"), None);
        assert_eq!(headroom("1000\n", "300\n"), Some(700));
        assert_eq!(headroom("1000", "3000"), Some(0));
        assert_eq!(headroom("junk", "1"), None);
    }
}
