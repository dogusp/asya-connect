//! Every part of the lock by name, so that each can be left out or tried alone.

use std::collections::BTreeSet;

use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessASLRPolicy, ProcessControlFlowGuardPolicy,
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy,
    ProcessImageLoadPolicy, ProcessSideChannelIsolationPolicy, ProcessSignaturePolicy,
    ProcessStrictHandleCheckPolicy, ProcessSystemCallDisablePolicy,
};

use crate::win::windows;

pub const CONTAINER: &str = "container";
pub const LPAC: &str = "lpac";
pub const TOKEN: &str = "token";
pub const START_TOKEN: &str = "start-token";
pub const START_RESTRICTED: &str = "start-restricted";
pub const JOB: &str = "job";
pub const JOB_MEMORY: &str = "job-memory";
pub const UI_LIMITS: &str = "ui-limits";
pub const NO_CHILDREN: &str = "no-children";
pub const HANDLE_LIST: &str = "handle-list";
pub const PROCESS_ACL: &str = "process-acl";
pub const THREAD_ACL: &str = "thread-acl";
pub const DEFAULT_ACL: &str = "default-acl";
pub const FORGET_REGISTRY: &str = "forget-registry";
pub const CLOSE_CSRSS: &str = "close-csrss";
pub const NO_WIN32K: &str = "no-win32k";
pub const NO_EXTENSION_POINTS: &str = "no-extension-points";
pub const SMALL_ENVIRONMENT: &str = "small-environment";
pub const WARM_UP: &str = "warm-up";

/// The parts that are no mitigation policy, and what they are.
pub const PARTS: &[(&str, &str)] = &[
    (CONTAINER, "AppContainer without capabilities"),
    (
        LPAC,
        "\"less privileged\": not what is given to all packages (needs container)",
    ),
    (
        TOKEN,
        "process token that is allowed nothing: all groups deny only, restricted to the null SID",
    ),
    (
        START_TOKEN,
        "a better token for the first thread until the worker gives it up (needs token)",
    ),
    (
        START_RESTRICTED,
        "the start token has restricting SIDs too, all of the user's (needs start-token)",
    ),
    (
        JOB,
        "job: ends with the main process, one process, dies on an unhandled exception",
    ),
    (
        JOB_MEMORY,
        "the job's limit on what its process may have committed: 4 GiB, a helper 1 GiB (needs job)",
    ),
    (
        UI_LIMITS,
        "all eight limits of the job for windows and the clipboard (needs job)",
    ),
    (NO_CHILDREN, "child process policy: restricted"),
    (HANDLE_LIST, "exactly one handle is inherited, the channel"),
    (
        PROCESS_ACL,
        "access list of the process: the user may wait, look and end, nothing else",
    ),
    (
        THREAD_ACL,
        "access list of its first thread: the user may wait and ask who it is",
    ),
    (
        DEFAULT_ACL,
        "default access list of both tokens, for its later threads (needs token)",
    ),
    (
        FORGET_REGISTRY,
        "the registry's library forgets the roots it opened, after the start token (needs start-token)",
    ),
    (
        SMALL_ENVIRONMENT,
        "environment of SystemRoot and LOCALAPPDATA alone",
    ),
    (
        WARM_UP,
        "one random number each from getrandom and aws-lc-rs, and the locale, before the lock",
    ),
];

/// Parts that the product does not have: measured with the lock before they are chosen. The whole lock is
/// without them, and `--with=` adds them.
pub const EXTRAS: &[(&str, &str)] = &[(
    CLOSE_CSRSS,
    "the port to csrss is closed after the start token, as Chromium can do it (needs start-token)",
)];

/// Where a policy is shown, and how it must look there.
#[derive(Clone, Copy)]
pub struct Shown {
    pub class: PROCESS_MITIGATION_POLICY,
    /// The flags that are looked at, and what they must be: an exception from a policy is a flag too.
    pub looked_at: u32,
    pub wanted: u32,
}

pub struct Mitigation {
    pub name: &'static str,
    /// Its bits in one of the two `u64` of `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (winbase.h;
    /// `windows-sys` has only the three oldest).
    pub bits: u64,
    /// Which of the two: 0 or 1.
    pub number: usize,
    /// The first build that has it, for those of the second number (Chromium's process_mitigations.cc).
    pub since: u32,
    /// Where `GetProcessMitigationPolicy` shows it.
    pub shown: Option<Shown>,
}

impl Mitigation {
    /// Whether this Windows has it. Those of the first number are demanded, so they are never left out:
    /// without one of them nothing may start.
    pub fn is_here(&self) -> bool {
        if self.number == 0 {
            return true;
        }
        windows().is_ok_and(|windows| {
            windows.build >= self.since && windows.policies[self.number] & self.bits != 0
        })
    }
}

const fn policy(
    name: &'static str,
    bits: u64,
    class: PROCESS_MITIGATION_POLICY,
    mask: u32,
) -> Mitigation {
    Mitigation {
        name,
        bits,
        number: 0,
        since: 0,
        shown: Some(Shown {
            class,
            looked_at: mask,
            wanted: mask,
        }),
    }
}

/// One of the second number.
const fn second(name: &'static str, bits: u64, since: u32, shown: Option<Shown>) -> Mitigation {
    Mitigation {
        name,
        bits,
        number: 1,
        since,
        shown,
    }
}

/// All "always on". The masks are those of the `PROCESS_MITIGATION_*_POLICY` structures in winnt.h.
pub const MITIGATIONS: &[Mitigation] = &[
    Mitigation {
        name: "heap-end",
        bits: 1 << 12,
        number: 0,
        since: 0,
        shown: None,
    },
    policy("aslr-bottom-up", 1 << 16, ProcessASLRPolicy, 0b001),
    policy("aslr-high-entropy", 1 << 20, ProcessASLRPolicy, 0b100),
    policy(
        "strict-handles",
        1 << 24,
        ProcessStrictHandleCheckPolicy,
        0b11,
    ),
    policy(NO_WIN32K, 1 << 28, ProcessSystemCallDisablePolicy, 1),
    policy(
        NO_EXTENSION_POINTS,
        1 << 32,
        ProcessExtensionPointDisablePolicy,
        1,
    ),
    Mitigation {
        name: "no-dynamic-code",
        bits: 1 << 36,
        number: 0,
        since: 0,
        // `AllowThreadOptOut` and `AllowRemoteDowngrade` are ways around it.
        shown: Some(Shown {
            class: ProcessDynamicCodePolicy,
            looked_at: 0b111,
            wanted: 0b001,
        }),
    },
    policy(
        "control-flow-guard",
        1 << 40,
        ProcessControlFlowGuardPolicy,
        1,
    ),
    policy("microsoft-signed", 1 << 44, ProcessSignaturePolicy, 1),
    policy("no-fonts", 1 << 48, ProcessFontDisablePolicy, 1),
    policy("no-remote-images", 1 << 52, ProcessImageLoadPolicy, 0b001),
    policy("no-low-images", 1 << 56, ProcessImageLoadPolicy, 0b010),
    policy("system32-first", 1 << 60, ProcessImageLoadPolicy, 0b100),
    second(
        "restrict-branch-prediction",
        1 << 16,
        16299,
        Some(Shown {
            class: ProcessSideChannelIsolationPolicy,
            looked_at: 0b1,
            wanted: 0b1,
        }),
    ),
    second("no-file-system-control", 1 << 56, 19045, None),
    second("restrict-core-sharing", 1 << 52, 26100, None),
];

/// What a part cannot be without.
const NEEDS: &[(&str, &str)] = &[
    (LPAC, CONTAINER),
    (START_TOKEN, TOKEN),
    (START_RESTRICTED, START_TOKEN),
    (JOB_MEMORY, JOB),
    (UI_LIMITS, JOB),
    (DEFAULT_ACL, TOKEN),
    (FORGET_REGISTRY, START_TOKEN),
    (CLOSE_CSRSS, START_TOKEN),
    ("aslr-high-entropy", "aslr-bottom-up"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layers(BTreeSet<&'static str>);

impl Layers {
    pub fn names() -> impl Iterator<Item = &'static str> {
        PARTS
            .iter()
            .map(|(name, _)| *name)
            .chain(MITIGATIONS.iter().map(|one| one.name))
    }

    /// The whole lock.
    pub fn full() -> Self {
        Self(Self::names().collect())
    }

    /// No lock: the control.
    pub fn none() -> Self {
        Self(BTreeSet::new())
    }

    fn known(name: &str) -> Result<&'static str, String> {
        Self::names()
            .chain(EXTRAS.iter().map(|(name, _)| *name))
            .find(|known| *known == name)
            .ok_or_else(|| format!("no part is called \"{name}\""))
    }

    /// These parts and what they need. The token needs both start parts: without them nothing starts.
    pub fn only<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut on = BTreeSet::new();
        for name in names.into_iter().filter(|name| !name.is_empty()) {
            on.insert(Self::known(name)?);
        }
        // Twice, as a need may have one itself.
        for _ in 0..2 {
            for (part, need) in NEEDS {
                if on.contains(part) {
                    on.insert(need);
                }
            }
        }
        if on.contains(TOKEN) {
            on.extend([START_TOKEN, START_RESTRICTED]);
        }
        Ok(Self(on))
    }

    /// The whole lock without these parts, nor those that cannot be without them.
    pub fn without<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut layers = Self::full();
        for name in names.into_iter().filter(|name| !name.is_empty()) {
            layers.0.remove(Self::known(name)?);
        }
        for _ in 0..2 {
            for (part, need) in NEEDS {
                if !layers.0.contains(need) {
                    layers.0.remove(part);
                }
            }
        }
        Ok(layers)
    }

    /// These parts and one that is not in the whole lock, or back in it.
    pub fn and(&self, name: &str) -> Result<Self, String> {
        let mut layers = self.clone();
        layers.0.insert(Self::known(name)?);
        Ok(layers)
    }

    /// These parts less one, whatever needs it.
    pub fn less(&self, name: &str) -> Self {
        let mut layers = self.clone();
        layers.0.remove(name);
        layers
    }

    /// As it travels on the worker's command line: exactly these parts.
    pub fn exactly(text: &str) -> Result<Self, String> {
        text.split(',')
            .filter(|name| !name.is_empty())
            .map(Self::known)
            .collect::<Result<_, _>>()
            .map(Self)
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.contains(name)
    }

    pub fn is_none(&self) -> bool {
        self.0.is_empty()
    }

    pub fn mitigations(&self) -> impl Iterator<Item = &'static Mitigation> {
        MITIGATIONS.iter().filter(|one| self.has(one.name))
    }

    /// Both numbers, for this Windows.
    pub fn mitigation_bits(&self) -> [u64; 2] {
        let mut both = [0; 2];
        for one in self.mitigations().filter(|one| one.is_here()) {
            both[one.number] |= one.bits;
        }
        both
    }

    pub fn text(&self) -> String {
        self.0.iter().copied().collect::<Vec<_>>().join(",")
    }
}
