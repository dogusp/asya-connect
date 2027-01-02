//! Every part of the lock by name, so that each can be left out or tried alone.

use std::collections::BTreeSet;

use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessASLRPolicy, ProcessControlFlowGuardPolicy,
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy,
    ProcessImageLoadPolicy, ProcessSignaturePolicy, ProcessStrictHandleCheckPolicy,
    ProcessSystemCallDisablePolicy,
};

pub const CONTAINER: &str = "container";
pub const LPAC: &str = "lpac";
pub const TOKEN: &str = "token";
pub const START_TOKEN: &str = "start-token";
pub const START_RESTRICTED: &str = "start-restricted";
pub const JOB: &str = "job";
pub const UI_LIMITS: &str = "ui-limits";
pub const NO_CHILDREN: &str = "no-children";
pub const HANDLE_LIST: &str = "handle-list";
pub const PROCESS_ACL: &str = "process-acl";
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
        SMALL_ENVIRONMENT,
        "environment of SystemRoot and LOCALAPPDATA alone",
    ),
    (
        WARM_UP,
        "one random number each from getrandom and aws-lc-rs, and the locale, before the lock",
    ),
];

pub struct Mitigation {
    pub name: &'static str,
    /// Its bits in the first `u64` of `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (winbase.h;
    /// `windows-sys` has only the three oldest).
    pub bits: u64,
    /// Where `GetProcessMitigationPolicy` shows it, and the bits that must be set there.
    pub shown: Option<(PROCESS_MITIGATION_POLICY, u32)>,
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
        shown: Some((class, mask)),
    }
}

/// All "always on". The masks are those of the `PROCESS_MITIGATION_*_POLICY` structures in winnt.h.
pub const MITIGATIONS: &[Mitigation] = &[
    Mitigation {
        name: "dep",
        bits: 0x1,
        shown: None,
    },
    Mitigation {
        name: "sehop",
        bits: 0x4,
        shown: None,
    },
    Mitigation {
        name: "heap-end",
        bits: 1 << 12,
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
    policy("no-win32k", 1 << 28, ProcessSystemCallDisablePolicy, 1),
    policy(
        "no-extension-points",
        1 << 32,
        ProcessExtensionPointDisablePolicy,
        1,
    ),
    policy("no-dynamic-code", 1 << 36, ProcessDynamicCodePolicy, 1),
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
];

/// What a part cannot be without.
const NEEDS: &[(&str, &str)] = &[
    (LPAC, CONTAINER),
    (START_TOKEN, TOKEN),
    (START_RESTRICTED, START_TOKEN),
    (UI_LIMITS, JOB),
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
            .find(|known| *known == name)
            .ok_or_else(|| format!("no part is called \"{name}\""))
    }

    /// These parts and what they need. The token needs both start parts: without them nothing starts.
    pub fn only<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut on = BTreeSet::new();
        for name in names.into_iter().filter(|name| !name.is_empty()) {
            on.insert(Self::known(name)?);
            if name == TOKEN {
                on.extend([START_TOKEN, START_RESTRICTED]);
            }
        }
        // Twice, as a need may have one itself.
        for _ in 0..2 {
            for (part, need) in NEEDS {
                if on.contains(part) {
                    on.insert(need);
                }
            }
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

    pub fn mitigation_bits(&self) -> u64 {
        self.mitigations().fold(0, |bits, one| bits | one.bits)
    }

    pub fn text(&self) -> String {
        self.0.iter().copied().collect::<Vec<_>>().join(",")
    }
}
