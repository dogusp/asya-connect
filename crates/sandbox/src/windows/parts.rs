//! What belongs to the lock, for the side that makes it, the side that is in it, and the one that
//! checks it. A test can leave out one part; the product never does.

use windows_sys::Win32::System::Threading::{
    PROCESS_MITIGATION_POLICY, ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy, ProcessSystemCallDisablePolicy,
};

use super::raw::{creation, further};
use crate::{LockPart, WindowsFacts};

/// The parts of the lock that are there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Parts {
    without: Option<LockPart>,
}

impl Parts {
    /// Everything but this part, if one is named.
    pub(crate) fn without(part: Option<LockPart>) -> Self {
        Self { without: part }
    }

    /// Whether nothing was left out.
    pub(crate) fn whole(self) -> bool {
        self.without.is_none()
    }

    /// Whether this part is there. Without [`LockPart::Walls`] nothing is: an ordinary process.
    pub(crate) fn has(self, part: LockPart) -> bool {
        self.without != Some(part) && self.without != Some(LockPart::Walls)
    }

    /// The mitigation policies to start a worker with.
    pub(crate) fn creation_bits(self) -> u64 {
        if !self.has(LockPart::Walls) {
            return 0;
        }
        DEMANDED
            .iter()
            .filter(|one| self.has(LockPart::Mitigation(one.fact)))
            .fold(FURTHER, |bits, one| bits | one.creation)
    }
}

/// The bits of the second number of mitigation policies for this build of Windows, as far as it says
/// that it knows them: `supported` is its own word, and can lack one that the build should have (for
/// want of an update, or because of its processor).
pub(crate) fn further_bits(parts: Parts, build: u32, supported: u64) -> u64 {
    if !parts.has(LockPart::Walls) {
        return 0;
    }
    SECOND
        .iter()
        .filter(|(since, _)| build >= *since)
        .fold(0, |bits, (_, one)| bits | one)
        & supported
}

/// A mitigation policy without which nothing counts as locked.
#[derive(Debug)]
pub(crate) struct Mitigation {
    /// Its bit in [`WindowsFacts::mitigations`].
    pub(crate) fact: u32,
    pub(crate) name: &'static str,
    /// What a process is started with to have it; 0 if that is an attribute of its own.
    creation: u64,
    /// Where the system shows it.
    pub(crate) policy: PROCESS_MITIGATION_POLICY,
    /// The flags that are looked at there, by the structures `PROCESS_MITIGATION_..._POLICY` of
    /// winnt.h.
    looked_at: u32,
}

impl Mitigation {
    /// Whether these flags say that it is in force, without a way around it: the first flag is the
    /// policy itself in all five, the others that are looked at are exceptions from it.
    pub(crate) fn in_force(&self, flags: u32) -> bool {
        flags & self.looked_at == 1
    }
}

/// The five of [`WindowsFacts::MITIGATIONS`].
pub(crate) const DEMANDED: [Mitigation; 5] = [
    Mitigation {
        fact: WindowsFacts::MITIGATION_NO_WIN32K,
        name: "the policy against calls into the window system",
        creation: creation::NO_WIN32K,
        policy: ProcessSystemCallDisablePolicy,
        looked_at: 0b1,
    },
    Mitigation {
        fact: WindowsFacts::MITIGATION_NO_DYNAMIC_CODE,
        name: "the policy against new executable memory",
        creation: creation::NO_DYNAMIC_CODE,
        policy: ProcessDynamicCodePolicy,
        // `AllowThreadOptOut` and `AllowRemoteDowngrade`.
        looked_at: 0b111,
    },
    Mitigation {
        fact: WindowsFacts::MITIGATION_NO_CHILD_PROCESS,
        name: "the policy against child processes",
        creation: 0,
        policy: ProcessChildProcessPolicy,
        // `AllowSecureProcessCreation`; the one between only writes down.
        looked_at: 0b101,
    },
    Mitigation {
        fact: WindowsFacts::MITIGATION_SIGNED_LIBRARIES,
        name: "the policy that libraries are signed by Microsoft",
        creation: creation::SIGNED_LIBRARIES,
        policy: ProcessSignaturePolicy,
        looked_at: 0b1,
    },
    Mitigation {
        fact: WindowsFacts::MITIGATION_NO_EXTENSION_POINTS,
        name: "the policy against extension points",
        creation: creation::NO_EXTENSION_POINTS,
        policy: ProcessExtensionPointDisablePolicy,
        looked_at: 0b1,
    },
];

/// Policies that make an attack harder and that the lock does not rest on, so nobody asks for
/// them afterwards. DEP and SEHOP are not here: 64-bit processes always have the first and have no
/// use for the second, and Chromium calls both "not valid for 64-bit Windows"
/// (`sandbox/win/src/process_mitigations.cc`).
const FURTHER: u64 = creation::HEAP_TERMINATE
    | creation::BOTTOM_UP_ASLR
    | creation::HIGH_ENTROPY_ASLR
    | creation::STRICT_HANDLES
    | creation::CONTROL_FLOW_GUARD
    | creation::NO_FONTS
    | creation::NO_REMOTE_IMAGES
    | creation::NO_LOW_IMAGES
    | creation::SYSTEM32_FIRST;

/// The same in the second number, each with the first build that has it, as in Chromium's
/// `sandbox/win/src/process_mitigations.cc`: Windows 10 1709, Windows 10 22H2, Windows 11 24H2.
/// Measurement W1 starts a worker with each and without it.
const SECOND: [(u32, u64); 3] = [
    (16299, further::RESTRICT_BRANCH_PREDICTION),
    (19045, further::NO_FILE_SYSTEM_CONTROL),
    (26100, further::RESTRICT_CORE_SHARING),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_demanded_policy_is_looked_at_once() {
        let all = DEMANDED.iter().fold(0, |bits, one| {
            assert_eq!(bits & one.fact, 0, "{}", one.name);
            bits | one.fact
        });
        assert_eq!(all, WindowsFacts::MITIGATIONS);
    }

    #[test]
    fn a_policy_with_a_way_around_it_is_not_in_force() {
        for one in &DEMANDED {
            assert!(one.in_force(1), "{}", one.name);
            assert!(!one.in_force(0), "{}", one.name);
        }
        let dynamic = &DEMANDED[1];
        assert_eq!(dynamic.fact, WindowsFacts::MITIGATION_NO_DYNAMIC_CODE);
        assert!(!dynamic.in_force(0b011));
        assert!(!dynamic.in_force(0b101));
        // Writing down what it refuses takes nothing away.
        assert!(dynamic.in_force(0b1001));
    }

    #[test]
    fn leaving_out_one_part_leaves_the_others() {
        let all = [
            LockPart::Container,
            LockPart::Token,
            LockPart::StartToken,
            LockPart::Job,
            LockPart::Tries,
            LockPart::Mitigation(WindowsFacts::MITIGATION_NO_WIN32K),
        ];
        for part in all {
            assert!(Parts::without(None).has(part));
            assert!(!Parts::without(Some(part)).has(part));
            assert!(!Parts::without(Some(LockPart::Walls)).has(part));
            let others = all.iter().filter(|other| **other != part);
            for other in others {
                assert!(Parts::without(Some(part)).has(*other), "{part:?} {other:?}");
            }
        }
    }

    #[test]
    fn the_second_number_goes_by_the_build_and_by_what_it_knows() {
        let whole = Parts::without(None);
        let bits = |build| further_bits(whole, build, u64::MAX);
        let first = further::RESTRICT_BRANCH_PREDICTION;
        let second = first | further::NO_FILE_SYSTEM_CONTROL;
        let all = second | further::RESTRICT_CORE_SHARING;
        for (build, expected) in [
            (15063, 0),
            (16298, 0),
            (16299, first),
            (19044, first),
            (19045, second),
            (22631, second),
            (26100, all),
            (u32::MAX, all),
        ] {
            assert_eq!(bits(build), expected, "{build}");
        }
        assert_eq!(further_bits(whole, 26100, first), first);
        assert_eq!(further_bits(whole, 26100, 0), 0);
        let none = Parts::without(Some(LockPart::Walls));
        assert_eq!(further_bits(none, 26100, u64::MAX), 0);
        assert_eq!(all & 0xEEEE_EEEE_EEEE_EEEE, 0);
    }

    #[test]
    fn leaving_out_one_policy_takes_its_bit_alone() {
        let whole = Parts::without(None).creation_bits();
        for one in &DEMANDED {
            let without = Parts::without(Some(LockPart::Mitigation(one.fact)));
            assert_eq!(
                without.creation_bits(),
                whole & !one.creation,
                "{}",
                one.name
            );
            assert_eq!(whole & one.creation, one.creation);
        }
        assert_eq!(Parts::without(Some(LockPart::Walls)).creation_bits(), 0);
        // Two bits belong to each policy, and the value 2 or 3 means something else.
        assert_eq!(whole & 0xEEEE_EEEE_EEEE_EEEE, 0);
    }
}
