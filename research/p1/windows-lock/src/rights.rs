//! What one process may do with another or with its threads: every right asked for alone, as a list may
//! allow one that nobody thought of.

use std::os::windows::io::OwnedHandle;

use windows_sys::Win32::System::Threading::{OpenProcess, OpenThread};

use crate::win::{Failure, Result, own};

/// A right's name in Microsoft's headers, less its beginning, and its bit.
pub type Right = (&'static str, u32);

pub const PROCESS: &[Right] = &[
    ("TERMINATE", 0x1),
    ("CREATE_THREAD", 0x2),
    ("SET_SESSIONID", 0x4),
    ("VM_OPERATION", 0x8),
    ("VM_READ", 0x10),
    ("VM_WRITE", 0x20),
    ("DUP_HANDLE", 0x40),
    ("CREATE_PROCESS", 0x80),
    ("SET_QUOTA", 0x100),
    ("SET_INFORMATION", 0x200),
    ("QUERY_INFORMATION", 0x400),
    ("SUSPEND_RESUME", 0x800),
    ("QUERY_LIMITED_INFORMATION", 0x1000),
    ("SET_LIMITED_INFORMATION", 0x2000),
    ("DELETE", 0x1_0000),
    ("READ_CONTROL", 0x2_0000),
    ("WRITE_DAC", 0x4_0000),
    ("WRITE_OWNER", 0x8_0000),
    ("SYNCHRONIZE", 0x10_0000),
];

pub const THREAD: &[Right] = &[
    ("TERMINATE", 0x1),
    ("SUSPEND_RESUME", 0x2),
    ("GET_CONTEXT", 0x8),
    ("SET_CONTEXT", 0x10),
    ("SET_INFORMATION", 0x20),
    ("QUERY_INFORMATION", 0x40),
    ("SET_THREAD_TOKEN", 0x80),
    ("IMPERSONATE", 0x100),
    ("DIRECT_IMPERSONATION", 0x200),
    ("SET_LIMITED_INFORMATION", 0x400),
    ("QUERY_LIMITED_INFORMATION", 0x800),
    ("RESUME", 0x1000),
    ("DELETE", 0x1_0000),
    ("READ_CONTROL", 0x2_0000),
    ("WRITE_DAC", 0x4_0000),
    ("WRITE_OWNER", 0x8_0000),
    ("SYNCHRONIZE", 0x10_0000),
];

pub struct Found {
    pub got: Vec<Right>,
    /// The last refusal.
    pub refused: Option<Failure>,
}

impl Found {
    pub fn names(&self) -> String {
        let names: Vec<_> = self.got.iter().map(|(name, _)| *name).collect();
        names.join(" ")
    }

    /// Those that are not in `allowed`.
    pub fn beyond(&self, allowed: u32) -> Vec<&'static str> {
        self.got
            .iter()
            .filter(|(_, right)| right & !allowed != 0)
            .map(|(name, _)| *name)
            .collect()
    }
}

fn each(rights: &[Right], open: impl Fn(u32) -> Result<OwnedHandle>) -> Found {
    let mut found = Found {
        got: Vec::new(),
        refused: None,
    };
    for (name, right) in rights {
        match open(*right) {
            Ok(_) => found.got.push((*name, *right)),
            Err(failure) => found.refused = Some(failure),
        }
    }
    found
}

pub fn of_process(pid: u32) -> Found {
    each(PROCESS, |right| {
        // SAFETY: two numbers; the handle is closed by its owner.
        own(unsafe { OpenProcess(right, 0, pid) }, "OpenProcess")
    })
}

pub fn of_thread(tid: u32) -> Found {
    each(THREAD, |right| {
        // SAFETY: as above.
        own(unsafe { OpenThread(right, 0, tid) }, "OpenThread")
    })
}
