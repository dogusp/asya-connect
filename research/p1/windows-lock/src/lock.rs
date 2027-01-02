//! What the worker does (PORT.md 3.2, "What the worker does"). Everything is asked and said, nothing is
//! taken for granted; the caller decides what a missing piece means. The product ends there.

use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DYNAMIC_CODE_BLOCKED, ERROR_NO_TOKEN, HANDLE,
};
use windows_sys::Win32::Security::{
    IsTokenRestricted, RevertToSelf, TOKEN_QUERY, TokenCapabilities, TokenImpersonationLevel,
    TokenIsAppContainer, TokenIsLessPrivilegedAppContainer,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Registry::{
    RegDisablePredefinedCache, RegDisablePredefinedCacheEx,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::csrss;
use crate::layers::{
    CLOSE_CSRSS, CONTAINER, FORGET_REGISTRY, JOB, JOB_MEMORY, LPAC, Layers, START_TOKEN, TOKEN,
    UI_LIMITS,
};
use crate::pipe::Pipe;
use crate::spawn::{
    ALL_UI_LIMITS, HELPER_MEMORY, JOB_LIMITS, SESSION_MEMORY, policies, restricted_to,
};
use crate::token::{self, PROCESS_TOKEN};
use crate::win::{Failure, Result, check, own, system_root};

/// One thing that was looked at, and whether it is as it should be.
#[derive(Clone, Debug)]
pub struct Line {
    pub name: String,
    pub good: bool,
    /// The system's code when a call failed.
    pub code: Option<u32>,
    pub text: String,
}

impl Line {
    pub fn of(name: &str, result: Result<(bool, String)>) -> Self {
        let name = name.to_owned();
        match result {
            Ok((good, text)) => Self {
                name,
                good,
                code: None,
                text,
            },
            Err(failure) => Self {
                name,
                good: false,
                code: Some(failure.code),
                text: failure.step,
            },
        }
    }

    /// As it travels over the channel. The worker may not be able to look up the system's words for a
    /// code, so the code goes as a number.
    pub fn to_wire(&self, kind: &str) -> String {
        let clean = |text: &str| text.replace('\t', " ");
        let code = self.code.map_or("-".to_owned(), |code| code.to_string());
        format!(
            "{kind}\t{}\t{}\t{code}\t{}",
            clean(&self.name),
            u8::from(self.good),
            clean(&self.text)
        )
    }

    /// The kind and the line; none if it is no such line.
    pub fn from_wire(text: &str) -> Option<(&str, Self)> {
        let mut parts = text.splitn(5, '\t');
        let kind = parts.next()?;
        let name = parts.next()?.to_owned();
        let good = parts.next()? == "1";
        let code = parts.next()?.parse().ok();
        Some((
            kind,
            Self {
                name,
                good,
                code,
                text: parts.next()?.to_owned(),
            },
        ))
    }
}

/// What the starter wrote on the command line.
pub struct Arguments {
    pub channel: Pipe,
    pub layers: Layers,
    rest: Vec<String>,
}

impl Arguments {
    /// # Safety
    /// The process was started by `Program::spawn`, and this is called once.
    pub unsafe fn take() -> Option<Self> {
        let rest: Vec<String> = std::env::args().skip(1).collect();
        let value = |name: &str| {
            rest.iter()
                .find_map(|one| one.strip_prefix(name)?.strip_prefix('='))
        };
        let number: usize = value("--channel")?.parse().ok()?;
        // SAFETY: the starter let us inherit exactly this handle, and nobody else here knows it.
        let handle = unsafe { OwnedHandle::from_raw_handle(number as *mut core::ffi::c_void) };
        let layers = Layers::exactly(value("--layers")?).ok()?;
        Some(Self {
            channel: Pipe::new(handle).ok()?,
            layers,
            rest,
        })
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.rest
            .iter()
            .find_map(|one| one.strip_prefix(name)?.strip_prefix('='))
    }
}

/// No dialog and no memory in a crash report. Before everything else.
pub fn hygiene() -> Line {
    // SAFETY: two settings of this process.
    let result = unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)
    };
    Line::of(
        "crash reports without our memory (WerSetFlags)",
        if result < 0 {
            Err(Failure::new("WerSetFlags", result.cast_unsigned()))
        } else {
            Ok((true, String::new()))
        },
    )
}

/// Steps 2 to 4: ask for each fact, give up the start token, try what must fail.
pub fn lock(layers: &Layers, say: &mut dyn FnMut(Line)) {
    facts(layers, say);
    if layers.has(START_TOKEN) {
        say(Line::of(
            "the thread acts with the start token before",
            before(),
        ));
        if layers.has(TOKEN) {
            say(Line::of(
                "ntdll.dll can be read before",
                read_ntdll().map(|()| (true, String::new())),
            ));
        }
        // SAFETY: gives up the token this thread acts with; it has no way back to it.
        let reverted = check(unsafe { RevertToSelf() }, "RevertToSelf");
        say(Line::of(
            "the start token is given up",
            reverted.map(|()| (true, String::new())),
        ));
        say(Line::of(
            "the thread has no token of its own after",
            match thread_token() {
                Ok(_) => Ok((false, "it still has one".to_owned())),
                Err(failure) => Ok((
                    failure.code == ERROR_NO_TOKEN,
                    format!("code {}", failure.code),
                )),
            },
        ));
        if layers.has(FORGET_REGISTRY) {
            say(Line::of(
                "the registry's library forgets the roots it opened",
                forget_registry().map(|()| (true, String::new())),
            ));
        }
        if layers.has(CLOSE_CSRSS) {
            say(Line::of(
                "the port to csrss is closed",
                csrss::close().map(|text| (true, text)),
            ));
        }
    }
    if layers.has(TOKEN) {
        say(must_fail(
            "ntdll.dll cannot be read after",
            read_ntdll(),
            ERROR_ACCESS_DENIED,
        ));
    }
    if layers.has("no-dynamic-code") {
        say(must_fail(
            "no new executable memory",
            executable_memory(),
            ERROR_DYNAMIC_CODE_BLOCKED,
        ));
    }
}

fn forget_registry() -> Result<()> {
    let done = |step: &str, code: u32| match code {
        0 => Ok(()),
        code => Err(Failure::new(step, code)),
    };
    // SAFETY: a setting of this process.
    let code = unsafe { RegDisablePredefinedCache() };
    done("RegDisablePredefinedCache", code)?;
    // SAFETY: as above.
    let code = unsafe { RegDisablePredefinedCacheEx() };
    done("RegDisablePredefinedCacheEx", code)
}

fn must_fail(name: &str, result: Result<()>, expected: u32) -> Line {
    Line::of(
        name,
        Ok(match result {
            Ok(()) => (false, "it worked".to_owned()),
            Err(failure) => (
                failure.code == expected,
                format!("code {}, expected {expected}", failure.code),
            ),
        }),
    )
}

fn facts(layers: &Layers, say: &mut dyn FnMut(Line)) {
    // With the pseudo handle; whether the real one can be opened at all is a question of its own.
    let mut token = null_mut();
    // SAFETY: a place for the handle.
    let opened = check(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
        "OpenProcessToken",
    )
    .and_then(|()| own(token, "OpenProcessToken"));
    say(match opened {
        Ok(_) => Line::of(
            "(information) OpenProcessToken on ourselves",
            Ok((true, "works".to_owned())),
        ),
        Err(failure) => Line::of(
            "(information) OpenProcessToken on ourselves",
            Ok((true, format!("code {}", failure.code))),
        ),
    });
    if layers.has(CONTAINER) {
        say(Line::of(
            "in a container",
            token::number(PROCESS_TOKEN, TokenIsAppContainer).map(|is| (is == 1, is.to_string())),
        ));
        say(Line::of(
            "no capabilities",
            token::groups(PROCESS_TOKEN, TokenCapabilities)
                .map(|all| (all.is_empty(), format!("{} of them", all.len()))),
        ));
    }
    if layers.has(LPAC) {
        // Older systems do not know the question, which says nothing about the answer.
        say(
            match token::number(PROCESS_TOKEN, TokenIsLessPrivilegedAppContainer) {
                Ok(is) => Line::of(
                    "less privileged (TokenIsLessPrivilegedAppContainer)",
                    Ok((is == 1, is.to_string())),
                ),
                Err(failure) => Line::of(
                    "(information) \"less privileged\" CANNOT BE ASKED here",
                    Ok((true, format!("code {}", failure.code))),
                ),
            },
        );
    }
    if layers.has(TOKEN) {
        // SAFETY: a token handle that may be asked.
        let is = unsafe { IsTokenRestricted(PROCESS_TOKEN) };
        say(Line::of(
            "restricted (IsTokenRestricted)",
            Ok((is != 0, is.to_string())),
        ));
        say(Line::of(
            "restricted to the null SID",
            restricted_to(PROCESS_TOKEN),
        ));
    }
    if layers.has(JOB) {
        // Here it is not known which of the two this worker is; the starter knows.
        let memory: &[usize] = if layers.has(JOB_MEMORY) {
            &[SESSION_MEMORY, HELPER_MEMORY]
        } else {
            &[]
        };
        say(Line::of("the job's limits", job_limits(null_mut(), memory)));
    }
    if layers.has(UI_LIMITS) {
        say(Line::of("the job's limits for windows", job_ui_limits()));
    }
    // SAFETY: the pseudo handle of this process.
    for (name, result) in policies(unsafe { GetCurrentProcess() }, layers) {
        say(Line::of(name, result));
    }
}

/// The limits of a job, or with a null handle of the one this process is in, and whether they are those of
/// a worker. Its memory must be one of `memory`, or have no limit if that is empty.
pub fn job_limits(job: HANDLE, memory: &[usize]) -> Result<(bool, String)> {
    // SAFETY: all zero is a valid structure.
    let mut found: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a job of ours or the one this process is in; the structure that belongs to the class, with
    // its size.
    let ok = unsafe {
        QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw mut found).cast(),
            size_of_val(&found) as u32,
            null_mut(),
        )
    };
    check(ok, "QueryInformationJobObject(extended limits)")?;
    let basic = &found.BasicLimitInformation;
    let limited = basic.LimitFlags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0;
    let good = basic.LimitFlags & !JOB_OBJECT_LIMIT_PROCESS_MEMORY == JOB_LIMITS
        && basic.ActiveProcessLimit == 1
        && if memory.is_empty() {
            !limited
        } else {
            limited && memory.contains(&found.ProcessMemoryLimit)
        };
    Ok((
        good,
        format!(
            "flags {:#x}, {} process, {} MiB for it",
            basic.LimitFlags,
            basic.ActiveProcessLimit,
            found.ProcessMemoryLimit >> 20
        ),
    ))
}

fn job_ui_limits() -> Result<(bool, String)> {
    let mut found = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: 0,
    };
    // SAFETY: as in `job_limits`.
    let ok = unsafe {
        QueryInformationJobObject(
            null_mut(),
            JobObjectBasicUIRestrictions,
            (&raw mut found).cast(),
            size_of_val(&found) as u32,
            null_mut(),
        )
    };
    check(ok, "QueryInformationJobObject(UI limits)")?;
    Ok((
        found.UIRestrictionsClass == ALL_UI_LIMITS,
        format!("flags {:#x}", found.UIRestrictionsClass),
    ))
}

fn thread_token() -> Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: the pseudo handle of this thread and a place for the handle.
    check(
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) },
        "OpenThreadToken",
    )?;
    own(token, "OpenThreadToken")
}

/// `GetCurrentThreadToken()` of processthreadsapi.h: needs no right on the token.
const THREAD_TOKEN: windows_sys::Win32::Foundation::HANDLE = -5_isize as _;

fn before() -> Result<(bool, String)> {
    let level = token::number(THREAD_TOKEN, TokenImpersonationLevel)?;
    Ok((level >= 2, format!("level {level}")))
}

fn read_ntdll() -> Result<()> {
    std::fs::File::open(format!(r"{}\System32\ntdll.dll", system_root()))
        .map(drop)
        .map_err(|error| Failure::of("opening ntdll.dll", &error))
}

pub fn executable_memory() -> Result<()> {
    // SAFETY: new memory at a place of the system's choice, given back at once.
    unsafe {
        let memory = VirtualAlloc(
            null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
        if memory.is_null() {
            return Err(Failure::last("VirtualAlloc"));
        }
        VirtualFree(memory, 0, MEM_RELEASE);
    }
    Ok(())
}

/// A line to the starter. If it does not arrive, the starter is gone, and so is the reason to go on.
pub fn tell(channel: &Pipe, line: &str) {
    if channel.send(line).is_err() {
        std::process::exit(EXIT_NO_STARTER);
    }
}

pub const EXIT_NO_STARTER: i32 = 0x41;
pub const EXIT_PANIC: i32 = 0x42;
pub const EXIT_ARGUMENTS: i32 = 0x43;

/// How long a side waits for the other one's next line.
pub const PATIENCE: Duration = Duration::from_secs(30);
