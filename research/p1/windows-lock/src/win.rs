//! Small helpers around the system's calls: errors with their step, strings, SIDs, access lists.

use std::fmt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree, RtlNtStatusToDosError,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, GetLengthSid, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WELL_KNOWN_SID_TYPE,
};
use windows_sys::core::{BOOL, PWSTR};

pub type Result<T> = std::result::Result<T, Failure>;

/// A call that failed: which one, and the system's code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub step: String,
    pub code: u32,
}

impl Failure {
    pub fn new(step: impl Into<String>, code: u32) -> Self {
        Self {
            step: step.into(),
            code,
        }
    }

    /// The thread's last error. It is read before anything else can change it.
    pub fn last(step: impl Into<String>) -> Self {
        // SAFETY: reads a value of this thread.
        let code = unsafe { GetLastError() };
        Self::new(step, code)
    }

    pub fn of(step: impl Into<String>, error: &std::io::Error) -> Self {
        Self::new(
            step,
            error.raw_os_error().map_or(u32::MAX, i32::cast_unsigned),
        )
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.step, describe(self.code))
    }
}

/// The system's words for an error code, an HRESULT, or an NTSTATUS.
pub fn describe(code: u32) -> String {
    if code == u32::MAX {
        return "no code from the system".to_owned();
    }
    let text = |code: u32| {
        let error = std::io::Error::from_raw_os_error(code.cast_signed()).to_string();
        let text = error
            .split(" (os error")
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        text.replace(['\r', '\n'], " ")
    };
    if code < 0x8000_0000 {
        format!("{code} ({})", text(code))
    } else if code >= 0xC000_0000 {
        // SAFETY: a pure translation of a number.
        let win32 = unsafe { RtlNtStatusToDosError(code.cast_signed()) };
        format!("{code:#010X} ({})", text(win32))
    } else {
        format!("{code:#010X} ({})", text(code))
    }
}

pub fn check(ok: BOOL, step: &str) -> Result<()> {
    if ok == 0 {
        Err(Failure::last(step))
    } else {
        Ok(())
    }
}

/// Takes a handle that a call just made; both ways of saying "none" are errors.
pub fn own(handle: HANDLE, step: &str) -> Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(Failure::last(step));
    }
    // SAFETY: the call that returned it gave it to us alone.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

/// UTF-16 with its end mark.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Reads a string that ends with a zero.
///
/// # Safety
/// `text` is null or points to such a string.
pub unsafe fn from_wide(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: up to and including the end mark it may be read.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

/// A security identifier of our own, aligned as the system wants it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid(Vec<u32>);

impl Sid {
    /// # Safety
    /// `sid` points to a valid SID.
    pub unsafe fn copy(sid: PSID) -> Result<Self> {
        // SAFETY: the caller's promise.
        let length = unsafe { GetLengthSid(sid) };
        let mut own = Self(vec![0; (length as usize).div_ceil(4)]);
        // SAFETY: the room is at least `length` bytes.
        check(
            unsafe { CopySid(length, own.0.as_mut_ptr().cast(), sid) },
            "CopySid",
        )?;
        Ok(own)
    }

    pub fn well_known(kind: WELL_KNOWN_SID_TYPE) -> Result<Self> {
        // SECURITY_MAX_SID_SIZE is 68 bytes.
        let mut own = Self(vec![0; 17]);
        let mut size = 68;
        // SAFETY: the room is `size` bytes.
        let ok =
            unsafe { CreateWellKnownSid(kind, null_mut(), own.0.as_mut_ptr().cast(), &mut size) };
        check(ok, "CreateWellKnownSid")?;
        own.0.truncate((size as usize).div_ceil(4));
        Ok(own)
    }

    /// For calls that take a pointer they only read.
    pub fn as_ptr(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    pub fn text(&self) -> Result<String> {
        let mut text: PWSTR = null_mut();
        // SAFETY: a valid SID and a place for the pointer.
        check(
            unsafe { ConvertSidToStringSidW(self.as_ptr(), &mut text) },
            "ConvertSidToStringSidW",
        )?;
        // SAFETY: the call made the string; it is ours to read and to free once.
        unsafe {
            let own = from_wide(text);
            LocalFree(text.cast());
            Ok(own)
        }
    }
}

/// A security descriptor made from its text form (SDDL).
pub struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub fn parse(text: &str) -> Result<Self> {
        let mut made: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a string with its end mark and a place for the pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(text).as_ptr(),
                SDDL_REVISION_1,
                &mut made,
                null_mut(),
            )
        };
        check(ok, "ConvertStringSecurityDescriptorToSecurityDescriptorW")?;
        Ok(Self(made))
    }

    /// Valid for as long as the descriptor lives.
    pub fn attributes(&self, inherit: bool) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: inherit.into(),
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: made by the call above with LocalAlloc, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// `%SystemRoot%`. The worker has it in its small environment.
pub fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned())
}
