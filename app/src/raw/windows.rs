//! Windows.

use std::ffi::{OsStr, c_void};
use std::io;
use std::mem::size_of_val;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetTokenInformation, PSECURITY_DESCRIPTOR, SetKernelObjectSecurity,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE,
    STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WerAddExcludedApplication, WerSetFlags,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::SystemServices::DLL_THREAD_ATTACH;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, OpenProcessToken, OpenThread,
    ProcessImageLoadPolicy, SetProcessMitigationPolicy, THREAD_WRITE_DAC, TerminateProcess,
};
use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
use windows_sys::core::{BOOL, HRESULT, PWSTR};

fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// As [`check`], for the functions that return what went wrong.
fn succeeded(result: HRESULT) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::other(format!("error {result:#010x}")))
    } else {
        Ok(())
    }
}

/// UTF-16 with its end mark. Text with a zero in it would end early and mean something else.
fn wide(text: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.as_ref().encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

// --- What is loaded -----------------------------------------------------------------------------

/// Libraries named without a folder come from the program's own folder and System32 only: not from
/// the working folder, nor from `PATH`.
pub(crate) fn search_only_safe_folders() -> io::Result<()> {
    // SAFETY: takes no pointers.
    check(unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
    })
}

/// `PROCESS_MITIGATION_IMAGE_LOAD_POLICY`: `NoRemoteImages`, `NoLowMandatoryLabelImages` and
/// `PreferSystem32Images`, its first three bits. The structure is these 32 bits and nothing else.
const IMAGE_LOAD_POLICY: u32 = 0b111;

/// No library from another computer, none that a program with few rights could have written, and
/// System32's before one of the same name elsewhere.
pub(crate) fn refuse_foreign_images() -> io::Result<()> {
    let policy = IMAGE_LOAD_POLICY;
    // SAFETY: the structure this policy takes, and its size.
    check(unsafe {
        SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            (&raw const policy).cast(),
            size_of_val(&policy),
        )
    })
}

// --- Who may open this process ------------------------------------------------------------------

/// A security descriptor made from its text form.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(text: &str) -> io::Result<Self> {
        let mut made: PSECURITY_DESCRIPTOR = null_mut();
        let text = wide(text)?;
        // SAFETY: a string with its end mark, and a place for the result.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut made,
                null_mut(),
            )
        })?;
        Ok(Self(made))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: made by the call in `parse`, which says to free it with `LocalFree`; once.
        unsafe { LocalFree(self.0) };
    }
}

/// Puts the access list of `sddl` (`D:…`) on this process, in the place of the one it has.
pub(crate) fn set_process_access(sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    // SAFETY: the number that stands for this process, and a descriptor that lives for the call.
    check(unsafe {
        SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, descriptor.0)
    })
}

/// The access list that every thread of this process puts on itself when it starts; null until
/// [`set_threads_access`]. It is never freed.
static THREADS_ACCESS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// Windows calls what lies in this section in each thread of the process before the thread's own code,
/// whoever made the thread: Rust, Qt, a driver or Windows itself.
// SAFETY: the section for such callbacks, which the linker sorts by name between its own `.CRT$XLA`
// and `.CRT$XLZ`, holds pointers to functions of exactly this type.
#[unsafe(link_section = ".CRT$XLB")]
#[used]
static THREAD_STARTS: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = thread_starts;

unsafe extern "system" fn thread_starts(_: *mut c_void, reason: u32, _: *mut c_void) {
    if reason != DLL_THREAD_ATTACH {
        return;
    }
    let access = THREADS_ACCESS.load(Ordering::Acquire);
    if !access.is_null() {
        // Under the loader's lock, so nothing but this one call into the kernel. There is nobody to
        // tell if it fails, which it has no reason to: a thread may do this to itself.
        // SAFETY: the number that stands for this thread, and a descriptor that is never freed.
        unsafe { SetKernelObjectSecurity(GetCurrentThread(), DACL_SECURITY_INFORMATION, access) };
    }
}

/// Puts the access list of `sddl` on every thread of this process, those that run and those to come.
pub(crate) fn set_threads_access(sddl: &str) -> io::Result<()> {
    // The linker leaves out what nothing refers to, `#[used]` or not, if it is in a library.
    // SAFETY: reads a static of this program.
    let _ = unsafe { (&raw const THREAD_STARTS).read_volatile() };
    let access = std::mem::ManuallyDrop::new(Descriptor::parse(sddl)?).0;
    // First the threads to come: one that starts during the rest is in no list below.
    THREADS_ACCESS.store(access, Ordering::Release);
    for thread in threads()? {
        // SAFETY: takes no pointers.
        let handle = unsafe { OpenThread(THREAD_WRITE_DAC, 0, thread) };
        if handle.is_null() {
            let error = io::Error::last_os_error();
            // It has ended; or it started just now and has the new list already, which lets nobody change
            // it.
            let done = [ERROR_INVALID_PARAMETER, ERROR_ACCESS_DENIED].map(u32::cast_signed);
            if error
                .raw_os_error()
                .is_some_and(|code| done.contains(&code))
            {
                continue;
            }
            return Err(error);
        }
        // SAFETY: the call just made it, for this process alone.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        // SAFETY: an open thread, and a descriptor that is never freed.
        check(unsafe {
            SetKernelObjectSecurity(handle.as_raw_handle(), DACL_SECURITY_INFORMATION, access)
        })?;
    }
    Ok(())
}

/// The numbers of this process's threads. There can be some before `main`: Windows loads libraries with
/// several.
fn threads() -> io::Result<Vec<u32>> {
    // SAFETY: takes no pointers.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call just made it, for this process alone.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    // SAFETY: takes no pointers.
    let own = unsafe { GetCurrentProcessId() };
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>()).map_err(io::Error::other)?,
        ..Default::default()
    };
    let mut found = Vec::new();
    // SAFETY: an open list, and a structure that says its size.
    let mut more = check(unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) });
    while more.is_ok() {
        if entry.th32OwnerProcessID == own {
            found.push(entry.th32ThreadID);
        }
        // SAFETY: as above.
        more = check(unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) });
    }
    match more {
        Err(error) if error.raw_os_error() != Some(ERROR_NO_MORE_FILES.cast_signed()) => Err(error),
        _ => Ok(found),
    }
}

/// The user this process runs as (`S-1-5-21-…`).
pub(crate) fn user() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the number that stands for this process, and a place for the result.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the call just made it, for this process alone.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    // A TOKEN_USER and the SID behind it, which has 68 bytes at most; in `u64`s, so that the
    // structure is aligned.
    let mut room = [0_u64; 16];
    let length = u32::try_from(size_of_val(&room)).unwrap_or(0);
    let mut used = 0;
    // SAFETY: `length` writable bytes, and a place for the size.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            room.as_mut_ptr().cast(),
            length,
            &mut used,
        )
    })?;
    let mut text: PWSTR = null_mut();
    // SAFETY: the call filled in a `TOKEN_USER`, for which `room` is aligned; its SID lies in `room`.
    check(unsafe {
        ConvertSidToStringSidW((*room.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text)
    })?;
    let mut units = Vec::new();
    // SAFETY: the call made a string that ends with a zero, read up to there and freed once.
    unsafe {
        let mut at = text;
        while *at != 0 {
            units.push(*at);
            at = at.add(1);
        }
        LocalFree(text.cast());
    }
    String::from_utf16(&units).map_err(io::Error::other)
}

// --- Crashes ------------------------------------------------------------------------------------

/// No box of Windows when this process crashes or a disk is missing.
pub(crate) fn show_no_error_boxes() {
    // SAFETY: takes no pointers.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    }
}

/// A crash report of this process holds nothing of its heap.
pub(crate) fn keep_heap_out_of_reports() -> io::Result<()> {
    // SAFETY: takes no pointers.
    succeeded(unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) })
}

/// Windows makes no crash report for the program with this file name, for this user, until
/// `WerRemoveExcludedApplication` (the uninstaller).
pub(crate) fn make_no_reports_for(program: &str) -> io::Result<()> {
    let program = wide(program)?;
    // SAFETY: a string with its end mark.
    succeeded(unsafe { WerAddExcludedApplication(program.as_ptr(), 0) })
}

// --- The application ----------------------------------------------------------------------------

/// What the taskbar and the notifications know this process by. Before its first window.
pub(crate) fn set_application_id(id: &str) -> io::Result<()> {
    let id = wide(id)?;
    // SAFETY: a string with its end mark.
    succeeded(unsafe { SetCurrentProcessExplicitAppUserModelID(id.as_ptr()) })
}

/// Ends the process now with `status`: nothing of it runs any more, so nothing can wait on the part
/// that hangs.
pub(crate) fn exit_at_once(status: i32) -> ! {
    // SAFETY: the number that stands for this process; it does not return for that.
    unsafe { TerminateProcess(GetCurrentProcess(), status.cast_unsigned()) };
    std::process::abort()
}

// --- Words for the user -------------------------------------------------------------------------

fn has(stream: STD_HANDLE) -> bool {
    // SAFETY: takes no pointers. It gives null when there is no such stream, and -1 on an error.
    let handle = unsafe { GetStdHandle(stream) };
    !handle.is_null() && handle as isize != -1
}

/// Whether what this process prints goes anywhere.
pub(crate) fn has_output() -> bool {
    has(STD_OUTPUT_HANDLE) && has(STD_ERROR_HANDLE)
}

/// Prints into the console this process was started from, if it was started from one.
pub(crate) fn use_callers_console() -> io::Result<()> {
    // SAFETY: takes no pointers. It gives the process the console's streams where it has none.
    check(unsafe { AttachConsole(ATTACH_PARENT_PROCESS) })
}

/// A box with an error, until the user closes it.
pub(crate) fn show_error(title: &str, text: &str) -> io::Result<()> {
    let (title, text) = (wide(title)?, wide(text)?);
    // SAFETY: no window above it, and two strings with their end marks.
    check(unsafe {
        MessageBoxW(
            null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        )
    })
}
