//! Windows: every call of this crate into the system that needs `unsafe`, each behind a function
//! that does not.

use std::ffi::{OsString, c_void};
use std::io;
use std::num::NonZeroU32;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{
    AsHandle as _, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle,
};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_NOT_FOUND, HANDLE, HWND, INVALID_HANDLE_VALUE,
    LPARAM, LocalFree,
};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_CROSS_PROCESS, CryptProtectMemory,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
    WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSRegisterSessionNotification,
    WTSSessionInfoEx, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetCurrentProcessId,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, OpenProcessToken,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    ResumeThread, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, EnumWindows, GetWindowThreadProcessId, IsHungAppWindow,
    IsWindowVisible,
};
use windows_sys::core::{BOOL, PWSTR};
use zeroize::{Zeroize as _, Zeroizing};

fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Takes a handle that a call just made; both ways of saying "none" are errors.
fn own(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call that returned it gave it to this process alone, and to nobody else in it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn size<T>(value: &T) -> u32 {
    u32::try_from(size_of_val(value)).unwrap_or(u32::MAX)
}

/// UTF-16 with its end mark. Text with a zero in it would end early and mean something else.
fn wide(text: impl AsRef<std::ffi::OsStr>) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.as_ref().encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

// --- Users and processes -------------------------------------------------------------------------

/// The user a process runs as, as text.
fn user_of(process: HANDLE) -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: an open process or the number that stands for this one, and a place for the result.
    check(unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) })?;
    let token = own(token)?;
    // A TOKEN_USER and the SID behind it, which has 68 bytes at most; in `u64`s, so that the
    // structure is aligned.
    let mut room = [0_u64; 16];
    let mut used = 0;
    let length = size(&room);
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
    // SAFETY: the call filled in a `TOKEN_USER`, and `room` is aligned for it.
    let sid = unsafe { (*room.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: that SID lies in `room`, which still lives.
    unsafe { sid_text(sid) }
}

/// A security identifier as text.
///
/// # Safety
///
/// `sid` points to a valid one.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text: PWSTR = null_mut();
    // SAFETY: a valid SID, as the caller promises, and a place for the result.
    check(unsafe { ConvertSidToStringSidW(sid, &mut text) })?;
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

/// The security identifier of a pipe's owner: whoever made its first end.
pub(crate) fn pipe_owner(pipe: BorrowedHandle<'_>) -> io::Result<String> {
    let mut owner: PSID = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: an open pipe, and places for the owner and for the description it lies in.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // Freed with `LocalFree`, as the call says.
    let _descriptor = Descriptor(descriptor);
    if owner.is_null() {
        return Err(io::Error::other("the pipe has no owner"));
    }
    // SAFETY: the call succeeded, and the description that holds the owner still lives.
    unsafe { sid_text(owner) }
}

/// The security identifier of the user this process runs as.
pub(crate) fn own_user() -> io::Result<String> {
    // SAFETY: a number that stands for this process; nothing to close.
    user_of(unsafe { GetCurrentProcess() })
}

/// The name of the user this process runs as, without the domain.
pub(crate) fn own_user_name() -> io::Result<String> {
    // `UNLEN` (256) and the end mark.
    let mut room = [0_u16; 257];
    let mut length = room.len() as u32;
    // SAFETY: room for `length` units, which the call is told.
    check(unsafe { GetUserNameW(room.as_mut_ptr(), &mut length) })?;
    // The length comes back with the end mark.
    let name = room
        .get(..(length as usize).saturating_sub(1))
        .unwrap_or_default();
    String::from_utf16(name).map_err(io::Error::other)
}

/// The number of the session this process is in.
pub(crate) fn own_session() -> io::Result<u32> {
    let mut session = 0;
    // SAFETY: a place for the answer.
    check(unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) })?;
    Ok(session)
}

/// The number of the process that made the server end of the pipe whose client end this is.
pub(crate) fn pipe_server(pipe: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut id = 0;
    // SAFETY: an open pipe and a place for the answer.
    check(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut id) })?;
    Ok(id)
}

/// Another process, open for questions. While this lives its number is not given to another one.
#[derive(Debug)]
pub(crate) struct OtherProcess(OwnedHandle);

impl OtherProcess {
    pub(crate) fn open(id: u32) -> io::Result<Self> {
        // SAFETY: only numbers go in; the handle is taken over right away.
        own(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) }).map(Self)
    }

    /// The security identifier of the user it runs as.
    pub(crate) fn user(&self) -> io::Result<String> {
        user_of(self.0.as_raw_handle())
    }

    /// The file of the program it runs.
    pub(crate) fn program(&self) -> io::Result<PathBuf> {
        program_of(self.0.as_raw_handle())
    }
}

/// The file of the program this process runs, in the same form as [`OtherProcess::program`].
pub(crate) fn own_program() -> io::Result<PathBuf> {
    // SAFETY: a number that stands for this process; nothing to close.
    program_of(unsafe { GetCurrentProcess() })
}

fn program_of(process: HANDLE) -> io::Result<PathBuf> {
    /// No path is longer.
    const LONGEST: usize = 32 * 1024;
    let mut room = vec![0_u16; LONGEST];
    let mut length = LONGEST as u32;
    // SAFETY: an open process, and room for `length` units.
    check(unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, room.as_mut_ptr(), &mut length)
    })?;
    // The length comes back without the end mark.
    room.get(..length as usize)
        .filter(|name| !name.is_empty())
        .map(|name| PathBuf::from(OsString::from_wide(name)))
        .ok_or_else(|| io::Error::other("the process has no program"))
}

/// Whether two paths are the same text to Windows, which does not tell large letters from small.
pub(crate) fn same_path(one: &Path, other: &Path) -> bool {
    let (Ok(one), Ok(other)) = (wide(one), wide(other)) else {
        return false;
    };
    // SAFETY: two texts with their end marks, for which -1 says to look.
    unsafe { CompareStringOrdinal(one.as_ptr(), -1, other.as_ptr(), -1, 1) == CSTR_EQUAL }
}

/// Lets a process bring its window to the front. Works only while this process may do so itself,
/// that is, when the user just started it; otherwise the other window's button blinks.
pub(crate) fn allow_foreground(process: u32) -> io::Result<()> {
    // SAFETY: only a number goes in.
    check(unsafe { AllowSetForegroundWindow(process) })
}

// --- The pipe of a single instance ---------------------------------------------------------------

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

/// A server end of the pipe `name`, for programs of `user` on this computer alone. With `first`
/// only if nobody has a pipe of this name yet; otherwise access is denied. The pipe belongs to `user`, who
/// runs this process, also when it runs "as administrator" and Windows would name the administrators.
pub(crate) fn user_pipe(name: &str, user: &str, first: bool) -> io::Result<NamedPipeServer> {
    let descriptor = Descriptor::parse(&format!("O:{user}D:P(A;;GA;;;{user})"))?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: attributes of the type the call takes; they and the descriptor they point to live
    // until it has returned.
    unsafe {
        options.create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    }
}

// --- Credential Manager --------------------------------------------------------------------------

/// Writes the generic credential `target` of this user on this computer, in the place of an older
/// one.
pub(crate) fn write_credential(
    target: &str,
    user: &str,
    comment: &str,
    secret: &[u8],
) -> io::Result<()> {
    let (mut target, mut user, mut comment) = (wide(target)?, wide(user)?, wide(comment)?);
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: comment.as_mut_ptr(),
        CredentialBlobSize: u32::try_from(secret.len()).map_err(io::Error::other)?,
        // Only read by the call.
        CredentialBlob: secret.as_ptr().cast_mut(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..CREDENTIALW::default()
    };
    // SAFETY: a structure whose texts have their end marks and whose secret has the stated size; all
    // of it lives until the call has returned.
    check(unsafe { CredWriteW(&credential, 0) })
}

/// Reads the generic credential `target`; `None` when there is none.
pub(crate) fn read_credential(target: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let target = wide(target)?;
    let mut found: *mut CREDENTIALW = null_mut();
    // SAFETY: a text with its end mark, and a place for the result.
    if let Err(error) =
        check(unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) })
    {
        return none_if_missing(error, None);
    }
    // SAFETY: the call succeeded, so this is one credential with a secret of the stated size, ours
    // alone until `CredFree`, which is called once. The secret is wiped before, in that buffer.
    unsafe {
        let credential = &*found;
        let length = credential.CredentialBlobSize as usize;
        let secret = if credential.CredentialBlob.is_null() || length == 0 {
            Zeroizing::default()
        } else {
            let bytes = std::slice::from_raw_parts_mut(credential.CredentialBlob, length);
            let secret = Zeroizing::new(bytes.to_vec());
            bytes.zeroize();
            secret
        };
        CredFree(found.cast());
        Ok(Some(secret))
    }
}

/// Deletes the generic credential `target`; whether there was one.
pub(crate) fn delete_credential(target: &str) -> io::Result<bool> {
    let target = wide(target)?;
    // SAFETY: a text with its end mark.
    match check(unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) }) {
        Ok(()) => Ok(true),
        Err(error) => none_if_missing(error, false),
    }
}

fn none_if_missing<T>(error: io::Error, none: T) -> io::Result<T> {
    if error.raw_os_error() == Some(ERROR_NOT_FOUND.cast_signed()) {
        Ok(none)
    } else {
        Err(error)
    }
}

// --- Pageant -------------------------------------------------------------------------------------

/// Encrypts `bytes` in their place with a key that every process of this start of Windows has. Their
/// length is a multiple of [`PROTECTED_BLOCK`].
pub(crate) fn protect_memory(bytes: &mut [u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    // SAFETY: `length` bytes that may be written; the call refuses a length that does not fit.
    check(unsafe {
        CryptProtectMemory(
            bytes.as_mut_ptr().cast(),
            length,
            CRYPTPROTECTMEMORY_CROSS_PROCESS,
        )
    })
}

/// What the length of protected memory is a multiple of.
pub(crate) const PROTECTED_BLOCK: usize = CRYPTPROTECTMEMORY_BLOCK_SIZE as usize;

// --- The dialogs helper --------------------------------------------------------------------------

/// A helper that runs. Dropping it ends it.
#[derive(Debug)]
pub(crate) struct Helper {
    /// With every right: the channel needs `PROCESS_DUP_HANDLE`.
    pub(crate) process: OwnedHandle,
    pub(crate) id: u32,
    /// The last handle of the job ends what is in it.
    job: OwnedHandle,
}

impl Helper {
    /// Ends it and waits until it has ended, at most five seconds.
    pub(crate) fn end(self) {
        /// A process that is being ended is gone in moments, unless a driver holds it.
        const LIMIT: u32 = 5000;
        drop(self.job);
        // SAFETY: an open process. Whether it ended in time changes nothing for the caller.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), LIMIT) };
    }
}

/// Starts `program` with `--channel=<number>`, where it finds its copy of `channel`. It inherits that
/// handle and no other, and ends when the answer is dropped or this process ends. Programs that it
/// starts itself (a browser) are not in its job and live on.
///
/// `check` looks at the process before its first instruction; if it refuses, the process never runs.
///
/// The caller holds `asya_connect_sandbox::starting()`: for a moment the copy is a handle that any
/// program started at the same time would inherit.
pub(crate) fn start_helper(
    program: &Path,
    channel: BorrowedHandle<'_>,
    check: impl FnOnce(BorrowedHandle<'_>) -> io::Result<()>,
) -> io::Result<Helper> {
    let (helper, thread) = suspended_helper(program, channel)?;
    check(helper.process.as_handle())?;
    // SAFETY: the first thread of the process, which is ours to let run.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(helper)
}

/// A helper that has not run yet, and its first thread.
fn suspended_helper(
    program: &Path,
    channel: BorrowedHandle<'_>,
) -> io::Result<(Helper, OwnedHandle)> {
    let job = helper_job()?;
    let copy = inheritable(channel)?;
    let number = copy.as_raw_handle() as usize as u64;
    let folder = program
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut line = OsString::from("\"");
    // A file name has no quotation mark on Windows.
    line.push(program);
    line.push(format!("\" --channel={number}"));
    let (program, mut line, folder) = (wide(program)?, wide(line)?, wide(folder)?);

    // The list only points to these, so they are declared before it and outlive it.
    let handles: [HANDLE; 1] = [copy.as_raw_handle()];
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let mut list = AttributeList::new([
        (PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles),
        (PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs),
    ])?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size(&startup);
    startup.lpAttributeList = list.pointer();
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: texts with their end marks, a command line of our own that may be written to, and a
    // structure and a list whose values live until the call has returned. The environment is this
    // process's own.
    check(unsafe {
        CreateProcessW(
            program.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | DETACHED_PROCESS | CREATE_SUSPENDED,
            null(),
            folder.as_ptr(),
            (&raw const startup).cast(),
            &mut made,
        )
    })?;
    // Both are taken over before either can fail.
    let (process, thread) = (own(made.hProcess), own(made.hThread));
    let helper = Helper {
        process: process?,
        id: made.dwProcessId,
        job,
    };
    Ok((helper, thread?))
}

/// A copy of a handle that a started program can inherit.
fn inheritable(handle: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut copy = null_mut();
    // SAFETY: an open handle of this process, and a place for the new one.
    check(unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle(),
            GetCurrentProcess(),
            &mut copy,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    })?;
    own(copy)
}

fn helper_job() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes and no name; the handle is taken over right away.
    let job = own(unsafe { CreateJobObjectW(null(), null()) })?;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    // SAFETY: an open job, and the structure that belongs to this class with its size.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size(&limits),
        )
    })?;
    Ok(job)
}

/// `PROC_THREAD_ATTRIBUTE_LIST` in memory of our own.
struct AttributeList(Vec<u64>);

impl AttributeList {
    /// The values must outlive the list.
    fn new(values: [(u32, &[HANDLE; 1]); 2]) -> io::Result<Self> {
        let count = values.len() as u32;
        let mut length = 0;
        // SAFETY: asks for the length alone; that it "fails" is how it answers.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut length) };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut room = vec![0_u64; length.div_ceil(8)];
        // SAFETY: the room has at least `length` bytes.
        check(unsafe {
            InitializeProcThreadAttributeList(room.as_mut_ptr().cast(), count, 0, &mut length)
        })?;
        let mut list = Self(room);
        for (attribute, value) in values {
            // SAFETY: an initialised list with room for both, and a value with its length.
            check(unsafe {
                UpdateProcThreadAttribute(
                    list.pointer(),
                    0,
                    attribute as usize,
                    value.as_ptr().cast(),
                    size_of_val(value),
                    null_mut(),
                    null(),
                )
            })?;
        }
        Ok(list)
    }

    /// `&mut`, as the system writes to the list through it.
    fn pointer(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: only an initialised list becomes this type.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

// --- The window a dialog belongs to --------------------------------------------------------------

/// A window by its number: 32 bits that are extended with their sign.
fn window(number: NonZeroU32) -> HWND {
    number.get().cast_signed() as isize as HWND
}

/// Lets a window be used again. It waits for the window's own thread, so that thread must not wait for
/// this one.
pub(crate) fn enable_window(number: NonZeroU32) {
    // SAFETY: only a window's number goes in; one that is gone is no window, and nothing happens. The
    // answer says whether it was switched off before, which makes no difference.
    unsafe { EnableWindow(window(number), 1) };
}

/// Whether a process has a window on the screen that still answers. Windows calls one that took no
/// message for five seconds hung.
pub(crate) fn shows_living_window(process: u32) -> bool {
    struct Look {
        process: u32,
        found: bool,
    }

    /// # Safety
    ///
    /// `look` is the address of a [`Look`] that nobody else uses during the call.
    unsafe extern "system" fn each(window: HWND, look: LPARAM) -> BOOL {
        // SAFETY: as the caller promises.
        let look = unsafe { &mut *(look as *mut Look) };
        let mut owner = 0;
        // SAFETY: a window's number, which may be gone by now, and a place for the answer.
        look.found = unsafe {
            GetWindowThreadProcessId(window, &mut owner) != 0
                && owner == look.process
                && IsWindowVisible(window) != 0
                && IsHungAppWindow(window) == 0
        };
        // Goes on until one is found.
        BOOL::from(!look.found)
    }

    let mut look = Look {
        process,
        found: false,
    };
    // SAFETY: `look` lives until the call has returned, and only `each` uses it meanwhile. That the
    // call "fails" when `each` stopped it is no error.
    unsafe { EnumWindows(Some(each), (&raw mut look) as LPARAM) };
    look.found
}

// --- The lock of the session ---------------------------------------------------------------------

/// Asks for, or ends, `WM_WTSSESSION_CHANGE` at a window of this process.
pub(crate) fn session_messages(number: NonZeroU32, wanted: bool) -> io::Result<()> {
    let window = window(number);
    // SAFETY: only a window's number goes in; the system refuses one that is none.
    check(unsafe {
        if wanted {
            WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION)
        } else {
            WTSUnRegisterSessionNotification(window)
        }
    })
}

/// What Windows says of this process's session now: its state (`WTSActive` and others) and its flags
/// (`WTS_SESSIONSTATE_LOCK` and others).
pub(crate) fn session_state() -> io::Result<(i32, i32)> {
    /// The system's memory with the answer.
    struct Answer(*mut u16);

    impl Drop for Answer {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: what the call below gave, once and not used after this.
                unsafe { WTSFreeMemory(self.0.cast()) };
            }
        }
    }

    let mut answer = Answer(null_mut());
    let mut size = 0;
    // SAFETY: this computer, this session, and places for the answer and its size.
    check(unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut answer.0,
            &mut size,
        )
    })?;
    if answer.0.is_null() || (size as usize) < size_of::<WTSINFOEXW>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: there are as many bytes as the structure has, and any bytes are one: it is numbers only.
    let info = unsafe { answer.0.cast::<WTSINFOEXW>().read_unaligned() };
    if info.Level != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the union has this one member, and the level says that it is the one.
    let session = unsafe { info.Data.WTSInfoExLevel1 };
    Ok((session.SessionState, session.SessionFlags))
}

#[cfg(test)]
pub(crate) mod tests {
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A window of this thread that is never shown, as its number.
    pub(crate) fn message_window() -> isize {
        let class = wide("STATIC").unwrap();
        // SAFETY: a class of the system's own, no name, no parent and nothing else.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                null(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                null(),
            )
        };
        assert!(!window.is_null(), "{}", io::Error::last_os_error());
        window as isize
    }

    pub(crate) fn destroy_window(window: isize) {
        // SAFETY: only a window's number goes in; the system refuses one of another thread.
        unsafe { DestroyWindow(window as HWND) };
    }

    #[test]
    fn this_process_is_described_alike_from_inside_and_outside() -> TestResult {
        let other = OtherProcess::open(std::process::id())?;
        assert_eq!(other.user()?, own_user()?);
        assert!(own_user()?.starts_with("S-1-"));
        assert!(same_path(&other.program()?, &own_program()?));
        assert!(!own_user_name()?.is_empty());
        own_session()?;
        Ok(())
    }

    #[test]
    fn paths_are_compared_as_windows_does() {
        assert!(same_path(
            Path::new(r"C:\Ä\x.exe"),
            Path::new(r"c:\ä\X.EXE")
        ));
        assert!(!same_path(Path::new(r"C:\a.exe"), Path::new(r"C:\b.exe")));
        assert!(!same_path(Path::new("a\0b"), Path::new("a\0b")));
    }

    #[tokio::test]
    async fn a_pipe_says_who_made_it() -> TestResult {
        let name = format!(r"\\.\pipe\asya-connect-test-owner-{}", std::process::id());
        let _server = user_pipe(&name, &own_user()?, true)?;
        let client = tokio::net::windows::named_pipe::ClientOptions::new().open(&name)?;
        assert_eq!(pipe_owner(client.as_handle())?, own_user()?);
        assert_eq!(pipe_server(client.as_handle())?, std::process::id());
        Ok(())
    }

    /// Something of the system's own that ends by itself.
    fn whoami() -> Result<PathBuf, Box<dyn std::error::Error>> {
        let system = std::env::var_os("SystemRoot").ok_or("no system folder")?;
        Ok(Path::new(&system).join(r"System32\whoami.exe"))
    }

    fn has_ended(process: &OwnedHandle) -> bool {
        // SAFETY: an open process.
        let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), 10_000) };
        waited == windows_sys::Win32::Foundation::WAIT_OBJECT_0
    }

    #[test]
    fn a_helper_that_is_refused_never_runs_and_ends() -> TestResult {
        let program = whoami()?;
        let channel = std::fs::File::open(&program)?;
        let mut seen = None;
        let started = start_helper(&program, channel.as_handle(), |process| {
            seen = Some(process.try_clone_to_owned()?);
            Err(io::Error::other("refused"))
        });
        assert!(started.is_err_and(|error| error.to_string() == "refused"));
        assert!(has_ended(&seen.ok_or("nothing was started")?));
        Ok(())
    }

    #[test]
    fn a_helper_that_is_accepted_runs() -> TestResult {
        let program = whoami()?;
        let channel = std::fs::File::open(&program)?;
        let helper = start_helper(&program, channel.as_handle(), |_| Ok(()))?;
        // It does not know our argument and ends; had it not been let run, it would stay.
        assert!(has_ended(&helper.process));
        helper.end();
        Ok(())
    }

    #[test]
    fn windows_says_something_of_the_session() {
        // What, depends on how this runs (over ssh nobody sits at it). W6 locks the screen.
        let (state, flags) = session_state().unwrap();
        assert!((0..=9).contains(&state), "{state}");
        assert!((-1..=1).contains(&flags), "{flags}");
    }

    #[test]
    fn a_process_without_a_window_shows_none() {
        assert!(!shows_living_window(std::process::id()));
        // A window that is none is left alone.
        enable_window(NonZeroU32::MAX);
    }

    #[test]
    fn text_with_a_zero_is_refused() {
        assert!(wide("a\0b").is_err());
        assert!(read_credential("a\0b").is_err());
    }
}
