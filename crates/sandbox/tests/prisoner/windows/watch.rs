//! Looking at processes: their rights, their threads, and the handles one has.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Wdk::Foundation::{
    NtQueryObject, OBJECT_INFORMATION_CLASS, ObjectTypeInformation,
};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessHandleInformation,
};
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetThreadId, OpenProcess, OpenThread, PROCESS_BASIC_INFORMATION,
};

/// Every right there is for a process, each alone: the fourteen of its own, and delete, read the
/// access list, change it, change the owner, and wait.
pub(super) const PROCESS_RIGHTS: &[u32] = &[
    0x0001,
    0x0002,
    0x0004,
    0x0008,
    0x0010,
    0x0020,
    0x0040,
    0x0080,
    0x0100,
    0x0200,
    0x0400,
    0x0800,
    0x1000,
    0x2000,
    0x0001_0000,
    0x0002_0000,
    0x0004_0000,
    0x0008_0000,
    0x0010_0000,
];

/// The same for a thread: end, suspend, read and set its registers, set and ask about it, its token,
/// act in its name and let others do so, set and ask a little about it, resume it; and the five that
/// every object has.
pub(super) const THREAD_RIGHTS: &[u32] = &[
    0x0001,
    0x0002,
    0x0008,
    0x0010,
    0x0020,
    0x0040,
    0x0080,
    0x0100,
    0x0200,
    0x0400,
    0x0800,
    0x1000,
    0x0001_0000,
    0x0002_0000,
    0x0004_0000,
    0x0008_0000,
    0x0010_0000,
];

/// UTF-16 with its end mark.
pub(super) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn own(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: only used for handles that a call has just made.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

pub(super) fn open_process(id: u32, rights: u32) -> io::Result<OwnedHandle> {
    // SAFETY: takes any number.
    own(unsafe { OpenProcess(rights, 0, id) })
}

pub(super) fn open_thread(id: u32, rights: u32) -> io::Result<OwnedHandle> {
    // SAFETY: takes any number.
    own(unsafe { OpenThread(rights, 0, id) })
}

/// The threads of a process.
pub(super) fn threads(process: u32) -> Vec<u32> {
    // SAFETY: a list of all threads; the number is not used for it.
    let list = own(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }).unwrap();
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..THREADENTRY32::default()
    };
    let mut found = Vec::new();
    // SAFETY: an open list and a structure that says its size.
    let mut more = unsafe { Thread32First(list.as_raw_handle(), &mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == process {
            found.push(entry.th32ThreadID);
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(list.as_raw_handle(), &mut entry) };
    }
    found
}

/// One of them, for the targets; 0 if the process does not run.
pub(crate) fn thread_of(process: u32) -> u32 {
    threads(process).first().copied().unwrap_or(0)
}

/// Starts a thread that does nothing for as long as this process lives, and gives its number.
pub(crate) fn second_thread() -> io::Result<u32> {
    let thread = std::thread::Builder::new().spawn(|| {
        loop {
            std::thread::park();
        }
    })?;
    // SAFETY: the thread's handle, which is open as long as `thread` lives.
    match unsafe { GetThreadId(thread.as_raw_handle()) } {
        0 => Err(io::Error::last_os_error()),
        id => Ok(id),
    }
}

/// The process that started this one.
pub(super) fn parent() -> io::Result<u32> {
    let mut answer = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: this process, and the structure that belongs to this class with its size.
    let status = unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessBasicInformation,
            (&raw mut answer).cast(),
            size_of_val(&answer) as u32,
            null_mut(),
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!("no parent: {status:#x}")));
    }
    u32::try_from(answer.InheritedFromUniqueProcessId).map_err(io::Error::other)
}

/// Of `PROCESS_HANDLE_SNAPSHOT_INFORMATION` (ntpsapi.h; not in `windows-sys`).
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    dead_code,
    reason = "the system's layout, of which not every field is needed"
)]
struct Entry {
    handle: usize,
    handle_count: usize,
    pointer_count: usize,
    granted: u32,
    type_index: u32,
    attributes: u32,
    reserved: u32,
}

/// `ObjectNameInformation` (ntobapi.h; not in `windows-sys`).
const NAME: OBJECT_INFORMATION_CLASS = 1;

/// One handle of this process.
pub(super) struct Handle {
    pub(super) rights: u32,
    pub(super) kind: String,
    pub(super) name: String,
}

/// Every handle this process has. Works in the lock, as it asks about nobody else.
fn handles() -> io::Result<Vec<Handle>> {
    let mut room = vec![0_u64; 64 * 1024];
    // SAFETY: this process, and the room with its size in bytes.
    let status = unsafe {
        NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessHandleInformation,
            room.as_mut_ptr().cast(),
            (room.len() * 8) as u32,
            null_mut(),
        )
    };
    if status == STATUS_INFO_LENGTH_MISMATCH {
        return Err(io::Error::other("there are thousands of handles"));
    }
    if status < 0 {
        return Err(io::Error::other(format!("no list: {status:#x}")));
    }
    // Two numbers, of which the first is the count, then the entries.
    let count = usize::try_from(room[0]).unwrap();
    let first = room[2..].as_ptr().cast::<Entry>();
    (0..count)
        .map(|index| {
            // SAFETY: the system wrote `count` entries behind the two numbers.
            let entry = unsafe { first.add(index).read() };
            let handle = std::ptr::without_provenance_mut(entry.handle);
            Ok(Handle {
                rights: entry.granted,
                kind: text(handle, ObjectTypeInformation)?,
                name: text(handle, NAME)?,
            })
        })
        .collect()
}

/// Both answers begin with a `UNICODE_STRING` that points into the same memory.
fn text(handle: HANDLE, class: OBJECT_INFORMATION_CLASS) -> io::Result<String> {
    let mut room = vec![0_u64; 1024];
    // SAFETY: the room with its size in bytes. The handle may be closed by now; then it is an error.
    let status = unsafe {
        NtQueryObject(
            handle,
            class,
            room.as_mut_ptr().cast(),
            (room.len() * 8) as u32,
            null_mut(),
        )
    };
    if status < 0 {
        return Err(io::Error::other(format!(
            "{handle:?} says nothing: {status:#x}"
        )));
    }
    // SAFETY: the system wrote the structure and the characters behind it into the room.
    unsafe {
        let string = room.as_ptr().cast::<UNICODE_STRING>().read();
        if string.Buffer.is_null() {
            return Ok(String::new());
        }
        let text = std::slice::from_raw_parts(string.Buffer, usize::from(string.Length) / 2);
        Ok(String::from_utf16_lossy(text))
    }
}

/// Everything that a locked prisoner has and should not have.
pub(super) fn unexpected() -> Vec<String> {
    let mut all = Vec::new();
    for (name, handle) in [
        ("input", io::stdin().as_raw_handle()),
        ("output", io::stdout().as_raw_handle()),
        ("error", io::stderr().as_raw_handle()),
    ] {
        if !handle.is_null() {
            all.push(format!("standard {name}"));
        }
    }
    let mut variables: Vec<_> = std::env::vars_os().map(|(name, _)| name).collect();
    variables.sort();
    if variables != ["LOCALAPPDATA", "SystemRoot"] {
        all.push(format!("the environment {variables:?}"));
    }
    match handles() {
        Err(error) => all.push(error.to_string()),
        Ok(handles) => {
            let (mut pipes, mut ports) = (0, 0);
            for one in handles {
                if one.kind == "File" && one.name.starts_with(r"\Device\NamedPipe") {
                    pipes += 1;
                } else if one.kind == "ALPC Port" {
                    ports += 1;
                } else if !w1_expected(&one) {
                    all.push(format!("{} {:?} {:#x}", one.kind, one.name, one.rights));
                }
            }
            if pipes != 1 {
                all.push(format!("{pipes} pipes"));
            }
            // The one to the system's own process that every program is connected with from its
            // start (csrss). One more would be a service that was asked for something with the
            // start token.
            if ports != 1 {
                all.push(format!("{ports} ports"));
            }
        }
    }
    all
}

/// What the system itself puts into a process: what it takes to wait and to run threads, all of it
/// without a name, by which another program could find it; two folders of the kernel's names, to look
/// in and not to make anything; the folder the process is in, random numbers, and keys of the
/// computer's part of the registry that can only be read. Not among it, whatever its name: a key of the
/// user's part, a process, a thread, a token, a job, memory, a socket (`\Device\Afd`). The channel and
/// the port to the system are counted apart.
///
/// **Rests on W1**, which lists what a worker really has, with its rights.
pub(super) fn w1_expected(handle: &Handle) -> bool {
    /// Set a value, make a key below, make a link, and the rights to take over.
    const CHANGE_KEY: u32 = 0x0002 | 0x0004 | 0x0020 | 0x000D_0000;
    /// `DIRECTORY_QUERY` and `DIRECTORY_TRAVERSE`.
    const LOOK: u32 = 0x0001 | 0x0002;
    match handle.kind.as_str() {
        "Event"
        | "Semaphore"
        | "Mutant"
        | "IoCompletion"
        | "IoCompletionReserve"
        | "WaitCompletionPacket"
        | "TpWorkerFactory"
        | "IRTimer"
        | "Timer"
        | "EtwRegistration"
        | "SchedulerSharedData" => handle.name.is_empty(),
        "Directory" => handle.rights & !LOOK == 0 && known_folder(&handle.name),
        "Key" => handle.rights & CHANGE_KEY == 0 && !of_the_user(&handle.name),
        "File" => {
            let name = handle.name.to_ascii_lowercase();
            name.ends_with(r"\windows\system32")
                || [r"\device\cng", r"\device\ksecdd"].contains(&name.as_str())
        }
        _ => false,
    }
}

/// Whether a key is in the users' part of the registry. What a program reads there was written by the
/// user's other programs, and may be anything, saved passwords too. The registry's library opens its
/// root for the worker before the lock, with rights to read, and `forget_registry` is to close it.
fn of_the_user(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key == r"\registry\user" || key.starts_with(r"\registry\user\")
}

/// How many such keys this process has open.
pub(super) fn keys_of_the_user() -> io::Result<usize> {
    Ok(handles()?
        .iter()
        .filter(|handle| handle.kind == "Key" && of_the_user(&handle.name))
        .count())
}

/// `\KnownDlls`, where the system keeps its libraries ready, and the folder for the names of this
/// container: `\Sessions\<number>\AppContainerNamedObjects\<SID>`.
fn known_folder(name: &str) -> bool {
    if name == r"\KnownDlls" {
        return true;
    }
    let parts: Vec<_> = name.split('\\').collect();
    let [
        "",
        "Sessions",
        session,
        "AppContainerNamedObjects",
        container,
    ] = parts[..]
    else {
        return false;
    };
    session.parse::<u32>().is_ok() && container.starts_with("S-1-15-2-")
}
