//! Every call of the system that Rust's library does not have, behind safe functions. All unsafe
//! code for Windows is in this folder: `security` (identifiers and access lists), `token`, `job`
//! and `process`; here is what they share, and what a worker does for itself.

mod job;
mod process;
mod security;
mod token;

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
    VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Registry::{
    RegDisablePredefinedCache, RegDisablePredefinedCacheEx,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, OSVERSIONINFOW};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::{BOOL, HRESULT};

pub(crate) use job::{
    JobLimits, create_job, end_job, in_a_job, in_job, limit_job, limit_windows, own_job_limits,
};
pub(crate) use process::{
    Start, creation, exit_code, further, has_ended, image, mitigation_policy, resume, start,
    supported_mitigations,
};
#[cfg(test)]
pub(crate) use security::Grant;
pub(crate) use security::{Access, Descriptor, Sid, access_of, container_sid};
pub(crate) use token::{
    Asked, act_with, can_act, capabilities, container, is_container, less_privileged, logon_groups,
    own_token, process_token, restricted_token, restricting, revert, set_default_access,
    start_copy, thread_has_token, thread_token, user,
};

/// The system's last error, if the call says that it failed. Nothing may come between the two.
fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The same for calls that return an `HRESULT`.
fn succeeded(result: HRESULT) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::from_raw_os_error(result))
    } else {
        Ok(())
    }
}

/// Takes the handle that a call just made; both ways of saying "none" are its failure.
///
/// # Safety
/// The handle belongs to the caller alone.
unsafe fn own(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller's promise.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// The size of a structure, as the system wants to be told it.
fn size<T>(_: &T) -> u32 {
    // No structure given to the system comes near 4 GiB.
    size_of::<T>() as u32
}

/// UTF-16 text that ends with a zero and holds no other.
#[derive(Debug, Clone)]
pub(crate) struct Wide(Vec<u16>);

impl Wide {
    /// An error if there is a zero in the text.
    pub(crate) fn new(text: impl IntoIterator<Item = u16>) -> io::Result<Self> {
        let mut units: Vec<u16> = text.into_iter().collect();
        if units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a zero in a text",
            ));
        }
        units.push(0);
        Ok(Self(units))
    }

    /// For text that is known.
    pub(crate) fn text(text: &str) -> io::Result<Self> {
        Self::new(text.encode_utf16())
    }

    fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }

    fn as_mut_ptr(&mut self) -> *mut u16 {
        self.0.as_mut_ptr()
    }
}

/// An environment: each entry ends with a zero, and the whole with one more.
#[derive(Debug, Clone)]
pub(crate) struct Environment(Vec<u16>);

impl Environment {
    /// The entries are `NAME=value`, sorted by name.
    pub(crate) fn new(entries: &[Wide]) -> Self {
        let mut units: Vec<u16> = entries.iter().flat_map(|one| one.0.clone()).collect();
        if units.is_empty() {
            units.push(0);
        }
        units.push(0);
        Self(units)
    }

    fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

/// Another handle to the same object, for this process: with the same rights, or only these.
pub(crate) fn duplicate(
    handle: &OwnedHandle,
    rights: Option<u32>,
    inheritable: bool,
) -> io::Result<OwnedHandle> {
    let mut copy: HANDLE = null_mut();
    let options = if rights.is_none() {
        DUPLICATE_SAME_ACCESS
    } else {
        0
    };
    // SAFETY: an open handle of this process and a place for the new one.
    check(unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle.as_raw_handle(),
            GetCurrentProcess(),
            &mut copy,
            rights.unwrap_or(0),
            inheritable.into(),
            options,
        )
    })?;
    // SAFETY: the call made it for us.
    unsafe { own(copy) }
}

/// `C:\Windows\System32`, from the system and not from the environment, which others can set.
pub(crate) fn system_folder() -> io::Result<PathBuf> {
    fill(|room, length| {
        // SAFETY: room for `length` units.
        unsafe { GetSystemDirectoryW(room, length) }
    })
}

/// Where an open file or folder is, without links: `\\?\C:\...`.
pub(crate) fn final_path(file: &OwnedHandle) -> io::Result<PathBuf> {
    path_of(file, VOLUME_NAME_DOS)
}

/// The same place as the kernel names it: `\Device\HarddiskVolume3\...`. No drive letter is in
/// it, and what a letter stands for is something that each logon can change for itself.
pub(crate) fn native_path(file: &OwnedHandle) -> io::Result<PathBuf> {
    path_of(file, VOLUME_NAME_NT)
}

fn path_of(file: &OwnedHandle, volume: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<PathBuf> {
    fill(|room, length| {
        // SAFETY: an open handle and room for `length` units.
        unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                room,
                length,
                FILE_NAME_NORMALIZED | volume,
            )
        }
    })
}

/// For calls that answer with a path: its length, or the room it needs with its end mark, or 0.
fn fill(ask: impl Fn(*mut u16, u32) -> u32) -> io::Result<PathBuf> {
    let mut room = vec![0_u16; 512];
    // The second time the room is as large as the system said.
    for _ in 0..3 {
        let length = ask(
            room.as_mut_ptr(),
            u32::try_from(room.len()).map_err(io::Error::other)?,
        );
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = usize::try_from(length).map_err(io::Error::other)?;
        if let Some(path) = room.get(..length)
            && length < room.len()
        {
            return Ok(PathBuf::from(OsString::from_wide(path)));
        }
        room.resize(length + 1, 0);
    }
    Err(io::Error::other("the path grows each time it is asked for"))
}

/// No dialog of the system for a crash, a missing disk or a missing library.
pub(crate) fn no_error_dialogs() {
    // SAFETY: a setting of this process. It returns the one before and cannot fail.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
}

/// No memory of this process in the system's crash reports.
pub(crate) fn no_memory_in_reports() -> io::Result<()> {
    // SAFETY: a setting of this process.
    succeeded(unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) })
}

/// The registry's library remembers the key it opened for `HKEY_CURRENT_USER` and the other roots,
/// with the rights it was opened with. From here on it remembers none: the first call is the one
/// Chromium makes at this place (`target_services.cc`), the second is the same for every root.
pub(crate) fn forget_registry() -> io::Result<()> {
    let done = |code: u32| {
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code.cast_signed()))
        }
    };
    // SAFETY: a setting of this process.
    done(unsafe { RegDisablePredefinedCache() })?;
    // SAFETY: as above.
    done(unsafe { RegDisablePredefinedCacheEx() })
}

/// The build of this Windows, which is what its versions are told apart by.
pub(crate) fn build() -> io::Result<u32> {
    let mut version = OSVERSIONINFOW::default();
    version.dwOSVersionInfoSize = size(&version);
    // SAFETY: a structure that says its size.
    let status = unsafe { RtlGetVersion(&mut version) };
    if status < 0 {
        return Err(io::Error::other(format!("no version: {status:#x}")));
    }
    Ok(version.dwBuildNumber)
}

/// Makes a page of memory that can be written and executed, and gives it back.
pub(crate) fn make_executable_memory() -> io::Result<()> {
    // SAFETY: new memory at a place of the system's choice.
    let memory = unsafe {
        VirtualAlloc(
            null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    };
    if memory.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the memory just made, which nobody uses. Giving all of it back takes the size 0.
    check(unsafe { VirtualFree(memory, 0, MEM_RELEASE) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_with_a_zero_is_refused() {
        assert!(Wide::text("a\0b").is_err());
        assert_eq!(Wide::text("ab").unwrap().0, [97, 98, 0]);
    }

    #[test]
    fn an_environment_ends_with_two_zeros() {
        let entries = [Wide::text("A=1").unwrap(), Wide::text("B=").unwrap()];
        assert_eq!(
            String::from_utf16(&Environment::new(&entries).0).unwrap(),
            "A=1\0B=\0\0"
        );
        assert_eq!(Environment::new(&[]).0, [0, 0]);
    }

    #[test]
    fn a_path_longer_than_the_first_room_is_asked_for_again() {
        let long: Vec<u16> = "x".repeat(2000).encode_utf16().collect();
        let path = fill(|room, length| {
            if (length as usize) <= long.len() {
                return long.len() as u32 + 1;
            }
            // SAFETY: the room has `length` units, which is more than there are.
            unsafe { std::ptr::copy_nonoverlapping(long.as_ptr(), room, long.len()) };
            long.len() as u32
        });
        assert_eq!(path.unwrap(), PathBuf::from("x".repeat(2000)));
    }

    #[test]
    fn the_systems_folder_holds_its_libraries() {
        assert!(system_folder().unwrap().join("ntdll.dll").is_file());
    }

    #[test]
    fn a_file_has_one_place_under_two_names() {
        let path = system_folder().unwrap().join("ntdll.dll");
        let file = OwnedHandle::from(std::fs::File::open(path).unwrap());
        let native = native_path(&file).unwrap();
        assert!(native.starts_with(r"\Device"), "{native:?}");
        let dos = final_path(&file).unwrap();
        assert!(dos.to_str().unwrap().starts_with(r"\\?\"), "{dos:?}");
        assert_eq!(native.file_name(), dos.file_name());
    }

    /// The registry can still be used afterwards, only slower.
    #[test]
    fn the_registrys_memory_can_be_turned_off() {
        forget_registry().unwrap();
        forget_registry().unwrap();
    }

    /// The oldest Windows with a less privileged container.
    #[test]
    fn this_windows_says_its_build() {
        assert!(build().unwrap() >= 15063);
    }

    /// This process is not locked in.
    #[test]
    fn without_a_lock_memory_can_be_executable() {
        make_executable_memory().unwrap();
    }

    #[test]
    fn a_copy_of_a_handle_has_only_the_rights_asked_for() {
        use std::io::Read;
        use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
        let path = system_folder().unwrap().join("ntdll.dll");
        let file = OwnedHandle::from(std::fs::File::open(path).unwrap());
        let read = |handle| std::fs::File::from(handle).read(&mut [0; 2]);
        assert_eq!(read(duplicate(&file, None, false).unwrap()).unwrap(), 2);
        assert!(read(duplicate(&file, Some(SYNCHRONIZE), false).unwrap()).is_err());
    }
}
