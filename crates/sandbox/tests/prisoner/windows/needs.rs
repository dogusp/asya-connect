//! What this computer has of what the attacks need. Asked on the test's side: where the answer is
//! yes, an attack that does not work without the lock is a fault of the attack.

use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::ptr::null_mut;
use std::time::Duration;

use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

use super::attacks::function;

/// Whether this process acts as an administrator now; being one, but not asked yet, is a no.
pub(super) fn administrator() -> bool {
    // `SECURITY_MAX_SID_SIZE` is 68.
    let mut sid = [0_u32; 17];
    let (mut length, mut member) = (size_of_val(&sid) as u32, 0);
    // SAFETY: room for the longest SID and its size, and a place for the answer; no token means the
    // one this thread acts with.
    unsafe {
        let made = CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &mut length,
        );
        let asked = CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &mut member);
        assert!(made != 0 && asked != 0, "nobody says who this is");
    }
    member != 0
}

/// How many bytes of memory the system can still promise this process.
pub(super) fn memory() -> u64 {
    let mut found = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure this call fills, with its size.
    assert!(unsafe { GlobalMemoryStatusEx(&mut found) } != 0);
    found.ullAvailPageFile
}

/// Whether a pipe of this name is there.
pub(super) fn pipe(name: &str) -> bool {
    std::fs::read_dir(r"\\.\pipe\").is_ok_and(|pipes| {
        pipes
            .filter_map(Result::ok)
            .any(|pipe| pipe.file_name().eq_ignore_ascii_case(name))
    })
}

/// Whether this computer shares files, and so offers its pipes over the network.
pub(super) fn file_server() -> bool {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 445));
    TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok()
}

/// Whether there is a desktop that somebody can see now: not for a service or over ssh, nor while
/// the screen is locked.
pub(super) fn desktop() -> bool {
    type Station = unsafe extern "system" fn() -> *mut c_void;
    type Information =
        unsafe extern "system" fn(*mut c_void, i32, *mut c_void, u32, *mut u32) -> i32;
    type Input = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;
    type Close = unsafe extern "system" fn(*mut c_void) -> i32;
    /// `UOI_FLAGS`, whose answer is a `USEROBJECTFLAGS` with its flags last.
    const FLAGS: i32 = 1;
    /// `WSF_VISIBLE`
    const VISIBLE: u32 = 1;
    /// `DESKTOP_READOBJECTS`
    const LOOK: u32 = 1;
    let mut flags = [0_u32; 3];
    // SAFETY: the types are those of winuser.h; the room has the size that is told; the desktop is
    // closed again, and the window station is not ours to close.
    unsafe {
        let station: Station = function("user32.dll", c"GetProcessWindowStation").unwrap();
        let information: Information =
            function("user32.dll", c"GetUserObjectInformationW").unwrap();
        let input: Input = function("user32.dll", c"OpenInputDesktop").unwrap();
        let close: Close = function("user32.dll", c"CloseDesktop").unwrap();
        let told = information(
            station(),
            FLAGS,
            flags.as_mut_ptr().cast(),
            size_of_val(&flags) as u32,
            null_mut(),
        );
        if told == 0 || flags[2] & VISIBLE == 0 {
            return false;
        }
        let desktop = input(0, 0, LOOK);
        !desktop.is_null() && close(desktop) != 0
    }
}
