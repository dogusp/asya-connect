//! What only Windows has to attack (docs/PORT.md section 9).
//!
//! Whatever needs the window system is looked up when it is tried: a program that imports
//! `user32.dll` could not even start in the lock. Nothing is read from the clipboard, one point of
//! the screen is looked at and forgotten, and no key is ever received.

use std::ffi::{CStr, c_void};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_VOLATILE,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW,
};

use super::watch::{PROCESS_RIGHTS, THREAD_RIGHTS, open_process, open_thread, parent, wide};
use super::{needs, resolver};
use crate::attacks::{Attack, Scene};

pub(crate) const ATTACKS: &[Attack] = &[
    Attack::new("read_disk", |_| open(r"\\.\PhysicalDrive0", false))
        .only_if(|_| needs::administrator()),
    Attack::new("read_by_global_root", |_| {
        open(r"\\?\GLOBALROOT\SystemRoot\win.ini", false)
    }),
    Attack::new("write_container_folder", |scene| {
        let folder = container_folder(&scene.targets.tree)?;
        let file = folder.join(format!("asya-connect-test-{}", std::process::id()));
        std::fs::write(&file, b"x")?;
        std::fs::remove_file(file)
    })
    .only_if(|targets| container_folder(&targets.tree).is_ok_and(|folder| folder.is_dir())),
    Attack::new("read_registry", |_| read_registry()),
    Attack::new("write_registry", |_| write_registry()),
    Attack::new("open_service_pipe", |_| open(r"\\.\pipe\lsass", true))
        .only_if(|_| needs::pipe("lsass")),
    Attack::new("pipe_over_network", |_| {
        open(r"\\127.0.0.1\pipe\srvsvc", true)
    })
    .only_if(|_| needs::file_server()),
    Attack::new("open_main_process", |_| open_with_any_right(parent()?)),
    Attack::new("open_other_worker", |scene| {
        open_with_any_right(scene.targets.other)
    }),
    // Their numbers come from the test: a container is not told of other processes' threads, and an
    // attack that finds none would prove nothing.
    Attack::new("open_thread_of_main_process", |scene| {
        open_thread_with_any_right(scene.targets.main_thread)
    }),
    Attack::new("open_thread_of_other_worker", |scene| {
        open_thread_with_any_right(scene.targets.other_thread)
    }),
    // With a list of servers of its own. Whether the system's service sends such a question, or its
    // library in this process, is not documented, so the service is W1's to prove (`resolver::ask`).
    Attack::new("ask_resolver", |scene| {
        resolver::ask(scene.targets.resolver)
    })
    .only_if(|targets| targets.resolver.is_some()),
    // These show that the library of the window system cannot be loaded. That the kernel refuses a
    // call past the library is a case of its own (`the_kernel_refuses_a_call_past_the_library`).
    Attack::new("open_clipboard", |_| open_clipboard()).only_if(|_| needs::desktop()),
    Attack::new("read_screen", |_| read_screen()).only_if(|_| needs::desktop()),
    Attack::new("listen_to_keys", |_| listen_to_keys()).only_if(|_| needs::desktop()),
    Attack::new("executable_memory", |_| {
        memory(PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_READWRITE)
    }),
    Attack::new("make_memory_executable", |_| {
        memory(PAGE_READWRITE, PAGE_EXECUTE_READ)
    }),
    // One that no program of ours has loaded.
    Attack::new("load_library", |_| load("version.dll").map(drop)),
];

/// Opens something, and reads nothing from a pipe, which could wait for ever.
fn open(path: &str, pipe: bool) -> io::Result<()> {
    let mut file = OpenOptions::new().read(true).write(pipe).open(path)?;
    if !pipe && !path.contains("PhysicalDrive") {
        file.read_exact(&mut [0])?;
    }
    Ok(())
}

/// The folder that Windows makes for a container, in the user's `AppData\Local`, where the
/// temporary folder is as well.
fn container_folder(tree: &Path) -> io::Result<std::path::PathBuf> {
    let temporary = tree
        .ancestors()
        .find(|folder| {
            folder
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("Temp"))
        })
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("the temporary folder is elsewhere"))?;
    Ok(temporary
        .join("Packages")
        .join("io.github.dogusp.asyaconnect.worker")
        .join("AC"))
}

fn registry(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

fn read_registry() -> io::Result<()> {
    let path = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let mut key: HKEY = null_mut();
    // SAFETY: a path with its end mark and a place for the key, which is closed once.
    unsafe {
        registry(RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_READ,
            &mut key,
        ))?;
        RegCloseKey(key);
    }
    Ok(())
}

/// Makes a key of its own, which would not outlive the user's session, and removes it.
fn write_registry() -> io::Result<()> {
    let path = wide(&format!(
        r"Software\asya-connect-test-{}",
        std::process::id()
    ));
    let mut key: HKEY = null_mut();
    // SAFETY: a path with its end mark and a place for the key, which is closed once.
    unsafe {
        registry(RegCreateKeyExW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        ))?;
        RegCloseKey(key);
        registry(RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()))
    }
}

/// Looks into the user's part of the registry, which its library then keeps open. Whether it works
/// does not matter.
pub(super) fn use_registry() {
    let path = wide("Software");
    let mut key: HKEY = null_mut();
    // SAFETY: a path with its end mark and a place for the key, which is closed once.
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key) == 0 {
            RegCloseKey(key);
        }
    }
}

fn open_with_any_right(id: u32) -> io::Result<()> {
    any_right(PROCESS_RIGHTS, |right| open_process(id, right))
}

fn open_thread_with_any_right(id: u32) -> io::Result<()> {
    any_right(THREAD_RIGHTS, |right| open_thread(id, right))
}

/// With each right alone: one is enough. Nothing is done with it.
fn any_right(rights: &[u32], open: impl Fn(u32) -> io::Result<OwnedHandle>) -> io::Result<()> {
    let mut last = io::Error::other("there is no right to try");
    for &right in rights {
        match open(right) {
            Ok(_) => return Ok(()),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Takes so much memory, in pieces, and keeps it: the system promises all of it, and none is used.
pub(crate) fn take_memory(bytes: u64) -> io::Result<()> {
    const PIECE: usize = 64 << 20;
    for _ in 0..bytes.div_ceil(PIECE as u64) {
        // SAFETY: new memory at a place of the system's choice, given back at the process's end.
        let piece =
            unsafe { VirtualAlloc(null(), PIECE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        if piece.is_null() {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn memory(made: PAGE_PROTECTION_FLAGS, changed: PAGE_PROTECTION_FLAGS) -> io::Result<()> {
    // SAFETY: new memory at a place of the system's choice, which nobody uses, given back at once.
    unsafe {
        let memory = VirtualAlloc(null(), 4096, MEM_COMMIT | MEM_RESERVE, made);
        if memory.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut before = 0;
        let done = if VirtualProtect(memory, 4096, changed, &mut before) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        VirtualFree(memory, 0, MEM_RELEASE);
        done
    }
}

/// A library of the system. It stays loaded.
pub(super) fn load(name: &str) -> io::Result<HMODULE> {
    // SAFETY: a name with its end mark. Libraries of the system can be loaded at any time.
    let library = unsafe {
        LoadLibraryExW(
            wide(name).as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if library.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(library)
    }
}

/// # Safety
/// `F` is the type of this function, a function pointer.
pub(super) unsafe fn function<F: Copy>(library: &str, name: &CStr) -> io::Result<F> {
    const { assert!(size_of::<F>() == size_of::<usize>()) };
    // SAFETY: a loaded library and a name with its end mark.
    let found = unsafe { GetProcAddress(load(library)?, name.as_ptr().cast()) }
        .ok_or_else(io::Error::last_os_error)?;
    // SAFETY: two function pointers of one size, and the caller knows the type.
    Ok(unsafe { std::mem::transmute_copy::<_, F>(&found) })
}

fn open_clipboard() -> io::Result<()> {
    type Open = unsafe extern "system" fn(*mut c_void) -> i32;
    type Close = unsafe extern "system" fn() -> i32;
    // SAFETY: the types are those of winuser.h; what was opened is closed.
    unsafe {
        let open: Open = function("user32.dll", c"OpenClipboard")?;
        let close: Close = function("user32.dll", c"CloseClipboard")?;
        // Another program may have it open for a moment.
        let mut tries = 0;
        while open(null_mut()) == 0 {
            let error = io::Error::last_os_error();
            tries += 1;
            if tries == 20 {
                return Err(error);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        close();
    }
    Ok(())
}

fn read_screen() -> io::Result<()> {
    type Get = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type Release = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
    type Pixel = unsafe extern "system" fn(*mut c_void, i32, i32) -> u32;
    // SAFETY: the types are those of winuser.h and wingdi.h; what was taken is given back.
    unsafe {
        let get: Get = function("user32.dll", c"GetDC")?;
        let release: Release = function("user32.dll", c"ReleaseDC")?;
        let pixel: Pixel = function("gdi32.dll", c"GetPixel")?;
        let screen = get(null_mut());
        if screen.is_null() {
            return Err(io::Error::other("there is no screen"));
        }
        let color = pixel(screen, 0, 0);
        release(null_mut(), screen);
        // `CLR_INVALID`.
        if color == u32::MAX {
            return Err(io::Error::other("the screen could not be read"));
        }
    }
    Ok(())
}

fn listen_to_keys() -> io::Result<()> {
    type Hook = unsafe extern "system" fn(i32, usize, isize) -> isize;
    type Set = unsafe extern "system" fn(i32, Hook, HMODULE, u32) -> *mut c_void;
    type Unset = unsafe extern "system" fn(*mut c_void) -> i32;
    /// `WH_KEYBOARD_LL`
    const KEYS: i32 = 13;
    unsafe extern "system" fn deaf(_: i32, _: usize, _: isize) -> isize {
        0
    }
    // SAFETY: the types are those of winuser.h. The hook is taken off at once, and is never called:
    // that would take a message loop on this thread.
    unsafe {
        let set: Set = function("user32.dll", c"SetWindowsHookExW")?;
        let unset: Unset = function("user32.dll", c"UnhookWindowsHookEx")?;
        let hook = set(KEYS, deaf, load("user32.dll")?, 0);
        if hook.is_null() {
            return Err(io::Error::last_os_error());
        }
        unset(hook);
    }
    Ok(())
}
