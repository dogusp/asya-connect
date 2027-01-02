//! Windows: what the access lists of the process and its threads give, asked as another program of the user
//! would. That this process asks itself makes no difference: it is the same user.

use std::sync::mpsc;

use asya_connect::process;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{ImpersonateSelf, RevertToSelf, SecurityImpersonation};
use windows_sys::Win32::System::Threading::{
    GetCurrentThreadId, OpenProcess, OpenThread, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    THREAD_DIRECT_IMPERSONATION, THREAD_GET_CONTEXT, THREAD_IMPERSONATE,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT, THREAD_SET_INFORMATION,
    THREAD_SET_THREAD_TOKEN, THREAD_SUSPEND_RESUME, THREAD_TERMINATE,
};

const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;

fn closes(handle: HANDLE) -> bool {
    if handle.is_null() {
        return false;
    }
    // SAFETY: the handle was just opened, is used for nothing else, and is closed once.
    unsafe { CloseHandle(handle) };
    true
}

fn opens(rights: u32) -> bool {
    // SAFETY: no pointers.
    closes(unsafe { OpenProcess(rights, 0, std::process::id()) })
}

fn opens_thread(thread: u32, rights: u32) -> bool {
    // SAFETY: no pointers.
    closes(unsafe { OpenThread(rights, 0, thread) })
}

fn this_thread() -> u32 {
    // SAFETY: takes nothing.
    unsafe { GetCurrentThreadId() }
}

/// A thread that waits until it is dropped, and its number.
struct Waiting {
    number: u32,
    end: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Waiting {
    fn start() -> Self {
        let (end, ends) = mpsc::channel::<()>();
        let (number, numbers) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            number.send(this_thread()).expect("the test waits");
            let _ = ends.recv();
        });
        Self {
            number: numbers.recv().expect("the thread's number"),
            end: Some(end),
            thread: Some(thread),
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        drop(self.end.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn hardening_keeps_the_users_other_programs_out() {
    let before = Waiting::start();
    assert!(opens(PROCESS_VM_READ), "before, it is open to them");
    assert!(opens_thread(before.number, THREAD_SET_CONTEXT));
    process::harden().expect("hardening");
    for rights in [
        PROCESS_VM_READ,
        PROCESS_VM_WRITE,
        PROCESS_VM_OPERATION,
        PROCESS_CREATE_THREAD,
        PROCESS_DUP_HANDLE,
        WRITE_DAC,
        WRITE_OWNER,
    ] {
        assert!(!opens(rights), "{rights:#x}");
    }
    // The Task Manager still knows it.
    assert!(opens(PROCESS_QUERY_LIMITED_INFORMATION));

    // This one, one that ran already, and one made afterwards.
    let after = Waiting::start();
    for thread in [this_thread(), before.number, after.number] {
        for rights in [
            THREAD_TERMINATE,
            THREAD_SUSPEND_RESUME,
            THREAD_GET_CONTEXT,
            THREAD_SET_CONTEXT,
            THREAD_SET_INFORMATION,
            THREAD_SET_THREAD_TOKEN,
            THREAD_IMPERSONATE,
            THREAD_DIRECT_IMPERSONATION,
            WRITE_DAC,
            WRITE_OWNER,
        ] {
            assert!(!opens_thread(thread, rights), "{thread}: {rights:#x}");
        }
        assert!(opens_thread(thread, THREAD_QUERY_LIMITED_INFORMATION));
    }

    // What a thread may do to itself is as ever, for one made afterwards too. With the list as the token's
    // default one it would not be (`process/windows.rs`).
    let itself = std::thread::spawn(|| {
        // SAFETY: no pointers; concerns this thread alone.
        unsafe { ImpersonateSelf(SecurityImpersonation) != 0 && RevertToSelf() != 0 }
    });
    assert!(itself.join().expect("the thread"));

    // A program started from here still knows who the user is, which it asks its own token.
    let who = std::process::Command::new("whoami.exe")
        .output()
        .expect("whoami");
    assert!(who.status.success(), "{who:?}");
}
