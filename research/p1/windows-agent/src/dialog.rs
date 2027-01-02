//! The dialogs helper with a dialog open: killed, and hung. Does our window come back? It needs a person,
//! as only a real click shows that a window takes input: two programs whose windows belong together share
//! one queue for it.

use std::num::NonZeroU32;
use std::ptr::null_mut;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::HWND as Owner;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx,
};
use windows::Win32::UI::Shell::{FileOpenDialog, IFileOpenDialog};
use windows::core::HSTRING;
use windows_lock::win::{Failure, Result};
use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, EnumWindows, GetWindowThreadProcessId, IsHungAppWindow,
    IsWindowVisible, SMTO_ABORTIFHUNG, SendMessageTimeoutW, SetForegroundWindow, SetTimer,
    WM_LBUTTONDOWN, WM_NULL,
};
use windows_sys::core::BOOL;

use crate::report::Report;
use crate::system::{Started, own_program};
use crate::window::{self, Window};

/// As in the product (crates/platform/src/desktop/windows.rs).
const LOOK: Duration = Duration::from_secs(2);
const LOOKS: u32 = 5;

/// How long somebody has for a click.
const CLICK: Duration = Duration::from_secs(60);

// ---- the helper ----

/// Shows the dialog the product shows. With `hang` its thread stops after so many milliseconds, for good,
/// while the dialog is open.
pub fn help(owner: isize, hang: Option<u32>) -> u8 {
    match show(owner, hang) {
        Ok(()) => 0,
        // Somebody closed it, or it did not come: the main process sees only that it ended.
        Err(_) => 3,
    }
}

fn show(owner: isize, hang: Option<u32>) -> windows::core::Result<()> {
    // SAFETY: the program's only thread, before its first COM call; never undone, as the program ends then.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }.ok()?;
    // SAFETY: COM is ready on this thread, and the class has this interface.
    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }?;
    if let Some(after) = hang {
        // SAFETY: a timer of this thread. The dialog's own loop calls the function.
        unsafe { SetTimer(null_mut(), 0, after, Some(stop)) };
    }
    // SAFETY: a dialog of this thread, a text that lives until the call returns, and a window's number.
    unsafe {
        dialog.SetTitle(&HSTRING::from(
            "A dialog of the measurement: leave it alone",
        ))?;
        dialog.Show(Some(Owner(owner as *mut _)))
    }
}

/// The dialog's thread never goes on from here.
unsafe extern "system" fn stop(_: HWND, _: u32, _: usize, _: u32) {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

// ---- the main process ----

/// The product's own look (`shows_living_window` in crates/platform/src/raw/windows.rs).
fn shows_living_window(process: u32) -> bool {
    struct Look {
        process: u32,
        found: bool,
    }

    /// # Safety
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
        BOOL::from(!look.found)
    }

    let mut look = Look {
        process,
        found: false,
    };
    // SAFETY: `look` lives until the call has returned, and only `each` uses it meanwhile.
    unsafe { EnumWindows(Some(each), (&raw mut look) as LPARAM) };
    look.found
}

fn until(limit: Duration, what: impl Fn() -> bool) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if what() {
            return Some(start.elapsed());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn is_on(window: &Window) -> bool {
    // SAFETY: only a window's number goes in.
    unsafe { IsWindowEnabled(window.handle()) != 0 }
}

/// Switches the window on as the product does: from a thread beside, as the call waits for the window's own.
fn switch_on(window: &Window) -> bool {
    let number = window.number();
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        // SAFETY: only a window's number goes in.
        unsafe { EnableWindow(number as HWND, 1) };
        let _ = tell.send(());
    });
    told.recv_timeout(Duration::from_secs(5)).is_ok() && is_on(window)
}

/// Whether the window's thread takes messages.
fn answers(window: &Window) -> bool {
    let mut result = 0;
    // SAFETY: a window's number, a message that does nothing, and a place for the answer.
    unsafe {
        SendMessageTimeoutW(
            window.handle(),
            WM_NULL,
            0,
            0,
            SMTO_ABORTIFHUNG,
            2000,
            &mut result,
        ) != 0
    }
}

fn click(report: &mut Report, window: &Window, question: &str) {
    let from = window::count();
    window.write("Please CLICK HERE now, into this text.");
    println!(
        "      … please click into the measurement's own window ({} s)",
        CLICK.as_secs()
    );
    let clicked = until(CLICK, || {
        window::seen(from)
            .iter()
            .any(|seen| seen.message == WM_LBUTTONDOWN && seen.window == window.number())
    });
    window.write("Thank you. Please wait, and leave the dialog alone.");
    match clicked {
        Some(_) => {
            report.check(question, Ok((true, "a click arrived".to_owned())));
        }
        None => report.not_measured(
            question,
            "no click arrived. IF YOU DID CLICK, this is a NO: write it down so",
        ),
    }
}

/// A helper with its dialog on the screen and our window switched off.
fn open(report: &mut Report, window: &Window, hang: Option<NonZeroU32>) -> Result<Started> {
    let hang = hang.map_or(String::new(), |after| format!(" --hang={after}"));
    let helper = Started::suspended(
        &own_program()?,
        &format!("helper-dialog --owner={}{hang}", window.number()),
    )?;
    // SAFETY: only numbers go in. That it may not is no error: the dialog's button blinks then.
    unsafe {
        SetForegroundWindow(window.handle());
        AllowSetForegroundWindow(helper.id);
    }
    helper.run()?;
    until(Duration::from_secs(20), || {
        shows_living_window(helper.id) && !is_on(window)
    })
    .ok_or_else(|| Failure::new("no dialog that switched our window off", u32::MAX))?;
    report.tell("the dialog is open", "and our window is switched off");
    Ok(helper)
}

pub fn run(report: &mut Report) {
    println!(
        "\nA WINDOW WILL BE SHOWN, and a file dialog in front of it, twice. Nothing is opened or chosen.\n\
         Leave the dialogs alone. Three times you are asked to click into the window. It takes two minutes.\n\
         Ctrl+C stops it. It begins in 10 seconds."
    );
    std::thread::sleep(Duration::from_secs(10));
    let result = Window::shown("Please wait, and leave the dialog alone.").and_then(|window| {
        println!("\n== the helper killed, with its dialog open");
        let killed = killed(report, &window);
        println!("\n== the helper hung, with its dialog open");
        let hung = hung(report, &window);
        window.close()?;
        killed.and(hung)
    });
    if let Err(failure) = result {
        report.not_measured("the helper with a dialog open", &failure.to_string());
    }
}

fn killed(report: &mut Report, window: &Window) -> Result<()> {
    let helper = open(report, window, None)?;
    std::thread::sleep(Duration::from_secs(1));
    report.check(
        "it ends within five seconds",
        Ok((helper.end(), String::new())),
    );
    // Whoever switched it off is gone. If Windows did it itself our call would not be needed.
    std::thread::sleep(Duration::from_secs(1));
    report.tell(
        "our window, before the product does anything",
        if is_on(window) {
            "on"
        } else {
            "still switched off"
        },
    );
    report.check(
        "the product switches it on",
        Ok((switch_on(window), String::new())),
    );
    click(report, window, "and it takes a click");
    Ok(())
}

fn hung(report: &mut Report, window: &Window) -> Result<()> {
    const AFTER: u32 = 3000;
    let helper = open(report, window, NonZeroU32::new(AFTER))?;
    std::thread::sleep(Duration::from_millis(AFTER.into()));
    let start = Instant::now();
    let mut silent = 0;
    while silent <= LOOKS && start.elapsed() < Duration::from_secs(90) {
        silent = if shows_living_window(helper.id) {
            0
        } else {
            silent + 1
        };
        std::thread::sleep(LOOK);
    }
    report.check(
        "the product notices it",
        Ok((
            silent > LOOKS,
            format!("after {} s", start.elapsed().as_secs()),
        )),
    );
    report.check(
        "our window's own thread is not held up",
        Ok((answers(window), String::new())),
    );
    report.check(
        "the product switches the window on while the helper hangs",
        Ok((switch_on(window), String::new())),
    );
    click(
        report,
        window,
        "and it takes a click while the helper hangs",
    );
    report.check(
        "the hung helper ends within five seconds",
        Ok((helper.end(), String::new())),
    );
    click(report, window, "and it takes a click after that");
    Ok(())
}
