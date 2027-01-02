//! A window of this program with a thread of its own, and what it is told.

use std::fs::File;
use std::io::Write;
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_lock::win::{Failure, Result, check, wide};
use windows_sys::Win32::Foundation::{ERROR_CLASS_ALREADY_EXISTS, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::COLOR_WINDOW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, IDC_ARROW,
    LoadCursorW, MSG, PostMessageW, PostQuitMessage, RegisterClassW, SetWindowTextW, WM_CLOSE,
    WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDOWN, WM_QUERYENDSESSION, WM_WTSSESSION_CHANGE, WNDCLASSW,
    WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

/// A message worth knowing of.
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    pub at: Instant,
    pub window: isize,
    pub message: u32,
    pub parameter: usize,
}

static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
/// Where messages are written at once, for a run that does not see its own end.
static LOG: Mutex<Option<(File, Instant)>> = Mutex::new(None);

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Everything from number `from` on.
pub fn seen(from: usize) -> Vec<Seen> {
    lock(&SEEN).get(from..).unwrap_or_default().to_vec()
}

/// How many there are, to go on from.
pub fn count() -> usize {
    lock(&SEEN).len()
}

pub fn log_to(file: File) {
    *lock(&LOG) = Some((file, Instant::now()));
}

/// A line in the log, if there is one: on the disk when this returns.
pub fn log(text: &str) {
    if let Some((file, start)) = lock(&LOG).as_mut() {
        let line = format!("{} {text}\n", start.elapsed().as_millis());
        // There is nobody left to tell.
        let _ = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_all());
    }
}

unsafe extern "system" fn told(
    window: HWND,
    message: u32,
    parameter: WPARAM,
    other: LPARAM,
) -> LRESULT {
    if matches!(
        message,
        WM_WTSSESSION_CHANGE | WM_LBUTTONDOWN | WM_QUERYENDSESSION | WM_ENDSESSION
    ) {
        lock(&SEEN).push(Seen {
            at: Instant::now(),
            window: window as isize,
            message,
            parameter,
        });
        log(&format!("message {message} {parameter}"));
    }
    if message == WM_DESTROY {
        // SAFETY: ends this thread's loop, which has this one window.
        unsafe { PostQuitMessage(0) };
    }
    // SAFETY: what the system gave us, unchanged.
    unsafe { DefWindowProcW(window, message, parameter, other) }
}

pub struct Window {
    number: isize,
    /// The text inside a window that is shown; 0 without one.
    label: isize,
    thread: JoinHandle<()>,
}

impl Window {
    /// One that nobody sees.
    pub fn hidden() -> Result<Self> {
        Self::open(None)
    }

    pub fn shown(text: &str) -> Result<Self> {
        Self::open(Some(text.to_owned()))
    }

    fn open(text: Option<String>) -> Result<Self> {
        let (tell, made) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let result = create(text.as_deref());
            let is_made = result.is_ok();
            if tell.send(result).is_ok() && is_made {
                pump();
            }
        });
        let (number, label) = made
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| Err(Failure::new("the window did not come", u32::MAX)))?;
        Ok(Self {
            number,
            label,
            thread,
        })
    }

    pub fn number(&self) -> isize {
        self.number
    }

    pub fn handle(&self) -> HWND {
        self.number as HWND
    }

    pub fn write(&self, text: &str) {
        let text = wide(text);
        // SAFETY: a window of ours and a string with its end mark, which lives until the call returns.
        unsafe { SetWindowTextW(self.label as HWND, text.as_ptr()) };
    }

    /// Destroys it, as a toolkit does with a window it makes anew.
    pub fn close(self) -> Result<()> {
        // SAFETY: a window of ours.
        check(
            unsafe { PostMessageW(self.handle(), WM_CLOSE, 0, 0) },
            "PostMessageW",
        )?;
        self.thread
            .join()
            .map_err(|_| Failure::new("the window's thread", u32::MAX))
    }
}

/// The window and its text, as numbers.
fn create(text: Option<&str>) -> Result<(isize, isize)> {
    let class = wide("AsyaMeasureW6");
    // SAFETY: no name stands for this program; the cursor is one of the system's.
    let (module, cursor) =
        unsafe { (GetModuleHandleW(null()), LoadCursorW(null_mut(), IDC_ARROW)) };
    let description = WNDCLASSW {
        lpfnWndProc: Some(told),
        hInstance: module,
        hCursor: cursor,
        // A colour of the system's is named by its number and one.
        hbrBackground: (COLOR_WINDOW + 1) as isize as _,
        lpszClassName: class.as_ptr(),
        ..WNDCLASSW::default()
    };
    // SAFETY: a structure whose strings have their end marks and live until the call returns.
    if unsafe { RegisterClassW(&description) } == 0 {
        let failure = Failure::last("RegisterClassW");
        if failure.code != ERROR_CLASS_ALREADY_EXISTS {
            return Err(failure);
        }
    }
    let make = |class: &[u16], title: &str, style, place: [i32; 4], parent: HWND| {
        let title = wide(title);
        // SAFETY: strings with their end marks, a window of this thread or none, and nothing more.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                style,
                place[0],
                place[1],
                place[2],
                place[3],
                parent,
                null_mut(),
                module,
                null(),
            )
        };
        if window.is_null() {
            Err(Failure::last("CreateWindowExW"))
        } else {
            Ok(window)
        }
    };
    let title = "Asya Connect, a measurement (W6)";
    let Some(text) = text else {
        return make(&class, title, 0, [0; 4], null_mut()).map(|window| (window as isize, 0));
    };
    let place = [CW_USEDEFAULT, CW_USEDEFAULT, 720, 320];
    let window = make(
        &class,
        title,
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        place,
        null_mut(),
    )?;
    // Clicks on a plain text go through to the window below it.
    let label = make(
        &wide("STATIC"),
        text,
        WS_CHILD | WS_VISIBLE,
        [20, 20, 660, 240],
        window,
    )?;
    Ok((window as isize, label as isize))
}

fn pump() {
    let mut message = MSG::default();
    // SAFETY: a place for the message; 0 is the end and -1 an error.
    while unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } > 0 {
        // SAFETY: what the call before gave.
        unsafe { DispatchMessageW(&message) };
    }
}
