//! What Windows says of the session: when it is asked, and by messages to a window.

use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_lock::win::{Failure, Result, check};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
    WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSConnected, WTSDisconnectSession,
    WTSDisconnected, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSRegisterSessionNotification, WTSSessionInfoEx,
    WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::Shutdown::{
    EWX_LOGOFF, ExitWindowsEx, LockWorkStation, SHTDN_REASON_FLAG_PLANNED,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    WM_ENDSESSION, WM_QUERYENDSESSION, WM_WTSSESSION_CHANGE, WTS_CONSOLE_CONNECT,
    WTS_CONSOLE_DISCONNECT, WTS_REMOTE_CONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
    WTS_SESSION_LOGOFF, WTS_SESSION_LOGON, WTS_SESSION_UNLOCK,
};

use crate::report::Report;
use crate::system::MARK;
use crate::window::{self, Seen, Window};

/// `WTSSESSION_NOTIFICATION` of winuser.h, which `windows-sys` does not have.
const WTS_SESSION_DESKTOP_READY: u32 = 15;

// ---- asked ----

#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    state: i32,
    flags: i32,
}

impl State {
    fn text(self) -> String {
        let state = match self.state {
            WTSActive => "active".to_owned(),
            WTSConnected => "connected".to_owned(),
            WTSDisconnected => "disconnected".to_owned(),
            other => format!("state {other}"),
        };
        let flags = match self.flags.cast_unsigned() {
            WTS_SESSIONSTATE_LOCK => "locked".to_owned(),
            WTS_SESSIONSTATE_UNLOCK => "not locked".to_owned(),
            u32::MAX => "lock not known".to_owned(),
            other => format!("flags {other:#x}"),
        };
        let meaning = match self.locked() {
            Some(true) => "locked",
            Some(false) => "open",
            None => "no answer",
        };
        format!("{state}, {flags}; to the product: {meaning}")
    }

    /// The product's rule (`means_locked` in crates/platform/src/session_lock/windows.rs).
    fn locked(self) -> Option<bool> {
        if self.state != WTSActive {
            return Some(true);
        }
        match self.flags.cast_unsigned() {
            WTS_SESSIONSTATE_LOCK => Some(true),
            WTS_SESSIONSTATE_UNLOCK => Some(false),
            _ => None,
        }
    }
}

fn ask(session: u32) -> Result<State> {
    let (mut answer, mut size) = (null_mut(), 0);
    // SAFETY: this computer, a session's number, and places for the answer and its size.
    check(
        unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session,
                WTSSessionInfoEx,
                &mut answer,
                &mut size,
            )
        },
        "WTSQuerySessionInformationW",
    )?;
    let odd = |what: &str| Failure::new(what, u32::MAX);
    if answer.is_null() {
        return Err(odd("WTSQuerySessionInformationW: no answer"));
    }
    let info = if (size as usize) < size_of::<WTSINFOEXW>() {
        Err(odd("WTSQuerySessionInformationW: too short an answer"))
    } else {
        // SAFETY: there are as many bytes as the structure has, and it is numbers only.
        Ok(unsafe { answer.cast::<WTSINFOEXW>().read_unaligned() })
    };
    // SAFETY: what the call gave, once and not used after this.
    unsafe { WTSFreeMemory(answer.cast()) };
    let info = info?;
    if info.Level != 1 {
        return Err(odd("WTSQuerySessionInformationW: another level"));
    }
    // SAFETY: the union has this one member.
    let one = unsafe { info.Data.WTSInfoExLevel1 };
    Ok(State {
        state: one.SessionState,
        flags: one.SessionFlags,
    })
}

fn ours() -> Result<State> {
    ask(WTS_CURRENT_SESSION)
}

fn own_number() -> Result<u32> {
    let mut number = 0;
    // SAFETY: a place for the number.
    check(
        unsafe { ProcessIdToSessionId(std::process::id(), &mut number) },
        "ProcessIdToSessionId",
    )?;
    Ok(number)
}

/// Only asks.
pub fn run(report: &mut Report) {
    println!("\n== the session, asked");
    match (own_number(), ours()) {
        (Ok(number), Ok(state)) => report.tell(
            &format!("the session this runs in, number {number}"),
            &state.text(),
        ),
        (Err(failure), _) | (_, Err(failure)) => {
            report.not_measured("the session this runs in", &failure.to_string());
        }
    }
    // Over ssh this is the one somebody may sit at.
    // SAFETY: asks for a number.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if console == u32::MAX {
        report.tell("the session at the screen", "there is none");
    } else {
        let text = ask(console).map_or_else(|failure| failure.to_string(), State::text);
        report.tell(
            &format!("the session at the screen, number {console}"),
            &text,
        );
    }
}

// ---- told ----

fn register(window: &Window) -> Result<()> {
    // SAFETY: a window of this process.
    check(
        unsafe { WTSRegisterSessionNotification(window.handle(), NOTIFY_FOR_THIS_SESSION) },
        "WTSRegisterSessionNotification",
    )
}

fn unregister(number: isize) -> Result<()> {
    // SAFETY: only a window's number goes in.
    check(
        unsafe { WTSUnRegisterSessionNotification(number as *mut _) },
        "WTSUnRegisterSessionNotification",
    )
}

/// Asking for the messages, and again when the window was made anew. Nothing is seen of it.
pub fn messages(report: &mut Report) {
    println!("\n== the session's messages, asked for");
    match made_anew(report) {
        Ok(window) => {
            report.check(
                "they can be given up",
                unregister(window.number()).map(|()| (true, String::new())),
            );
            report.tell(
                "giving them up once more",
                &unregister(window.number())
                    .map_or_else(|failure| failure.to_string(), |()| "no error".to_owned()),
            );
            if let Err(failure) = window.close() {
                report.tell("closing the window", &failure.to_string());
            }
        }
        Err(failure) => report.not_measured("the session's messages", &failure.to_string()),
    }
}

/// What the product does when Qt makes its window anew (`SessionLockFeed::window_changed`): the old window,
/// which is registered, goes without a word; then the new one is registered, and the state asked for.
fn made_anew(report: &mut Report) -> Result<Window> {
    let old = Window::hidden()?;
    report.check(
        "a window gets the messages",
        register(&old).map(|()| (true, String::new())),
    );
    let number = old.number();
    old.close()?;
    let new = Window::hidden()?;
    report.tell(
        "giving up the old window's, which is gone",
        &unregister(number).map_or_else(|failure| failure.to_string(), |()| "no error".to_owned()),
    );
    report.check(
        "the window made in its place gets them",
        register(&new).map(|()| (true, String::new())),
    );
    Ok(new)
}

fn name(seen: &Seen) -> String {
    if seen.message == WM_QUERYENDSESSION {
        return "may the session end?".to_owned();
    }
    if seen.message == WM_ENDSESSION {
        let ends = if seen.parameter == 0 {
            "goes on"
        } else {
            "ends"
        };
        return format!("the session {ends}");
    }
    match seen.parameter as u32 {
        WTS_CONSOLE_CONNECT => "console connect".to_owned(),
        WTS_CONSOLE_DISCONNECT => "console disconnect".to_owned(),
        WTS_REMOTE_CONNECT => "remote connect".to_owned(),
        WTS_REMOTE_DISCONNECT => "remote disconnect".to_owned(),
        WTS_SESSION_LOGON => "sign-in".to_owned(),
        WTS_SESSION_LOGOFF => "sign-out".to_owned(),
        WTS_SESSION_LOCK => "lock".to_owned(),
        WTS_SESSION_UNLOCK => "unlock".to_owned(),
        WTS_SESSION_DESKTOP_READY => "desktop ready".to_owned(),
        other => format!("number {other}"),
    }
}

/// What the product takes a message for (`locked` in crates/platform/src/session_lock/windows.rs).
fn means(seen: &Seen) -> Option<bool> {
    if seen.message != WM_WTSSESSION_CHANGE {
        return None;
    }
    match seen.parameter as u32 {
        WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT | WTS_SESSION_LOGOFF => {
            Some(true)
        }
        WTS_SESSION_UNLOCK => Some(false),
        _ => None,
    }
}

/// What came while it was followed: each message, and the state asked for when it came.
struct Came {
    all: Vec<(Seen, Result<State>)>,
    /// How long until the message that was waited for; none if it did not come.
    after: Option<Duration>,
    /// How long until the state said the same.
    agreed: Option<Duration>,
}

/// Prints every message and every change of the state until `locked` is told to `window` and two seconds
/// more, or the time is over.
fn follow(window: &Window, from: usize, locked: bool, limit: Duration) -> Came {
    let start = Instant::now();
    let mut came = Came {
        all: Vec::new(),
        after: None,
        agreed: None,
    };
    let mut last = None;
    loop {
        for seen in window::seen(from + came.all.len()) {
            let state = ours();
            println!(
                "      {:>7} ms | message: {}{}",
                seen.at.saturating_duration_since(start).as_millis(),
                name(&seen),
                if seen.window == window.number() {
                    ""
                } else {
                    " (ANOTHER WINDOW)"
                }
            );
            if means(&seen) == Some(locked) && seen.window == window.number() {
                came.after
                    .get_or_insert(seen.at.saturating_duration_since(start));
            }
            came.all.push((seen, state));
        }
        let state = ours();
        if let Ok(state) = &state {
            if last != Some(*state) {
                let now = start.elapsed().as_millis();
                println!("      {now:>7} ms | asked: {}", state.text());
                last = Some(*state);
            }
            if state.locked() == Some(locked) {
                came.agreed.get_or_insert(start.elapsed());
            }
        }
        let done = came
            .after
            .is_some_and(|after| start.elapsed() > after + Duration::from_secs(2));
        if done || start.elapsed() > limit {
            return came;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Says what will happen, and leaves time to stop it.
fn announce(what: &str, seconds: u64) {
    println!("\n{what}\nCtrl+C stops it. It begins in {seconds} seconds.");
    std::thread::sleep(Duration::from_secs(seconds));
}

/// Only where somebody sits: the calls go to the session they are made in.
fn somebody_sits_here() -> Result<()> {
    match ours()?.locked() {
        Some(false) => Ok(()),
        _ => Err(Failure::new(
            "nobody sits at this session (over ssh this cannot be measured)",
            u32::MAX,
        )),
    }
}

fn limit_text(after: Option<Duration>) -> String {
    after.map_or("it did not come".to_owned(), |after| {
        format!("after {} ms", after.as_millis())
    })
}

/// Locks the screen, or takes this session off the screen, and follows it until somebody is back.
pub fn leave(report: &mut Report, disconnect: bool) {
    let result = somebody_sits_here().and_then(|()| {
        if disconnect {
            announce(
                "THIS SESSION WILL BE DISCONNECTED: the sign-in screen comes, and every program goes on running.\n\
                 Wait there ten seconds, then sign in again as the same user. A remote desktop ends; connect again.",
                10,
            );
        } else {
            announce(
                "THE SCREEN WILL BE LOCKED. Wait there ten seconds, then unlock it.",
                10,
            );
        }
        left(report, disconnect)
    });
    if let Err(failure) = result {
        report.not_measured("leaving the session and coming back", &failure.to_string());
    }
}

fn left(report: &mut Report, disconnect: bool) -> Result<()> {
    let window = made_anew(report)?;
    // The control: one that asked for nothing.
    let deaf = Window::hidden()?;
    let from = window::count();
    // SAFETY: nothing goes in, or the number of this session; what it does was announced.
    check(
        unsafe {
            if disconnect {
                WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, 0)
            } else {
                LockWorkStation()
            }
        },
        if disconnect {
            "WTSDisconnectSession"
        } else {
            "LockWorkStation"
        },
    )?;
    let gone = follow(&window, from, true, Duration::from_secs(30));
    report.check(
        "the window made anew is told, and the vault would lock",
        Ok((gone.after.is_some(), limit_text(gone.after))),
    );
    report.check(
        "asked, Windows says the same",
        Ok((gone.agreed.is_some(), limit_text(gone.agreed))),
    );
    if let Some((_, state)) = gone.all.iter().find(|(seen, _)| means(seen) == Some(true)) {
        report.tell(
            "asked in the moment the message came",
            &match state {
                Ok(state) => state.text(),
                Err(failure) => failure.to_string(),
            },
        );
    }
    println!("      … now it waits for you, ten minutes at most");
    let back = follow(
        &window,
        from + gone.all.len(),
        false,
        Duration::from_secs(600),
    );
    if back.after.is_none() && back.agreed.is_none() {
        report.not_measured("coming back", "nobody came back in time");
    } else {
        report.check(
            "coming back, an unlock is told by itself",
            Ok((back.after.is_some(), limit_text(back.after))),
        );
        report.check(
            "asked, Windows says the same (open)",
            Ok((back.agreed.is_some(), limit_text(back.agreed))),
        );
    }
    let strays = gone
        .all
        .iter()
        .chain(&back.all)
        .filter(|(seen, _)| seen.window == deaf.number())
        .count();
    report.check(
        "a window that asked for nothing is told nothing",
        Ok((strays == 0, format!("{strays} messages"))),
    );
    unregister(window.number())?;
    window.close()?;
    deaf.close()
}

/// Says what comes, whatever somebody does meanwhile: switching users, a remote desktop, sleep.
pub fn watch(report: &mut Report, seconds: u64) {
    println!("\n== whatever comes in {seconds} seconds");
    let result = made_anew(report).and_then(|window| {
        let from = window::count();
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut got = 0;
        // It alternates, so that it goes on after each message that was waited for.
        let mut locked = true;
        while Instant::now() < end {
            let rest = end.saturating_duration_since(Instant::now());
            let came = follow(&window, from + got, locked, rest);
            got += came.all.len();
            if came.after.is_some() {
                locked = !locked;
            }
        }
        report.tell("messages", &got.to_string());
        unregister(window.number())?;
        window.close()
    });
    if let Err(failure) = result {
        report.not_measured("whatever comes", &failure.to_string());
    }
}

// ---- signed out ----

fn file() -> PathBuf {
    std::env::temp_dir().join(format!("{MARK}-sign-out.txt"))
}

/// Takes the file of `sign_out` away; no error if there is none.
pub fn forget() -> std::io::Result<()> {
    match std::fs::remove_file(file()) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Signs the user out. This program ends with the session, so what comes is written into a file at once.
pub fn sign_out(report: &mut Report) {
    let result = somebody_sits_here().and_then(|()| -> Result<()> {
        announce(
            "YOU WILL BE SIGNED OUT, and every program of yours ends. SAVE EVERYTHING FIRST.\n\
             Nothing is forced: a program with unsaved work may hold it up, and then you decide.\n\
             Sign in again afterwards and run: ./run.sh sign-out-result",
            20,
        );
        forget().map_err(|error| Failure::of("the old result", &error))?;
        let log: File = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(file())
            .map_err(|error| Failure::of("a file for the result", &error))?;
        let window = made_anew(report)?;
        window::log_to(log);
        window::log("asked to sign out");
        // SAFETY: two numbers; what it does was announced.
        check(
            unsafe { ExitWindowsEx(EWX_LOGOFF, SHTDN_REASON_FLAG_PLANNED) },
            "ExitWindowsEx",
        )?;
        let start = Instant::now();
        let mut last = None;
        while start.elapsed() < Duration::from_secs(300) {
            if let Ok(state) = ours()
                && last != Some(state)
            {
                window::log(&format!("state {} {}", state.state, state.flags));
                last = Some(state);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(window);
        Err(Failure::new(
            "five minutes later the session still runs",
            u32::MAX,
        ))
    });
    if let Err(failure) = result {
        report.not_measured("signing out", &failure.to_string());
    }
}

/// Reads what `sign_out` wrote, and takes it away.
pub fn signed_out(report: &mut Report) {
    println!("\n== what came before the sign-out");
    let text = match std::fs::read_to_string(file()) {
        Ok(text) => text,
        Err(error) => {
            return report.not_measured(
                "signing out",
                &format!("there is no result; run --sign-out first ({error})"),
            );
        }
    };
    let (mut told, mut asked, mut ends, mut last) = (None, None, None, 0_u64);
    for line in text.lines() {
        let mut parts = line.split(' ');
        let Some(at) = parts.next().and_then(|at| at.parse::<u64>().ok()) else {
            continue;
        };
        last = at;
        let kind = parts.next();
        let mut number = || parts.next().and_then(|number| number.parse::<i64>().ok());
        match (kind, number(), number()) {
            (Some("message"), Some(message), Some(parameter)) => {
                let seen = Seen {
                    at: Instant::now(),
                    window: 0,
                    message: message as u32,
                    parameter: parameter as usize,
                };
                println!("      {at:>7} ms | message: {}", name(&seen));
                if means(&seen) == Some(true) {
                    told.get_or_insert(at);
                }
                if seen.message == WM_ENDSESSION && seen.parameter != 0 {
                    ends.get_or_insert(at);
                }
            }
            (Some("state"), Some(state), Some(flags)) => {
                let state = State {
                    state: state as i32,
                    flags: flags as i32,
                };
                println!("      {at:>7} ms | asked: {}", state.text());
                if state.locked() == Some(true) {
                    asked.get_or_insert(at);
                }
            }
            _ => println!(
                "      {at:>7} ms | {}",
                line.split_once(' ').map_or("", |(_, rest)| rest)
            ),
        }
    }
    let after = |at: Option<u64>| at.map_or("never".to_owned(), |at| format!("after {at} ms"));
    report.check(
        "the program is told of the sign-out while it still runs",
        Ok((
            told.is_some(),
            format!("{}; it lived {last} ms", after(told)),
        )),
    );
    report.tell("\"the session ends\" came", &after(ends));
    report.tell("asked, Windows said locked", &after(asked));
    if let Err(error) = forget() {
        report.tell("the file with the result stays", &error.to_string());
    }
}
