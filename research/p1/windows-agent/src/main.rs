//! W6 of docs/PORT.md: what the desktop's half of the Windows port rests on.
//!
//!   windows-agent                silent: agents' pipes and their owners, paths that leave the pipes, pipes of
//!                                our own, what Windows says of the session, the helper's start
//!   windows-agent --dialog       shows a window and two file dialogs; the helper is killed, then hung
//!   windows-agent --lock-screen  locks the screen
//!   windows-agent --disconnect   takes the session off the screen
//!   windows-agent --sign-out     signs the user out; afterwards `sign-out-result`
//!   windows-agent --watch=N      says for N seconds what Windows tells of the session
//!   windows-agent cleanup        takes away what a run that was killed left behind
//!
//! One of them at a time. Exit code: 0 as designed, 1 not, 2 something could not be measured.
#![cfg(windows)]

mod agents;
mod dialog;
mod pipes;
mod report;
mod session;
mod start;
mod system;
mod window;

use std::process::ExitCode;
use std::time::Duration;

use report::Report;
use windows_lock::token::{self, PROCESS_TOKEN};
use windows_lock::win;
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};

enum Command {
    Silent,
    Dialog,
    LockScreen,
    Disconnect,
    SignOut,
    SignOutResult,
    Watch(u64),
    Cleanup,
    /// For ourselves: what the start tries, and the program that shows the dialog.
    Hello,
    Help {
        owner: isize,
        hang: Option<u32>,
    },
}

fn command(arguments: &[String]) -> Option<Command> {
    let value = |argument: &str, name: &str| argument.strip_prefix(name)?.parse::<u32>().ok();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    Some(match arguments.as_slice() {
        [] => Command::Silent,
        ["--dialog"] => Command::Dialog,
        ["--lock-screen"] => Command::LockScreen,
        ["--disconnect"] => Command::Disconnect,
        ["--sign-out"] => Command::SignOut,
        ["sign-out-result"] => Command::SignOutResult,
        ["cleanup"] => Command::Cleanup,
        ["helper-hello"] => Command::Hello,
        ["helper-dialog", owner, rest @ ..] => Command::Help {
            owner: owner.strip_prefix("--owner=")?.parse().ok()?,
            hang: match rest {
                [] => None,
                [hang] => Some(value(hang, "--hang=")?),
                _ => return None,
            },
        },
        [watch] => Command::Watch(value(watch, "--watch=")?.into()),
        _ => return None,
    })
}

fn main() -> ExitCode {
    // No dialog about errors from us or from anything we start, which inherits this.
    // SAFETY: a setting of this process.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = command(&arguments) else {
        eprintln!("what is {arguments:?}? See the first lines of src/main.rs");
        return ExitCode::from(2);
    };
    // Every wait has its own limit; this is for what nobody thought of.
    let limit = match command {
        Command::Watch(seconds) => seconds + 60,
        _ => 20 * 60,
    };
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(limit));
        println!("RESULT: not measured to the end, the time is over");
        std::process::exit(2);
    });
    let mut report = Report::default();
    match command {
        Command::Hello => return ExitCode::from(start::HELLO),
        Command::Help { owner, hang } => return ExitCode::from(dialog::help(owner, hang)),
        Command::Cleanup => {
            let result = start::clean().and_then(|()| session::forget());
            return match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    println!("not cleaned up: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Command::Silent => silent(&mut report),
        Command::Dialog => dialog::run(&mut report),
        Command::LockScreen => session::leave(&mut report, false),
        Command::Disconnect => session::leave(&mut report, true),
        Command::SignOut => session::sign_out(&mut report),
        Command::SignOutResult => session::signed_out(&mut report),
        Command::Watch(seconds) => session::watch(&mut report, seconds),
    }
    ExitCode::from(report.end())
}

fn silent(report: &mut Report) {
    match win::windows() {
        Ok(windows) => {
            let [major, minor, build] = windows.version;
            println!("Windows {major}.{minor}.{build}");
        }
        Err(failure) => report.not_measured("which Windows this is", &failure.to_string()),
    }
    // The user is asked by SID, which the product compares with.
    match token::user(PROCESS_TOKEN) {
        Ok(user) => {
            agents::run(report, &user);
            pipes::run(report, &user);
        }
        Err(failure) => report.not_measured("who the user is", &failure.to_string()),
    }
    session::run(report);
    session::messages(report);
    start::run(report);
}
