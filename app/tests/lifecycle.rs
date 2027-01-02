//! The program itself, on a screen (`common/screen.rs`) and apart from the user's: it becomes the one
//! that runs, a second start hands over and exits, a link only brings the window to the front, and
//! SIGTERM closes the window cleanly, after which the next start opens one of its own.
//!
//! Not on Windows: a program cannot be given other folders there than the user's, so this would open
//! the user's own Asya Connect. What of it can be kept apart is in `tests/desktop_apart.rs`.

#![cfg(unix)]

mod common;

#[cfg_attr(target_os = "linux", path = "lifecycle/linux.rs")]
#[cfg_attr(target_os = "macos", path = "lifecycle/macos.rs")]
mod sys;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::TestResult;
use common::screen::Screen;
use rustix::process::{Pid, Signal, kill_process};
use sys::Apart;

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

/// How long anything here may take.
const PROMPTLY: Duration = Duration::from_secs(20);

/// An Asya Connect, killed if the test ends early, and its log, line by line as it comes.
struct Program {
    child: Child,
    log: mpsc::Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

impl Drop for Program {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Program {
    fn start(screen: &Screen, apart: &Apart, arguments: &[&str]) -> AnyResult<Self> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_asya-connect"));
        screen.place(&mut command)?;
        apart.place(&mut command);
        let mut child = command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let stderr = child.stderr.take().ok_or("no stderr")?;
        let (lines, log) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            log,
            reader: Some(reader),
        })
    }

    /// Waits for a line of the log with `words` in it and returns it.
    fn says(&self, words: &str) -> AnyResult<String> {
        let deadline = Instant::now() + PROMPTLY;
        let mut before = String::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .log
                .recv_timeout(left)
                .map_err(|_| format!("the log never said {words:?}:\n{before}"))?;
            if line.contains(words) {
                return Ok(line);
            }
            before.push_str(&line);
            before.push('\n');
        }
    }

    fn wait(&mut self) -> AnyResult<ExitStatus> {
        let deadline = Instant::now() + PROMPTLY;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() > deadline {
                return Err("Asya Connect did not exit in time".into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Asks it to end and waits; the rest of its log.
    fn terminate(&mut self) -> AnyResult<(ExitStatus, String)> {
        kill_process(Pid::from_child(&self.child), Signal::TERM)?;
        self.ended()
    }

    /// Waits for its end; the rest of its log.
    fn ended(&mut self) -> AnyResult<(ExitStatus, String)> {
        let status = self.wait()?;
        if let Some(reader) = self.reader.take() {
            reader.join().map_err(|_| "the log reader panicked")?;
        }
        Ok((status, self.log.try_iter().collect::<Vec<_>>().join("\n")))
    }
}

#[test]
fn starts_hands_over_and_ends_cleanly_on_sigterm() -> TestResult {
    let screen = Screen::open()?;
    let apart = Apart::start()?;
    let mut first = Program::start(&screen, &apart, &[])?;
    first.says("the window is open")?;

    let mut second = Program::start(&screen, &apart, &[])?;
    assert!(
        second.wait()?.success(),
        "the second start hands over and exits"
    );
    first.says("a later start asked for the window")?;

    let mut third = Program::start(
        &screen,
        &apart,
        &["--", "ssh://user:secret@host.example:2222"],
    )?;
    assert!(third.wait()?.success(), "a link is handed over too");
    let line = first.says("links for the connect dialog")?;
    assert!(!line.contains("secret"), "{line}");
    assert!(!line.contains("host.example"), "{line}");
    assert!(first.child.try_wait()?.is_none(), "the first keeps running");

    kill_process(Pid::from_child(&first.child), Signal::TERM)?;
    first.says("SIGTERM: Asya Connect is quitting")?;
    first.says("a later start waits from now on")?;
    // Started while the first may still be closing: it waits for it, and opens a window of its own.
    let mut next = Program::start(&screen, &apart, &[])?;
    let (status, log) = first.ended()?;
    assert!(
        status.success(),
        "SIGTERM closes the window like its Close button: {status}\n{log}"
    );

    // What the next start reads was written before it could begin.
    let place = |words: &str| {
        log.find(words)
            .ok_or(format!("no {words:?} in the log:\n{log}"))
    };
    assert!(
        place("the sources are closed")? < place("the next start opens a window of its own")?,
        "{log}"
    );

    next.says("the window is open")?;
    assert!(next.terminate()?.0.success());
    Ok(())
}
