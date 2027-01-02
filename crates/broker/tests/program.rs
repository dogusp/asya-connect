//! Proxy commands that really run: what they get, what they say, and that they end.
//!
//! This binary plays the program too: it starts itself again as one. Before its first scenario it also
//! starts itself once with variables in its environment that no program may get.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a harness-less test reports on stderr, and its programs talk on both"
)]

#[allow(
    dead_code,
    unused_imports,
    reason = "what the other two need of it is not needed here"
)]
mod common;
#[cfg_attr(unix, path = "program/unix.rs")]
#[cfg_attr(windows, path = "program/windows.rs")]
mod system;

use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use asya_connect_broker::{
    ProgramExit, ProxyCommand, ProxyCommandError, Relays, RunningProxy, Tokens, run_proxy,
};
use asya_connect_ipc::{ServerStream, StreamKind};
use common::{TestResult, block_on};
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};

/// Set in the process that runs the scenarios.
const PREPARED: &str = "ASYA_CONNECT_PROGRAM_TEST";
const TOKEN: &str = "XDG_ACTIVATION_TOKEN";
const KEPT: &str = "PROXY_TEST_KEPT";

/// A user name that a shell, or a careless way to start a program, would take apart.
const ODD_USER: &str = "a b\"c' $(x) %h\\";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(at) = args.iter().position(|arg| arg == "--role") {
        return match role(&args[at + 1..]) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("program: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if std::env::var_os(PREPARED).is_none() {
        let status = std::env::current_exe().and_then(|this| {
            Command::new(this)
                .args(&args)
                .env(PREPARED, "1")
                .env(TOKEN, "made-up")
                .env(KEPT, "kept")
                .status()
        });
        return match status {
            Ok(status) if status.success() => ExitCode::SUCCESS,
            Ok(_) => ExitCode::FAILURE,
            Err(error) => {
                eprintln!("program: {error}");
                ExitCode::FAILURE
            }
        };
    }
    common::main(
        "program",
        &[
            ("bytes_lines_and_the_end", bytes_lines_and_the_end),
            ("it_gets_nothing_of_ours", it_gets_nothing_of_ours),
            (
                "it_gets_the_limit_of_open_files_that_we_had",
                it_gets_the_limit_of_open_files_that_we_had,
            ),
            (
                "one_that_does_not_want_to_end_is_ended",
                one_that_does_not_want_to_end_is_ended,
            ),
            ("it_ends_with_the_runtime", it_ends_with_the_runtime),
            (
                "one_that_cannot_be_started_is_an_error",
                one_that_cannot_be_started_is_an_error,
            ),
        ],
    )
}

// --- The program ---------------------------------------------------------------------------------

fn role(args: &[String]) -> Result<ExitCode, Box<dyn std::error::Error>> {
    match args.first().map(String::as_str) {
        // Sends back what it gets, until that ends.
        Some("echo") => {
            eprint!(
                "connected\r\nbad \x1b[31m\u{202e}red\n\n{}",
                "x".repeat(600)
            );
            std::io::copy(&mut std::io::stdin().lock(), &mut std::io::stdout().lock())?;
            Ok(ExitCode::from(7))
        }
        // Says what it was given.
        Some("look") => {
            for arg in &args[1..] {
                println!("argument {arg}");
            }
            println!("folder {}", std::fs::canonicalize(".")?.display());
            for (name, value) in std::env::vars_os() {
                let name = name.to_string_lossy().to_ascii_uppercase();
                if name.starts_with("ASYA_CONNECT_") || [TOKEN, KEPT].contains(&name.as_str()) {
                    println!("variable {name}={}", value.to_string_lossy());
                }
            }
            println!("ready");
            // Until its input ends.
            std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink())?;
            Ok(ExitCode::SUCCESS)
        }
        // Says how many files it may have open.
        Some("limit") => {
            println!("{}", system::open_files());
            println!("ready");
            std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink())?;
            Ok(ExitCode::SUCCESS)
        }
        // Does not end when its input does nor when it is asked to, and has a helper that is the same.
        Some("stubborn") => {
            system::do_not_end_when_asked()?;
            let file = args.get(1).ok_or("no file")?;
            let _helper = Command::new(std::env::current_exe()?)
                .args(["--role", "tick", file])
                .spawn()?;
            std::thread::sleep(Duration::from_secs(60));
            Ok(ExitCode::SUCCESS)
        }
        // Shows that it lives: a byte in a file, again and again.
        Some("tick") => {
            let mut file = std::fs::File::options()
                .append(true)
                .open(args.get(1).ok_or("no file")?)?;
            println!("ready");
            for _ in 0..1200 {
                file.write_all(b".")?;
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("no such role: {other:?}").into()),
    }
}

// --- The scenarios -------------------------------------------------------------------------------

async fn soon<F: Future>(what: F) -> Result<F::Output, &'static str> {
    tokio::time::timeout(Duration::from_secs(20), what)
        .await
        .map_err(|_| "it hangs")
}

/// This binary in a role. What follows is part of the command and may have tokens.
fn command(role: &str) -> Result<ProxyCommand, Box<dyn std::error::Error>> {
    let this = std::env::current_exe()?;
    let this = this.to_str().ok_or("a path that is no text")?;
    let tokens = Tokens {
        host: "web-01.example.internal",
        typed: "web-01",
        port: 2222,
        user: ODD_USER,
        alias: None,
    };
    let command = format!("\"{}\" --role {role}", this.replace('%', "%%"));
    Ok(ProxyCommand::new(&command, &tokens)?)
}

/// Starts it, with the way carried. The worker's end, and the program.
fn start(
    command: &ProxyCommand,
    home: &Path,
    relays: &mut Relays,
) -> Result<(ServerStream, RunningProxy), Box<dyn std::error::Error>> {
    let (handover, way, running) = run_proxy(command, home)?;
    if handover.kind != StreamKind::Relayed {
        return Err("it is no server".into());
    }
    relays.start_way(way)?;
    Ok((handover.handles.into_stream_of(handover.kind)?, running))
}

/// Reads until the program says that it is ready. What it said before.
async fn until_ready(worker: &mut ServerStream) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut said = Vec::new();
    while !said.ends_with(b"ready\n") {
        if soon(worker.read_buf(&mut said)).await?? == 0 {
            return Err("it ended before it was ready".into());
        }
    }
    let said = String::from_utf8(said)?;
    Ok(said
        .lines()
        .filter(|line| *line != "ready")
        .map(str::to_owned)
        .collect())
}

fn bytes_lines_and_the_end() -> TestResult {
    block_on(async {
        let home = tempfile::tempdir()?;
        let mut relays = Relays::default();
        let (worker, mut running) = start(&command("echo")?, home.path(), &mut relays)?;
        // More than every pipe and block between them holds.
        let sent: Vec<u8> = (0..700_000_u32).map(|n| (n * 31 % 251) as u8).collect();
        let (mut from, mut to) = split(worker);
        let mut got = Vec::new();
        let (written, read) = soon(async {
            tokio::join!(
                async {
                    to.write_all(&sent).await?;
                    to.shutdown().await
                },
                from.read_to_end(&mut got)
            )
        })
        .await?;
        written?;
        read?;
        if got != sent {
            return Err(format!("{} bytes of {} came back", got.len(), sent.len()).into());
        }
        for _ in 0..2 {
            let exit = soon(running.exited()).await?;
            if exit != ProgramExit::Code(7) {
                return Err(format!("it ended with {exit:?}").into());
            }
        }
        let mut lines = Vec::new();
        while let Some(line) = soon(running.next_line()).await? {
            lines.push(line);
        }
        if lines != ["connected", "bad \u{241b}[31mred", "x".repeat(500).as_str()] {
            return Err(format!("it said {lines:?}").into());
        }
        Ok(())
    })?
}

fn it_gets_nothing_of_ours() -> TestResult {
    block_on(async {
        let home = tempfile::tempdir()?;
        let mut relays = Relays::default();
        // Something that every careless start would hand on.
        let (mut open, held) = std::io::pipe()?;
        system::let_it_be_inherited(&held)?;
        let (mut worker, _running) = start(
            &command("look %r 'x  y' [%h]:%p ''")?,
            home.path(),
            &mut relays,
        )?;
        let said = until_ready(&mut worker).await?;
        let wanted = [
            format!("argument {ODD_USER}"),
            "argument x  y".to_owned(),
            "argument [web-01.example.internal]:2222".to_owned(),
            "argument ".to_owned(),
            format!("folder {}", home.path().canonicalize()?.display()),
            format!("variable {KEPT}=kept"),
        ];
        if said != wanted {
            return Err(format!("it was given {said:#?}").into());
        }
        // The program lives. If it had this end too, the other would not read its end.
        drop(held);
        let read = tokio::task::spawn_blocking(move || open.read(&mut [0]));
        if soon(read).await??? != 0 {
            return Err("nobody wrote anything".into());
        }
        Ok(())
    })?
}

/// The application raises its own limit, and a program has the one from before. Windows has none.
fn it_gets_the_limit_of_open_files_that_we_had() -> TestResult {
    block_on(async {
        let home = tempfile::tempdir()?;
        let mut relays = Relays::default();
        let before = system::lower_and_raise_open_files()?;
        let (mut worker, _running) = start(&command("limit")?, home.path(), &mut relays)?;
        let said = until_ready(&mut worker).await?;
        if said != [before.as_str()] {
            return Err(format!("it may open {said:?}, not {before}").into());
        }
        Ok(())
    })?
}

fn one_that_does_not_want_to_end_is_ended() -> TestResult {
    block_on(async {
        let home = tempfile::tempdir()?;
        let file = tempfile::NamedTempFile::new()?;
        let mut relays = Relays::default();
        let (mut worker, running) = start(&stubborn(file.path())?, home.path(), &mut relays)?;
        until_ready(&mut worker).await?;
        let asked = Instant::now();
        drop(running);
        // Both it and its helper have the other end of this.
        let mut rest = Vec::new();
        soon(worker.read_to_end(&mut rest)).await??;
        // It had its time first.
        if asked.elapsed() < Duration::from_millis(1900) {
            return Err(format!("ended after {:?}", asked.elapsed()).into());
        }
        has_ended(file.path())
    })?
}

fn it_ends_with_the_runtime() -> TestResult {
    let home = tempfile::tempdir()?;
    let file = tempfile::NamedTempFile::new()?;
    let running = block_on(async {
        let mut relays = Relays::default();
        let (mut worker, running) = start(&stubborn(file.path())?, home.path(), &mut relays)?;
        until_ready(&mut worker).await?;
        Ok::<_, Box<dyn std::error::Error>>(running)
    })??;
    // The runtime is gone, and this is still there.
    has_ended(file.path())?;
    drop(running);
    Ok(())
}

fn stubborn(file: &Path) -> Result<ProxyCommand, Box<dyn std::error::Error>> {
    let file = file.to_str().ok_or("a path that is no text")?;
    command(&format!("stubborn \"{}\"", file.replace('%', "%%")))
}

/// The helper writes no more, and nothing is left to be collected.
fn has_ended(file: &Path) -> TestResult {
    let start = Instant::now();
    let mut length = std::fs::metadata(file)?.len();
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let now = std::fs::metadata(file)?.len();
        if now == length && system::no_child_is_left() {
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(10) {
            return Err("it still runs, or was not collected".into());
        }
        length = now;
    }
}

fn one_that_cannot_be_started_is_an_error() -> TestResult {
    block_on(async {
        let home = tempfile::tempdir()?;
        let program = home.path().join("proxy.exe");
        let text = program.to_str().ok_or("a path that is no text")?;
        let tokens = Tokens {
            host: "web-01",
            typed: "web-01",
            port: 22,
            user: "maria",
            alias: None,
        };
        let command = ProxyCommand::new(&format!("\"{}\"", text.replace('%', "%%")), &tokens)?;
        // It is looked for only now.
        match run_proxy(&command, home.path()) {
            Err(ProxyCommandError::NotFound { .. }) => {}
            other => return Err(format!("expected no such program, got {other:?}").into()),
        }
        // One that may be run, as far as anybody can see, and cannot: its interpreter is missing, and for
        // Windows it is no program. The copy is made for its mode.
        std::fs::copy(std::env::current_exe()?, &program)?;
        std::fs::write(&program, "#!/no/such/interpreter\n")?;
        match run_proxy(&command, home.path()) {
            Err(ProxyCommandError::Start { .. }) => {}
            other => return Err(format!("expected that it does not start, got {other:?}").into()),
        }
        if system::no_child_is_left() {
            Ok(())
        } else {
            Err("something was started".into())
        }
    })?
}
