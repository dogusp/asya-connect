//! The locked worker of W3: gets two pipes for each job, and does it with tokio.
#![cfg(windows)]

use std::os::windows::io::RawHandle;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::sync::mpsc::unbounded_channel;
use windows_lock::lock::{Arguments, EXIT_ARGUMENTS, EXIT_NO_STARTER, Line, hygiene, lock, tell};
use windows_lock::pipe::Pipe;
use windows_lock::win::{Failure, Result};
use windows_relay::{Job, work};

static CHANNEL: OnceLock<Pipe> = OnceLock::new();

/// Longer than any job may take; the main process ends us before that.
const PATIENCE: Duration = Duration::from_secs(3600);

fn say(kind: &str, name: &str, result: Result<(bool, String)>) {
    if let Some(channel) = CHANNEL.get() {
        tell(channel, &Line::of(name, result).to_wire(kind));
    }
}

fn main() {
    let crash_reports = hygiene();
    // SAFETY: the starter started us, and this is the only call.
    let Some(arguments) = (unsafe { Arguments::take() }) else {
        std::process::exit(EXIT_ARGUMENTS)
    };
    let Arguments {
        channel, layers, ..
    } = arguments;
    let _ = CHANNEL.set(channel);
    if let Some(channel) = CHANNEL.get() {
        tell(channel, &crash_reports.to_wire("fact"));
    }
    // The generator of the standard library, which tokio's seed comes from too, asks the system once
    // (PORT.md section 2): a map with a random key wakes it.
    std::hint::black_box(std::collections::HashMap::<u8, u8>::new());
    lock(&layers, &mut |line| {
        say("fact", &line.name.clone(), as_result(line))
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            say(
                "ready",
                "a tokio runtime",
                Err(Failure::of("Builder::build", &error)),
            );
            std::process::exit(EXIT_NO_STARTER);
        }
    };
    say("ready", "ready", Ok((true, String::new())));

    // The channel is read by a thread of its own, so that the runtime always looks at its completion port:
    // mio closes a pipe's end only there, after the last write is really done.
    let (send, mut jobs) = unbounded_channel();
    std::thread::spawn(move || {
        while let Some(line) = CHANNEL.get().and_then(read_line) {
            if send.send(line).is_err() {
                return;
            }
        }
    });
    runtime.block_on(async {
        while let Some(line) = jobs.recv().await {
            let result = one(&line).await;
            say("done", "the worker's end", result);
        }
    });
}

fn as_result(line: Line) -> Result<(bool, String)> {
    match line.code {
        Some(code) => Err(Failure::new(line.text, code)),
        None => Ok((line.good, line.text)),
    }
}

/// A line of the main process; none when it has closed the channel.
fn read_line(channel: &Pipe) -> Option<String> {
    let mut line = Vec::new();
    loop {
        let mut one = [0_u8; 1];
        match channel.read(&mut one, PATIENCE) {
            Ok(1) if one[0] == b'\n' => return String::from_utf8(line).ok(),
            Ok(1) => line.push(one[0]),
            _ => return None,
        }
    }
}

/// `letter number down up`
async fn one(line: &str) -> Result<(bool, String)> {
    let bad = || Failure::new(format!("the line \"{line}\" cannot be read"), u32::MAX);
    let mut words = line.split(' ');
    let job = words
        .next()
        .and_then(|word| word.chars().next())
        .and_then(Job::of)
        .ok_or_else(bad)?;
    let mut number = || {
        words
            .next()
            .and_then(|word| word.parse::<u64>().ok())
            .ok_or_else(bad)
    };
    let (count, down, up) = (number()?, number()? as usize, number()? as usize);
    let pipe = |handle: usize, step: &'static str| {
        // SAFETY: an overlapped handle of a pipe that the main process copied into us for this job; tokio
        // owns it from here on.
        unsafe { NamedPipeClient::from_raw_handle(handle as RawHandle) }
            .map_err(|error| Failure::of(step, &error))
    };
    let down = pipe(down, "tokio takes the reading end")?;
    let up = pipe(up, "tokio takes the writing end")?;
    work(job, count, down, up)
        .await
        .map_err(|error| Failure::of("the job", &error))
}
