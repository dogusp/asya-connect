//! The worker of W1. The starter says what it is to do:
//!
//!   --mode=needs     take the lock to the letter, then use everything a worker needs
//!   --mode=attacks   take the lock, then try what must not work
//!   --mode=idle      take the lock, start a second thread and wait: "another worker"
//!   --mode=threads   the same with one more thread, from before the lock
//!   --mode=spin      take the lock and compute, without looking at the channel: is it ended from outside?
//!
//! `--preload=yes`: what the attacks use is loaded, and the registry was read, before the lock.
#![cfg(windows)]

mod attacks;
mod needs;

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_lock::layers::WARM_UP;
use windows_lock::lock::{
    Arguments, EXIT_ARGUMENTS, EXIT_NO_STARTER, EXIT_PANIC, Line, PATIENCE, hygiene, lock, tell,
};
use windows_lock::pipe::Pipe;
use windows_lock::win::{Failure, Result};
use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

static CHANNEL: OnceLock<Pipe> = OnceLock::new();

/// What the starter tells us after the lock: names and values.
pub type Settings = HashMap<String, String>;

pub fn say(kind: &str, line: &Line) {
    if let Some(channel) = CHANNEL.get() {
        tell(channel, &line.to_wire(kind));
    }
}

fn main() {
    let crash_reports = hygiene();
    // SAFETY: the starter started us, and this is the only call.
    let Some(arguments) = (unsafe { Arguments::take() }) else {
        std::process::exit(EXIT_ARGUMENTS)
    };
    let mode = arguments.value("--mode").unwrap_or_default().to_owned();
    let preload = arguments.value("--preload").is_some();
    let Arguments {
        channel, layers, ..
    } = arguments;
    let _ = CHANNEL.set(channel);
    std::panic::set_hook(Box::new(|what| {
        say(
            "panic",
            &Line::of("the worker panicked", Ok((false, what.to_string()))),
        );
        std::process::exit(EXIT_PANIC);
    }));
    say("fact", &crash_reports);
    if layers.has(WARM_UP) {
        say("fact", &Line::of("warm-up", warm_up()));
    }
    if preload {
        attacks::preload();
    }
    if mode == "threads" {
        one_more_thread("before the lock");
    }
    lock(&layers, &mut |line| say("fact", &line));
    if mode == "threads" || mode == "idle" {
        one_more_thread("after the lock");
    }
    say("ready", &Line::of("ready", Ok((true, String::new()))));

    match mode.as_str() {
        "needs" => needs::run(&settings()),
        "attacks" => attacks::run(&settings()),
        "spin" => spin(),
        _ => wait_for_the_end(),
    }
    say("done", &Line::of("done", Ok((true, String::new()))));
}

/// PORT.md section 2: what some libraries ask the system for once, and remember.
fn warm_up() -> Result<(bool, String)> {
    let mut random = [0_u8; 32];
    getrandom::fill(&mut random).map_err(|_| Failure::new("getrandom", u32::MAX))?;
    aws_lc_rs::rand::fill(&mut random).map_err(|_| Failure::new("aws-lc-rs", u32::MAX))?;
    let processors = std::thread::available_parallelism()
        .map_err(|error| Failure::of("available_parallelism", &error))?;
    let mut name = [0_u16; 85];
    // SAFETY: room for LOCALE_NAME_MAX_LENGTH units.
    if unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), name.len() as i32) } == 0 {
        return Err(Failure::last("GetUserDefaultLocaleName"));
    }
    Ok((true, format!("{processors} processors")))
}

/// One line `settings`, then `name=value` with tabs between.
fn settings() -> Settings {
    // The channel reads through a shared reference, so the rest of a line is kept here.
    let line = CHANNEL.get().and_then(read_line);
    let Some(line) = line else {
        std::process::exit(EXIT_NO_STARTER)
    };
    line.split('\t')
        .filter_map(|one| one.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

fn read_line(channel: &Pipe) -> Option<String> {
    let end = Instant::now() + PATIENCE;
    let mut line = Vec::new();
    loop {
        let mut one = [0_u8; 1];
        match channel.read(&mut one, end.saturating_duration_since(Instant::now())) {
            Ok(1) if one[0] == b'\n' => return String::from_utf8(line).ok(),
            Ok(1) => line.push(one[0]),
            _ => return None,
        }
    }
}

/// A thread that does nothing, and its number to the starter, who asks what others may do with it.
fn one_more_thread(when: &str) {
    let (number, heard) = std::sync::mpsc::channel();
    let started = std::thread::Builder::new().spawn(move || {
        // SAFETY: a number of this thread.
        let _ = number.send(unsafe { GetCurrentThreadId() });
        loop {
            std::thread::park();
        }
    });
    let result = started
        .map_err(|error| Failure::of("CreateThread", &error))
        .and_then(|_| {
            heard
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| Failure::new("the new thread says nothing", u32::MAX))
        });
    say(
        "thread",
        &Line::of(when, result.map(|number| (true, number.to_string()))),
    );
}

fn wait_for_the_end() {
    // The starter closes the channel when it has finished; that is also how a worker learns of its end.
    if let Some(channel) = CHANNEL.get() {
        let _ = channel.read(&mut [0_u8; 1], Duration::from_secs(300));
    }
    std::process::exit(0);
}

fn spin() {
    let end = Instant::now() + Duration::from_secs(30);
    let mut number = 1_u64;
    while Instant::now() < end {
        for _ in 0..1_000_000 {
            number = std::hint::black_box(
                number
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1),
            );
        }
    }
    std::process::exit(0);
}
