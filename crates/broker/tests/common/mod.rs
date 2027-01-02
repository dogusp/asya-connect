//! What both harness-less test binaries share: a small runner (filters by substring like libtest,
//! `--list`, a watchdog), the resolver of this system, and the count of what is open.

#![allow(clippy::print_stderr, reason = "a harness-less test reports on stderr")]

use std::process::ExitCode;
use std::time::Duration;

#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "others.rs")]
pub(crate) mod system;
pub(crate) use system::resolver;

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A named scenario.
pub(crate) type Scenario = (&'static str, fn() -> TestResult);

/// Runs the binary: a helper role if the broker started it as one (Linux), the scenarios otherwise.
pub(crate) fn main(binary: &str, scenarios: &[Scenario]) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = system::play_a_role(&args) {
        return code;
    }
    if args.iter().any(|a| a == "--list") {
        for (name, _) in scenarios {
            eprintln!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    // A hung scenario must fail the run, not stall it.
    let binary_name = binary.to_owned();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(120));
        eprintln!("{binary_name}: timed out after 120 s");
        std::process::exit(1);
    });
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if let Ok(None) = open_handles() {
        eprintln!("{binary}: NOT TESTED on this system: whether handles are left open");
    }
    let (mut ran, mut failed) = (0, 0);
    for (name, scenario) in scenarios {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        ran += 1;
        match scenario() {
            Ok(()) => eprintln!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                eprintln!("test {name} ... FAILED: {e}");
            }
        }
    }
    eprintln!("{binary}: {} passed, {failed} failed", ran - failed);
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// A current-thread runtime with I/O and time, as the main process's.
pub(crate) fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, std::io::Error> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future))
}

/// How many descriptors this process has open; `None` on Windows, where the system's own threads
/// open and close handles at any time.
pub(crate) fn open_handles() -> Result<Option<usize>, std::io::Error> {
    if cfg!(windows) {
        return Ok(None);
    }
    // Linux has this name too, for `/proc/self/fd`.
    Ok(Some(std::fs::read_dir("/dev/fd")?.count()))
}
