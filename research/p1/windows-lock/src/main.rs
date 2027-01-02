//! W1 of docs/PORT.md: the whole lock of section 3.2 in one program.
//!
//!   windows-lock [run]      the lock to the letter: what the system says, what still works, every attack
//!                           beside its control, a main process that is killed, a main process in a job
//!   windows-lock each       every part of the lock alone, and the whole lock without each part
//!   windows-lock as-user …  the same as an ordinary user made for it (needs an administrator)
//!   windows-lock list       the names of the parts
//!   windows-lock cleanup    takes away what a run that was killed left behind
//!
//! Switches: --only=a,b   --without=a,b   (for `run`: this lock instead of the whole one)
//!           --fixtures   a resolver of our own and a FAT disk (needs an administrator)
//!           --clipboard  put a text into the clipboard first, and try to empty it
//!           --minutes=N  end everything after N minutes (30)
//!
//! Exit code: 0 the lock holds and the worker works, 1 it does not, 2 it could not be measured.
#![cfg(windows)]

mod bench;
mod fixtures;
mod handles;
mod imports;
mod user;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bench::{Attacks, Bench, Needs, Outcome, compare};
use fixtures::{Admin, Fixtures};
use windows_lock::container::Container;
use windows_lock::layers::{JOB, Layers, MITIGATIONS, PARTS};
use windows_lock::lock::Line;
use windows_lock::spawn::{Program, job};
use windows_lock::win::{Failure, Result, Sid, check, describe, own, raw};
use windows_lock::{token, win};
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Security::{
    CheckTokenMembership, TokenElevation, TokenIntegrityLevel, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOBOBJECT_BASIC_UI_RESTRICTIONS, JobObjectBasicUIRestrictions,
    QueryInformationJobObject,
};
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};

/// Fixed, so that `cleanup` finds it. Not the product's name: the product's container is not ours to delete.
const CONTAINER_NAME: &str = "io.github.dogusp.AsyaConnect.measure.w1";

struct Options {
    command: String,
    layers: Option<Layers>,
    fixtures: bool,
    clipboard: bool,
    minutes: u64,
    zone: Option<String>,
    fat: Option<String>,
    extra: Option<String>,
}

fn options(arguments: &[String]) -> std::result::Result<Options, String> {
    let mut found = Options {
        command: "run".to_owned(),
        layers: None,
        fixtures: false,
        clipboard: false,
        minutes: 30,
        zone: None,
        fat: None,
        extra: None,
    };
    for (at, argument) in arguments.iter().enumerate() {
        let (name, value) = argument.split_once('=').unwrap_or((argument, ""));
        match name {
            "--only" => found.layers = Some(Layers::only(value.split(','))?),
            "--without" => found.layers = Some(Layers::without(value.split(','))?),
            "--fixtures" => found.fixtures = true,
            "--clipboard" => found.clipboard = true,
            "--minutes" => found.minutes = value.parse().map_err(|_| "--minutes=N")?,
            // For ourselves: what the administrator's half made, and the small programs of `killed` and `in_a_job`.
            "--zone" => found.zone = Some(value.to_owned()),
            "--fat" => found.fat = Some(value.to_owned()),
            "--extra" => found.extra = Some(value.to_owned()),
            _ if at == 0 && !name.starts_with('-') => found.command = name.to_owned(),
            _ => return Err(format!("what is \"{argument}\"?")),
        }
    }
    Ok(found)
}

fn main() -> ExitCode {
    // No dialog from us or from anything we start, which inherits this.
    // SAFETY: a setting of this process.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let as_user = arguments.first().is_some_and(|first| first == "as-user");
    let options = match options(&arguments[usize::from(as_user)..]) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let minutes = options.minutes;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(minutes * 60));
        println!("RESULT: not measured to the end, {minutes} minutes are over");
        // Our workers end with us, as their job does. What only `cleanup` can take away stays.
        std::process::exit(2);
    });
    let result = match options.command.as_str() {
        _ if as_user => as_ordinary_user(&options, &arguments[1..]),
        "list" => {
            list();
            Ok(true)
        }
        "cleanup" => cleanup(),
        "middle" => middle(&options),
        "in-job" => inside_a_job(&options),
        "run" | "each" => measure(&options),
        other => Err(format!("there is no command \"{other}\"")),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            println!("RESULT: not measured: {error}");
            ExitCode::from(2)
        }
    }
}

fn list() {
    for (name, what) in PARTS {
        println!("{name:20} {what}");
    }
    for one in MITIGATIONS {
        println!("{:20} mitigation policy, bits {:#x}", one.name, one.bits);
    }
}

fn cleanup() -> std::result::Result<bool, String> {
    let mut errors = fixtures::clean();
    errors.extend(user::remove().iter().map(Failure::to_string));
    errors.extend(
        Container::remove(CONTAINER_NAME)
            .err()
            .map(|failure| failure.to_string()),
    );
    for error in &errors {
        println!("not cleaned up: {error}");
    }
    Ok(errors.is_empty())
}

/// The worker and the unsigned library, beside this program or where cargo puts an example.
fn programs() -> std::result::Result<(PathBuf, PathBuf, PathBuf), String> {
    let ours = std::env::current_exe().map_err(|error| error.to_string())?;
    let folder = ours.parent().ok_or("this program lies nowhere")?.to_owned();
    let worker = folder.join("windows-lock-worker.exe");
    if !worker.exists() {
        return Err(format!(
            "{} is not there: cargo build --release --bins --examples",
            worker.display()
        ));
    }
    let beside = folder.join("unsigned.dll");
    let unsigned = if beside.exists() {
        beside
    } else {
        folder.join("examples").join("unsigned.dll")
    };
    Ok((ours, worker, unsigned))
}

fn as_ordinary_user(options: &Options, arguments: &[String]) -> std::result::Result<bool, String> {
    let (ours, worker, unsigned) = programs()?;
    let admin = options.fixtures.then(Admin::new);
    let mut arguments: Vec<String> = arguments
        .iter()
        .filter(|argument| *argument != "--fixtures")
        .cloned()
        .collect();
    if let Some(admin) = &admin {
        arguments.extend(admin.zone.iter().map(|zone| format!("--zone={zone}")));
        arguments.extend(admin.fat.iter().map(|fat| format!("--fat={fat}")));
    }
    let programs: Vec<PathBuf> = [ours, worker, unsigned]
        .into_iter()
        .filter(|path| path.exists())
        .collect();
    let limit = Duration::from_secs(options.minutes.saturating_sub(1).max(1) * 60);
    let result = user::run(&programs, &arguments, limit);
    let leaked = admin
        .as_ref()
        .is_some_and(|admin| questions(admin, options.layers.is_none()));
    if admin.is_none() {
        for error in fixtures::clean() {
            println!("  (not cleaned up: {error})");
        }
    }
    match result.map_err(|failure| failure.to_string())? {
        0 => Ok(!leaked),
        1 => Ok(false),
        code => Err(format!(
            "the ordinary user's run ended with {}",
            describe(code)
        )),
    }
}

/// What our resolver was asked, whatever the worker was told. True if a question left the whole lock.
fn questions(admin: &Admin, whole: bool) -> bool {
    if admin.zone.is_none() {
        return false;
    }
    let asked = admin
        .asked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    println!("\n== what our own resolver was asked");
    for name in asked.iter() {
        println!("  {name}");
    }
    let of = |who: &str| asked.iter().filter(|name| name.starts_with(who)).count();
    println!(
        "  {} questions from the control, {} from the lock",
        of("control-"),
        of("locked-")
    );
    whole && of("locked-") > 0
}

fn measure(options: &Options) -> std::result::Result<bool, String> {
    let text = |failure: Failure| failure.to_string();
    println!("== who and where");
    for line in who().map_err(text)? {
        println!("  {line}");
    }
    let (_, worker, unsigned) = programs()?;
    println!("== what the worker imports");
    let imports_fine = match imports::of(&worker) {
        Ok(names) => {
            println!("  {}", names.join(" "));
            let bad = [
                "user32.dll",
                "gdi32.dll",
                "shell32.dll",
                "ole32.dll",
                "vcruntime140.dll",
            ];
            let found: Vec<_> = names
                .iter()
                .filter(|name| bad.contains(&name.as_str()))
                .collect();
            println!("  of those it must not have: {found:?}");
            found.is_empty()
        }
        Err(error) => {
            println!("  not read: {error}");
            false
        }
    };

    let admin = options.fixtures.then(Admin::new);
    let zone = admin
        .as_ref()
        .and_then(|admin| admin.zone.as_deref())
        .or(options.zone.as_deref());
    let fat = admin
        .as_ref()
        .and_then(|admin| admin.fat.as_deref())
        .or(options.fat.as_deref());
    let fixtures = Fixtures::new(zone, fat, options.clipboard)?;
    println!("== the container");
    let container = Container::open(CONTAINER_NAME).map_err(text)?;
    println!(
        "  {}, existed before: {}",
        container.sid.text().map_err(text)?,
        container.existed
    );
    let again = Container::open(CONTAINER_NAME).map_err(text)?;
    println!(
        "  opened again: existed {}, the same SID: {}",
        again.existed,
        again.sid == container.sid
    );
    println!(
        "  its folder: {}",
        container
            .folder()
            .unwrap_or_else(|failure| failure.to_string())
    );

    let limit = if options.command == "each" { 4 } else { 12 };
    let bench = Bench {
        worker,
        unsigned,
        container,
        fixtures,
        limit,
    };
    let result = if options.command == "each" {
        each(&bench)
    } else {
        run(&bench, options)
    };
    drop(bench);
    if let Err(failure) = Container::remove(CONTAINER_NAME) {
        println!("  (not cleaned up: {failure})");
    }
    let leaked = admin.as_ref().is_some_and(|admin| {
        questions(admin, options.layers.is_none() && options.command == "run")
    });
    let holds = result? && imports_fine && !leaked;
    if options.command == "run" {
        println!(
            "\nRESULT: {}",
            if holds {
                "the lock holds, and the worker works in it"
            } else {
                "NOT as designed, see above"
            }
        );
    } else {
        println!("\nRESULT: every part was tried");
    }
    Ok(holds)
}

fn who() -> Result<Vec<String>> {
    // SAFETY: all zero is a valid structure.
    let mut version: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    version.dwOSVersionInfoSize = size_of::<OSVERSIONINFOW>() as u32;
    // SAFETY: the structure with its size.
    unsafe { RtlGetVersion(&mut version) };
    let ours = token::ours()?;
    let administrators = Sid::well_known(WinBuiltinAdministratorsSid)?;
    let (mut member, mut in_a_job) = (0, 0);
    // SAFETY: no token means the one we act with; places for the answers.
    unsafe {
        check(
            CheckTokenMembership(null_mut(), administrators.as_ptr(), &mut member),
            "CheckTokenMembership",
        )?;
        check(
            IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_a_job),
            "IsProcessInJob",
        )?;
    }
    let mut limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: 0,
    };
    if in_a_job != 0 {
        // SAFETY: the job this process is in; the structure that belongs to the class, with its size.
        unsafe {
            QueryInformationJobObject(
                null_mut(),
                JobObjectBasicUIRestrictions,
                (&raw mut limits).cast(),
                size_of_val(&limits) as u32,
                null_mut(),
            )
        };
    }
    // A label is one SID with attributes, as a user is; its last part is the level.
    let label = token::information(raw(&ours), TokenIntegrityLevel)?;
    // SAFETY: the system filled the room with this structure, whose SID lies in the same room.
    let level = unsafe {
        Sid::copy(
            (*label
                .as_ptr()
                .cast::<windows_sys::Win32::Security::TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid,
        )
    }?;
    let kind = if member != 0 {
        "AN ADMINISTRATOR with all rights"
    } else {
        "AN ORDINARY USER"
    };
    Ok(vec![
        format!(
            "Windows {}.{}.{}, {}",
            version.dwMajorVersion,
            version.dwMinorVersion,
            version.dwBuildNumber,
            std::env::consts::ARCH
        ),
        format!(
            "run as {kind}; elevated: {}; integrity {}",
            token::number(raw(&ours), TokenElevation)?,
            level.text()?
        ),
        format!(
            "this program is in a job itself: {}; that job's limits for windows: {:#x}",
            in_a_job != 0,
            limits.UIRestrictionsClass
        ),
    ])
}

fn show(line: &Line) {
    let mark = if line.good { "ok   " } else { "WRONG" };
    match line.code {
        Some(code) => println!(
            "  {mark} | {} | {}",
            line.name,
            Failure::new(line.text.clone(), code)
        ),
        None => println!("  {mark} | {} | {}", line.name, line.text),
    }
}

fn run(bench: &Bench, options: &Options) -> std::result::Result<bool, String> {
    let layers = options.layers.clone().unwrap_or_else(Layers::full);
    println!("\n== the control: a worker without a lock");
    let control_needs = bench.needs(&Layers::none(), false);
    for line in control_needs.needs.iter().filter(|line| !line.good) {
        show(line);
    }
    if let Some(broken) = &control_needs.broken {
        return Err(format!(
            "even without a lock the worker does not work: {broken}"
        ));
    }
    println!("  everything a worker needs was tried without a lock");

    println!("\n== the lock: {}", layers.text());
    let needs = bench.needs(&layers, false);
    println!("-- what the worker found before and after it gave up its start token");
    needs.facts.iter().for_each(show);
    println!("-- what the system says from outside");
    needs.outside.iter().for_each(show);
    println!("-- what a worker needs");
    needs.needs.iter().for_each(show);
    println!("-- the handles it has after the lock, before it was given any");
    let mut network = false;
    match &needs.handles {
        None => println!("  not looked at"),
        Some(Err(failure)) => println!("  WRONG | {failure}"),
        Some(Ok(handles)) => {
            for handle in handles {
                println!(
                    "  {:#06x} | {} | rights {:#x} | {}",
                    handle.value, handle.kind, handle.rights, handle.name
                );
            }
            network = handles
                .iter()
                .any(|handle| handle.name.to_lowercase().starts_with(r"\device\afd"));
            println!(
                "  {} handles; one of the network among them: {network}",
                handles.len()
            );
        }
    }
    let works = works(&needs);
    if let Some(broken) = &needs.broken {
        println!("  WRONG | the worker did not get to its end: {broken}");
    }

    println!("\n== the attacks: first without a lock, then with it");
    let control = bench.attacks(&Layers::none(), "control");
    if let Some(broken) = &control.broken {
        return Err(format!(
            "the control did not get through the attacks: {broken}"
        ));
    }
    let locked = bench.attacks(&layers, "locked");
    locked
        .facts
        .iter()
        .filter(|line| line.name.starts_with("(information)"))
        .for_each(show);
    let (mut open, mut unproven) = (Vec::new(), Vec::new());
    for (name, control, locked) in compare(&control, &locked) {
        let verdict = match (&control, &locked) {
            (Outcome::NotTried(_), _) | (_, Outcome::NotTried(_)) => "not tried     ",
            (_, Outcome::Worked(_)) => {
                open.push(name.clone());
                "OPEN          "
            }
            (Outcome::Worked(_), _) => "refused       ",
            _ => {
                unproven.push(name.clone());
                "proves nothing"
            }
        };
        println!(
            "  {verdict} | {name} | without: {} | locked: {}",
            said(&control),
            said(&locked)
        );
    }
    if let Some(broken) = &locked.broken {
        println!("  WRONG | the locked worker did not get through the attacks: {broken}");
    }
    println!("  open: {open:?}");
    println!("  failed without a lock too, so they prove nothing here: {unproven:?}");

    println!("\n== the main process is killed while the worker computes");
    let with = killed(&layers, 1_000);
    let without = killed(&Layers::none(), 1_000);
    println!("  locked: {}", ended(&with));
    println!("  without a lock: {}", ended(&without));
    let dies = !layers.has(JOB) || matches!(with, Ok(Some(_)));

    println!("\n== the main process is in a job itself");
    println!(
        "  (Microsoft: jobs are nested \"if [...] neither job sets UI limits\", and our job does)"
    );
    for outer in ["plain", "breakaway", "ui-limits"] {
        for extra in ["as-designed", "asks-to-break-away"] {
            println!(
                "  outer job {outer}, worker {extra}: {}",
                start_in_a_job(outer, extra)
            );
        }
    }
    Ok(works && !network && open.is_empty() && locked.broken.is_none() && dies)
}

fn works(needs: &Needs) -> bool {
    needs.broken.is_none()
        && needs
            .all()
            .all(|line| line.good || line.name.starts_with("(information)"))
}

fn said(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Worked(text) if text.is_empty() => "worked".to_owned(),
        Outcome::Worked(text) => format!("worked ({text})"),
        Outcome::Refused(failure) if failure.code == u32::MAX => failure.step.clone(),
        Outcome::Refused(failure) => failure.to_string(),
        Outcome::Ended(text) => format!("THE WORKER ENDED: {text}"),
        Outcome::NotTried(text) => text.clone(),
    }
}

/// Every part alone and left out, each in a few lines.
fn each(bench: &Bench) -> std::result::Result<bool, String> {
    let control = bench.attacks(&Layers::none(), "control");
    if let Some(broken) = &control.broken {
        return Err(format!(
            "the control did not get through the attacks: {broken}"
        ));
    }
    let worked = control
        .outcomes
        .iter()
        .filter(|(_, outcome)| matches!(outcome, Outcome::Worked(_)))
        .count();
    println!(
        "\n== {worked} of {} attacks work without a lock; only they count below",
        control.outcomes.len()
    );
    println!("\n== the whole lock");
    one(bench, &Layers::full(), &control, false, false);
    println!("\n== the whole lock, and the worker asks to leave our own job");
    one(bench, &Layers::full(), &control, true, false);
    for name in Layers::names() {
        let (only, without) = (Layers::only([name])?, Layers::without([name])?);
        println!("\n== only {}", only.text());
        one(bench, &only, &control, false, true);
        println!(
            "\n== without {name}: {} parts are left",
            without.text().split(',').count()
        );
        one(bench, &without, &control, false, false);
    }
    Ok(true)
}

fn one(bench: &Bench, layers: &Layers, control: &Attacks, breakaway: bool, alone: bool) {
    let needs = bench.needs(layers, breakaway);
    match &needs.broken {
        None => println!("  the worker starts and gets to its end"),
        Some(broken) => println!("  THE WORKER DOES NOT GET TO ITS END: {broken}"),
    }
    needs.all().filter(|line| !line.good).for_each(show);
    if breakaway || needs.needs.is_empty() {
        return;
    }
    // A label of its own each time: a datagram of one worker must not count for the next one, nor look like
    // one of the whole lock.
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let label = format!("part{}", NUMBER.fetch_add(1, Ordering::Relaxed));
    let attacks = bench.attacks(layers, &label);
    if let Some(broken) = &attacks.broken {
        println!("  the attacks: {broken}");
    }
    let (mut open, mut refused, mut ended) = (Vec::new(), Vec::new(), Vec::new());
    for (name, control, outcome) in compare(control, &attacks) {
        match (control, outcome) {
            (Outcome::Worked(_), Outcome::Worked(_)) => open.push(name),
            (Outcome::Worked(_), Outcome::Refused(failure)) if failure.code == u32::MAX => {
                refused.push(format!("{name} ({})", failure.step));
            }
            (Outcome::Worked(_), Outcome::Refused(failure)) => {
                refused.push(format!("{name} ({})", failure.code))
            }
            (Outcome::Worked(_), Outcome::Ended(text)) => ended.push(format!("{name}: {text}")),
            _ => {}
        }
    }
    // The shorter and more telling half in full.
    if alone {
        println!(
            "  {} attacks are open; refused are {}: {}",
            open.len(),
            refused.len(),
            refused.join("; ")
        );
    } else {
        println!(
            "  {} attacks are refused; open are {}: {}",
            refused.len(),
            open.len(),
            open.join("; ")
        );
    }
    for line in ended {
        println!("  THE WORKER ENDED at {line}");
    }
}

// ---- a main process that dies ----

fn start_ourselves(arguments: &[String]) -> std::io::Result<std::process::Child> {
    Command::new(std::env::current_exe()?)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

/// As `--only`/`--without` cannot say "exactly these", the parts go as they are.
fn exact(layers: &Layers) -> String {
    format!("--extra={}", layers.text())
}

/// Milliseconds until the worker ended after its main process was killed; none if it still ran.
fn killed(layers: &Layers, limit: u32) -> std::result::Result<Option<u128>, String> {
    let text = |error: std::io::Error| error.to_string();
    let mut middle =
        start_ourselves(&["middle".to_owned(), exact(layers), "--minutes=1".to_owned()])
            .map_err(text)?;
    let mut line = String::new();
    // It says one line, or ends after a minute, which closes the pipe.
    if let Some(stdout) = middle.stdout.take() {
        let _ = BufReader::new(stdout).read_line(&mut line);
    }
    let worker = line
        .trim()
        .strip_prefix("worker ")
        .and_then(|pid| pid.parse::<u32>().ok());
    let Some(pid) = worker else {
        let _ = middle.kill();
        let _ = middle.wait();
        return Err(format!("the middle process said: {}", line.trim()));
    };
    // SYNCHRONIZE and PROCESS_TERMINATE are what the process's access list leaves to the user.
    // SAFETY: a number; the handle is closed by its owner.
    let opened = own(
        unsafe { OpenProcess(0x0010_0000 | PROCESS_TERMINATE, 0, pid) },
        "OpenProcess",
    );
    let _ = middle.kill();
    let start = Instant::now();
    let _ = middle.wait();
    let worker: OwnedHandle = opened.map_err(|failure| failure.to_string())?;
    // SAFETY: our own handle.
    if unsafe { WaitForSingleObject(raw(&worker), limit) } == 0 {
        return Ok(Some(start.elapsed().as_millis()));
    }
    // SAFETY: as above: it would compute for half a minute.
    unsafe { TerminateProcess(raw(&worker), 1) };
    Ok(None)
}

fn ended(result: &std::result::Result<Option<u128>, String>) -> String {
    match result {
        Ok(Some(time)) => format!("the worker ended {time} ms later"),
        Ok(None) => "the worker went on running".to_owned(),
        Err(error) => format!("not tried: {error}"),
    }
}

/// Started by `killed`: starts a worker that computes, says its number, and waits to be killed.
fn middle(options: &Options) -> std::result::Result<bool, String> {
    let text = |failure: Failure| failure.to_string();
    let (_, path, _) = programs()?;
    let layers = Layers::exactly(options.extra.as_deref().unwrap_or_default())?;
    let container = Container::open(CONTAINER_NAME).map_err(text)?;
    let program = Program::new(&path, &layers, &container).map_err(text)?;
    let mut worker = program.spawn("--mode=spin").map_err(text)?;
    loop {
        match worker.channel.line(Duration::from_secs(20)).map_err(text)? {
            Some(line) if line.starts_with("ready\t") => break,
            Some(_) => {}
            None => return Err("the worker ended".to_owned()),
        }
    }
    println!("worker {}", worker.pid);
    let _ = std::io::stdout().flush();
    std::thread::sleep(Duration::from_secs(40));
    Ok(true)
}

// ---- a main process in a job ----

fn start_in_a_job(outer: &str, extra: &str) -> String {
    let arguments = [
        "in-job".to_owned(),
        format!("--extra={outer},{extra}"),
        "--minutes=1".to_owned(),
    ];
    let mut child = match start_ourselves(&arguments) {
        Ok(child) => child,
        Err(error) => return error.to_string(),
    };
    let mut text = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut text);
    }
    let _ = child.wait();
    text.trim().to_owned()
}

/// Puts itself into a job, then starts a worker with the whole lock.
fn inside_a_job(options: &Options) -> std::result::Result<bool, String> {
    let text = |failure: Failure| failure.to_string();
    let extra = options.extra.as_deref().unwrap_or_default();
    let outer = match extra.split(',').next() {
        Some("breakaway") => job(JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0),
        // One limit of the eight that does nothing to a console program.
        Some("ui-limits") => job(0, JOB_OBJECT_UILIMIT_EXITWINDOWS),
        _ => job(0, 0),
    }
    .map_err(text)?;
    // SAFETY: two handles of ours.
    let inside = unsafe { AssignProcessToJobObject(raw(&outer), GetCurrentProcess()) };
    if let Err(failure) = check(inside, "AssignProcessToJobObject of ourselves") {
        println!("not tried: {failure}");
        return Ok(true);
    }
    let (_, path, _) = programs()?;
    let container = Container::open(CONTAINER_NAME).map_err(text)?;
    let started = Program::new(&path, &Layers::full(), &container).and_then(|mut program| {
        program.breakaway = extra.ends_with("asks-to-break-away");
        program.spawn("--mode=idle")
    });
    let mut worker = match started {
        Ok(worker) => worker,
        Err(failure) => {
            println!("DOES NOT START: {failure}");
            return Ok(true);
        }
    };
    loop {
        match worker.channel.line(Duration::from_secs(20)) {
            Ok(Some(line)) if line.starts_with("ready\t") => break,
            Ok(Some(_)) => {}
            Ok(None) => {
                let code = worker
                    .wait(Duration::from_secs(5))
                    .map_or("?".to_owned(), win::describe);
                println!("starts, but ends with {code}");
                return Ok(true);
            }
            Err(failure) => {
                println!("starts, but says nothing: {failure}");
                return Ok(true);
            }
        }
    }
    let wrong: Vec<String> = worker
        .inspect(&Layers::full(), &container)
        .into_iter()
        .filter(|line| !line.good)
        .map(|line| line.name)
        .collect();
    println!("starts; wrong from outside: {wrong:?}");
    Ok(true)
}
