//! W1 of docs/PORT.md: the whole lock of section 3.2 in one program.
//!
//!   windows-lock [run]      the lock to the letter: what the system says, what still works, every attack
//!                           beside its control, a main process that is killed, a main process in a job
//!   windows-lock each       every part of the lock alone, and the whole lock without each part
//!   windows-lock as-user …  the same as an ordinary user made for it (needs an administrator)
//!   windows-lock as-user redirect    can another program of the user give C: another meaning for our start
//!                           (in that user's own logon; needs an administrator)
//!   windows-lock list       the names of the parts
//!   windows-lock cleanup    takes away what a run that was killed left behind
//!
//! Switches: --only=a,b   --without=a,b   (for `run`: this lock instead of the whole one)
//!           --with=a     a part that the whole lock does not have, after the two above
//!           --fixtures   a resolver of our own and a FAT disk (needs an administrator)
//!           --clipboard  put a text into the clipboard first, and try to empty it
//!           --minutes=N  end everything after N minutes (30)
//!
//! Exit code: 0 the lock holds and the worker works, 1 it does not, 2 it could not be measured.
#![cfg(windows)]

mod bench;
mod fixtures;
mod imports;
mod redirect;
mod user;
mod user_folder;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use bench::{Attacks, Bench, Needs, Outcome, compare};
use fixtures::{Admin, Fixtures};
use user_folder::UserFolder;
use windows_lock::container::Container;
use windows_lock::csrss;
use windows_lock::handles::Handle;
use windows_lock::layers::{
    CLOSE_CSRSS, CONTAINER, DEFAULT_ACL, EXTRAS, FORGET_REGISTRY, JOB, JOB_MEMORY, LPAC, Layers,
    MITIGATIONS, NO_EXTENSION_POINTS, NO_WIN32K, PARTS,
};
use windows_lock::lock::Line;
use windows_lock::spawn::{
    HELPER_MEMORY, MAPPED_SECTIONS, MEMORY, Program, SECTIONS, SESSION_MEMORY, job,
};
use windows_lock::win::{Failure, Result, Sid, check, describe, own, raw};
use windows_lock::{token, win};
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
    /// This is the run of the user made for the measurement, in a logon of its own.
    own_session: bool,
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
        own_session: false,
    };
    for (at, argument) in arguments.iter().enumerate() {
        let (name, value) = argument.split_once('=').unwrap_or((argument, ""));
        match name {
            "--only" => found.layers = Some(Layers::only(value.split(','))?),
            "--without" => found.layers = Some(Layers::without(value.split(','))?),
            "--with" => {
                let layers = found.layers.take().unwrap_or_else(Layers::full);
                found.layers = Some(
                    value
                        .split(',')
                        .try_fold(layers, |layers, name| layers.and(name))?,
                );
            }
            "--own-session" => found.own_session = true,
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
        "redirect" => redirected(&options),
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
        println!(
            "{:20} mitigation policy, bits {:#x} of number {}{}",
            one.name,
            one.bits,
            one.number + 1,
            if one.is_here() {
                ""
            } else {
                ", NOT ON THIS WINDOWS"
            }
        );
    }
    for (name, what) in EXTRAS {
        println!("{name:20} NOT IN THE WHOLE LOCK: {what}");
    }
}

fn cleanup() -> std::result::Result<bool, String> {
    let mut errors = fixtures::clean();
    errors.extend(user_folder::clean());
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
    arguments.push("--own-session".to_owned());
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

/// See `redirect.rs`. Only in a logon of its own: the letter changes for every program of a logon.
fn redirected(options: &Options) -> std::result::Result<bool, String> {
    if !options.own_session {
        return Err(
            "this changes what C: means for every program of the logon, so it runs only as \
             `as-user redirect`"
                .to_owned(),
        );
    }
    let text = |failure: Failure| failure.to_string();
    println!("== who and where");
    for line in who().map_err(text)? {
        println!("  {line}");
    }
    let (_, worker, _) = programs()?;
    let container = Container::open(CONTAINER_NAME).map_err(text)?;
    let result = redirect::run(&worker, &container);
    if let Err(failure) = Container::remove(CONTAINER_NAME) {
        println!("  (not cleaned up: {failure})");
    }
    result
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
    let windows = win::windows()?;
    let [major, minor, build] = windows.version;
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
            "Windows {major}.{minor}.{build}, {}; policies it knows: {:#x} and {:#x}",
            std::env::consts::ARCH,
            windows.policies[0],
            windows.policies[1]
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
            handles.iter().for_each(show_handle);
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

    let narrow = questions_of_the_parts(bench, &layers);

    println!("\n== the main process is killed while the worker computes");
    let with = killed(&layers, 1_000);
    let without = killed(&Layers::none(), 1_000);
    println!("  locked: {}", ended(&with));
    println!("  without a lock: {}", ended(&without));
    let dies = !layers.has(JOB) || matches!(with, Ok(Some(_)));

    println!("\n== the main process is in a job itself");
    println!(
        "  (Microsoft: jobs are nested \"if [...] neither job sets UI limits\", so as designed ours has none then)"
    );
    for outer in ["plain", "breakaway", "ui-limits"] {
        for extra in ["as-designed", "with-ui-limits", "asks-to-break-away"] {
            println!(
                "  outer job {outer}, worker {extra}: {}",
                start_in_a_job(outer, extra)
            );
        }
    }
    Ok(works && narrow && !network && open.is_empty() && locked.broken.is_none() && dies)
}

fn show_handle(handle: &Handle) {
    println!(
        "  {:#06x} | {} | rights {:#x} | {}",
        handle.value, handle.kind, handle.rights, handle.name
    );
}

/// What single parts are there for, each beside the same lock without it. True if the worker also starts
/// from a folder of the user's own, and nobody gets more of its threads than the lists say.
fn questions_of_the_parts(bench: &Bench, layers: &Layers) -> bool {
    println!("\n== what the user's other programs get of a worker's threads");
    let mut good = true;
    for (name, lock) in [
        ("with this lock", layers.clone()),
        ("without the default access list", layers.less(DEFAULT_ACL)),
        ("without a lock", Layers::none()),
    ] {
        println!("-- {name}");
        match bench.threads(&lock) {
            Ok(lines) => {
                lines.iter().for_each(show);
                good &= lines.iter().all(|line| line.good);
            }
            Err(error) => {
                println!("  WRONG | {error}");
                good = false;
            }
        }
    }

    println!("\n== a call into the window part of the kernel that needs no library");
    for (name, lock) in [
        ("without a lock", Layers::none()),
        ("without no-win32k", layers.less(NO_WIN32K)),
        ("with this lock", layers.clone()),
    ] {
        let answer = bench.attack_alone(
            &lock,
            "window",
            "call the window part of the kernel directly",
        );
        println!(
            "  {name}: {}",
            answer.map_or_else(
                |error| format!("not tried: {error}"),
                |answer| said(&answer)
            )
        );
    }

    println!("\n== how much memory a worker gets, and what refuses more");
    println!("  (a session may have 4096 MiB, a helper 1024; each tries 4608)");
    for (name, memory, lock) in [
        ("without a lock", SESSION_MEMORY, Layers::none()),
        (
            "without job-memory",
            SESSION_MEMORY,
            layers.less(JOB_MEMORY),
        ),
        ("a session with this lock", SESSION_MEMORY, layers.clone()),
        ("a helper with this lock", HELPER_MEMORY, layers.clone()),
    ] {
        for what in [MEMORY, SECTIONS, MAPPED_SECTIONS] {
            let answer = bench.attack_within(memory, &lock, "memory", what);
            println!(
                "  {name}: {what}: {}",
                answer.map_or_else(
                    |error| format!("not tried: {error}"),
                    |answer| said(&answer)
                )
            );
        }
    }

    println!("\n== what stays open after the registry and libraries were used before the lock");
    for (name, lock) in [
        ("with this lock", Ok(layers.clone())),
        ("without forget-registry", Ok(layers.less(FORGET_REGISTRY))),
        ("with close-csrss", layers.and(CLOSE_CSRSS)),
    ] {
        println!("-- {name}");
        match lock.and_then(|lock| bench.left_open(&lock)) {
            Ok(handles) => {
                let of = |kind: &str| handles.iter().filter(|one| one.kind == kind).count();
                println!(
                    "  {} handles: {} keys, {} ports, {} directories",
                    handles.len(),
                    of("Key"),
                    of(csrss::PORT),
                    of("Directory")
                );
                // The rest was listed above.
                handles
                    .iter()
                    .filter(|one| ["Key", csrss::PORT, "Directory"].contains(&one.kind.as_str()))
                    .for_each(show_handle);
            }
            Err(error) => println!("  not looked at: {error}"),
        }
    }

    println!("\n== does a worker work with its port to csrss closed");
    match layers.and(CLOSE_CSRSS) {
        Ok(lock) => {
            let needs = bench.needs(&lock, false);
            show_needs(&needs);
            match bench.threads(&lock) {
                Ok(_) => println!("  a second thread starts after the lock"),
                Err(error) => println!("  NO SECOND THREAD: {error}"),
            }
        }
        Err(error) => println!("  not tried: {error}"),
    }

    println!("\n== the worker's program in a folder of the user's own");
    match from_a_user_folder(bench, layers) {
        Ok(works) => good &= works,
        Err(error) => {
            println!("  WRONG | not tried: {error}");
            good = false;
        }
    }

    println!("\n== \"no extension points\" as the system shows it, asked for and not");
    let asked = [
        vec![],
        vec![NO_EXTENSION_POINTS],
        vec![CONTAINER],
        vec![CONTAINER, NO_EXTENSION_POINTS],
        vec![CONTAINER, LPAC],
        vec![CONTAINER, LPAC, NO_EXTENSION_POINTS],
    ];
    let mut locks: Vec<(String, std::result::Result<Layers, String>)> = asked
        .into_iter()
        .map(|parts| {
            let name = if parts.is_empty() {
                "nothing".to_owned()
            } else {
                parts.join(" and ")
            };
            (format!("only {name}"), Layers::only(parts))
        })
        .collect();
    locks.push(("this lock".to_owned(), Ok(layers.clone())));
    locks.push((
        format!("this lock without {NO_EXTENSION_POINTS}"),
        Ok(layers.less(NO_EXTENSION_POINTS)),
    ));
    for (name, lock) in locks {
        match lock.and_then(|lock| bench.extension_points(&lock)) {
            Ok(flags) => println!("  {name}: flags {flags:#x}"),
            Err(error) => println!("  {name}: {error}"),
        }
    }
    good
}

/// Whether a worker got to its end, and what was wrong on the way.
fn show_needs(needs: &Needs) {
    match &needs.broken {
        None => println!("  the worker starts and gets to its end"),
        Some(broken) => println!("  THE WORKER DOES NOT GET TO ITS END: {broken}"),
    }
    needs.all().filter(|line| !line.good).for_each(show);
}

fn from_a_user_folder(bench: &Bench, layers: &Layers) -> std::result::Result<bool, String> {
    let folder = UserFolder::new()?;
    let name = bench.worker.file_name().ok_or("the worker has no name")?;
    let copy = folder.path().join(name);
    std::fs::copy(&bench.worker, &copy).map_err(|error| error.to_string())?;
    println!(
        "  its access list names a container: {}",
        match UserFolder::names_a_container(&copy) {
            Ok(names) => names.to_string(),
            Err(error) => format!("not read: {error}"),
        }
    );
    let needs = bench.needs_of(&copy, layers, false);
    show_needs(&needs);
    Ok(works(&needs))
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
    println!("\n== the whole lock with {CLOSE_CSRSS}");
    one(
        bench,
        &Layers::full().and(CLOSE_CSRSS)?,
        &control,
        false,
        false,
    );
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
    show_needs(&needs);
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
            // With the step: "socket" is not the same wall as "connect".
            (Outcome::Worked(_), Outcome::Refused(failure)) => {
                refused.push(format!("{name} ({} {})", failure.step, failure.code));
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
        program.always_ui_limits = !extra.ends_with("as-designed");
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
