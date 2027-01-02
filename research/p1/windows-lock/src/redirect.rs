//! Can another program of the user give `C:` another meaning for our start (PORT.md 3.2)? Drive letters are
//! links that every logon can change for itself, so this takes the part of that other program, in the logon
//! of the user made for the measurement: nobody else's `C:` changes, and it ends with that logon.

use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows_lock::container::Container;
use windows_lock::layers::Layers;
use windows_lock::spawn::{Program, Worker};
use windows_lock::win::{Failure, Result, check, describe, place, system_root, wide};
use windows_sys::Win32::Storage::FileSystem::{
    DDD_EXACT_MATCH_ON_REMOVE, DDD_NO_BROADCAST_SYSTEM, DDD_RAW_TARGET_PATH, DDD_REMOVE_DEFINITION,
    DefineDosDeviceW, FILE_FLAG_BACKUP_SEMANTICS, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};

use crate::user_folder::UserFolder;

const MARKER: &str = "asya-redirected";

/// A drive letter with another meaning, until it is dropped.
struct Redirected {
    letter: Vec<u16>,
    target: Vec<u16>,
}

impl Redirected {
    fn new(letter: &str, target: &str) -> Result<Self> {
        let made = Self {
            letter: wide(letter),
            target: wide(target),
        };
        made.define(DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM)?;
        Ok(made)
    }

    fn define(&self, flags: u32) -> Result<()> {
        // SAFETY: two strings with their end marks.
        let ok = unsafe { DefineDosDeviceW(flags, self.letter.as_ptr(), self.target.as_ptr()) };
        check(ok, "DefineDosDeviceW")
    }
}

impl Drop for Redirected {
    fn drop(&mut self) {
        // Exactly ours: nothing else that this letter means is taken away.
        let flags = DDD_RAW_TARGET_PATH
            | DDD_REMOVE_DEFINITION
            | DDD_EXACT_MATCH_ON_REMOVE
            | DDD_NO_BROADCAST_SYSTEM;
        if let Err(failure) = self.define(flags) {
            println!("  (the drive letter was not given back: {failure})");
        }
    }
}

/// Another program where the worker's is, and an empty System32, below a folder that stands for the disk.
struct Disk {
    letter: String,
    /// The folder as the kernel names it.
    target: String,
}

impl Disk {
    fn new(folder: &Path, worker: &Path) -> std::result::Result<Self, String> {
        let text = |error: std::io::Error| error.to_string();
        let file = OwnedHandle::from(std::fs::File::open(worker).map_err(text)?);
        let real = place(&file, VOLUME_NAME_DOS).map_err(|failure| failure.to_string())?;
        let real = real.strip_prefix(r"\\?\").unwrap_or(&real);
        let system = format!(r"{}\System32", system_root());
        let (Some((letter, program)), Some((other, system))) =
            (real.split_once('\\'), system.split_once('\\'))
        else {
            return Err(format!("no drive letter in {real} or {system}"));
        };
        if !letter.eq_ignore_ascii_case(other) {
            return Err(format!("the worker is on {letter}, Windows on {other}"));
        }
        let disk = folder.join("disk");
        let program = disk.join(program);
        std::fs::create_dir_all(disk.join(system)).map_err(text)?;
        std::fs::create_dir_all(program.parent().unwrap_or(&disk)).map_err(text)?;
        let ours = std::env::current_exe().map_err(text)?;
        std::fs::copy(ours, program).map_err(text)?;
        std::fs::write(disk.join(MARKER), "").map_err(text)?;
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&disk)
            .map_err(text)?;
        let target =
            place(&opened.into(), VOLUME_NAME_NT).map_err(|failure| failure.to_string())?;
        Ok(Self {
            letter: letter.to_owned(),
            target,
        })
    }

    fn redirect(&self) -> Result<Redirected> {
        let redirected = Redirected::new(&self.letter, &self.target)?;
        // Otherwise everything below would only show that nothing was redirected.
        let marker = PathBuf::from(format!(r"{}\{MARKER}", self.letter));
        if marker.exists() {
            Ok(redirected)
        } else {
            Err(Failure::new(
                "the letter was defined, but still leads to the real disk",
                u32::MAX,
            ))
        }
    }
}

/// What became of a worker that was started.
fn outcome(started: Result<Worker>) -> String {
    let mut worker = match started {
        Ok(worker) => worker,
        Err(failure) => return format!("does not start: {failure}"),
    };
    loop {
        match worker.channel.line(Duration::from_secs(20)) {
            Ok(Some(line)) if line.starts_with("ready\t") => {
                return "is our program, and takes its lock".to_owned();
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                let code = worker
                    .wait(Duration::from_secs(5))
                    .map_or("?".to_owned(), describe);
                return format!("is our program, but ends with {code}");
            }
            Err(failure) => return format!("is our program, but says nothing: {failure}"),
        }
    }
}

/// Everything is made before the letter changes: in between this program itself opens nothing but the marker.
pub fn run(worker: &Path, container: &Container) -> std::result::Result<bool, String> {
    let text = |failure: Failure| failure.to_string();
    let (folder, layers) = (UserFolder::new()?, Layers::full());
    let disk = Disk::new(folder.path(), worker)?;
    println!("== {} leads to {} for this logon", disk.letter, disk.target);
    let program = Program::new(worker, &layers, container).map_err(text)?;
    println!(
        "  not redirected: the worker {}",
        outcome(program.spawn("--mode=idle"))
    );
    match disk.redirect() {
        Ok(redirected) => {
            let started = program.spawn("--mode=idle");
            drop(redirected);
            println!("  before the worker's start: it {}", outcome(started));
        }
        Err(failure) => {
            println!("  CANNOT BE REDIRECTED: {failure}");
            return Ok(true);
        }
    }
    let mut redirected = None;
    let donor = Program::open_and(worker, &layers, container, &mut || {
        redirected = Some(disk.redirect()?);
        Ok(())
    });
    drop(redirected);
    println!(
        "  before the start of the process that gives the start token: {}",
        match donor {
            Ok(_) => "it was our program".to_owned(),
            Err(failure) => failure.to_string(),
        }
    );
    // The program is the right one by then. What it loads from outside `\KnownDlls` still goes through the
    // letter, and System32 there is empty.
    let mut redirected = None;
    let started = program.start_and("--mode=idle", &mut |_| {
        redirected = Some(disk.redirect()?);
        Ok(())
    });
    let became = outcome(started);
    drop(redirected);
    println!("  between the check and its first instruction: it {became}");
    println!(
        "  (an end with 0xC0000135, a library that was not found: it loads them through the letter)"
    );
    Ok(true)
}
