//! W7 of docs/PORT.md: files that the main process opens and hands to a locked worker.
//!
//!   windows-folder                     the folder for temporary files, and a made-up cloud of our own in it
//!   windows-folder --folder=PATH       another folder instead: a share, OneDrive, a stick; more than once
//!   windows-folder --cloud-file=PATH   reads a file of a real cloud, which fetches it
//!   windows-folder --fat               a FAT disk in a file (needs an administrator)
//!   windows-folder --share             the folder for temporary files through this computer's own SMB server
//!                                      (needs an administrator)
//!   windows-folder cleanup             takes away what a run that was killed left behind
//!
//! It shows nothing, and works only in folders of its own, which it takes away. The calls are the product's:
//! its file is compiled in. Exit code: 0 as designed, 1 not, 2 something could not be measured.
#![cfg(windows)]

mod admin;
mod cloud;
mod disk;
#[path = "../../../../crates/broker/src/raw/windows_files.rs"]
#[allow(
    dead_code,
    reason = "the product's own calls, of which not all are needed here"
)]
mod files;
mod hand;
#[path = "../../windows-agent/src/report.rs"]
mod report;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use hand::Programs;
use report::Report;
use windows_lock::container::Container;
use windows_lock::win;
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};

const CONTAINER_NAME: &str = "io.github.dogusp.AsyaConnect.measure.w7";
/// What every file and folder of ours is called.
pub const MARK: &str = "asya-measure-w7";
/// Every wait has its own limit; this is for what nobody thought of.
const LIMIT: Duration = Duration::from_secs(20 * 60);

#[derive(Default)]
struct Wanted {
    folders: Vec<PathBuf>,
    cloud_files: Vec<PathBuf>,
    fat: bool,
    share: bool,
}

impl Wanted {
    fn from(arguments: &[String]) -> Result<Self, String> {
        let mut wanted = Self::default();
        for argument in arguments {
            match argument.split_once('=') {
                Some(("--folder", path)) if !path.is_empty() => wanted.folders.push(path.into()),
                Some(("--cloud-file", path)) if !path.is_empty() => {
                    wanted.cloud_files.push(path.into());
                }
                None if argument == "--fat" => wanted.fat = true,
                None if argument == "--share" => wanted.share = true,
                _ => {
                    return Err(format!(
                        "what is {argument:?}? See the first lines of src/main.rs"
                    ));
                }
            }
        }
        Ok(wanted)
    }
}

fn main() -> ExitCode {
    // No dialog about errors from us or from anything we start, which inherits this.
    // SAFETY: a setting of this process.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments == ["cleanup"] {
        return cleanup();
    }
    let wanted = match Wanted::from(&arguments) {
        Ok(wanted) => wanted,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    std::thread::spawn(|| {
        std::thread::sleep(LIMIT);
        println!("RESULT: not measured to the end, the time is over; run `cleanup`");
        std::process::exit(2);
    });
    let mut report = Report::default();
    match win::windows() {
        Ok(windows) => {
            let [major, minor, build] = windows.version;
            println!("Windows {major}.{minor}.{build}");
        }
        Err(failure) => report.not_measured("which Windows this is", &failure.to_string()),
    }
    match Container::open(CONTAINER_NAME).and_then(Programs::new) {
        Ok(programs) => measure(&mut report, &programs, &wanted, arguments.is_empty()),
        Err(failure) => report.not_measured("everything", &failure.to_string()),
    }
    if let Err(failure) = Container::remove(CONTAINER_NAME) {
        println!("  (the container stays, use `cleanup`: {failure})");
    }
    ExitCode::from(report.end())
}

fn measure(report: &mut Report, programs: &Programs, wanted: &Wanted, usual: bool) {
    // As the product's own thread for folders; each thread asks for itself.
    files::expose_placeholders();
    println!("\n== the worker");
    match programs.locked() {
        Ok(worker) => {
            let faults = programs.faults(&worker);
            let locked = faults.is_empty();
            report.check("it is locked in", Ok((locked, faults.join("; "))));
        }
        Err(failure) => return report.not_measured("everything", &failure.to_string()),
    }
    let temporary = std::env::temp_dir();
    if usual {
        println!("\n== the folder for temporary files");
        disk::run(report, programs, &temporary);
        cloud::run(report, programs);
    }
    for (number, folder) in wanted.folders.iter().enumerate() {
        // Its path is the user's own business.
        println!("\n== folder {} of the command line", number + 1);
        disk::run(report, programs, folder);
    }
    for file in &wanted.cloud_files {
        cloud::real(report, programs, file);
    }
    if wanted.share {
        println!("\n== through this computer's own SMB server");
        match admin::shared(&temporary) {
            Some(folder) => disk::run(report, programs, &folder),
            None => report.not_measured("the share", "the temporary folder is on no lettered disk"),
        }
    }
    if wanted.fat {
        println!("\n== a FAT disk");
        match admin::FatDisk::new() {
            Ok(disk) => disk::run(report, programs, &disk.root),
            Err(error) => report.not_measured("the FAT disk", &error),
        }
    }
}

/// The folders in others that were named with `--folder` are not known here; their names begin with `MARK`.
fn cleanup() -> ExitCode {
    let mut errors = Vec::new();
    errors.extend(cloud::clean().err().map(|failure| failure.to_string()));
    errors.extend(admin::clean().err());
    errors.extend(
        folders(&std::env::temp_dir())
            .err()
            .map(|error| error.to_string()),
    );
    errors.extend(
        Container::remove(CONTAINER_NAME)
            .err()
            .map(|failure| failure.to_string()),
    );
    for error in &errors {
        println!("not cleaned up: {error}");
    }
    ExitCode::from(if errors.is_empty() { 0 } else { 2 })
}

fn folders(inside: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(inside)? {
        let entry = entry?;
        let is_ours = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(MARK)?.strip_prefix('-'))
            .is_some_and(|number| number.parse::<u32>().is_ok());
        if is_ours {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}
