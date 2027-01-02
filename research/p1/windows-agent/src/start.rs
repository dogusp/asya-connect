//! The helper's start: by the resolved path, and the look at which file the process was made from
//! (`UnconfinedProgram` in crates/sandbox/src/windows/program.rs).

use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use windows_lock::win::{Failure, Result, image, place, system_root};
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, VOLUME_NAME_DOS, VOLUME_NAME_NT};

use crate::report::Report;
use crate::system::{MARK, Started, own_program};

/// What a helper that says hello ends with.
pub const HELLO: u8 = 42;

/// Two copies of this program, and a junction to the folder they are in.
struct Folder {
    all: PathBuf,
    real: PathBuf,
    junction: PathBuf,
}

impl Folder {
    fn new() -> Result<Self> {
        let all = std::env::temp_dir().join(format!("{MARK}-{}", std::process::id()));
        let folder = Self {
            real: all.join("real"),
            junction: all.join("junction"),
            all,
        };
        let failed = |error: std::io::Error| Failure::of("the helper's folder", &error);
        std::fs::create_dir_all(&folder.real).map_err(failed)?;
        for name in ["helper.exe", "other.exe"] {
            std::fs::copy(own_program()?, folder.real.join(name)).map_err(failed)?;
        }
        let made = Command::new(format!(r"{}\System32\cmd.exe", system_root()))
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&folder.junction)
            .arg(&folder.real)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(failed)?;
        if made.success() {
            Ok(folder)
        } else {
            Err(Failure::new("mklink /J", u32::MAX))
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // The junction alone, never through it.
        let _ = std::fs::remove_dir(&self.junction);
        if let Err(error) = std::fs::remove_dir_all(&self.all) {
            println!("  (not cleaned up, use `cleanup`: {error})");
        }
    }
}

/// Takes away the folders of runs that were killed.
pub fn clean() -> std::io::Result<()> {
    for entry in std::fs::read_dir(std::env::temp_dir())? {
        let entry = entry?;
        let is_ours = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(MARK)?.strip_prefix('-'))
            .is_some_and(|number| number.parse::<u32>().is_ok());
        if is_ours {
            let _ = std::fs::remove_dir(entry.path().join("junction"));
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

pub fn run(report: &mut Report) {
    println!("\n== the helper's start");
    let result = Folder::new().and_then(|folder| starts(report, &folder));
    if let Err(failure) = result {
        report.not_measured("the helper's start", &failure.to_string());
    }
}

/// As the product opens it: others may only read it meanwhile.
fn open(path: &Path) -> Result<OwnedHandle> {
    std::fs::OpenOptions::new()
        .access_mode(GENERIC_READ)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map(OwnedHandle::from)
        .map_err(|error| Failure::of("opening the helper", &error))
}

fn starts(report: &mut Report, folder: &Folder) -> Result<()> {
    // The user's own way to it leads through a link.
    let file = open(&folder.junction.join("helper.exe"))?;
    let resolved = place(&file, VOLUME_NAME_DOS)?;
    let resolved = PathBuf::from(resolved.strip_prefix(r"\\?\").unwrap_or(&resolved));
    let checked = place(&file, VOLUME_NAME_NT)?;
    report.check(
        "the resolved path has no link in it any more",
        Ok((
            !resolved.to_string_lossy().contains("junction"),
            String::new(),
        )),
    );

    let started = Started::suspended(&resolved, "helper-hello")?;
    let same = image(&started.process).map(|image| image == checked);
    report.check(
        "started by it, the process is made from the file that was checked",
        same.map(|same| (same, "the kernel's two names compared".to_owned())),
    );
    started.run()?;
    let code = started.wait(Duration::from_secs(20));
    report.check(
        "and it runs",
        Ok((code == Some(HELLO.into()), format!("exit code {code:?}"))),
    );

    let by_link = Started::suspended(&folder.junction.join("helper.exe"), "helper-hello")?;
    let same = image(&by_link.process)? == checked;
    report.tell(
        "started by the path with the link instead, the two names are",
        if same {
            "the same"
        } else {
            "different: the product would refuse it"
        },
    );
    // Gone before the files are tried: a program that runs is guarded by Windows itself.
    by_link.end();
    let other = Started::suspended(&folder.real.join("other.exe"), "helper-hello")?;
    report.check(
        "another file, equal to the last byte, is noticed",
        image(&other.process).map(|image| (image != checked, String::new())),
    );
    report.check(
        "a helper that was refused ends, and never ran",
        Ok((other.end(), String::new())),
    );

    // While it is open nobody puts another in its place.
    for (what, result) in [
        (
            "written over",
            std::fs::write(folder.real.join("helper.exe"), b"x"),
        ),
        (
            "renamed",
            std::fs::rename(folder.real.join("helper.exe"), folder.real.join("gone.exe")),
        ),
        ("moved with its folder", {
            let moved = folder.all.join("moved");
            std::fs::rename(&folder.real, &moved).and_then(|()| {
                // Put back, so that what follows finds it; that it went at all is the answer.
                std::fs::rename(&moved, &folder.real)
            })
        }),
    ] {
        report.check(
            &format!("while it is open it cannot be {what}"),
            Ok(match result {
                Ok(()) => (false, "it could".to_owned()),
                Err(error) => (true, Failure::of("refused", &error).to_string()),
            }),
        );
    }
    Ok(())
}
