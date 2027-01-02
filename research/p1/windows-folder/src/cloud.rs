//! What a cloud keeps: a made-up one of our own, which everybody may register for a folder of theirs, and a
//! file of a real one.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;

use windows_lock::win::{Failure, Result, system_root, wide};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    RtlQueryThreadPlaceholderCompatibilityMode,
};
use windows_sys::Win32::Foundation::STATUS_REPARSE_POINT_ENCOUNTERED;
use windows_sys::Win32::Storage::CloudFilters::{
    CF_CONVERT_FLAG_MARK_IN_SYNC, CF_HYDRATION_POLICY, CF_HYDRATION_POLICY_FULL,
    CF_HYDRATION_POLICY_MODIFIER_NONE, CF_POPULATION_POLICY, CF_POPULATION_POLICY_ALWAYS_FULL,
    CF_POPULATION_POLICY_MODIFIER_NONE, CF_REGISTER_FLAG_NONE, CF_SYNC_POLICIES,
    CF_SYNC_REGISTRATION, CfConvertToPlaceholder, CfRegisterSyncRoot, CfUnregisterSyncRoot,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY,
};
use windows_sys::core::HRESULT;

use crate::MARK;
use crate::disk::{LOOK, PASS, READ, WRITE, io, nt, open_folder, write_mark};
use crate::files::{self, Facts};
use crate::hand::Programs;
use crate::report::Report;

const CONTENT: &[u8] = b"in the cloud";

/// Fixed, so that `cleanup` finds it.
fn place() -> PathBuf {
    std::env::temp_dir().join(format!("{MARK}-cloud"))
}

fn succeeded(result: HRESULT, step: &str) -> Result<()> {
    if result < 0 {
        Err(Failure::new(step, result.cast_unsigned()))
    } else {
        Ok(())
    }
}

/// A folder that Windows takes for a cloud's. Nobody answers for this cloud, so everything in it is on this
/// disk. It is taken back at the end.
struct Cloud(PathBuf);

impl Cloud {
    fn new() -> Result<Self> {
        clean()?;
        let path = place();
        std::fs::create_dir_all(path.join("sub")).map_err(io("making a folder"))?;
        std::fs::write(path.join("sub").join("deep"), CONTENT).map_err(io("making a file"))?;
        // From here on dropping it takes everything away.
        let cloud = Self(path);
        let (root, name) = (wide(&cloud.0.to_string_lossy()), wide("Made-up cloud"));
        let registration = CF_SYNC_REGISTRATION {
            StructSize: size_of::<CF_SYNC_REGISTRATION>() as u32,
            ProviderName: name.as_ptr(),
            ProviderVersion: name.as_ptr(),
            ..CF_SYNC_REGISTRATION::default()
        };
        let policies = CF_SYNC_POLICIES {
            StructSize: size_of::<CF_SYNC_POLICIES>() as u32,
            Hydration: CF_HYDRATION_POLICY {
                Primary: CF_HYDRATION_POLICY_FULL,
                Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE,
            },
            Population: CF_POPULATION_POLICY {
                // Windows asks nobody what else there is in a folder.
                Primary: CF_POPULATION_POLICY_ALWAYS_FULL,
                Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
            },
            ..CF_SYNC_POLICIES::default()
        };
        // SAFETY: strings with their end marks and structures that say their size; all live through the call.
        let result = unsafe {
            CfRegisterSyncRoot(
                root.as_ptr(),
                &registration,
                &policies,
                CF_REGISTER_FLAG_NONE,
            )
        };
        succeeded(result, "CfRegisterSyncRoot")?;
        cloud.take(&cloud.0.join("sub"))?;
        cloud.take(&cloud.0.join("sub").join("deep"))?;
        Ok(cloud)
    }

    /// Makes what is there a placeholder, with its content still on this disk.
    fn take(&self, entry: &Path) -> Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(entry)
            .map_err(io("opening an entry for the cloud"))?;
        let identity = b"made up";
        // SAFETY: an open file; the identity is only read, as long as is said; null pointers say that no
        // number of a change is wanted and that the call waits.
        let result = unsafe {
            CfConvertToPlaceholder(
                file.as_raw_handle(),
                identity.as_ptr().cast(),
                identity.len() as u32,
                CF_CONVERT_FLAG_MARK_IN_SYNC,
                null_mut(),
                null_mut(),
            )
        };
        succeeded(result, "CfConvertToPlaceholder")
    }
}

impl Drop for Cloud {
    fn drop(&mut self) {
        if let Err(failure) = clean() {
            println!("  (the made-up cloud stays, use `cleanup`: {failure})");
        }
    }
}

/// Takes the cloud back and its folder away, whoever made them.
pub fn clean() -> Result<()> {
    let path = place();
    if !path.exists() {
        return Ok(());
    }
    let root = wide(&path.to_string_lossy());
    // SAFETY: a string with its end mark. A folder that is no cloud's is an error that says nothing.
    unsafe { CfUnregisterSyncRoot(root.as_ptr()) };
    // The junction alone, never through it.
    let _ = std::fs::remove_dir(path.join("junction"));
    std::fs::remove_dir_all(&path).map_err(io("removing the cloud's folder"))
}

pub fn run(report: &mut Report, programs: &Programs) {
    println!("\n== a made-up cloud of our own");
    let result = Cloud::new().and_then(|cloud| {
        threads(report, &cloud)?;
        uses(report, programs, &cloud)
    });
    if let Err(failure) = result {
        report.not_measured("the made-up cloud, to the end", &failure.to_string());
    }
}

fn mode() -> i8 {
    // SAFETY: asks for a number of this thread.
    unsafe { RtlQueryThreadPlaceholderCompatibilityMode() }
}

/// The entry itself, and what it says it is.
fn itself(parent: BorrowedHandle<'_>, name: &str) -> Result<(OwnedHandle, Facts)> {
    let (handle, _) = files::open_at(parent, name, LOOK, FILE_OPEN, FILE_OPEN_REPARSE_POINT)
        .map_err(nt("opening it as itself"))?;
    let facts = files::facts(handle.as_handle())
        .map_err(io("asking what it is"))?
        .ok_or_else(|| Failure::new("it is on no disk", u32::MAX))?;
    Ok((handle, facts))
}

fn is_placeholder(facts: &Facts) -> bool {
    facts.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && facts.tag & !0xF000 == 0x9000_001A
}

/// Does each thread say for itself whether it sees placeholders as what they are?
fn threads(report: &mut Report, cloud: &Cloud) -> Result<()> {
    let sub = open_folder(&cloud.0.join("sub"))?;
    let look = || -> Result<(i8, bool)> {
        let mode = mode();
        itself(sub.as_handle(), "deep").map(|(_, facts)| (mode, is_placeholder(&facts)))
    };
    let other = |expose: bool| {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    if expose {
                        files::expose_placeholders();
                    }
                    look()
                })
                .join()
                .unwrap_or_else(|_| Err(Failure::new("the thread ended", u32::MAX)))
        })
    };
    let (mode, seen) = other(false)?;
    report.tell(
        "a thread that said nothing",
        &format!("mode {mode}; sees a placeholder: {seen}"),
    );
    report.check(
        "a thread that asked for it sees a placeholder",
        other(true).map(|(mode, seen)| (mode == 2 && seen, format!("mode {mode}"))),
    );
    report.check(
        "a thread started after it is as before: each asks for itself",
        other(false).map(|(now, _)| (now == mode, format!("mode {now}"))),
    );
    Ok(())
}

/// The product's second opening (`for_use` in crates/broker/src/folder/windows.rs).
fn for_use(
    parent: BorrowedHandle<'_>,
    name: &str,
    access: u32,
    options: u32,
) -> Result<OwnedHandle> {
    files::open_at(parent, name, access, FILE_OPEN, options)
        .map(|(handle, _)| handle)
        .map_err(nt("opening it for use, with OBJ_DONT_REPARSE"))
}

fn uses(report: &mut Report, programs: &Programs, cloud: &Cloud) -> Result<()> {
    let root = open_folder(&cloud.0)?;
    let (folder, before) = itself(root.as_handle(), "sub")?;
    report.tell("the cloud's folder", &format!("tag {:#010x}", before.tag));
    drop(folder);
    let sub = for_use(
        root.as_handle(),
        "sub",
        PASS | FILE_LIST_DIRECTORY,
        FILE_DIRECTORY_FILE,
    );
    report.check(
        "a cloud's folder opens for use, one name at a time",
        sub.as_ref()
            .map(|_| (true, String::new()))
            .map_err(Failure::clone),
    );
    let sub = match sub {
        Ok(sub) => sub,
        Err(_) => open_folder(&cloud.0.join("sub"))?,
    };

    let (kept, before) = itself(sub.as_handle(), "deep")?;
    let used = for_use(
        sub.as_handle(),
        "deep",
        READ | WRITE,
        FILE_NON_DIRECTORY_FILE,
    );
    let file = match used {
        Ok(file) => file,
        Err(failure) => {
            report.check(
                "a cloud's file opens for use although OBJ_DONT_REPARSE is set",
                Ok((false, failure.to_string())),
            );
            return Ok(());
        }
    };
    let now = files::facts(file.as_handle()).map_err(io("asking what it is"))?;
    report.check(
        "a cloud's file opens for use although OBJ_DONT_REPARSE is set",
        Ok((
            now.is_some_and(|now| now.id == before.id),
            "the same file, by its number".to_owned(),
        )),
    );
    drop(kept);
    report.check(
        "its mark is written",
        write_mark(&file, true).map(|()| (true, String::new())),
    );
    let mut worker = programs.locked()?;
    let number = worker.give(&file)?;
    report.check(
        "the locked worker reads it",
        worker.ask("read", number, "").map(|text| {
            let whole = text == format!("{} bytes", CONTENT.len());
            (whole, text)
        }),
    );
    report.check(
        "and writes it",
        worker.ask("write", number, "on").map(|text| (true, text)),
    );
    worker.ask("close", number, "")?;
    drop((worker, file));
    report.check(
        "what it wrote is there",
        std::fs::read(cloud.0.join("sub").join("deep"))
            .map(|content| (content == b"on the cloud", String::new()))
            .map_err(io("reading it")),
    );

    // The control: what leads elsewhere is still refused when it is opened so.
    let made = Command::new(format!(r"{}\System32\cmd.exe", system_root()))
        .args(["/D", "/C", "mklink", "/J"])
        .arg(cloud.0.join("junction"))
        .arg(system_root())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(io("mklink"))?;
    if !made.success() {
        report.not_measured("a junction is refused when opened so", "mklink /J failed");
        return Ok(());
    }
    let opened = files::open_at(
        root.as_handle(),
        "junction",
        PASS,
        FILE_OPEN,
        FILE_DIRECTORY_FILE,
    );
    report.check(
        "a junction is refused when opened so",
        Ok(match opened {
            Ok(_) => (false, "it was followed".to_owned()),
            Err(status) => (
                status.0 == STATUS_REPARSE_POINT_ENCOUNTERED,
                nt("refused")(status).to_string(),
            ),
        }),
    );
    Ok(())
}

/// Reads a file of a real cloud through a locked worker. It is fetched for that, and nothing of it is shown.
pub fn real(report: &mut Report, programs: &Programs, path: &Path) {
    println!("\n== a file of a real cloud");
    if let Err(failure) = fetched(report, programs, path) {
        report.not_measured("the file of a real cloud, to the end", &failure.to_string());
    }
}

fn fetched(report: &mut Report, programs: &Programs, path: &Path) -> Result<()> {
    let odd = || Failure::new("this path names no file in a folder", u32::MAX);
    let (folder, name) = (path.parent().ok_or_else(odd)?, path.file_name());
    let name = name.and_then(|name| name.to_str()).ok_or_else(odd)?;
    let folder = open_folder(folder)?;
    let (kept, before) = itself(folder.as_handle(), name)?;
    let is_away = before.attributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS != 0;
    report.tell(
        "before",
        &format!(
            "tag {:#010x}, a placeholder: {}, its content is only in the cloud: {is_away}",
            before.tag,
            is_placeholder(&before)
        ),
    );
    if !is_away {
        report.not_measured(
            "fetching it",
            "its content is here already; choose \"Free up space\" in the Explorer first",
        );
    }
    let file = for_use(folder.as_handle(), name, READ, FILE_NON_DIRECTORY_FILE)?;
    let same = files::facts(file.as_handle())
        .map_err(io("asking what it is"))?
        .is_some_and(|now| now.id == before.id);
    report.check(
        "it opens for use although OBJ_DONT_REPARSE is set",
        Ok((same, "the same file, by its number".to_owned())),
    );
    drop(kept);
    let mut worker = programs.locked()?;
    let number = worker.give(&file)?;
    let start = std::time::Instant::now();
    report.check(
        "the locked worker reads it, and Windows fetches it",
        worker.ask("read", number, "").map(|text| {
            let after = start.elapsed().as_millis();
            (text != "0 bytes", format!("{text} after {after} ms"))
        }),
    );
    // The control, where nobody is between us and the file.
    let mut file = File::from(file);
    let mut room = [0_u8; 1];
    report.tell(
        "the main process reads it too",
        &std::io::Read::read(&mut file, &mut room)
            .map_or_else(|error| io("no")(error).to_string(), |_| "yes".to_owned()),
    );
    Ok(())
}
