//! Every question about a worker and a file, for one folder on one disk.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, Instant, SystemTime};

use windows_lock::win::{Failure, Result, check, place, raw};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_OVERWRITE_IF,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_TRAVERSE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, GetVolumeInformationByHandleW, SECURITY_IDENTIFICATION,
    SYNCHRONIZE, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::SystemServices::{
    FILE_NAMED_STREAMS, FILE_SUPPORTS_HARD_LINKS, FILE_SUPPORTS_POSIX_UNLINK_RENAME,
    FILE_SUPPORTS_REPARSE_POINTS,
};

use crate::MARK;
use crate::files::{self, NtStatus};
use crate::hand::Programs;
use crate::report::Report;

// As in crates/broker/src/folder/windows.rs.
pub const LOOK: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
pub const PASS: u32 = FILE_TRAVERSE | LOOK;
pub const READ: u32 = FILE_READ_DATA | LOOK;
pub const WRITE: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;
/// Opens the entry itself, whatever it stands for.
pub const ITSELF: u32 = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
const ZONE: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

const CONTENT: &[u8] = b"made up content";
/// 2020-01-01: an even second, as FAT keeps no odd ones.
const OLD: Duration = Duration::from_secs(1_577_836_800);

pub fn nt(step: &str) -> impl Fn(NtStatus) -> Failure {
    move |status| Failure::new(step, status.0.cast_unsigned())
}

pub fn io(step: &str) -> impl Fn(std::io::Error) -> Failure {
    move |error| Failure::of(step, &error)
}

/// Opens a folder by its path, as the product opens the one the user chose.
pub fn open_folder(path: &Path) -> Result<OwnedHandle> {
    OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | PASS)
        .share_mode(files::SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map(OwnedHandle::from)
        .map_err(io("opening the folder"))
}

/// A folder of our own in the one that was named. It goes when this does.
struct Here {
    path: PathBuf,
    folder: OwnedHandle,
}

impl Here {
    fn new(inside: &Path) -> Result<Self> {
        let path = inside.join(format!("{MARK}-{}", std::process::id()));
        std::fs::create_dir(&path).map_err(io("making a folder"))?;
        match open_folder(&path) {
            Ok(folder) => Ok(Self { path, folder }),
            Err(failure) => {
                let _ = std::fs::remove_dir(&path);
                Err(failure)
            }
        }
    }

    /// A new file, opened as the product opens one for a worker that may write.
    fn file(&self, name: &str) -> Result<OwnedHandle> {
        std::fs::write(self.path.join(name), CONTENT).map_err(io("making a file"))?;
        files::open_at(
            self.folder.as_handle(),
            name,
            READ | WRITE,
            FILE_OPEN,
            ITSELF,
        )
        .map(|(file, _)| file)
        .map_err(nt("opening it relative to its folder"))
    }

    fn content(&self, name: &str) -> Result<Vec<u8>> {
        std::fs::read(self.path.join(name)).map_err(io("reading it"))
    }

    fn time(&self, name: &str) -> Result<SystemTime> {
        std::fs::metadata(self.path.join(name))
            .and_then(|facts| facts.modified())
            .map_err(io("asking for its time"))
    }

    fn make_old(&self, name: &str) -> Result<()> {
        File::options()
            .write(true)
            .open(self.path.join(name))
            .and_then(|file| file.set_modified(old()))
            .map_err(io("setting its time"))
    }

    fn mark(&self, name: &str) -> Option<Vec<u8>> {
        let mut path = self.path.join(name).into_os_string();
        path.push(":Zone.Identifier");
        std::fs::read(path).ok()
    }
}

impl Drop for Here {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.path) {
            println!(
                "  (the folder {MARK}-{} stays: {error})",
                std::process::id()
            );
        }
    }
}

fn old() -> SystemTime {
    SystemTime::UNIX_EPOCH + OLD
}

pub fn run(report: &mut Report, programs: &Programs, inside: &Path) {
    let here = match Here::new(inside) {
        Ok(here) => here,
        Err(failure) => return report.not_measured("this folder", &failure.to_string()),
    };
    let flags = match about(&here.folder) {
        Ok((name, flags)) => {
            report.tell("the disk", &format!("{name}, flags {flags:#010x}"));
            Some(flags)
        }
        Err(failure) => {
            report.not_measured("the disk", &failure.to_string());
            None
        }
    };
    let has = |flag: u32| flags.is_none_or(|flags| flags & flag != 0);
    // One question that breaks off does not take the others with it.
    for (what, result) in [
        ("handles are counted", counts(report, programs, &here)),
        ("a file's time", times(report, programs, &here)),
        (
            "the mark",
            marks(report, programs, &here, has(FILE_NAMED_STREAMS)),
        ),
        (
            "reparse points",
            if has(FILE_SUPPORTS_REPARSE_POINTS) {
                tags(report, programs, &here)
            } else {
                report.tell("reparse points", "this disk has none");
                Ok(())
            },
        ),
        (
            "hard links",
            links(report, programs, &here, has(FILE_SUPPORTS_HARD_LINKS)),
        ),
        (
            "renaming and removing",
            names(report, &here, has(FILE_SUPPORTS_POSIX_UNLINK_RENAME)),
        ),
    ] {
        if let Err(failure) = result {
            report.not_measured(&format!("{what}, to the end"), &failure.to_string());
        }
    }
}

fn about(folder: &OwnedHandle) -> Result<(String, u32)> {
    let (mut name, mut flags) = ([0_u16; 64], 0);
    // SAFETY: an open folder, room for as many units as are named; what nobody wants is null.
    check(
        unsafe {
            GetVolumeInformationByHandleW(
                raw(folder),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                name.as_mut_ptr(),
                name.len() as u32,
            )
        },
        "GetVolumeInformationByHandleW",
    )?;
    let end = name.iter().position(|unit| *unit == 0).unwrap_or(0);
    Ok((String::from_utf16_lossy(&name[..end]), flags))
}

// ---- how many handles there are ----

fn count(file: &OwnedHandle) -> Result<u32> {
    files::object(file.as_handle())
        .map(|object| object.handles)
        .map_err(nt("NtQueryObject"))
}

/// Whether the system counts so many, which the product takes for the truth (`worker_still_has_it`).
fn counted(report: &mut Report, when: &str, file: &OwnedHandle, wanted: u32) {
    report.check(
        &format!("handles to it {when}: {wanted}"),
        count(file).map(|count| (count == wanted, format!("the system says {count}"))),
    );
}

fn counts(report: &mut Report, programs: &Programs, here: &Here) -> Result<()> {
    let mut worker = programs.locked()?;
    let file = here.file("count")?;
    counted(report, "before the worker has it", &file, 1);
    let first = worker.give(&file)?;
    counted(report, "in the worker's hands", &file, 2);
    report.check(
        "the locked worker reads it",
        worker.ask("read", first, "").map(|text| (true, text)),
    );
    let second = worker.number("copy", first)?;
    counted(report, "when the worker made one more", &file, 3);
    worker.ask("close", first, "")?;
    worker.ask("close", second, "")?;
    counted(report, "when the worker closed both", &file, 1);

    let mapped = worker.give(&file)?;
    let view = worker.number("map", mapped)?;
    worker.ask("close", mapped, "")?;
    counted(report, "closed, but still mapped in the worker", &file, 1);
    worker.ask("poke", view, "M")?;
    report.check(
        "and through that memory it still writes, as PORT.md 3.3 says",
        here.content("count")
            .map(|content| (content.first() == Some(&b'M'), String::new())),
    );

    // Killed with everything in its hands.
    let plain = here.file("killed")?;
    worker.give(&plain)?;
    let held = here.file("killed, mapped")?;
    let number = worker.give(&held)?;
    worker.number("map", number)?;
    counted(report, "just before the worker is killed", &plain, 2);
    let start = Instant::now();
    drop(worker);
    for (what, file) in [("open", &plain), ("open and mapped", &held)] {
        while count(file)? > 1 && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
        counted(
            report,
            &format!(
                "that were {what}, {} ms after the kill",
                start.elapsed().as_millis()
            ),
            file,
            1,
        );
    }
    Ok(())
}

// ---- its time ----

fn times(report: &mut Report, programs: &Programs, here: &Here) -> Result<()> {
    let mut worker = programs.locked()?;
    let changed = |name: &str| -> Result<&'static str> {
        Ok(if here.time(name)? == old() {
            "the old one"
        } else {
            "NEW"
        })
    };
    let file = here.file("written")?;
    here.make_old("written")?;
    let number = worker.give(&file)?;
    worker.ask("write", number, "by a write")?;
    let open = changed("written")?;
    worker.ask("close", number, "")?;
    drop(file);
    report.tell(
        "time of change after an ordinary write",
        &format!("still open: {open}; closed by all: {}", changed("written")?),
    );

    let file = here.file("mapped")?;
    here.make_old("mapped")?;
    let number = worker.give(&file)?;
    let view = worker.number("map", number)?;
    // Closed by both before anything is written: the product has let go of it then.
    worker.ask("close", number, "")?;
    drop(file);
    worker.ask("poke", view, "M")?;
    let mut said = vec![format!("written: {}", changed("mapped")?)];
    worker.ask("flush", view, "")?;
    said.push(format!("flushed: {}", changed("mapped")?));
    worker.ask("unmap", view, "")?;
    said.push(format!("given back: {}", changed("mapped")?));
    std::thread::sleep(Duration::from_secs(5));
    said.push(format!("five seconds later: {}", changed("mapped")?));
    report.tell(
        "time of change after writing through a mapping, the file closed before",
        &said.join("; "),
    );
    report.check(
        "what was written through the mapping is in the file",
        here.content("mapped")
            .map(|content| (content.first() == Some(&b'M'), String::new())),
    );
    Ok(())
}

// ---- the mark ----

/// The product's own way (`write_mark`): relative to the file's handle. `keep`: the time as well.
pub fn write_mark(file: &OwnedHandle, keep: bool) -> Result<()> {
    let (stream, _) = files::open_at(
        file.as_handle(),
        ":Zone.Identifier",
        FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
        FILE_OVERWRITE_IF,
        ITSELF,
    )
    .map_err(nt("opening the stream relative to the file"))?;
    if keep {
        files::keep_times(stream.as_handle()).map_err(io("SetFileTime(all bits set)"))?;
    }
    File::from(stream)
        .write_all(ZONE)
        .map_err(io("writing the stream"))
}

fn marks(report: &mut Report, programs: &Programs, here: &Here, has_streams: bool) -> Result<()> {
    let file = here.file("marked")?;
    here.make_old("marked")?;
    if !has_streams {
        report.tell(
            "this disk says that it has no streams; the mark all the same",
            &write_mark(&file, true).map_or_else(
                |failure| failure.to_string(),
                |()| format!("written; read back: {}", here.mark("marked").is_some()),
            ),
        );
        return Ok(());
    }
    report.check(
        "the mark is written relative to the file's handle",
        write_mark(&file, true).map(|()| (true, String::new())),
    );
    report.check(
        "it is there before the worker has the file",
        Ok((here.mark("marked").as_deref() == Some(ZONE), String::new())),
    );
    let is_old = |name: &str| here.time(name).map(|time| (time == old(), String::new()));
    report.check("the file keeps its time", is_old("marked"));

    let mut worker = programs.locked()?;
    let number = worker.give(&file)?;
    worker.ask("read", number, "")?;
    report.check(
        "the locked worker cannot write over the mark",
        Ok(match worker.ask("mark", number, "") {
            Ok(_) => (false, "it could".to_owned()),
            Err(failure) => (true, failure.to_string()),
        }),
    );
    worker.ask("close", number, "")?;
    drop((worker, file));
    report.check(
        "the mark is there when all have closed the file",
        Ok((here.mark("marked").as_deref() == Some(ZONE), String::new())),
    );
    report.check("and the file has its time", is_old("marked"));

    // The two controls.
    let file = here.file("marked by another")?;
    let mut free = programs.free()?;
    let number = free.give(&file)?;
    report.tell(
        "a worker without the lock writes the mark",
        &free
            .ask("mark", number, "")
            .map_or_else(|failure| failure.to_string(), |_| "it can".to_owned()),
    );
    let file = here.file("marked plainly")?;
    here.make_old("marked plainly")?;
    write_mark(&file, false)?;
    drop(file);
    report.tell(
        "without `keep_times` the mark changes the file's time",
        if here.time("marked plainly")? == old() {
            "no: the call is not needed here"
        } else {
            "yes"
        },
    );
    Ok(())
}

// ---- what a file can become ----

fn tag_of(file: &OwnedHandle) -> Result<u32> {
    let facts = files::facts(file.as_handle())
        .map_err(io("asking what it is"))?
        .ok_or_else(|| Failure::new("it is on no disk", u32::MAX))?;
    Ok(if facts.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        0
    } else {
        facts.tag
    })
}

/// What the product leaves as it is when it finds it (`became` in crates/broker/src/folder/listing.rs):
/// everything that is not a name for another place, and may hold content.
fn is_left(tag: u32) -> bool {
    const NAME_SURROGATE: u32 = 0x2000_0000;
    const EMPTY: [u32; 5] = [
        0x8000_001B,
        0x8000_0023,
        0x8000_0024,
        0x8000_0025,
        0x8000_0026,
    ];
    tag & NAME_SURROGATE == 0 && !EMPTY.contains(&tag)
}

fn tags(report: &mut Report, programs: &Programs, here: &Here) -> Result<()> {
    const KINDS: [&str; 11] = [
        "symbolic link",
        "junction",
        "cloud",
        "deduplication",
        "compressed file",
        "program's alias",
        "socket",
        "Linux pipe",
        "Linux character device",
        "Linux block device",
        "unknown",
    ];
    let (mut locked, mut free) = (programs.locked()?, programs.free()?);
    for kind in KINDS {
        for (who, worker) in [("no lock", &mut free), ("locked", &mut locked)] {
            let name = format!("{who} {kind}");
            let file = here.file(&name)?;
            let number = worker.give(&file)?;
            let set = worker.ask("tag", number, kind);
            worker.ask("close", number, "")?;
            let question = format!("{who}: a {kind} out of the file it may write");
            if let Err(failure) = set {
                report.tell(&question, &format!("refused: {failure}"));
                continue;
            }
            // From here on as the product does (`what_it_became`).
            let itself = files::reopen(file.as_handle(), LOOK).map_err(io("ReOpenFile"))?;
            let tag = tag_of(&itself)?;
            let read = here
                .content(&name)
                .map_or_else(|failure| failure.to_string(), |_| "opens".to_owned());
            report.tell(
                &question,
                &format!("MADE, tag {tag:#010x}; by its path it now: {read}"),
            );
            if is_left(tag) {
                drop((file, itself));
                report.check(
                    &format!("{who}: the {kind} can be removed by the product"),
                    remove(here, &name).map(|()| (true, String::new())),
                );
                continue;
            }
            let back = files::reopen(file.as_handle(), LOOK | FILE_WRITE_ATTRIBUTES)
                .and_then(|file| files::remove_reparse_point(file.as_handle()))
                .map_err(io("FSCTL_DELETE_REPARSE_POINT"))
                .and_then(|()| {
                    let same = here.content(&name)? == CONTENT;
                    Ok((tag_of(&itself)? == 0 && same, String::new()))
                });
            report.check(
                &format!("{who}: the {kind} is made an ordinary file again, with its content"),
                back,
            );
        }
    }
    Ok(())
}

/// Removes an entry itself, as the product does.
fn remove(here: &Here, name: &str) -> Result<()> {
    let (file, _) = files::open_at(
        here.folder.as_handle(),
        name,
        DELETE | LOOK,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT,
    )
    .map_err(nt("opening it to remove it"))?;
    files::remove(file.as_handle()).map_err(nt("removing it"))
}

// ---- hard links ----

fn links(report: &mut Report, programs: &Programs, here: &Here, here_are: bool) -> Result<()> {
    let file = here.file("linked")?;
    // `\\?\C:\…` to the kernel's `\??\C:\…`; a share's is `\\?\UNC\…` and works alike.
    let kernels = |path: &str| path.replacen(r"\\?\", r"\??\", 1);
    let folder = kernels(&place(&here.folder, VOLUME_NAME_DOS)?);
    // Beside the file, and in the one folder that Windows gives every container.
    let own = programs.container.folder()?;
    let to = [
        ("beside the file", folder),
        ("in its container's folder", format!(r"\??\{own}")),
    ];
    let (mut free, mut locked) = (programs.free()?, programs.locked()?);
    let (of_free, of_locked) = (free.give(&file)?, locked.give(&file)?);
    for (place, folder) in to {
        let control = free.ask("link", of_free, &format!(r"{folder}\by a free worker"));
        report.tell(
            &format!("a worker without the lock gives the file one more name {place}"),
            &match &control {
                Ok(_) => "it can".to_owned(),
                Err(failure) => {
                    format!("refused: {failure}; the disk says it has hard links: {here_are}")
                }
            },
        );
        let question = format!("the locked worker cannot give it one {place}");
        match locked.ask("link", of_locked, &format!(r"{folder}\by a locked worker")) {
            Ok(_) => {
                report.check(&question, Ok((false, "it could".to_owned())));
            }
            Err(failure) if control.is_err() => {
                report.tell(&question, &format!("proves nothing here: {failure}"));
            }
            Err(failure) => {
                report.check(&question, Ok((true, failure.to_string())));
            }
        }
    }
    Ok(())
}

// ---- renaming and removing ----

/// The product's own calls, with a file that somebody else has open.
fn names(report: &mut Report, here: &Here, posix: bool) -> Result<()> {
    report.tell(
        "the disk says that it renames and removes as POSIX does",
        if posix { "yes" } else { "no" },
    );
    let open = |name: &str, access: u32| {
        files::open_at(here.folder.as_handle(), name, access, FILE_OPEN, ITSELF)
            .map(|(file, _)| file)
            .map_err(nt("opening it"))
    };
    std::fs::write(here.path.join("new"), b"new").map_err(io("making a file"))?;
    std::fs::write(here.path.join("old"), b"old").map_err(io("making a file"))?;
    let file = open("new", DELETE | LOOK)?;
    let taken = files::rename(file.as_handle(), here.folder.as_handle(), "old", false);
    report.check(
        "a name that is taken stops a rename",
        Ok((
            taken.is_err() && here.content("old")? == b"old",
            taken.map_or_else(
                |status| nt("refused")(status).to_string(),
                |()| String::new(),
            ),
        )),
    );
    let reader = open("old", READ)?;
    let replaced = files::rename(file.as_handle(), here.folder.as_handle(), "old", true);
    report.tell(
        "a file that somebody reads is replaced",
        &match replaced {
            Ok(()) => "yes".to_owned(),
            Err(status) => nt("no")(status).to_string(),
        },
    );
    drop(reader);
    if replaced.is_err() {
        report.check(
            "and is when nobody has it open",
            files::rename(file.as_handle(), here.folder.as_handle(), "old", true)
                .map(|()| (true, String::new()))
                .map_err(nt("renaming")),
        );
    }
    drop(file);
    report.check(
        "the replaced file has the new content",
        here.content("old")
            .map(|content| (content == b"new", String::new())),
    );

    let reader = open("old", READ)?;
    remove(here, "old")?;
    let is_there = || here.path.join("old").try_exists().unwrap_or(true);
    let text = if is_there() {
        "only when the last one closes it"
    } else {
        "at once"
    };
    drop(reader);
    report.tell("a removed file that somebody reads loses its name", text);
    report.check("then it is gone", Ok((!is_there(), String::new())));
    Ok(())
}
