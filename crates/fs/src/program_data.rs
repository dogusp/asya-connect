//! Windows: files for the whole computer, in `%ProgramData%`.
//!
//! Every user may add to that folder. Where a program was never installed, anybody can be the first to
//! make its folder there: with files of their own in it, or as a link to a server of theirs, where
//! Windows would sign in with the account of whoever only looks. So nothing below `%ProgramData%` is
//! asked for by its path. That folder is opened, then each name in the one before, never through a
//! link or a junction; and who can change a folder or a file is asked of the very handle it is then
//! read through.
//!
//! The same folder has other names: `C:\Users\All Users` is a link to it on every Windows, `PROGRA~3`
//! may be its short one, a disk has a name besides its letter, and anybody can make a link to it where
//! they may write. So a path is not below it only if none of the folders on its way is that one.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::ops::ControlFlow;
use std::os::windows::io::AsHandle;
use std::path::{Component, Components, Path, PathBuf, Prefix};

use crate::entry::{EntryKind, FileId};
use crate::error::FsError;
use crate::file::{Dir, Doing, Links, entry_of, from_io, open_to_look, read_to_end};
use crate::folders::Folders;
use crate::name::{FileName, RawName};
use crate::retry::retry;
use crate::rights::{self, Role, Say};
use crate::volume;

/// How many links a path may lead through, as many as Windows follows.
const MAX_LINKS: usize = 63;

/// A place below `%ProgramData%`.
#[derive(Clone)]
pub struct SystemPath {
    base: PathBuf,
    /// The names from there on.
    names: Vec<FileName>,
}

impl fmt::Debug for SystemPath {
    /// Without the path, as for every other one: this ends up in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemPath").finish_non_exhaustive()
    }
}

/// A file as it was read.
pub struct SystemFile {
    /// What is in it.
    pub contents: Vec<u8>,
    /// Whether only the user and those who administer the computer can change it, and every folder on
    /// the way: otherwise anybody may have written it, and this says what is wrong.
    pub trusted: Result<(), FsError>,
}

impl fmt::Debug for SystemFile {
    /// Without what is in it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemFile")
            .field("trusted", &self.trusted)
            .finish_non_exhaustive()
    }
}

/// An open folder on the way, and whether it and those above it can be believed.
struct Way {
    dir: Dir,
    path: PathBuf,
    trusted: Result<(), FsError>,
}

impl SystemPath {
    /// `path`, if it is below `%ProgramData%`; `None` for any other, and for that folder itself.
    ///
    /// A path that says so is taken at its word: it is compared as the system would read it (`..`,
    /// `/`, capital and small letters), and nothing is looked at. Any other is gone along name by
    /// name, each link by reading where it points to, and ends here as soon as it comes to that
    /// folder: nothing in it is asked for, whatever led there. A path to a server is not looked at.
    ///
    /// # Errors
    /// What kept that from being found out. The path may lead there, so it is not to be used then.
    pub fn of(path: &Path) -> Result<Option<Self>, FsError> {
        match Folders::program_data() {
            Some(base) => Self::below(&base, path),
            None => Ok(None),
        }
    }

    /// [`SystemPath::of`] with another folder in the place of `%ProgramData%`.
    pub fn below(base: &Path, path: &Path) -> Result<Option<Self>, FsError> {
        let base = plain(base)?;
        let path = plain(path)?;
        let rest: Vec<OsString> = match rest_of(&base, &path) {
            Some(rest) => rest.map(|part| part.as_os_str().to_owned()).collect(),
            None => match rest_as_it_leads(&base, path)? {
                Some(rest) => rest,
                None => return Ok(None),
            },
        };
        let names = rest
            .iter()
            .map(|name| Ok(FileName::new(name)?))
            .collect::<Result<Vec<_>, FsError>>()?;
        Ok((!names.is_empty()).then_some(Self { base, names }))
    }

    /// What is there; `None` when there is nothing. A link on the way is [`FsError::Link`].
    pub fn look(&self) -> Result<Option<EntryKind>, FsError> {
        let (name, above) = self.split()?;
        let Some(way) = self.walk(above)? else {
            return Ok(None);
        };
        let found = retry(Doing::Reading, || way.dir.look(name))?;
        Ok(found.map(|entry| entry.kind))
    }

    /// Calls `each` with every name in the folder that is there, until it says to stop. `false`: there
    /// is none.
    pub fn names(
        &self,
        mut each: impl FnMut(RawName<'_>) -> ControlFlow<()>,
    ) -> Result<bool, FsError> {
        match self.walk(&self.names)? {
            Some(way) => way.dir.each(&mut each).map(|()| true),
            None => Ok(false),
        }
    }

    /// Reads the file that is there, at most `max` bytes; `None` when there is none. What others could
    /// have written is read too, and [`SystemFile::trusted`] says so.
    ///
    /// A link, as the file or on the way, is [`FsError::Link`]; a folder on a server
    /// [`FsError::ServerDecides`]. Neither is gone to.
    pub fn read(&self, max: u64) -> Result<Option<SystemFile>, FsError> {
        let (name, above) = self.split()?;
        let Some(way) = self.walk(above)? else {
            return Ok(None);
        };
        let Some((file, found)) = retry(Doing::Reading, || way.dir.open_to_read(name))? else {
            return Ok(None);
        };
        let trusted = way.trusted.and_then(|()| {
            let path = way.path.join(name);
            rights::check_handle(file.as_handle(), &path, Role::Private)
        });
        let contents = read_to_end(&file, found.signature.len, max)?;
        Ok(Some(SystemFile { contents, trusted }))
    }

    fn split(&self) -> Result<(&FileName, &[FileName]), FsError> {
        self.names
            .split_last()
            .ok_or_else(|| FsError::invalid("the path names no file"))
    }

    /// Opens the folders `names`, one in the other; `None` when one is not there.
    fn walk(&self, names: &[FileName]) -> Result<Option<Way>, FsError> {
        // Only who administers the computer can put another folder, or a link, in this one's place.
        let dir = match Dir::open(&self.base, Links::Followed) {
            Ok(dir) => dir,
            Err(FsError::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let trusted = believe(&dir, &self.base, Role::Above)?;
        let mut way = Way {
            dir,
            path: self.base.clone(),
            trusted,
        };
        for name in names {
            way.dir = match retry(Doing::Reading, || way.dir.sub(name)) {
                Ok(dir) => dir,
                Err(FsError::NotFound) => return Ok(None),
                Err(error) => return Err(error),
            };
            way.path.push(name);
            let here = believe(&way.dir, &way.path, Role::Private)?;
            way.trusted = way.trusted.and(here);
        }
        Ok(Some(way))
    }
}

/// Whether the open folder can be believed. An error, before anything in it is asked for, when it is
/// on a server.
fn believe(dir: &Dir, path: &Path, role: Role) -> Result<Result<(), FsError>, FsError> {
    if !volume::volume(dir)?.kind.is_local() {
        return Err(FsError::ServerDecides);
    }
    Ok(match rights::say(dir) {
        Ok(Say::Checked) => rights::check_handle(dir.handle(), path, role),
        Ok(Say::Nothing) => Err(FsError::ServerDecides),
        Err(error) => Err(error),
    })
}

/// What follows `base` in `path`, if that is how it begins, in capital or small letters.
fn rest_of<'p>(base: &Path, path: &'p Path) -> Option<Components<'p>> {
    let text = |part: Component<'_>| part.as_os_str().to_string_lossy().to_lowercase();
    let mut parts = path.components();
    base.components()
        .all(|wanted| parts.next().is_some_and(|part| text(part) == text(wanted)))
        .then_some(parts)
}

/// The names that follow the folder `base` on the way `path` leads, whatever that folder is called
/// there; `None` if the way does not come to it.
fn rest_as_it_leads(base: &Path, mut path: PathBuf) -> Result<Option<Vec<OsString>>, FsError> {
    let id_at = |at: &Path| -> Option<FileId> {
        let file = open_to_look(at).ok()?;
        Some(entry_of(&file).ok()?.signature.id())
    };
    let wanted = id_at(base);
    'links: for _ in 0..=MAX_LINKS {
        let mut parts = path.components();
        let Some(mut at) = disk_of(&mut parts)? else {
            return Ok(None);
        };
        loop {
            let is_base = rest_of(base, &at).is_some()
                || wanted.is_some_and(|wanted| id_at(&at) == Some(wanted));
            if is_base {
                return Ok(Some(
                    parts.map(|part| part.as_os_str().to_owned()).collect(),
                ));
            }
            let Some(part) = parts.next() else {
                return Ok(None);
            };
            if !matches!(part, Component::Normal(_)) {
                return Err(FsError::invalid("the path is not a plain one"));
            }
            let next = at.join(part);
            match std::fs::symlink_metadata(&next) {
                // No link is followed before this has seen where it leads.
                Ok(found) if found.file_type().is_symlink() => {
                    let mut onward = at.join(std::fs::read_link(&next).map_err(from_io)?);
                    onward.extend(parts);
                    path = plain(&onward)?;
                    continue 'links;
                }
                Ok(_) => {}
                Err(error) => match error.kind() {
                    // Nothing is there, nor below it.
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename => {
                        return Ok(None);
                    }
                    // The user may go through a folder they may not ask about. It is not
                    // `%ProgramData%`, which everybody may.
                    io::ErrorKind::PermissionDenied => {}
                    _ => return Err(from_io(error)),
                },
            }
            at = next;
        }
    }
    Err(FsError::Link)
}

/// Takes the disk a full path begins with from its `parts`; `None` if it is on a server, on a disk
/// that is not there, or a device that has no folders (`NUL`).
fn disk_of(parts: &mut Components<'_>) -> Result<Option<PathBuf>, FsError> {
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(FsError::invalid("the path is not a full one"));
    };
    let is_disk = match prefix.kind() {
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) => true,
        Prefix::Verbatim(name) => name.to_string_lossy().to_lowercase().starts_with("volume{"),
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => return Ok(None),
        Prefix::DeviceNS(_) => {
            if !parts.any(|part| matches!(part, Component::Normal(_))) {
                return Ok(None);
            }
            false
        }
    };
    if !is_disk || parts.next() != Some(Component::RootDir) {
        return Err(FsError::invalid(
            "the path goes past the names of the disks",
        ));
    }
    let mut disk = PathBuf::from(prefix.as_os_str());
    disk.push(r"\");
    Ok(std::fs::symlink_metadata(&disk).is_ok().then_some(disk))
}

/// A full path as Windows reads it, without the prefix of its long form.
fn plain(path: &Path) -> Result<PathBuf, FsError> {
    let short = path
        .to_str()
        .and_then(|text| {
            text.strip_prefix(r"\\?\")
                .or_else(|| text.strip_prefix(r"\\.\"))
        })
        .filter(|rest| rest.as_bytes().get(1) == Some(&b':'));
    std::path::absolute(short.map_or(path, Path::new)).map_err(from_io)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::fs::symlink_dir;
    use std::process::Command;

    use super::*;
    use crate::error::{Unsafe, UnsafeWhy};

    fn run(command: &mut Command) {
        assert!(command.status().unwrap().success());
    }

    fn junction(link: &Path, target: &Path) {
        run(Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target));
    }

    fn at(base: &Path, rest: &str) -> SystemPath {
        SystemPath::below(base, &base.join(rest)).unwrap().unwrap()
    }

    fn listed(place: &SystemPath) -> Result<Vec<String>, FsError> {
        let mut names = Vec::new();
        place.names(|name| {
            names.push(name.to_lossy());
            ControlFlow::Continue(())
        })?;
        names.sort();
        Ok(names)
    }

    #[test]
    fn a_path_that_says_it_is_below_is_taken_at_its_word() {
        let base = Path::new(r"C:\ProgramData");
        let below = |path: &str| {
            let found = SystemPath::below(base, Path::new(path)).unwrap()?;
            let names: Vec<String> = found
                .names
                .iter()
                .map(|name| name.as_os_str().to_string_lossy().into_owned())
                .collect();
            Some(names.join("|"))
        };
        for path in [
            r"C:\ProgramData\ssh\ssh_config",
            "c:/programdata/ssh/ssh_config",
            r"C:\PROGRAMDATA\x\..\ssh\.\ssh_config",
            r"C:\Users\..\ProgramData\ssh\ssh_config",
            r"\\?\C:\ProgramData\ssh\ssh_config",
            r"\\.\C:\ProgramData\ssh\ssh_config",
        ] {
            assert_eq!(below(path).unwrap(), "ssh|ssh_config", "{path}");
        }
        for path in [
            r"C:\ProgramData",
            r"C:\ProgramData\..\x",
            r"C:\ProgramDatas\ssh",
            r"D:\ProgramData\ssh",
            r"\\server.example.com\ProgramData\ssh",
            r"\\?\UNC\server.example.com\ProgramData\ssh",
        ] {
            assert_eq!(below(path), None, "{path}");
        }
        // The stream of a file is none of its own.
        assert!(SystemPath::below(base, Path::new(r"C:\ProgramData\ssh\a:b")).is_err());
        // Past the names of the disks nobody can say where it leads. A device has no folders.
        for path in [
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\ProgramData\ssh",
            r"\\.\GLOBALROOT\Device\HarddiskVolume1\ProgramData\ssh",
        ] {
            assert!(SystemPath::below(base, Path::new(path)).is_err(), "{path}");
        }
        assert_eq!(below("NUL"), None);
    }

    /// What `command` prints, as one line.
    fn printed(command: &mut Command) -> String {
        let output = command.output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn is_below(base: &Path, path: &Path) -> bool {
        let Some(found) = SystemPath::below(base, path).unwrap() else {
            return false;
        };
        let names: Vec<&std::ffi::OsStr> = found.names.iter().map(FileName::as_os_str).collect();
        assert_eq!(names, ["ssh", "config"]);
        true
    }

    /// Whatever else the folder is called, and wherever a link to it lies: what is below it is known
    /// for that, and nothing in it was asked for.
    #[test]
    fn another_way_to_the_folder_ends_at_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("ProgramData of this test");
        fs::create_dir(&base).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        junction(&elsewhere.join("All Users"), &base);
        symlink_dir(r"..\elsewhere\All Users", elsewhere.join("again"))
            .expect("turn on Windows' developer mode");
        // Into it, and past the folder that may be a link to somebody's server.
        junction(&elsewhere.join("inside"), &base.join("ssh"));
        let ways = [
            elsewhere.join(r"All Users\ssh\config"),
            elsewhere.join(r"again\ssh\config"),
            elsewhere.join(r"inside\config"),
        ];
        for made in [false, true] {
            if made {
                symlink_dir(r"\\server.invalid\share", base.join("ssh")).unwrap();
            }
            for way in &ways {
                assert!(is_below(&base, way), "{way:?}");
            }
        }
        for path in [
            elsewhere.join(r"ssh\config"),
            elsewhere.join(r"All Users\..\ssh\config"),
            dir.path().join(r"ProgramData of another\ssh\config"),
        ] {
            assert!(!is_below(&base, &path), "{path:?}");
        }
        // Round and round.
        symlink_dir("round", elsewhere.join("round")).unwrap();
        assert!(matches!(
            SystemPath::below(&base, &elsewhere.join(r"round\config")),
            Err(FsError::Link)
        ));
        // The disk by its own name, and the folder by its short one, where the disk gives such.
        let base = plain(&fs::canonicalize(&base).unwrap()).unwrap();
        let text = base.to_str().unwrap();
        let (drive, rest) = text.split_at(3);
        let volume = printed(Command::new("mountvol").args([drive, "/L"]));
        assert!(volume.starts_with(r"\\?\Volume{"), "{volume}");
        assert!(is_below(
            &base,
            &Path::new(&format!("{volume}{rest}")).join(r"ssh\config")
        ));
        let short = printed(Command::new("powershell").args([
            "-NoProfile",
            "-Command",
            &format!(
                "(New-Object -ComObject Scripting.FileSystemObject).GetFolder('{text}').ShortPath"
            ),
        ]));
        assert!(is_below(&base, &Path::new(&short).join(r"ssh\config")));
    }

    /// The link every Windows has.
    #[test]
    fn all_users_is_the_real_folder() {
        let users = Folders::program_data().unwrap();
        let all = Path::new(users.components().next().unwrap().as_os_str())
            .join(r"\Users\All Users\ssh\config");
        assert!(SystemPath::of(&all).unwrap().is_some());
    }

    #[test]
    fn a_file_of_the_user_alone_is_read_and_believed() {
        let base = tempfile::tempdir().unwrap();
        let file = at(base.path(), r"ssh\config");
        assert_eq!(file.look().unwrap(), None);
        assert!(file.read(100).unwrap().is_none());
        assert!(
            !at(base.path(), "ssh")
                .names(|_| ControlFlow::Continue(()))
                .unwrap()
        );
        fs::create_dir(base.path().join("ssh")).unwrap();
        assert!(file.read(100).unwrap().is_none());
        fs::write(base.path().join(r"ssh\config"), b"Port 2").unwrap();
        let found = file.read(100).unwrap().unwrap();
        assert_eq!(found.contents, b"Port 2");
        found.trusted.unwrap();
        assert_eq!(file.look().unwrap(), Some(EntryKind::File));
        assert_eq!(listed(&at(base.path(), "ssh")).unwrap(), ["config"]);
        assert!(matches!(file.read(3), Err(FsError::TooLarge { max: 3 })));
        assert!(matches!(
            at(base.path(), "ssh").read(100),
            Err(FsError::NotAFile)
        ));
    }

    /// The link leads to a folder that would be believed: it is the link that is refused.
    #[test]
    fn a_link_on_the_way_is_not_gone_to() {
        let base = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir().unwrap();
        fs::write(private.path().join("config"), b"Port 2").unwrap();
        fs::create_dir(private.path().join("conf.d")).unwrap();
        fs::write(private.path().join(r"conf.d\x"), b"Port 3").unwrap();
        let refused = |base: &Path| {
            for file in [r"ssh\config", r"ssh\conf.d\x", r"ssh\missing"] {
                let file = at(base, file);
                assert!(matches!(file.read(100), Err(FsError::Link)));
                assert!(matches!(file.look(), Err(FsError::Link)));
            }
            assert!(matches!(listed(&at(base, "ssh")), Err(FsError::Link)));
            assert_eq!(at(base, "ssh").look().unwrap(), Some(EntryKind::Link));
        };
        let ssh = base.path().join("ssh");
        junction(&ssh, private.path());
        refused(base.path());
        fs::remove_dir(&ssh).unwrap();
        // A link to a server of somebody's would be signed in to. Nothing is asked of it: not even
        // that it is not there.
        junction(&ssh, &base.path().join("gone"));
        refused(base.path());
        fs::remove_dir(&ssh).unwrap();
        symlink_dir(r"\\server.invalid\share", &ssh).expect("turn on Windows' developer mode");
        refused(base.path());
    }

    #[test]
    fn what_others_can_change_is_not_believed() {
        for (place, role) in [("ssh", "(OI)(CI)M"), (r"ssh\config", "M")] {
            let base = tempfile::tempdir().unwrap();
            fs::create_dir(base.path().join("ssh")).unwrap();
            fs::write(base.path().join(r"ssh\config"), b"Port 2").unwrap();
            run(Command::new("icacls")
                .arg(base.path().join(place))
                .args(["/grant", &format!("*S-1-1-0:{role}")]));
            let found = at(base.path(), r"ssh\config").read(100).unwrap().unwrap();
            assert_eq!(found.contents, b"Port 2");
            assert!(
                matches!(
                    &found.trusted,
                    Err(FsError::Unsafe(Unsafe {
                        why: UnsafeWhy::OthersMayWrite,
                        ..
                    }))
                ),
                "{place}: {:?}",
                found.trusted
            );
        }
    }

    /// Every user may add to the real one, which says nothing against what only administrators can
    /// change in it.
    #[test]
    fn the_real_folder_can_be_believed() {
        let base = plain(&Folders::program_data().unwrap()).unwrap();
        let dir = Dir::open(&base, Links::Followed).unwrap();
        believe(&dir, &base, Role::Above).unwrap().unwrap();
    }
}
