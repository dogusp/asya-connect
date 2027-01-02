//! A write that is stopped before each of its steps: by an error, and by the end of the program.

use std::collections::BTreeMap;
use std::process::Command;

use super::*;

const STEPS: [Step; 6] = [
    Step::Create,
    Step::KeepRights,
    Step::Write,
    Step::Sync,
    Step::Rename,
    Step::SyncFolder,
];
const OLD: &[u8] = b"the old contents";
const NEW: &[u8] = b"what is new, and longer than the old contents";
/// Tell the test binary, started once more, to be the program that is stopped.
const CHILD_FOLDER: &str = "ASYA_CONNECT_FS_TEST_FOLDER";
const CHILD_STEP: &str = "ASYA_CONNECT_FS_TEST_STEP";
/// How that program ends.
const STOPPED: i32 = 77;

fn name(name: &str) -> FileName {
    FileName::new(name).unwrap()
}

fn contents(path: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(path)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

fn only(contents: &[u8]) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([("file".to_owned(), contents.to_vec())])
}

/// The steps of a write with this privacy.
fn steps(privacy: Privacy) -> impl Iterator<Item = Step> {
    STEPS
        .into_iter()
        .filter(move |&step| step != Step::KeepRights || privacy == Privacy::AsTheFolder)
}

fn prepared(privacy: Privacy) -> (tempfile::TempDir, Folder) {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file"), OLD).unwrap();
    let folder = Folder::open(root.path(), privacy).unwrap();
    (root, folder)
}

#[test]
fn at_every_step_the_file_is_the_old_one_or_the_new_one() {
    for privacy in [Privacy::Private, Privacy::AsTheFolder] {
        let (root, folder) = prepared(privacy);
        let mut seen = Vec::new();
        let written = folder
            .write_steps(
                &name("temporary"),
                &name("file"),
                NEW,
                Replace::Existing,
                &mut |step| {
                    seen.push(step);
                    let now = contents(root.path());
                    let expected = if step == Step::SyncFolder { NEW } else { OLD };
                    assert_eq!(now["file"], expected, "{step:?}");
                    // Written and flushed before it takes the place.
                    if step == Step::Rename {
                        assert_eq!(now["temporary"], NEW);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(seen, steps(privacy).collect::<Vec<_>>());
        assert_eq!(contents(root.path()), only(NEW));
        assert_ne!(written.folder, Synced::Failed);
        let now = folder.look(&name("file")).unwrap().unwrap();
        assert_eq!(now.signature, written.signature);
    }
}

#[test]
fn an_error_at_any_step_changes_nothing_and_leaves_nothing() {
    for privacy in [Privacy::Private, Privacy::AsTheFolder] {
        for stop in steps(privacy) {
            let (root, folder) = prepared(privacy);
            let result = folder.write_steps(
                &name("temporary"),
                &name("file"),
                NEW,
                Replace::Existing,
                &mut |step| {
                    if step == stop {
                        Err(FsError::invalid("stopped"))
                    } else {
                        Ok(())
                    }
                },
            );
            if stop == Step::SyncFolder {
                // The new file is there, which is not an error any more.
                assert_eq!(result.unwrap().folder, Synced::Failed);
                assert_eq!(contents(root.path()), only(NEW));
            } else {
                assert!(matches!(result, Err(FsError::Io(_))), "{stop:?}");
                assert_eq!(contents(root.path()), only(OLD), "{stop:?}");
            }
        }
    }
}

/// Not a test by itself: the program that [`a_program_that_ends_at_any_step_leaves_a_whole_file`]
/// starts.
#[test]
fn child_that_is_stopped() {
    let (Some(path), Ok(stop)) = (std::env::var_os(CHILD_FOLDER), std::env::var(CHILD_STEP)) else {
        return;
    };
    let folder = Folder::open(Path::new(&path), Privacy::AsTheFolder).unwrap();
    let file = name("file");
    let result = folder.write_steps(
        &file.temporary().unwrap(),
        &file,
        NEW,
        Replace::Existing,
        &mut |step| {
            if format!("{step:?}") == stop {
                // Nothing is closed, removed or finished by us after this.
                std::process::exit(STOPPED);
            }
            Ok(())
        },
    );
    unreachable!("the write went on: {result:?}");
}

#[test]
fn a_program_that_ends_at_any_step_leaves_a_whole_file() {
    for stop in STEPS {
        let (root, folder) = prepared(Privacy::AsTheFolder);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "folder::tests::child_that_is_stopped"])
            .env(CHILD_FOLDER, root.path())
            .env(CHILD_STEP, format!("{stop:?}"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(STOPPED), "{stop:?}: {output:?}");

        let mut left = contents(root.path());
        let expected = if stop == Step::SyncFolder { NEW } else { OLD };
        assert_eq!(left.remove("file").unwrap(), expected, "{stop:?}");
        // What is left over can be known for what it is, and is not in the way.
        let file = name("file");
        for leftover in left.keys() {
            assert!(name(leftover).is_temporary_of(&file), "{leftover}");
        }
        let is_left = !matches!(stop, Step::Create | Step::SyncFolder);
        assert_eq!(left.len(), usize::from(is_left), "{stop:?}");
        let _ = folder.write(&file, b"again", Replace::Existing).unwrap();
        for leftover in left.keys() {
            assert!(folder.remove_file(&name(leftover)).unwrap());
        }
        assert_eq!(contents(root.path()), only(b"again"));
    }
}

/// Another program writes the file between our rename and our last look at it.
#[test]
fn what_somebody_else_wrote_is_not_taken_for_ours() {
    let path = |root: &tempfile::TempDir, name: &str| root.path().join(name);
    let replaced: [&dyn Fn(&tempfile::TempDir); 2] = [
        // Another file of the same length and time.
        &|root| {
            let time = std::fs::metadata(path(root, "file"))
                .unwrap()
                .modified()
                .unwrap();
            std::fs::write(path(root, "theirs"), vec![b'x'; NEW.len()]).unwrap();
            let theirs = File::options()
                .write(true)
                .open(path(root, "theirs"))
                .unwrap();
            theirs.set_modified(time).unwrap();
            drop(theirs);
            std::fs::rename(path(root, "theirs"), path(root, "file")).unwrap();
        },
        // The same file with other contents.
        &|root| std::fs::write(path(root, "file"), b"theirs").unwrap(),
    ];
    for replace in replaced {
        let (root, folder) = prepared(Privacy::AsTheFolder);
        let written = folder
            .write_steps(
                &name("temporary"),
                &name("file"),
                NEW,
                Replace::Existing,
                &mut |step| {
                    if step == Step::SyncFolder {
                        replace(&root);
                    }
                    Ok(())
                },
            )
            .unwrap();
        let now = folder.look(&name("file")).unwrap().unwrap();
        assert_ne!(written.signature, now.signature);
        assert_eq!(written.signature.len(), NEW.len() as u64);
    }
}

/// FAT makes a file's number from where its entry is, and some SMB servers make one up as well: our own
/// save must not look like somebody else's there.
#[test]
fn only_some_disks_give_a_renamed_file_another_number() {
    let stay = |kind, rights| {
        numbers_stay(&Volume {
            kind,
            rights,
            read_only: false,
        })
    };
    assert!(stay(VolumeKind::Local, Rights::Kept));
    assert!(stay(VolumeKind::Nfs, Rights::Unsure));
    assert!(stay(VolumeKind::Fuse, Rights::Unsure));
    assert!(!stay(VolumeKind::Local, Rights::NotKept));
    for rights in [Rights::Kept, Rights::NotKept, Rights::Unsure] {
        assert!(!stay(VolumeKind::Smb, rights));
    }

    let version = |file, len, modified| Signature {
        id: FileId { volume: 1, file },
        len,
        modified,
        changed: 0,
    };
    let ours = version(1, 10, 100);
    for (now, same_disk_numbers, others) in [
        (version(1, 10, 100), true, true),
        (version(2, 10, 100), false, true),
        (version(1, 11, 100), false, false),
        (version(2, 10, 101), false, false),
    ] {
        assert_eq!(is_same_version(&ours, &now, true), same_disk_numbers);
        assert_eq!(is_same_version(&ours, &now, false), others);
    }
}

#[test]
fn new_never_replaces_and_leaves_nothing() {
    let (root, folder) = prepared(Privacy::Private);
    assert!(matches!(
        folder.write(&name("file"), NEW, Replace::New),
        Err(FsError::AlreadyExists)
    ));
    assert_eq!(contents(root.path()), only(OLD));
    // Somebody takes the name while the file is written.
    let result = folder.write_steps(
        &name("temporary"),
        &name("other"),
        NEW,
        Replace::New,
        &mut |step| {
            if step == Step::Rename {
                std::fs::write(root.path().join("other"), b"theirs").unwrap();
            }
            Ok(())
        },
    );
    assert!(matches!(result, Err(FsError::AlreadyExists)));
    assert_eq!(contents(root.path())["other"], b"theirs");
    assert!(!root.path().join("temporary").exists());
}

#[test]
fn a_temporary_name_that_is_taken_is_left_alone() {
    let (root, folder) = prepared(Privacy::Private);
    std::fs::write(root.path().join("temporary"), b"theirs").unwrap();
    assert!(matches!(
        folder.write_through(&name("temporary"), &name("file"), NEW, Replace::Existing),
        Err(FsError::AlreadyExists)
    ));
    let now = contents(root.path());
    assert_eq!(
        (&now["temporary"][..], &now["file"][..]),
        (&b"theirs"[..], OLD)
    );
}

#[cfg(unix)]
#[test]
fn a_private_file_is_never_open_to_others() {
    use std::os::unix::fs::PermissionsExt;

    let (root, folder) = prepared(Privacy::Private);
    let mode = |name: &str| {
        let metadata = std::fs::metadata(root.path().join(name)).unwrap();
        metadata.permissions().mode() & 0o777
    };
    let _ = folder
        .write_steps(
            &name("temporary"),
            &name("file"),
            NEW,
            Replace::Existing,
            &mut |step| {
                if !matches!(step, Step::Create | Step::SyncFolder) {
                    assert_eq!(mode("temporary"), 0o600, "{step:?}");
                }
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(mode("file"), 0o600);
}

#[test]
fn removal_stops_at_its_limits() {
    let root = tempfile::tempdir().unwrap();
    let mut path = root.path().join("deep");
    for _ in 0..MAX_DEPTH {
        path.push("d");
    }
    std::fs::create_dir_all(&path).unwrap();
    let folder = Folder::open(root.path(), Privacy::Private).unwrap();
    assert!(matches!(
        folder.remove_all(&name("deep")),
        Err(FsError::TooMuch)
    ));
    std::fs::create_dir(root.path().join("wide")).unwrap();
    for file in ["a", "b", "c"] {
        std::fs::write(root.path().join("wide").join(file), b"").unwrap();
    }
    let mut left = 3;
    assert!(matches!(
        remove_tree(&folder.dir, &name("wide"), MAX_DEPTH, &mut left),
        Err(FsError::TooMuch)
    ));
}

/// Nothing is believed for lying in a folder that nobody checked.
#[test]
fn only_a_folder_that_was_checked_is_trusted() {
    let root = tempfile::tempdir().unwrap();
    let open = |privacy| Folder::open(root.path(), privacy).unwrap();
    let name = FileName::new("below").unwrap();
    let private = open(Privacy::Private).trusted().unwrap();
    private.make(&name).unwrap();
    private.sub(&name).unwrap().trusted().unwrap();
    assert!(matches!(
        open(Privacy::AsTheFolder).trusted(),
        Err(FsError::Io(_))
    ));
    // As one on a Windows share is.
    let unchecked = Folder {
        checked: false,
        ..open(Privacy::Private)
    };
    assert!(matches!(unchecked.trusted(), Err(FsError::ServerDecides)));
}
