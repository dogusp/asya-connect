//! Windows: access lists, junctions, long paths.

use std::process::Command;

use super::*;

/// Lets everybody (`S-1-1-0`, whose name depends on the language) change a folder, or no longer.
fn everybody(path: &Path, args: &[&str]) {
    let status = Command::new("icacls")
        .arg(path)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success());
}

fn is_known(store: &KnownHosts, target: &Target) -> bool {
    let check = store.check(target, &offered(ED), SystemTime::now());
    matches!(check.unwrap().verdict, Verdict::Known(_))
}

#[test]
fn our_file_is_not_used_in_a_folder_others_can_change() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("asya-connect");
    let store = KnownHosts::new(folder.join("known_hosts"), vec![], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    store.trust(&target, &key, SystemTime::now()).unwrap();
    let before = fs::read(store.own_path()).unwrap();

    everybody(&folder, &["/grant", "*S-1-1-0:M"]);
    for error in [
        store.snapshot().map(drop).unwrap_err(),
        store.forget(&target).map(drop).unwrap_err(),
    ] {
        assert!(
            matches!(error, KnownHostsError::UnsafeFolder(_)),
            "{error:?}"
        );
    }
    assert_eq!(fs::read(store.own_path()).unwrap(), before);

    everybody(&folder, &["/remove:g", "*S-1-1-0"]);
    assert!(is_known(&store, &target));
}

/// Others could have put a key of theirs in, or taken out the one that no longer fits.
#[test]
fn our_file_is_not_used_when_others_could_write_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = KnownHosts::new(dir.path().join("known_hosts"), vec![], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    store.trust(&target, &key, SystemTime::now()).unwrap();
    everybody(store.own_path(), &["/grant", "*S-1-1-0:R"]);
    assert!(is_known(&store, &target));
    everybody(store.own_path(), &["/grant", "*S-1-1-0:M"]);
    for error in [
        store.snapshot().map(drop).unwrap_err(),
        store.forget(&target).map(drop).unwrap_err(),
    ] {
        assert!(matches!(error, KnownHostsError::UnsafeFile(_)), "{error:?}");
    }
}

/// The system cannot say that a new name is on the disk, so the caller is told.
#[test]
fn a_change_never_claims_that_it_outlives_a_power_cut() {
    let dir = tempfile::tempdir().unwrap();
    let store = KnownHosts::new(dir.path().join("known_hosts"), vec![], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    let saved = store.trust(&target, &key, SystemTime::now()).unwrap();
    assert_eq!(saved, Saved::Unconfirmed);
    assert_eq!(store.forget(&target).unwrap().saved, Saved::Unconfirmed);
}

#[test]
fn our_file_behind_a_junction_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let link = dir.path().join("link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .status()
        .unwrap();
    assert!(status.success());
    let store = KnownHosts::new(link.join("known_hosts"), vec![], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    store.trust(&target, &key, SystemTime::now()).unwrap();
    assert!(real.join("known_hosts").is_file());
    assert!(is_known(&store, &target));
}

#[test]
fn a_path_longer_than_260_characters_works() {
    const LONG: &str = "a folder with a name of fifty characters, or about";
    let dir = tempfile::tempdir().unwrap();
    let mut path = dir.path().to_path_buf();
    for _ in 0..6 {
        path.push(LONG);
    }
    let store = KnownHosts::new(path.join("known_hosts"), vec![], vec![]);
    let target = Target::new("a.example.org", 22).unwrap();
    let key = PublicKey::from_openssh(ED).unwrap();
    store.trust(&target, &key, SystemTime::now()).unwrap();
    assert!(is_known(&store, &target));
    // The temporary folder's own removal does not know such paths.
    let top = Folder::open(dir.path(), Privacy::Private).unwrap();
    assert!(top.remove_all(&FileName::new(LONG).unwrap()).unwrap());
}
