//! `settings.toml` in real temporary folders: two writers, editors, damaged files.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use asya_connect_fs::{FileName, Folder, Folders};
use asya_connect_model::{CredentialKind, CredentialName};
use asya_connect_settings::{
    Bell, ConnectTimeout, CredentialPlace, FieldName, FontSize, KvPath, KvPlace, SETTINGS_FILE,
    Settings, SettingsError, SettingsStore, Theme, Unusable,
};

struct Place {
    _root: tempfile::TempDir,
    folders: Folders,
}

impl Place {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        Self {
            _root: root,
            folders,
        }
    }

    fn with(text: &str) -> Self {
        let place = Self::new();
        // Made by the store, as its rights have to be.
        drop(place.open());
        fs::write(place.file(), text).unwrap();
        place
    }

    fn open(&self) -> SettingsStore {
        SettingsStore::open(&self.folders).unwrap()
    }

    fn file(&self) -> PathBuf {
        self.folders.settings.join(SETTINGS_FILE)
    }

    fn text(&self) -> String {
        fs::read_to_string(self.file()).unwrap()
    }

    fn put_aside(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.folders.settings)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(".damaged-"))
            .collect()
    }
}

fn timeout(seconds: u8) -> ConnectTimeout {
    ConnectTimeout::new(seconds).unwrap()
}

#[test]
fn nothing_is_written_before_something_is_set() {
    let place = Place::new();
    let store = place.open();
    assert!(!place.file().exists());
    assert_eq!(store.current().unusable, None);
    store.change(|_| {}).unwrap();
    assert!(!place.file().exists());

    let now = store
        .change(|settings| settings.sessions.connect_timeout = timeout(30))
        .unwrap();
    assert_eq!(now.settings.sessions.connect_timeout, timeout(30));
    assert_eq!(
        place.text(),
        "format = 1\n\n[sessions]\nconnect_timeout = 30\n"
    );
    drop(store);
    let read = place.open().current();
    assert_eq!(read.settings, now.settings);
}

#[test]
fn a_change_by_an_editor_is_noticed_and_kept() {
    let place = Place::with("[terminal]\nfont_size = 15 # for the projector\n");
    let store = place.open();
    assert!(!store.look_again().unwrap());
    let text = place.text() + "bell = \"off\"\n";
    fs::write(place.file(), text).unwrap();
    // Not looked at again yet: the change is made to what the file says now.
    store
        .change(|settings| settings.appearance.theme = Theme::Dark)
        .unwrap();
    let now = store.current().settings;
    assert_eq!(now.terminal.bell, Bell::Off);
    assert!(place.text().contains("font_size = 15 # for the projector"));
    assert!(!store.look_again().unwrap(), "our own change is no news");

    fs::write(place.file(), "[terminal]\nfont_size = 20\n").unwrap();
    assert!(store.look_again().unwrap());
    let now = store.current().settings;
    assert_eq!(now.terminal.font_size, FontSize::new(20).unwrap());
    assert_eq!(now.appearance.theme, Theme::System);
    fs::remove_file(place.file()).unwrap();
    assert!(store.look_again().unwrap());
    assert_eq!(*store.current().settings, Default::default());
}

#[test]
fn a_file_saved_while_a_change_is_made_is_not_lost() {
    let place = Place::with("[terminal]\nfont_size = 15\n");
    let store = place.open();
    let mut calls = 0;
    store
        .change(|settings| {
            calls += 1;
            if calls == 1 {
                fs::write(
                    place.file(),
                    "[terminal]\nfont_size = 15\nbell = \"sound\"\n",
                )
                .unwrap();
            }
            settings.sessions.reconnect = false;
        })
        .unwrap();
    assert_eq!(calls, 2);
    let now = store.current().settings;
    assert!(!now.sessions.reconnect);
    assert_eq!(now.terminal.bell, Bell::Sound);

    // Somebody who never stops saving: told, and nothing of theirs is written over.
    let mut size = 20;
    let result = store.change(|settings| {
        size += 1;
        let text = format!("# {}\n", "x".repeat(size));
        fs::write(place.file(), text).unwrap();
        settings.sessions.reconnect = false;
    });
    assert!(matches!(result, Err(SettingsError::Busy)));
    assert!(place.text().starts_with("# x"));
}

#[test]
fn threads_change_one_after_the_other() {
    let place = Place::new();
    let store = Arc::new(place.open());
    let together = Arc::new(Barrier::new(2));
    let other = {
        let (store, together) = (Arc::clone(&store), Arc::clone(&together));
        thread::spawn(move || {
            together.wait();
            store
                .change(|settings| settings.terminal.cursor_blink = true)
                .unwrap();
        })
    };
    together.wait();
    store
        .change(|settings| settings.files.show_hidden = true)
        .unwrap();
    other.join().unwrap();
    let now = store.current().settings;
    assert!(now.terminal.cursor_blink && now.files.show_hidden);
}

#[test]
fn a_damaged_file_is_left_until_the_user_says_so() {
    let damaged = "[sessions]\nconnect_timeout = 30\nreconnect = \n";
    let place = Place::with(damaged);
    let store = place.open();
    let loaded = store.current();
    assert!(matches!(
        loaded.unusable,
        Some(Unusable::Syntax { line: 3, .. })
    ));
    assert_eq!(
        *loaded.settings,
        Settings {
            credentials_unknown: true,
            ..Settings::default()
        }
    );
    let refused = store.change(|settings| settings.sessions.reconnect = false);
    assert!(matches!(refused, Err(SettingsError::Unusable(_))));
    assert_eq!(place.text(), damaged);

    let aside = store.start_afresh().unwrap().unwrap();
    assert!(aside.dropped.is_empty());
    assert!(aside.perhaps_more, "nobody can read all of it");
    assert!(!store.current().settings.credentials_unknown);
    let aside = place.folders.settings.join(aside.aside.as_os_str());
    assert_eq!(fs::read_to_string(aside).unwrap(), damaged);
    assert_eq!(store.current().unusable, None);
    assert!(!place.file().exists(), "the defaults need no file");
    store
        .change(|settings| settings.sessions.reconnect = false)
        .unwrap();
    assert_eq!(store.start_afresh().unwrap(), None, "nothing is wrong now");
    assert_eq!(place.put_aside().len(), 1);
}

#[test]
fn what_was_read_goes_on_when_the_file_is_damaged_later() {
    let place = Place::with("[sessions]\nconnect_timeout = 30\n");
    let store = place.open();
    fs::write(place.file(), b"\xff\xfe").unwrap();
    assert!(store.look_again().unwrap());
    let now = store.current();
    assert_eq!(now.unusable, Some(Unusable::NotText));
    assert_eq!(now.settings.sessions.connect_timeout, timeout(30));

    // Mended by hand: it is used again.
    fs::write(place.file(), "[sessions]\nconnect_timeout = 40\n").unwrap();
    assert!(store.look_again().unwrap());
    assert_eq!(store.current().unusable, None);

    // Damaged again and given up: what was read is written anew.
    fs::write(place.file(), "format = 99\n").unwrap();
    store.look_again().unwrap();
    assert_eq!(store.current().unusable, Some(Unusable::Newer));
    store.start_afresh().unwrap();
    assert_eq!(
        place.open_again(store).settings.sessions.connect_timeout,
        timeout(40)
    );
}

impl Place {
    /// What a new start reads.
    fn open_again(&self, store: SettingsStore) -> asya_connect_settings::Loaded {
        drop(store);
        self.open().current()
    }
}

#[test]
fn a_folder_in_the_files_place_is_no_settings() {
    let place = Place::new();
    drop(place.open());
    fs::create_dir(place.file()).unwrap();
    let store = place.open();
    assert_eq!(store.current().unusable, Some(Unusable::NotAFile));
    store.start_afresh().unwrap();
    store
        .change(|settings| settings.sessions.reconnect = false)
        .unwrap();
}

#[test]
fn a_lock_file_that_was_removed_is_made_again() {
    let place = Place::new();
    let store = place.open();
    let lock = place.folders.settings.join("settings.lock");
    // Windows does not remove a file that is open.
    if fs::remove_file(&lock).is_err() {
        return;
    }
    store
        .change(|settings| settings.sessions.reconnect = false)
        .unwrap();
    assert!(lock.exists());
}

#[cfg(unix)]
#[test]
fn a_link_is_not_replaced() {
    let place = Place::new();
    drop(place.open());
    let elsewhere = place.folders.settings.join("mine.toml");
    fs::write(&elsewhere, "[sessions]\nreconnect = false\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, place.file()).unwrap();
    let store = place.open();
    assert_eq!(store.current().unusable, Some(Unusable::NotAFile));
    assert!(
        store
            .change(|settings| settings.files.show_hidden = true)
            .is_err()
    );
    assert!(place.file().is_symlink());
}

fn credential(name: &str) -> CredentialName {
    CredentialName::new(name).unwrap()
}

#[test]
fn a_damaged_file_leaves_the_names_it_may_be_about_unknown() {
    let place = Place::with("[credentials.known]\nfrom = \"ask\"\n");
    let store = place.open();
    assert!(!store.current().settings.credentials_unknown);
    let damaged = "[credentials.known]\nfrom = \"ask\"\n[credentials.bank]\nfrom = \"ask\"\nx =\n";
    fs::write(place.file(), damaged).unwrap();
    assert!(store.look_again().unwrap());
    let settings = store.current().settings;
    assert!(settings.credentials_unknown);
    let known = settings.credentials.get(&credential("known"));
    assert_eq!(known, Some(&CredentialPlace::Ask));

    let afresh = store.start_afresh().unwrap().unwrap();
    assert_eq!(afresh.dropped, [credential("bank")]);
    let now = place.open_again(store).settings;
    assert!(!now.credentials_unknown);
    assert_eq!(now.credentials.len(), 1);
}

/// What could not be read is not written anew, and the user is told its name.
#[test]
fn starting_afresh_names_what_had_no_place_either() {
    let place = Place::with("[credentials.later]\nfrom = \"keychain\"\n");
    let store = place.open();
    fs::write(
        place.file(),
        "format = 2\n[credentials.new]\nfrom = \"x\"\n",
    )
    .unwrap();
    store.look_again().unwrap();
    let afresh = store.start_afresh().unwrap().unwrap();
    assert_eq!(afresh.dropped, [credential("later"), credential("new")]);
    assert!(!afresh.perhaps_more);
}

#[test]
fn starting_afresh_changes_nothing_when_the_settings_have_no_room() {
    // Written in one line each they are small enough, and as tables of their own they are not.
    let path = KvPath::new("a").unwrap();
    let field = FieldName::new("f").unwrap();
    let kv = KvPlace::new(path, CredentialKind::Password, field);
    let mut text = String::from("credentials = {");
    for n in 0..14_000 {
        let one =
            format!("n{n}={{from=\"hashicorp-vault\",path=\"a\",kind=\"password\",field=\"f\"}},");
        text.push_str(&one);
    }
    text.pop();
    text.push_str("}\n");
    assert!(text.len() < 1024 * 1024);
    let place = Place::with(&text);
    let store = place.open();
    let first = credential("n0");
    assert_eq!(
        store.current().settings.credentials[&first],
        CredentialPlace::HashiCorpVault(Box::new(kv))
    );
    let damaged = format!("{text}x =\n");
    fs::write(place.file(), &damaged).unwrap();
    store.look_again().unwrap();
    let before = store.current();
    let refused = store.start_afresh();
    assert!(matches!(refused, Err(SettingsError::TooLarge)));
    assert_eq!(place.text(), damaged);
    assert!(place.put_aside().is_empty());
    assert_eq!(store.current().settings, before.settings);
    assert_eq!(store.current().unusable, before.unusable);
}

/// An editor empties the file and writes it a moment later.
#[test]
fn a_file_that_is_being_saved_is_not_believed_empty() {
    let text = "[security]\nlock_after = 5\n";
    let place = Place::with(text);
    let store = place.open();
    let before = store.current();
    let file = place.file();
    fs::write(&file, "").unwrap();
    let editor = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        fs::write(file, text).unwrap();
    });
    assert!(!store.look_again().unwrap(), "nothing is different");
    editor.join().unwrap();
    assert_eq!(store.current().settings, before.settings);
}

const CHILD: &str = "ASYA_CONNECT_SETTINGS_CHILD";

/// Another process has the lock: a change waits for it, and gives up after a while.
#[test]
fn another_process_that_changes_the_settings_is_waited_for() {
    if let Ok(folder) = std::env::var(CHILD) {
        return hold_the_lock(Path::new(&folder));
    }
    let place = Place::with("[sessions]\nconnect_timeout = 30\n");
    let store = place.open();
    let settings = place.folders.settings.clone();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "another_process_that_changes_the_settings_is_waited_for",
            "--test-threads=1",
            "--quiet",
        ])
        .env(CHILD, &settings)
        .spawn()
        .unwrap();
    wait_for(&settings.join("held"));
    let refused = store.change(|settings| settings.sessions.reconnect = false);
    assert!(matches!(refused, Err(SettingsError::Busy)));
    assert!(matches!(store.start_afresh(), Err(SettingsError::Busy)));
    // Reading needs no lock.
    assert!(!store.look_again().unwrap());
    assert_eq!(
        store.current().settings.sessions.connect_timeout,
        timeout(30)
    );

    fs::write(settings.join("enough"), "").unwrap();
    assert!(child.wait().unwrap().success());
    let now = store
        .change(|settings| settings.sessions.reconnect = false)
        .unwrap();
    // What the other one wrote while it had the lock is there too.
    assert!(!now.settings.sessions.reconnect);
    assert_eq!(now.settings.terminal.bell, Bell::Off);
}

fn hold_the_lock(folder: &Path) {
    let settings = Folder::claim(folder).unwrap();
    let lock = settings
        .lock(&FileName::new("settings.lock").unwrap())
        .unwrap();
    assert!(lock.try_exclusive().unwrap());
    fs::write(folder.join("held"), "").unwrap();
    wait_for(&folder.join("enough"));
    let text = "[sessions]\nconnect_timeout = 30\n[terminal]\nbell = \"off\"\n";
    fs::write(folder.join(SETTINGS_FILE), text).unwrap();
    lock.release().unwrap();
}

fn wait_for(file: &Path) {
    let until = Instant::now() + Duration::from_secs(60);
    while !file.exists() {
        assert!(Instant::now() < until, "no {}", file.display());
        thread::sleep(Duration::from_millis(5));
    }
}
