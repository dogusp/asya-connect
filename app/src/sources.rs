//! Which folders of connections are opened: the list `[[source]]` of the settings, in its order.
//!
//! At the very first start there is no settings file. Then, and only then, the default source is made and
//! entered there, so that from then on the list is all there is: who takes the default source out of it does
//! not get it back. **A file that cannot be used is never taken for a first start**, nor is one whose list
//! cannot be read: the folders are there, and only their places are not known. Then nothing is opened until
//! the settings can be used, and the tree says so.
//!
//! An entry whose folder cannot be reached stays in the tree, which says why (`crate::library`).
//!
//! The list is followed while the program runs ([`now`]). **Nothing is taken away by settings that do not
//! say so**: a file that is damaged, gone or only half readable ends no source.

use std::io::ErrorKind;
use std::path::Path;

use asya_connect_model::{Name, SourceId};
use asya_connect_settings::{FullPath, Loaded, MAX_PROBLEMS, SettingsStore, SourceEntry};

use crate::library::{DEFAULT_SOURCE_NAME, SourceConfig};
use crate::settings::Preferences;

/// What the tree says while the whole settings file cannot be used and no list was known before.
pub const NOT_KNOWN: &str = "Your settings can't be read, so Asya Connect doesn't know where your \
                             connections are. Nothing of them was changed. Mend the settings, and they \
                             are here again.";

/// What it says when the entries cannot be read.
pub const NONE_READABLE: &str = "The folders of your connections in the settings can't be read. Nothing \
                                 of them was changed. Mend the settings, and they are here again.";

/// What it says when the user took every source out.
pub const NONE: &str = "No folder of connections is set up. Add one in Settings.";

/// What to open.
#[derive(Clone, Debug)]
pub struct Listed {
    /// The sources, in the order of the settings.
    pub sources: Vec<SourceConfig>,
    /// What the user is told beside them.
    pub trouble: Option<String>,
}

/// Waits until the settings can be used, and says what to open. Meanwhile `waiting` is told once what the
/// tree says. `default` is the default source's folder. `None` when the settings are followed no more.
pub async fn of_settings(
    preferences: &Preferences,
    settings_file: &Path,
    default: &Path,
    waiting: impl Fn(&'static str),
) -> Option<Listed> {
    let mut changes = preferences.changes();
    let mut told = false;
    loop {
        let loaded = changes.borrow_and_update().clone();
        let usable = loaded
            .as_ref()
            .is_some_and(|loaded| loaded.unusable.is_none());
        if let (Some(loaded), Some(store), true) = (loaded, preferences.store(), usable) {
            let (file, default) = (settings_file.to_owned(), default.to_owned());
            let listed =
                tokio::task::spawn_blocking(move || list(&store, &loaded, &file, &default));
            match listed.await {
                Ok(listed) => {
                    // At a first start the list was entered just now.
                    preferences.look_again();
                    return Some(listed);
                }
                Err(error) if error.is_cancelled() => return None,
                Err(_) => {
                    tracing::error!("the sources could not be listed");
                    return Some(Listed {
                        sources: Vec::new(),
                        trouble: Some("This failed inside Asya Connect.".to_owned()),
                    });
                }
            }
        }
        if !usable && changes.borrow().is_some() && !std::mem::replace(&mut told, true) {
            waiting(NOT_KNOWN);
        }
        changes.changed().await.ok()?;
    }
}

/// What to open by settings that can be used. Waits for the disk.
fn list(store: &SettingsStore, loaded: &Loaded, file: &Path, default: &Path) -> Listed {
    if !loaded.settings.sources.is_empty() {
        let sources = &loaded.settings.sources;
        return Listed {
            sources: sources.iter().map(|entry| config(entry, default)).collect(),
            trouble: None,
        };
    }
    if !is_first_start(loaded, file) {
        return Listed {
            sources: Vec::new(),
            trouble: None,
        };
    }
    match enter(store, default) {
        Ok(entered) => Listed {
            sources: entered
                .iter()
                .map(|entry| config_made(entry, default))
                .collect(),
            trouble: None,
        },
        Err(why) => {
            tracing::warn!("the default source could not be entered in the settings: {why}");
            // It is there all the same, and the next start is a first one again.
            Listed {
                sources: vec![SourceConfig {
                    id: SourceId::generate(),
                    name: DEFAULT_SOURCE_NAME.to_owned(),
                    root: default.to_owned(),
                    default: true,
                }],
                trouble: Some(format!(
                    "“{DEFAULT_SOURCE_NAME}” could not be written into your settings. It is tried again \
                     at the next start. {why}"
                )),
            }
        }
    }
}

/// What the list says while the program runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Now {
    /// The sources, in the order of the settings.
    pub sources: Vec<SourceConfig>,
    /// Whether these are all. If not, a part of the list cannot be read.
    pub whole: bool,
}

/// What to open from now on by the settings `loaded`, which are in `file`; `None` when they do not say.
/// Waits for the disk.
#[must_use]
pub fn now(loaded: &Loaded, file: &Path, default: &Path) -> Option<Now> {
    if loaded.unusable.is_some() {
        return None;
    }
    let sources: Vec<_> = loaded
        .settings
        .sources
        .iter()
        .map(|entry| config(entry, default))
        .collect();
    // The file went away. That says nothing of the folders; the next start is a first one.
    let gone = std::fs::symlink_metadata(file).is_err();
    if sources.is_empty() && gone {
        return None;
    }
    Some(Now {
        sources,
        whole: !has_bad_source(loaded),
    })
}

/// Why the tree has nothing to show by these settings.
#[must_use]
pub fn why_none(loaded: Option<&Loaded>) -> &'static str {
    match loaded {
        Some(loaded) if has_bad_source(loaded) => NONE_READABLE,
        _ => NONE,
    }
}

/// Whether the settings say something of a source that could not be read.
fn has_bad_source(loaded: &Loaded) -> bool {
    // A full list may have left it out. `source` is the whole list, `source[1].name` a part of it.
    loaded.problems.len() >= MAX_PROBLEMS
        || loaded.problems.iter().any(|problem| {
            let rest = problem.key.strip_prefix("source");
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('['))
        })
}

/// There was never a settings file here. When that cannot be seen it is none.
fn is_first_start(loaded: &Loaded, file: &Path) -> bool {
    let absent =
        std::fs::symlink_metadata(file).is_err_and(|error| error.kind() == ErrorKind::NotFound);
    absent && loaded.unusable.is_none() && loaded.problems.is_empty()
}

/// Enters the default source, unless somebody entered one meanwhile; the list as it is then.
fn enter(store: &SettingsStore, default: &Path) -> Result<Vec<SourceEntry>, String> {
    let entry = SourceEntry {
        id: SourceId::generate(),
        name: Name::new(DEFAULT_SOURCE_NAME).map_err(|error| error.to_string())?,
        folder: FullPath::new(default).map_err(|error| error.to_string())?,
    };
    let loaded = store
        .change(|settings| {
            if settings.sources.is_empty() {
                settings.sources.push(entry.clone());
            }
        })
        .map_err(|error| error.to_string())?;
    Ok(loaded.settings.sources.clone())
}

/// A source of the list. Asya Connect keeps the default one's folder for the user alone, and never makes it
/// anew: if it is gone, an empty one in its place would look as if the connections were.
fn config(entry: &SourceEntry, default: &Path) -> SourceConfig {
    let there = std::fs::symlink_metadata(default).is_ok();
    SourceConfig {
        default: there && entry.folder.as_path() == default,
        ..config_made(entry, default)
    }
}

/// The same when its folder is to be made.
fn config_made(entry: &SourceEntry, default: &Path) -> SourceConfig {
    SourceConfig {
        id: entry.id,
        name: entry.name.as_str().to_owned(),
        root: entry.folder.as_path().to_owned(),
        default: entry.folder.as_path() == default,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    use asya_connect_fs::Folders;
    use tokio::runtime::Handle;

    use super::*;
    use crate::settings;

    struct User {
        _home: tempfile::TempDir,
        folders: Folders,
        default: PathBuf,
    }

    impl User {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let folders = Folders::below(home.path());
            Self {
                default: folders.data.join("connections"),
                folders,
                _home: home,
            }
        }

        fn with(text: &str) -> Self {
            let user = Self::new();
            user.write(text);
            user
        }

        fn file(&self) -> PathBuf {
            settings::file(&self.folders)
        }

        fn write(&self, text: &str) {
            std::fs::create_dir_all(&self.folders.settings).unwrap();
            std::fs::write(self.file(), text).unwrap();
        }

        /// As a start of the program does it.
        fn start(&self) -> (Listed, Loaded) {
            let store = SettingsStore::open(&self.folders).unwrap();
            let listed = list(&store, &store.current(), &self.file(), &self.default);
            (listed, store.current())
        }
    }

    /// A folder as TOML writes it, also on Windows.
    fn entry(name: &str, last: u8, folder: &Path) -> String {
        format!(
            "[[source]]\nid = \"0193b2c4-0000-7000-8000-00000000000{last}\"\nname = \"{name}\"\n\
             folder = '{}'\n",
            folder.display()
        )
    }

    #[test]
    fn the_first_start_enters_the_default_source_and_the_next_one_finds_it() {
        let user = User::new();
        let (first, loaded) = user.start();
        assert_eq!(first.trouble, None);
        let [source] = &first.sources[..] else {
            panic!("{first:?}");
        };
        assert_eq!(source.name, DEFAULT_SOURCE_NAME);
        assert_eq!(source.root, user.default);
        assert!(source.default, "its folder is made");
        let id = loaded.settings.sources[0].id;

        // Its folder went meanwhile: no empty one takes its place.
        let (gone, _) = user.start();
        assert!(!gone.sources[0].default);
        std::fs::create_dir_all(&user.default).unwrap();
        let (next, loaded) = user.start();
        assert_eq!(next.sources.len(), 1);
        assert!(next.sources[0].default, "it is kept for the user alone");
        assert_eq!(
            loaded.settings.sources[0].id, id,
            "what was allowed is kept by it"
        );
    }

    #[test]
    fn every_source_of_the_list_is_opened_also_one_that_is_not_there() {
        let user = User::new();
        let team = user.default.with_file_name("not there");
        user.write(&format!(
            "{}{}",
            entry("Team", 2, &team),
            entry("Mine", 1, &user.default)
        ));
        let (listed, _) = user.start();
        let names: Vec<_> = listed.sources.iter().map(|source| &source.name).collect();
        assert_eq!(names, ["Team", "Mine"]);
        assert_eq!(listed.sources[0].root, team);
        assert!(listed.sources.iter().all(|source| !source.default));
    }

    /// The user took every source out, or has only other settings here.
    #[test]
    fn a_file_without_sources_is_no_first_start() {
        for text in ["", "format = 1\n", "[terminal]\nfont_size = 15\n"] {
            let user = User::with(text);
            let (listed, loaded) = user.start();
            assert!(listed.sources.is_empty(), "{text}");
            assert_eq!(std::fs::read_to_string(user.file()).unwrap(), text);
            assert_eq!(why_none(Some(&loaded)), NONE);
        }
    }

    #[test]
    fn a_list_that_cannot_be_read_is_no_first_start() {
        for text in [
            "source = 7\n",
            "[[source]]\nname = \"Team\"\n",
            "[[source]]\nid = \"made up\"\nname = \"Team\"\nfolder = \"/team\"\n",
        ] {
            let user = User::with(text);
            let (listed, loaded) = user.start();
            assert!(listed.sources.is_empty(), "{text}");
            assert_eq!(why_none(Some(&loaded)), NONE_READABLE, "{text}");
            assert_eq!(std::fs::read_to_string(user.file()).unwrap(), text);
        }
    }

    #[test]
    fn only_settings_that_say_so_take_a_source_away() {
        let user = User::new();
        let (_, loaded) = user.start();
        let now = |loaded: &Loaded| now(loaded, &user.file(), &user.default);
        let found = now(&loaded).unwrap();
        assert!(found.whole);
        assert_eq!(found.sources.len(), 1);
        assert_eq!(found.sources[0].id, loaded.settings.sources[0].id);

        let store = SettingsStore::open(&user.folders).unwrap();
        let after = |text: &str| {
            user.write(text);
            store.look_again().unwrap();
            store.current()
        };
        let team = entry("Team", 2, &user.default.with_file_name("team"));
        let found = now(&after(&team)).unwrap();
        assert_eq!((found.sources.len(), found.whole), (1, true));
        // Half written by hand.
        let found = now(&after(&format!("{team}[[source]]\nname = \"Mine\"\n"))).unwrap();
        assert_eq!((found.sources.len(), found.whole), (1, false));
        assert_eq!(now(&after("[[source\n")), None);
        // The user took all of them out.
        let found = now(&after("format = 1\n")).unwrap();
        assert_eq!((found.sources.len(), found.whole), (0, true));
        std::fs::remove_file(user.file()).unwrap();
        store.look_again().unwrap();
        assert_eq!(now(&store.current()), None);
    }

    /// The settings cannot be written: the user has their connections all the same, and is told.
    #[test]
    fn a_default_source_that_cannot_be_entered_is_opened_all_the_same() {
        let user = User::new();
        let store = SettingsStore::open(&user.folders).unwrap();
        let loaded = store.current();
        // Somebody else's file is in the way by now.
        std::fs::create_dir(user.file()).unwrap();
        let listed = list(
            &store,
            &loaded,
            &user.folders.settings.join("absent"),
            &user.default,
        );
        assert_eq!(listed.sources.len(), 1);
        assert!(listed.sources[0].default);
        assert!(
            listed
                .trouble
                .is_some_and(|words| words.contains("next start"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_damaged_file_is_waited_for_and_never_written_over() {
        let damaged = "[[source\n";
        let user = User::with(damaged);
        let hour = Duration::from_secs(3600);
        let preferences = Preferences::start(Some(user.folders.clone()), hour, &Handle::current());
        let (sender, mut waits) = tokio::sync::mpsc::unbounded_channel();
        let sender = Mutex::new(sender);
        let listed = tokio::spawn({
            let (preferences, file) = (preferences.clone(), user.file());
            let default = user.default.clone();
            async move {
                of_settings(&preferences, &file, &default, |why| {
                    sender.lock().unwrap().send(why).unwrap();
                })
                .await
            }
        });
        let limit = Duration::from_secs(20);
        let why = tokio::time::timeout(limit, waits.recv()).await.unwrap();
        assert_eq!(why, Some(NOT_KNOWN));
        assert_eq!(std::fs::read_to_string(user.file()).unwrap(), damaged);
        assert!(!user.default.exists());

        let team = user.default.with_file_name("team");
        user.write(&entry("Team", 2, &team));
        preferences.look_again();
        let listed = tokio::time::timeout(limit, listed).await.unwrap();
        let listed = listed.unwrap().unwrap();
        assert_eq!(listed.sources.len(), 1);
        assert_eq!(listed.sources[0].root, team);
    }
}
