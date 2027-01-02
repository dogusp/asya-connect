//! The earlier versions of the vault beside it, as the settings list them: what they are, and what opens
//! them (the board `vault-copies`).

use std::cmp::Reverse;
use std::path::{Path, PathBuf};

use asya_connect_core::{OldCopies, OldWaysIn, SavedOver};

use super::{isolate, quoted};

/// What the user is told before this version is saved over the other one, when that opens with other things.
pub const SAVE_OVER_WARNING: &str = "The two versions don't open with the same password or keys. Whatever \
    opened this one will open the vault again: a password you changed or a security key you removed in the \
    other version would count again. Change or remove it once more afterwards.";

/// The same once it was done.
const SAVED_OVER_WARNING: &str = "The two versions didn't open with the same password or keys. A password \
    you changed or a security key you removed in the other version counts again: change or remove it once \
    more.";

/// One of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Older {
    /// The file.
    pub path: PathBuf,
    /// A damaged vault file; otherwise a whole version that was kept.
    pub damaged: bool,
    /// Its size in bytes, where it is known.
    pub size: Option<u64>,
    /// When it was put there, in seconds since the Unix epoch, as its name says.
    pub since: Option<u64>,
    /// What opens it, in words.
    pub opens: String,
}

/// When a file was moved aside: `<vault>.kept-<seconds>` or `<vault>.damaged-<seconds>`, perhaps with
/// another number after that.
fn since(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let (_, number) = name
        .rsplit_once(".kept-")
        .or_else(|| name.rsplit_once(".damaged-"))?;
    number.split('-').next()?.parse().ok()
}

/// "a", "a or b", "a, b or c".
fn one_of(parts: &[String], word: &str) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [many @ .., last] => format!("{} {word} {last}", many.join(", ")),
    }
}

fn opens(ways: Option<&OldWaysIn>) -> String {
    let Some(ways) = ways else {
        return "It doesn't say what opens it. Any password or key that the vault ever had may."
            .to_owned();
    };
    let password = if ways.present_password {
        "the password the vault has now"
    } else {
        "the password the vault had then"
    };
    let mut with = vec![password.to_owned()];
    if ways.keyring {
        with.push("the key this computer's credential store had then".to_owned());
    }
    let names: Vec<String> = ways.security_keys.iter().map(|key| isolate(key)).collect();
    match names.as_slice() {
        [] => {}
        [one] => with.push(format!("the security key {one}")),
        many => with.push(format!("the security keys {}", one_of(many, "and"))),
    }
    let removed = match (ways.removed_security_key, names.len()) {
        (false, _) => "",
        (true, 0 | 1) => " That key was removed from the vault since.",
        (true, _) => " One of these keys was removed from the vault since.",
    };
    format!("Opens with {}.{removed}", one_of(&with, "or"))
}

/// All of them, the newest first. `size` says how large a file is that the vault says nothing of.
#[must_use]
pub fn older(copies: OldCopies, size: impl Fn(&Path) -> Option<u64>) -> Vec<Older> {
    let kept = copies.kept.into_iter().map(|version| Older {
        since: since(&version.copy.path),
        damaged: false,
        size: Some(version.copy.size),
        opens: opens(version.opens_with.as_ref()),
        path: version.copy.path,
    });
    let damaged = copies.damaged.into_iter().map(|path| Older {
        since: since(&path),
        damaged: true,
        size: size(&path),
        opens: "A damaged vault file. It may still open with the password or the keys it had."
            .to_owned(),
        path,
    });
    let mut all: Vec<Older> = kept.chain(damaged).collect();
    all.sort_by_key(|older| Reverse((older.since, older.path.clone())));
    all
}

/// What saving over the other version tells beside that it was done.
#[must_use]
pub fn saved_over_notices(over: &SavedOver) -> Vec<String> {
    let kept = over.other.as_ref().map(|other| {
        format!(
            "The other version of your vault is kept as {}. It opens with the password and the keys it had.",
            quoted(&other.path)
        )
    });
    let differ = over.ways_in_differ.then(|| SAVED_OVER_WARNING.to_owned());
    kept.into_iter().chain(differ).collect()
}

#[cfg(test)]
mod tests {
    use asya_connect_core::{OldCopy, OldVersion};

    use super::*;

    fn ways(present_password: bool, keyring: bool, keys: &[&str], removed: bool) -> OldWaysIn {
        OldWaysIn {
            present_password,
            keyring,
            security_keys: keys.iter().map(|&key| key.to_owned()).collect(),
            removed_security_key: removed,
        }
    }

    #[test]
    fn what_opens_an_older_version_is_told_in_words() {
        for (ways, words) in [
            (
                ways(true, false, &[], false),
                "Opens with the password the vault has now.",
            ),
            (
                ways(false, true, &[], false),
                "Opens with the password the vault had then or the key this computer's credential store had \
                 then.",
            ),
            (
                ways(false, false, &["Blue"], true),
                "Opens with the password the vault had then or the security key \u{2068}Blue\u{2069}. That \
                 key was removed from the vault since.",
            ),
            (
                ways(true, true, &["Blue", "Red"], true),
                "Opens with the password the vault has now, the key this computer's credential store had \
                 then or the security keys \u{2068}Blue\u{2069} and \u{2068}Red\u{2069}. One of these keys \
                 was removed from the vault since.",
            ),
        ] {
            assert_eq!(opens(Some(&ways)), words);
        }
        // Nobody is told that it is safe when it cannot be seen.
        assert!(opens(None).contains("ever had may"));
    }

    #[test]
    fn they_are_listed_by_their_age_with_the_damaged_ones_among_them() {
        let version = |name: &str| OldVersion {
            copy: OldCopy {
                path: PathBuf::from(name),
                size: 7,
            },
            opens_with: None,
        };
        let copies = OldCopies {
            kept: vec![
                version("vault.asyc.kept-100"),
                version("vault.asyc.kept-300-2"),
            ],
            damaged: vec![PathBuf::from("vault.asyc.damaged-200")],
        };
        let all = older(copies, |_| Some(9));
        let told: Vec<_> = all
            .iter()
            .map(|older| (older.since, older.damaged, older.size))
            .collect();
        assert_eq!(
            told,
            [
                (Some(300), false, Some(7)),
                (Some(200), true, Some(9)),
                (Some(100), false, Some(7)),
            ]
        );
        assert_eq!(since(Path::new("vault.asyc")), None);
        assert_eq!(since(Path::new("vault.asyc.kept-made-up")), None);
    }

    #[test]
    fn saving_over_the_other_version_says_where_it_is_and_what_counts_again() {
        let over = |ways_in_differ| SavedOver {
            other: Some(OldCopy {
                path: PathBuf::from("vault.asyc.kept-1"),
                size: 7,
            }),
            ways_in_differ,
            old_copies: OldCopies::default(),
        };
        let told = saved_over_notices(&over(false));
        assert_eq!(told.len(), 1);
        assert!(told[0].contains("\u{2068}vault.asyc.kept-1\u{2069}"));
        let told = saved_over_notices(&over(true));
        assert_eq!(told.len(), 2);
        assert!(told[1].contains("counts again"));
    }
}
