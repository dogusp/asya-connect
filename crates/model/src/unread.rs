//! What a source has in the version it read before, as it cannot read it now: another program holds
//! the file, or the user may not read it (any more).
//!
//! Two cases, which are not the same:
//!
//! - **Only unreadable.** Nothing says that it changed, so what was read is most likely what is there.
//!   A connection that uses it is made, and the mark is shown.
//! - **Changed since** ([`Unread::changed`]). Somebody wrote another version, and it is known that the
//!   one at hand is not it. Whoever may read a shared source can hold a file for as long as they like,
//!   and would keep everybody else on the host, the jump host or the list of revoked keys that were
//!   just replaced. So a connection that uses it is not made until it can be read ([`NotCurrent`]).

use std::fmt;
use std::time::{Duration, SystemTime};

/// Something a connection uses and its source cannot read now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// What it is.
    pub part: UnreadPart,
    /// When it was first found that it cannot be read.
    pub since: SystemTime,
    /// Whether it is known to have changed after it was read.
    pub changed: bool,
}

/// What of a source cannot be read. The names are what the tree shows, as they were read last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnreadPart {
    /// The file of the connection of this name.
    Connection(String),
    /// The `folder.toml` of the folder of this name: what it gives the connections in it.
    FolderSettings(String),
    /// What is in the folder of this name: a connection of it may be another one by now, or gone.
    FolderContents(String),
    /// What is in the source's own folder.
    SourceContents,
}

/// A connection uses something that is known to have changed and cannot be read: it is not made. It
/// says what is held, and for how long.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct NotCurrent(
    /// What is held, its [`Unread::changed`] set.
    pub Unread,
);

impl NotCurrent {
    /// The words, as they are at `now`. An interface that tells the time of [`Unread::since`] in the
    /// user's own way has it there.
    pub fn words(&self, now: SystemTime) -> String {
        // A clock that was set back says nothing.
        let held = length(now.duration_since(self.0.since).unwrap_or_default());
        let what = match &self.0.part {
            UnreadPart::Connection(name) => {
                format!("The file of the connection \u{201c}{name}\u{201d} was changed")
            }
            UnreadPart::FolderSettings(name) => {
                format!("The settings of the folder \u{201c}{name}\u{201d} were changed")
            }
            UnreadPart::FolderContents(name) => {
                format!("Something in the folder \u{201c}{name}\u{201d} was changed")
            }
            UnreadPart::SourceContents => {
                "Something in the source\u{2019}s folder was changed".into()
            }
        };
        format!(
            "{what}, and Asya Connect has not been able to read it for {held}: another program holds \
             it, or you may not read it. Connecting waits until it can be read, as the connection may \
             lead to another server now."
        )
    }
}

impl fmt::Display for NotCurrent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.words(SystemTime::now()))
    }
}

/// How long something lasted, as it is said: the largest unit alone.
fn length(time: Duration) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    let (count, unit) = match time.as_secs() {
        0..MINUTE => return "less than a minute".to_owned(),
        seconds @ MINUTE..HOUR => (seconds / MINUTE, "minute"),
        seconds @ HOUR..DAY => (seconds / HOUR, "hour"),
        seconds => (seconds / DAY, "day"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_say_what_is_held_and_for_how_long() {
        let since = SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_312_000);
        let words = |part, seconds| {
            let changed = true;
            let error = NotCurrent(Unread {
                part,
                since,
                changed,
            });
            error.words(since + Duration::from_secs(seconds))
        };
        let held = words(UnreadPart::Connection("web-01".into()), 59);
        assert!(
            held.starts_with(
                "The file of the connection \u{201c}web-01\u{201d} was changed, and Asya Connect has \
                 not been able to read it for less than a minute: "
            ),
            "{held}"
        );
        for (seconds, long) in [
            (60, "1 minute:"),
            (60 * 59 + 59, "59 minutes:"),
            (60 * 60, "1 hour:"),
            (47 * 60 * 60, "1 day:"),
            (48 * 60 * 60, "2 days:"),
        ] {
            let held = words(UnreadPart::SourceContents, seconds);
            assert!(held.contains(&format!(" for {long} ")), "{held}");
        }
        let folder = "prod".to_owned();
        assert!(words(UnreadPart::FolderSettings(folder.clone()), 0).contains("settings"));
        assert!(words(UnreadPart::FolderContents(folder), 0).contains("Something in the folder"));
        // The clock was set back.
        let early = NotCurrent(Unread {
            part: UnreadPart::SourceContents,
            since,
            changed: true,
        });
        assert!(
            early
                .words(SystemTime::UNIX_EPOCH)
                .contains("less than a minute")
        );
        assert!(early.to_string().contains(" days: "));
    }
}
