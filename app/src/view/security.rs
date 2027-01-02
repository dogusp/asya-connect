//! Settings, Security: when the vault locks, whether this computer tells of its lock and its sleep, how well
//! sessions are locked in, and the words around the vault's password, keys and older copies (the boards
//! `settings-security`, `isolation`, `vault-password` and `vault-copies`). What is in the vault is in
//! [`super::vault`].

use asya_connect_core::{Isolation, IsolationLevel};
use asya_connect_platform::session_lock::LockHeard;
use asya_connect_sandbox::{LockFacts, Support, UserNamespaceSupport, Why, walls};
use asya_connect_settings::{LockAfter, Security};

use super::isolation::{Wall, title, wall_list};
use super::message::isolate;
use super::vault::Action;
use super::when::{Moment, size};

/// The times without use that the list offers, in minutes.
const LOCK_MINUTES: [u16; 5] = [1, 5, 15, 30, 60];

/// A line under a setting: how it is, for its icon and its colour, and in words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Line {
    /// `yes`, `perhaps` or `no`; empty while it is not known.
    pub kind: &'static str,
    /// What the user reads.
    pub text: &'static str,
}

/// What is said of the screen's lock. `never` is a time limit of "Never".
#[must_use]
pub fn lock_line(heard: LockHeard, never: bool) -> Line {
    let (kind, text) = match (heard, never) {
        (LockHeard::Heard, _) => ("yes", "This desktop tells Asya Connect when it locks."),
        (LockHeard::IfReported, _) => (
            "perhaps",
            "Only if your desktop reports it. To find out, lock the screen once and see whether the vault \
             is locked.",
        ),
        (LockHeard::NotHeard, false) => (
            "no",
            "Nothing here tells when the screen locks. Only the time limit locks the vault.",
        ),
        (LockHeard::NotHeard, true) => (
            "no",
            "Nothing here tells when the screen locks, and there is no time limit. The vault stays open \
             until you lock it or close Asya Connect.",
        ),
    };
    Line { kind, text }
}

/// What is said of the computer's sleep: nothing when it is heard, as the line above says enough then.
#[must_use]
pub fn sleep_line(heard: LockHeard, never: bool) -> Line {
    let (kind, text) = match (heard, never) {
        (LockHeard::Heard, _) => ("yes", ""),
        (LockHeard::IfReported, false) => (
            "perhaps",
            "This computer may not tell Asya Connect when it goes to sleep; the vault then stays open \
             meanwhile. It still locks after its own time without use.",
        ),
        (LockHeard::IfReported, true) => (
            "perhaps",
            "This computer may not tell Asya Connect when it goes to sleep, and there is no time limit. \
             Lock the vault yourself before you leave.",
        ),
        (LockHeard::NotHeard, false) => (
            "no",
            "This computer doesn't tell Asya Connect when it goes to sleep, so the vault may stay open \
             meanwhile. It still locks after its own time without use.",
        ),
        (LockHeard::NotHeard, true) => (
            "no",
            "This computer doesn't tell Asya Connect when it goes to sleep, and there is no time limit. \
             Lock the vault yourself before you leave.",
        ),
    };
    Line { kind, text }
}

/// How a check of the isolation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    /// A session's process was locked in, all of it or in part.
    Locked {
        /// How well.
        level: IsolationLevel,
        /// What its process achieved.
        facts: LockFacts,
    },
    /// None could be; what the system said, in one line of the log's words.
    Failed(String),
}

impl Checked {
    /// Of a check that has a result.
    #[must_use]
    pub fn of(isolation: &Isolation) -> Self {
        Self::Locked {
            level: isolation.level(),
            facts: isolation.facts(),
        }
    }
}

/// The check of the isolation, as far as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Check {
    /// Nobody asked since the start.
    #[default]
    NotYet,
    /// It runs.
    Running,
    /// It is over.
    Over(Checked),
}

/// What the page shows of the isolation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IsolationCard {
    /// The word QML takes the icon by: empty before a check, `checking`, `full`, `allowed`, `missing` or
    /// `none`.
    pub state: &'static str,
    /// The headline.
    pub title: &'static str,
    /// What is under it.
    pub text: String,
    /// The list of walls.
    pub walls: Vec<Wall>,
    /// Why a wall is missing and what would bring it, when that is known.
    pub note: &'static str,
    /// What the system said when nothing could be locked in.
    pub details: String,
    /// What a server could do with the walls that are missing: the question before weaker isolation is
    /// allowed. Empty where nothing is to be allowed.
    pub question: &'static str,
}

/// Everything the page shows that is not in the vault's own view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityView {
    /// When the vault locks; `None` while the settings were not read.
    pub lock: Option<(LockAfter, bool)>,
    /// Why no setting can be changed now; empty when they can.
    pub held: String,
    /// Whether the screen's lock is heard.
    pub screen: Option<LockHeard>,
    /// Whether sleep is.
    pub sleep: Option<LockHeard>,
    /// The vault's file, as the user reads it.
    pub vault_file: String,
    /// The command that makes the vault's folder the user's alone, while others can write into it.
    pub folder_command: String,
    /// When it was saved last, in seconds since the Unix epoch.
    pub saved: Option<u64>,
    /// The check.
    pub check: Check,
    /// What this computer can offer, by its switches. For the note beside a missing wall only: what counts
    /// is what the check's process achieved.
    pub support: Option<Support>,
    /// Since when the user allows weaker isolation, in seconds since the Unix epoch.
    pub allowed_since: Option<u64>,
    /// Whether there is a place to keep such a permission.
    pub can_allow: bool,
    /// What the user allowed on this computer, in one line; empty while that is not known.
    pub allowed: String,
}

impl SecurityView {
    /// The settings were read.
    pub fn settings(&mut self, security: &Security, held: Option<String>) {
        self.lock = Some((security.lock_after, security.lock_with_screen));
        self.held = held.unwrap_or_default();
    }

    /// When the vault locks by its time limit; the careful default until the settings were read.
    fn lock_after(&self) -> LockAfter {
        self.lock
            .map_or_else(LockAfter::default, |(after, _)| after)
    }

    /// Whether it locks with the screen.
    #[must_use]
    pub fn with_screen(&self) -> bool {
        self.lock.is_none_or(|(_, with_screen)| with_screen)
    }

    /// The list "Lock the vault": what can be chosen, and which of it holds. A time that somebody wrote
    /// into the file by hand is in it too.
    #[must_use]
    pub fn lock_choices(&self) -> (Vec<LockAfter>, usize) {
        let now = self.lock_after();
        let mut choices: Vec<LockAfter> = LOCK_MINUTES
            .iter()
            .filter_map(|minutes| LockAfter::minutes(*minutes).ok())
            .collect();
        if now != LockAfter::Never && !choices.contains(&now) {
            choices.push(now);
            choices.sort_by_key(|choice| choice.duration());
        }
        choices.push(LockAfter::Never);
        let at = choices.iter().position(|choice| *choice == now);
        (choices, at.unwrap_or_default())
    }

    /// Of the screen's lock.
    #[must_use]
    pub fn screen_line(&self) -> Line {
        let never = self.lock_after() == LockAfter::Never;
        self.screen
            .map_or_else(Line::default, |heard| lock_line(heard, never))
    }

    /// Of the computer's sleep.
    #[must_use]
    pub fn sleep_line(&self) -> Line {
        let never = self.lock_after() == LockAfter::Never;
        self.sleep
            .map_or_else(Line::default, |heard| sleep_line(heard, never))
    }

    /// The card of the isolation. `day` says a day in words.
    #[must_use]
    pub fn card(&self, day: impl Fn(u64) -> String) -> IsolationCard {
        let (level, facts) = match &self.check {
            Check::NotYet => {
                return IsolationCard {
                    title: "Every session is locked in, or doesn't start",
                    text: "A server that takes over its session can't reach your files, your vault or \
                           other sessions. Check says what holds on this computer."
                        .to_owned(),
                    ..IsolationCard::default()
                };
            }
            Check::Running => {
                return IsolationCard {
                    state: "checking",
                    title: "Checking…",
                    text: "Takes a second. Nothing is connected.".to_owned(),
                    ..IsolationCard::default()
                };
            }
            Check::Over(Checked::Failed(details)) => {
                return IsolationCard {
                    state: "none",
                    title: title(None, false),
                    text: "No session's process could be locked in, and that can't be allowed."
                        .to_owned(),
                    details: details.clone(),
                    ..IsolationCard::default()
                };
            }
            Check::Over(Checked::Locked { level, facts }) => (*level, facts),
        };
        let walls = wall_list(facts);
        let allowed = self
            .allowed_since
            .filter(|_| level == IsolationLevel::Reduced);
        let missing = walls.iter().filter(|wall| !wall.stands).count();
        let (state, text) = match (level, allowed) {
            (IsolationLevel::Full, _) => (
                "full",
                "Checked just now. A server that takes over its session gets no further."
                    .to_owned(),
            ),
            (IsolationLevel::Reduced, Some(since)) => {
                ("allowed", format!("You allowed this {}.", day(since)))
            }
            (IsolationLevel::Reduced, None) => (
                "missing",
                if missing > 1 {
                    "Two walls are missing, so Asya Connect opens no session.".to_owned()
                } else {
                    "One wall is missing, so Asya Connect opens no session.".to_owned()
                },
            ),
        };
        let reduced = level == IsolationLevel::Reduced;
        IsolationCard {
            state,
            title: title(Some(level), allowed.is_some()),
            text,
            walls: walls.to_vec(),
            note: if reduced {
                self.support.map_or("", missing_why)
            } else {
                ""
            },
            details: String::new(),
            question: if reduced { question(facts) } else { "" },
        }
    }

    /// Weaker isolation is allowed, and the check found that it is not needed: the message that offers to
    /// switch it off.
    #[must_use]
    pub fn needless(&self) -> bool {
        self.allowed_since.is_some()
            && matches!(
                self.check,
                Check::Over(Checked::Locked {
                    level: IsolationLevel::Full,
                    ..
                })
            )
    }
}

/// What [`SecurityView::needless`] says, and the button beside it.
pub const NEEDLESS: (&str, &str) = (
    "Every session can be locked in now. Weaker isolation isn't needed any more.",
    "Switch it off",
);

/// Why a wall is missing, as the user can do something about it.
fn missing_why(support: Support) -> &'static str {
    let (Support::Reduced(Why::Kernel(kernel)) | Support::None(Why::Kernel(kernel))) = support
    else {
        return "";
    };
    match kernel.user_namespaces {
        UserNamespaceSupport::InsideFlatpak => {
            "With Linux 6.7 or newer every wall is there. Until then, the .rpm, .deb or AppImage of Asya \
             Connect can build this one itself; the Flatpak can't."
        }
        UserNamespaceSupport::DisabledBySysctl => {
            "This system forbids what the missing wall is built with. Set user.max_user_namespaces to more \
             than 0, or use Linux 6.7 or newer."
        }
        UserNamespaceSupport::DisabledForUsers => {
            "This system forbids what the missing wall is built with. Set kernel.unprivileged_userns_clone \
             to 1, or use Linux 6.7 or newer."
        }
        UserNamespaceSupport::RestrictedByAppArmor => {
            "AppArmor forbids what the missing wall is built with. Linux 6.7 or newer doesn't need it."
        }
        _ => "",
    }
}

/// What a server could do through the walls that are missing.
fn question(facts: &LockFacts) -> &'static str {
    let stand = walls(facts);
    match (stand.file_system, stand.network) {
        (true, true) => "",
        (true, false) => {
            "A server that takes over its session could then open connections of its own, into your network \
             too. Your vault and other sessions stay out of its reach."
        }
        (false, true) => "A server that takes over its session could then read your files.",
        (false, false) => {
            "A server that takes over its session could then read your files, and open connections of its \
             own, into your network too."
        }
    }
}

/// When the programs of this user can look into each other's memory (Linux, `kernel.yama.ptrace_scope` 0).
pub const PROGRAMS_LOOK_INTO_EACH_OTHER: &str = "This system lets your programs look into each other. Set \
                                                 kernel.yama.ptrace_scope to 1 to stop that.";

/// An item of the list "Lock the vault".
#[must_use]
pub fn lock_text(after: LockAfter) -> String {
    let Some(duration) = after.duration() else {
        return "Never".to_owned();
    };
    let minutes = duration.as_secs() / 60;
    match (minutes / 60, minutes % 60) {
        (1, 0) => "After 1 hour without use".to_owned(),
        (hours, 0) if hours > 0 => format!("After {hours} hours without use"),
        (0, 1) => "After 1 minute without use".to_owned(),
        _ => format!("After {minutes} minutes without use"),
    }
}

/// Behind the vault's path: "23 credentials · saved today at 10:41".
#[must_use]
pub fn vault_facts(credentials: usize, saved: Option<&str>) -> String {
    let count = match credentials {
        0 => "no credentials yet".to_owned(),
        1 => "1 credential".to_owned(),
        many => format!("{many} credentials"),
    };
    match saved {
        Some(saved) => format!("{count} · saved {saved}"),
        None => count,
    }
}

/// Where the key is that lets this computer open the vault.
#[must_use]
pub fn keyring_place(system: &str) -> &'static str {
    match system {
        "windows" => "The key is in Windows Credential Manager.",
        "macos" => "The key is in your Mac's Keychain.",
        _ => "The key is in your desktop's keyring.",
    }
}

/// Under "This computer".
#[must_use]
pub fn keyring_text(system: &str, there: bool, on: bool) -> String {
    match (there, on) {
        (false, _) if system == "linux" => {
            "This desktop has no keyring (Secret Service).".to_owned()
        }
        (false, _) => "This computer's credential store can't be used.".to_owned(),
        (true, true) => format!("Opens by itself when you log in. {}", keyring_place(system)),
        (true, false) => "The vault can open by itself when you log in.".to_owned(),
    }
}

/// A security key in the list: "Blue key, added on 3 January".
#[must_use]
pub fn key_text(name: &str, added: Option<&str>) -> String {
    match added {
        Some(day) => format!("{}, added {day}", isolate(name)),
        None => isolate(name),
    }
}

/// Beside "Older copies": "3 copies, 412 KB. Show says what opens each."
#[must_use]
pub fn older_summary(sizes: &[Option<u64>]) -> String {
    let count = match sizes.len() {
        0 => return String::new(),
        1 => "1 copy".to_owned(),
        many => format!("{many} copies"),
    };
    let each = if sizes.len() == 1 { "it" } else { "each" };
    // A sum that leaves one out would say less than there is.
    match sizes.iter().copied().sum::<Option<u64>>() {
        Some(bytes) => format!("{count}, {}. Show says what opens {each}.", size(bytes)),
        None => format!("{count}. Show says what opens {each}."),
    }
}

/// One of them in a short list: "18 December 2026, 16:20 · 138 KB".
#[must_use]
pub fn older_line(since: Option<&Moment>, bytes: Option<u64>, damaged: bool) -> String {
    let when = since.map_or_else(|| "An older copy".to_owned(), Moment::full);
    let mut parts = vec![when];
    parts.extend(bytes.map(size));
    if damaged {
        parts.push("damaged".to_owned());
    }
    parts.join(" · ")
}

/// A question: its headline and its text.
pub type Question = (String, String);

/// What is asked when older copies still open with what was taken away: the password, or the security key
/// called `key`. Of them, `sure` say so themselves, and `damaged` ones cannot be looked at.
#[must_use]
pub fn still_open(key: Option<&str>, sure: usize, damaged: usize) -> Question {
    let copies = |count: usize| match count {
        1 => "1 older copy".to_owned(),
        many => format!("{many} older copies"),
    };
    let Some(key) = key else {
        let all = sure + damaged;
        let (open, they, them) = if all == 1 {
            ("opens", "it was", "it")
        } else {
            ("open", "they were", "them")
        };
        return (
            "The vault password is changed".to_owned(),
            format!(
                "{} still {open} with the old password, as {they} then. If somebody else may know it, \
                 delete {them}.",
                copies(all)
            ),
        );
    };
    let them = if sure + damaged == 1 { "it" } else { "them" };
    let cannot = match damaged {
        1 => "is damaged, and can't be looked at: it may open that one too",
        _ => "are damaged, and can't be looked at: it may open those too",
    };
    let what = match (sure, damaged) {
        (sure, 0) => format!("It still opens {}.", copies(sure)),
        (0, damaged) => format!("{} {cannot}.", copies(damaged)),
        (sure, damaged) => format!("It still opens {}. {damaged} more {cannot}.", copies(sure)),
    };
    (
        format!("{} no longer opens the vault", isolate(key)),
        format!("{what} If the key is lost, delete {them}."),
    )
}

/// The button that deletes `count` of them: "Delete all 3…", "Delete both…".
#[must_use]
pub fn delete_all(count: usize) -> String {
    match count {
        1 => "Delete it…".to_owned(),
        2 => "Delete both…".to_owned(),
        many => format!("Delete all {many}…"),
    }
}

/// What the user reads when something they asked of the vault is done; empty where the screen itself shows
/// it, or the vault tells more in a notice. `name` is the name of a security key.
#[must_use]
pub fn done(action: &str, name: &str) -> String {
    let is = |it: Action| it.word() == action;
    if is(Action::CheckPassword) {
        "That is your vault's password.".to_owned()
    } else if is(Action::ChangePassword) || is(Action::ResetPassword) {
        "The vault password was changed.".to_owned()
    } else if is(Action::TurnOnKeyring) {
        "The vault opens by itself on this computer from now on.".to_owned()
    } else if is(Action::TurnOffKeyring) {
        "The vault no longer opens by itself on this computer.".to_owned()
    } else if is(Action::AddKey) {
        format!(
            "{} now opens the vault. Keep a second key somewhere safe.",
            isolate(name)
        )
    } else if is(Action::RemoveKey) {
        format!("{} no longer opens the vault.", isolate(name))
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_sandbox::{LinuxFacts, NamespaceFacts};

    use super::*;

    const WHOLE: LinuxFacts = LinuxFacts {
        landlock_abi: Some(7),
        seccomp: true,
        namespaces: NamespaceFacts::Full,
        namespace_failure: None,
    };
    /// As in a Flatpak on a Linux before 6.7.
    const NO_NETWORK_WALL: LinuxFacts = LinuxFacts {
        landlock_abi: Some(3),
        namespaces: NamespaceFacts::NotEntered,
        ..WHOLE
    };
    const NO_WALL: LinuxFacts = LinuxFacts {
        landlock_abi: None,
        ..NO_NETWORK_WALL
    };

    fn after(level: IsolationLevel, facts: LinuxFacts) -> SecurityView {
        SecurityView {
            check: Check::Over(Checked::Locked {
                level,
                facts: LockFacts::Linux(facts),
            }),
            can_allow: true,
            ..SecurityView::default()
        }
    }

    fn day(_: u64) -> String {
        "on 3 January".to_owned()
    }

    #[test]
    fn what_is_heard_is_said_with_its_kind() {
        for never in [false, true] {
            assert_eq!(lock_line(LockHeard::Heard, never).kind, "yes");
            assert_eq!(lock_line(LockHeard::IfReported, never).kind, "perhaps");
            assert_eq!(lock_line(LockHeard::NotHeard, never).kind, "no");
            assert_eq!(sleep_line(LockHeard::Heard, never).text, "");
        }
    }

    /// Nothing may promise a time limit that is not there.
    #[test]
    fn without_a_time_limit_no_line_speaks_of_one() {
        for heard in [LockHeard::IfReported, LockHeard::NotHeard] {
            let sleep = sleep_line(heard, true).text;
            assert!(sleep.contains("there is no time limit"), "{sleep}");
            assert!(!sleep.contains("its own time"), "{sleep}");
            assert!(sleep_line(heard, false).text.contains("its own time"));
        }
        let lock = lock_line(LockHeard::NotHeard, true).text;
        assert!(lock.contains("stays open"), "{lock}");
        let mut view = SecurityView {
            sleep: Some(LockHeard::NotHeard),
            ..SecurityView::default()
        };
        // Until the settings are read the careful default holds, which has one.
        assert!(view.sleep_line().text.contains("its own time"));
        view.lock = Some((LockAfter::Never, true));
        assert!(view.sleep_line().text.contains("no time limit"));
        assert_eq!(view.screen_line(), Line::default());
    }

    #[test]
    fn the_list_of_times_has_the_one_that_holds() {
        let mut view = SecurityView::default();
        let texts = |view: &SecurityView| {
            let (choices, at) = view.lock_choices();
            let texts: Vec<String> = choices.into_iter().map(lock_text).collect();
            (texts[at].clone(), texts)
        };
        let (now, all) = texts(&view);
        assert_eq!(now, "After 15 minutes without use");
        assert_eq!(
            all,
            [
                "After 1 minute without use",
                "After 5 minutes without use",
                "After 15 minutes without use",
                "After 30 minutes without use",
                "After 1 hour without use",
                "Never",
            ]
        );
        // Written by hand.
        view.lock = Some((LockAfter::minutes(45).unwrap(), false));
        let (now, all) = texts(&view);
        assert_eq!(
            (now.as_str(), all.len()),
            ("After 45 minutes without use", 7)
        );
        assert_eq!(all[4], now);
        assert!(!view.with_screen());
        view.lock = Some((LockAfter::Never, true));
        assert_eq!(texts(&view).0, "Never");
        assert_eq!(
            lock_text(LockAfter::minutes(120).unwrap()),
            "After 2 hours without use"
        );
        assert_eq!(
            lock_text(LockAfter::minutes(61).unwrap()),
            "After 61 minutes without use"
        );
    }

    #[test]
    fn before_a_check_nothing_is_claimed_of_this_computer() {
        let card = SecurityView::default().card(day);
        assert_eq!(card.state, "");
        assert!(card.walls.is_empty());
        assert!(card.title.contains("or doesn't start"));
    }

    #[test]
    fn a_whole_lock_needs_no_permission() {
        let card = after(IsolationLevel::Full, WHOLE).card(day);
        assert_eq!((card.state, card.question, card.note), ("full", "", ""));
        assert!(card.walls.iter().all(|wall| wall.stands));
    }

    #[test]
    fn a_missing_wall_is_named_and_what_it_would_let_through() {
        let mut view = after(IsolationLevel::Reduced, NO_NETWORK_WALL);
        let card = view.card(day);
        assert_eq!(card.state, "missing");
        assert!(card.text.starts_with("One wall is missing"));
        assert!(card.question.contains("connections of its own"));
        assert!(!card.question.contains("your files"));
        view.allowed_since = Some(1);
        let card = view.card(day);
        assert_eq!(card.state, "allowed");
        assert_eq!(card.text, "You allowed this on 3 January.");
        assert!(!view.needless());

        let card = after(IsolationLevel::Reduced, NO_WALL).card(day);
        assert!(card.text.starts_with("Two walls are missing"));
        assert!(card.question.contains("read your files, and open"));
    }

    #[test]
    fn a_permission_that_is_not_needed_any_more_is_noticed() {
        let mut view = after(IsolationLevel::Full, WHOLE);
        assert!(!view.needless());
        view.allowed_since = Some(1);
        assert!(view.needless());
        // It stays what it is: full, and not "allowed".
        assert_eq!(view.card(day).state, "full");
        view.check = Check::Running;
        assert!(!view.needless());
    }

    #[test]
    fn nothing_can_be_allowed_when_no_process_was_locked_in() {
        let view = SecurityView {
            check: Check::Over(Checked::Failed("made up".to_owned())),
            can_allow: true,
            ..SecurityView::default()
        };
        let card = view.card(day);
        assert_eq!((card.state, card.question), ("none", ""));
        assert_eq!(card.details, "made up");
    }

    #[test]
    fn the_words_around_the_vault() {
        assert_eq!(
            vault_facts(23, Some("today at 10:41")),
            "23 credentials · saved today at 10:41"
        );
        assert_eq!(vault_facts(1, None), "1 credential");
        assert_eq!(key_text("Blue", None), "\u{2068}Blue\u{2069}");
        assert!(key_text("Blue", Some("on 3 January")).ends_with(", added on 3 January"));
        for (system, words) in [
            ("linux", "desktop's keyring"),
            ("windows", "Windows Credential Manager"),
            ("macos", "Mac's Keychain"),
        ] {
            assert!(keyring_text(system, true, true).contains(words));
            assert!(!keyring_text(system, false, false).contains(words));
        }
    }

    #[test]
    fn older_copies_are_counted_and_weighed() {
        assert_eq!(older_summary(&[]), "");
        assert_eq!(
            older_summary(&[Some(138 * 1024), Some(137 * 1024), Some(137 * 1024)]),
            "3 copies, 412 KB. Show says what opens each."
        );
        assert_eq!(older_summary(&[None]), "1 copy. Show says what opens it.");
        let when = Moment::of_number(202612181620).unwrap();
        assert_eq!(
            older_line(Some(&when), Some(138 * 1024), true),
            "18 December 2026, 16:20 · 138 KB · damaged"
        );
        assert_eq!(older_line(None, None, false), "An older copy");
    }

    #[test]
    fn what_still_opens_is_asked_about_with_its_number() {
        let (title, text) = still_open(None, 2, 1);
        assert_eq!(title, "The vault password is changed");
        assert!(text.starts_with("3 older copies still open with the old password, as they were"));
        assert!(
            still_open(None, 1, 0)
                .1
                .starts_with("1 older copy still opens")
        );
        let (title, text) = still_open(Some("Blue key"), 1, 1);
        assert_eq!(title, "\u{2068}Blue key\u{2069} no longer opens the vault");
        assert_eq!(
            text,
            "It still opens 1 older copy. 1 more is damaged, and can't be looked at: it may open that one \
             too. If the key is lost, delete them."
        );
        assert!(
            still_open(Some("Blue"), 0, 2)
                .1
                .starts_with("2 older copies are damaged")
        );
        assert_eq!(delete_all(1), "Delete it…");
        assert_eq!(delete_all(2), "Delete both…");
        assert_eq!(delete_all(3), "Delete all 3…");
    }

    #[test]
    fn what_is_done_is_said_once() {
        assert_eq!(done("checkPassword", ""), "That is your vault's password.");
        assert!(done("addKey", "Blue").starts_with("\u{2068}Blue\u{2069} now opens"));
        // The unlock goes away by itself.
        assert_eq!(done("open", ""), "");
    }
}
