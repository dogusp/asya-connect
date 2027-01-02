//! The in-window message at the bottom of the window (DESIGN principle 8, `deleted.png`): one at
//! a time, with Undo where something can be undone, gone after [`MESSAGE_TIME`].
//!
//! Decided 2026-12-22 (DESIGN "Messages"): the countdown stops while the pointer is over the
//! message or the keyboard focus is in it, and starts again from the full time when both leave,
//! so nobody loses Undo while reaching for it (WCAG 2.2.1, timing adjustable). A message that says
//! something failed stays until it is closed or another replaces it: a failure must not go
//! unread. A new message replaces the one shown. Deletes in a row join one message whose Undo
//! brings them all back, so pressing Delete twice never makes the first delete final (decided
//! 2026-12-22). A message that says something failed, or that something was deleted, also takes
//! over any Undo still offered and says so ("Undo also brings back web-01."), so no failure can
//! silently make an earlier delete final; only a plain notice (an address copied) ends an Undo
//! still offered, as it did.

use std::collections::VecDeque;
use std::time::Duration;

/// How long a message stays (DESIGN principle 8: "for 8 seconds").
pub const MESSAGE_TIME: Duration = Duration::from_secs(8);

/// Something that can be undone, as the library numbers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ticket {
    /// The source it happened in.
    pub source: usize,
    /// Its number there.
    pub number: u64,
}

/// `name` set apart from the text around it for bidirectional text (Unicode's first-strong
/// isolate, U+2068, and pop directional isolate, U+2069): a name from a shared source, written
/// in a right-to-left script or holding direction marks, cannot reorder the words of the message
/// it is quoted in (DESIGN principle 7).
#[must_use]
pub fn isolate(name: &str) -> String {
    format!("\u{2068}{name}\u{2069}")
}

/// What a message is about, for joining the next one with it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// Anything else.
    #[default]
    Other,
    /// Items were deleted; their names, in order.
    Deleted(Vec<String>),
    /// Undo could not bring these back yet.
    UndoFailed {
        /// Their names, in order.
        names: Vec<String>,
        /// Why the last of them was not.
        reason: String,
    },
    /// It is not known whether this was deleted; its name.
    DeleteNotKnown(String),
    /// Changes of the vault were lost. It comes back after what took its place, until it is closed.
    VaultLoss,
}

/// One message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What it says (plain text; it may quote a name from a shared source).
    pub text: String,
    /// What `text` says without the sentence about `carried`.
    own: String,
    /// What Undo undoes (it is offered when this is not empty): first what `carried` names, then what
    /// `kind` does, each in its order.
    pub undo: Vec<Ticket>,
    /// Whether it says that something failed.
    pub failure: bool,
    /// What it is about.
    pub kind: Kind,
    /// The names of what Undo also brings back, taken over from the message before.
    pub carried: Vec<String>,
    /// Something else that it offers to do.
    pub offer: Option<Offer>,
}

/// A button of a message that is not Undo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// What the button says.
    pub label: String,
    /// The word by which who showed the message knows what to do.
    pub word: String,
}

/// The longest text, in characters, that is read in [`MESSAGE_TIME`] by somebody who looks at something
/// else when it comes. A longer one that is told ([`Messages::tell`]) stays until it is closed.
const READ_IN_PASSING: usize = 100;

impl Message {
    /// A message that is not about deleted items.
    #[must_use]
    pub fn plain(text: String, failure: bool) -> Self {
        Self::about(Kind::Other, text, Vec::new(), failure)
    }

    /// Changes of the vault were lost, as `text` says.
    #[must_use]
    pub fn vault_loss(text: String) -> Self {
        Self::about(Kind::VaultLoss, text, Vec::new(), true)
    }

    /// Says `text`, with a button `label` beside it.
    #[must_use]
    pub fn offering(text: String, label: &str, word: &str) -> Self {
        Self {
            offer: Some(Offer {
                label: label.to_owned(),
                word: word.to_owned(),
            }),
            ..Self::plain(text, false)
        }
    }

    /// Whether it stays until it is closed.
    fn stays(&self) -> bool {
        self.failure || self.offer.is_some()
    }

    fn about(kind: Kind, own: String, undo: Vec<Ticket>, failure: bool) -> Self {
        Self {
            text: own.clone(),
            own,
            undo,
            failure,
            kind,
            carried: Vec::new(),
            offer: None,
        }
    }

    /// The names of what it is about, as far as Undo has to do with them.
    fn names(&self) -> &[String] {
        match &self.kind {
            Kind::Deleted(names) | Kind::UndoFailed { names, .. } => names,
            Kind::DeleteNotKnown(name) => std::slice::from_ref(name),
            Kind::VaultLoss | Kind::Other => &[],
        }
    }

    /// Says anew what the names it has now make of it.
    fn say(&mut self) {
        match &self.kind {
            Kind::Deleted(names) => self.own = deleted_text(names),
            Kind::UndoFailed { names, reason } => self.own = undo_failed_text(names, reason),
            Kind::DeleteNotKnown(_) | Kind::VaultLoss | Kind::Other => {}
        }
        self.text = with_carried(&self.own, &self.carried);
    }

    /// Whether it says something of its own, without any item to undo.
    fn stands_alone(&self) -> bool {
        matches!(self.kind, Kind::VaultLoss | Kind::Other)
    }

    /// Takes `ticket` out, with its name; `false` when it was not in it.
    fn take_out(&mut self, ticket: Ticket) -> bool {
        let Some(at) = self.undo.iter().position(|offered| *offered == ticket) else {
            return false;
        };
        self.undo.remove(at);
        if at < self.carried.len() {
            self.carried.remove(at);
        } else {
            let at = at - self.carried.len();
            match &mut self.kind {
                Kind::Deleted(names) | Kind::UndoFailed { names, .. } if at < names.len() => {
                    names.remove(at);
                }
                Kind::DeleteNotKnown(_) => self.kind = Kind::Deleted(Vec::new()),
                _ => {}
            }
        }
        if !self.stands_alone() && self.names().is_empty() {
            // Only what it took over is left, and that was deleted.
            self.kind = Kind::Deleted(std::mem::take(&mut self.carried));
        }
        self.say();
        true
    }
}

/// A countdown to start: when it ends, [`Messages::expired`] is called with its generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Countdown {
    /// Which countdown this is; an older one that ends is ignored.
    pub generation: u64,
    /// How long it runs.
    pub after: Duration,
}

/// What a change of the message asks the caller to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Make these final: their Undo is no longer offered.
    pub finish: Vec<Ticket>,
    /// Start this countdown.
    pub countdown: Option<Countdown>,
}

/// The message shown, if any, and its countdown.
#[derive(Clone, Debug, Default)]
pub struct Messages {
    shown: Option<Message>,
    generation: u64,
    held: bool,
    /// A loss of the vault that was replaced before the user closed it.
    owed: Option<String>,
    /// Whether the one that is shown was told and is long, so that it stays.
    long: bool,
    /// What is told once the one that is shown is gone.
    waiting: VecDeque<Message>,
    /// See [`Messages::begun`].
    begun: Option<Countdown>,
}

impl Messages {
    /// No message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The message shown.
    #[must_use]
    pub fn shown(&self) -> Option<&Message> {
        self.shown.as_ref()
    }

    /// Shows `message` once nothing else is shown: for what the user has to read and what comes several at a
    /// time, as the notices of the vault do. The most there can wait are far more than anybody reads.
    pub fn tell(&mut self, message: Message) -> Effects {
        const WAITING: usize = 32;
        if self.shown.is_none() {
            let long = message.own.chars().count() > READ_IN_PASSING;
            let mut effects = self.show(message);
            if long {
                self.long = true;
                effects.countdown = self.stop();
            }
            return effects;
        }
        if self.waiting.len() < WAITING && !self.waiting.contains(&message) {
            self.waiting.push_back(message);
        }
        Effects::default()
    }

    /// The button of the message that is no Undo: the message goes. Returns its word.
    pub fn take_offer(&mut self) -> (Option<String>, Effects) {
        let word = self
            .shown
            .as_ref()
            .and_then(|shown| shown.offer.as_ref())
            .map(|offer| offer.word.clone());
        match word {
            Some(word) => (Some(word), self.dismiss()),
            None => (None, Effects::default()),
        }
    }

    /// Shows `message` in place of any other. A failure takes over the Undo of the message it
    /// replaces; a plain notice makes it final.
    pub fn show(&mut self, mut message: Message) -> Effects {
        let carry = message.failure || message.kind != Kind::Other;
        let mut finish = Vec::new();
        let old = self.shown.take();
        if let Some(old) = old.as_ref().filter(|old| self.long && old.undo.is_empty()) {
            // Nobody closed it, so nobody may have read it.
            self.waiting.push_front(old.clone());
        }
        if message.kind == Kind::VaultLoss {
            // The newer one stands for both.
            self.owed = None;
        } else if let Some(old) = old.as_ref().filter(|old| old.kind == Kind::VaultLoss) {
            self.owed = Some(old.own.clone());
        }
        if let Some(old) = old
            && !old.undo.is_empty()
        {
            if carry {
                let carried: Vec<String> = old.carried.iter().chain(old.names()).cloned().collect();
                let mut undo = old.undo;
                undo.append(&mut message.undo);
                message.undo = undo;
                message.carried.splice(0..0, carried);
                message.say();
            } else {
                finish = old.undo;
            }
        }
        let stays = message.stays();
        self.long = false;
        self.shown = Some(message);
        Effects {
            finish,
            countdown: if stays { self.stop() } else { self.restart() },
        }
    }

    /// An item was deleted, with `ticket` to undo it. Deletes in a row are one message with one
    /// Undo for all of them ("3 items were deleted."), so a second Delete never makes the first
    /// one final; the time starts again.
    pub fn deleted(&mut self, name: &str, ticket: Ticket) -> Effects {
        if let Some(shown) = self.shown.as_mut()
            && let Kind::Deleted(names) = &mut shown.kind
        {
            names.push(name.to_owned());
            shown.undo.push(ticket);
            shown.say();
            return Effects {
                finish: Vec::new(),
                countdown: self.restart(),
            };
        }
        let names = vec![name.to_owned()];
        let text = deleted_text(&names);
        self.show(Message::about(
            Kind::Deleted(names),
            text,
            vec![ticket],
            false,
        ))
    }

    /// Undo could not bring an item back yet: the message says so and keeps Undo offered for it
    /// (Undo tries again). Several such answers in a row are one message.
    pub fn undo_failed(&mut self, name: &str, reason: &str, ticket: Ticket) -> Effects {
        if let Some(shown) = self.shown.as_mut()
            && let Kind::UndoFailed {
                names,
                reason: last,
            } = &mut shown.kind
        {
            reason.clone_into(last);
            if !shown.undo.contains(&ticket) {
                names.push(name.to_owned());
                shown.undo.push(ticket);
            }
            shown.say();
            return Effects::default();
        }
        let names = vec![name.to_owned()];
        let text = undo_failed_text(&names, reason);
        let kind = Kind::UndoFailed {
            names,
            reason: reason.to_owned(),
        };
        self.show(Message::about(kind, text, vec![ticket], true))
    }

    /// The Undo of `ticket` has ended, done or not: the message no longer offers it nor names its item,
    /// and goes when it was about nothing else. An Undo is tried again by itself, so this can come while
    /// the message that it failed is still there.
    pub fn undo_ended(&mut self, ticket: Ticket) -> Effects {
        if let Some(shown) = self.shown.as_mut()
            && shown.take_out(ticket)
            && shown.undo.is_empty()
            && !shown.stands_alone()
        {
            self.shown = None;
            self.stop();
            return self.settle();
        }
        Effects::default()
    }

    /// Some sources are not in the list any more: what was deleted there is final by now, and no Undo of it
    /// is offered. `there` says of a source whether it is.
    pub fn sources_changed(&mut self, there: impl Fn(usize) -> bool) -> Effects {
        let gone: Vec<Ticket> = self
            .shown
            .iter()
            .flat_map(|shown| &shown.undo)
            .filter(|ticket| !there(ticket.source))
            .copied()
            .collect();
        let mut effects = Effects::default();
        for ticket in gone {
            // What was told and comes next may begin its time here. The last one is the one that is shown.
            let after = self.undo_ended(ticket);
            if after.countdown.is_some() {
                effects = after;
            }
        }
        effects
    }

    /// The disk stopped answering while an item was being deleted: `text` says that nobody knows
    /// whether it was, and Undo is offered in case it was.
    pub fn delete_not_known(&mut self, name: &str, text: String, ticket: Ticket) -> Effects {
        self.show(Message::about(
            Kind::DeleteNotKnown(name.to_owned()),
            text,
            vec![ticket],
            true,
        ))
    }

    /// The pointer or the keyboard focus came into the message (`true`) or left it (`false`).
    pub fn hold(&mut self, held: bool) -> Effects {
        if held == self.held {
            return Effects::default();
        }
        self.held = held;
        let passing = !self.long && self.shown.as_ref().is_some_and(|m| !m.stays());
        Effects {
            finish: Vec::new(),
            countdown: if held || !passing {
                self.stop()
            } else {
                self.restart()
            },
        }
    }

    /// A countdown ended. If it is the current one, the message goes, and what its Undo would
    /// have undone is made final.
    pub fn expired(&mut self, generation: u64) -> Effects {
        if generation != self.generation || self.held {
            return Effects::default();
        }
        let finish = self.shown.take().map(|m| m.undo).unwrap_or_default();
        Effects {
            finish,
            ..self.settle()
        }
    }

    /// The message's close button: it goes, and its Undo is no longer offered.
    pub fn dismiss(&mut self) -> Effects {
        self.stop();
        let finish = self.shown.take().map(|m| m.undo).unwrap_or_default();
        Effects {
            finish,
            ..self.settle()
        }
    }

    /// Whether the message shown is that the vault lost changes: closing it says that it was read.
    #[must_use]
    pub fn tells_loss(&self) -> bool {
        self.shown
            .as_ref()
            .is_some_and(|m| m.kind == Kind::VaultLoss)
    }

    /// Nothing is shown any more: a loss that was replaced comes back, and then what waits to be told.
    fn settle(&mut self) -> Effects {
        self.long = false;
        if let Some(text) = self.owed.take() {
            self.stop();
            self.shown = Some(Message::vault_loss(text));
            return Effects::default();
        }
        match self.waiting.pop_front() {
            Some(next) => self.tell(next),
            None => Effects::default(),
        }
    }

    /// Undo (its button, or Ctrl+Z in the list): returns what to undo, newest first (a folder
    /// deleted after an item in it comes back before the item); the message goes.
    /// The time of what comes next is told by [`begun`](Self::begun).
    pub fn take_undo(&mut self) -> Vec<Ticket> {
        if self.shown.as_ref().is_none_or(|m| m.undo.is_empty()) {
            return Vec::new();
        }
        self.stop();
        let mut undo = Vec::new();
        if let Some(shown) = self.shown.take() {
            undo = shown.undo;
            if shown.kind == Kind::VaultLoss {
                // Undo was for what it took over; nobody said that the loss was read.
                self.owed = Some(shown.own);
            }
        }
        undo.reverse();
        self.begun = self.settle().countdown;
        undo
    }

    /// The countdown of a message that came after an Undo, once.
    pub fn begun(&mut self) -> Option<Countdown> {
        self.begun.take()
    }

    /// The countdown for the message shown, from the full time, unless it is held.
    fn restart(&mut self) -> Option<Countdown> {
        self.generation = self.generation.wrapping_add(1);
        (!self.held).then_some(Countdown {
            generation: self.generation,
            after: MESSAGE_TIME,
        })
    }

    /// No countdown runs: any that ends is ignored.
    fn stop(&mut self) -> Option<Countdown> {
        self.generation = self.generation.wrapping_add(1);
        None
    }
}

fn deleted_text(names: &[String]) -> String {
    match names {
        [one] => format!("{} was deleted.", isolate(one)),
        many => format!("{} items were deleted.", many.len()),
    }
}

/// `text`, and what Undo also brings back.
fn with_carried(text: &str, carried: &[String]) -> String {
    match carried {
        [] => text.to_owned(),
        [one] => format!("{text} Undo also brings back {}.", isolate(one)),
        many => format!("{text} Undo also brings back {} other items.", many.len()),
    }
}

fn undo_failed_text(names: &[String], reason: &str) -> String {
    let what = match names {
        [one] => isolate(one),
        many => format!("{} items", many.len()),
    };
    format!("{what} could not be brought back: {reason} Try again with Undo.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(number: u64) -> Ticket {
        Ticket { source: 0, number }
    }

    /// Undo stays offered for as long as the message is there, and goes on to the next one.
    #[test]
    fn a_delete_nobody_knows_the_end_of_keeps_its_undo() {
        let mut messages = Messages::new();
        let effects = messages.delete_not_known("web-02", "Nobody knows.".to_owned(), ticket(1));
        assert_eq!(effects, Effects::default());
        assert_eq!(messages.shown().unwrap().text, "Nobody knows.");
        let effects = messages.deleted("web-03", ticket(2));
        assert!(effects.finish.is_empty());
        let shown = messages.shown().unwrap();
        assert_eq!(shown.carried, ["web-02"]);
        assert_eq!(messages.take_undo(), [ticket(2), ticket(1)]);
    }

    /// The notices of the vault come several at a time, and each is read.
    #[test]
    fn what_is_told_comes_one_after_the_other() {
        let mut messages = Messages::new();
        let plain = |text: &str| Message::plain(text.to_owned(), false);
        let first = messages.tell(plain("One.")).countdown.unwrap();
        assert_eq!(messages.tell(plain("Two.")), Effects::default());
        // The same twice is read once.
        assert_eq!(messages.tell(plain("Two.")), Effects::default());
        let long = "A long one. ".repeat(20);
        assert_eq!(messages.tell(plain(&long)), Effects::default());
        assert_eq!(messages.shown().unwrap().text, "One.");

        let second = messages.expired(first.generation).countdown.unwrap();
        assert_eq!(messages.shown().unwrap().text, "Two.");
        // The long one stays, also after the pointer was over it.
        assert_eq!(messages.expired(second.generation).countdown, None);
        assert_eq!(messages.shown().unwrap().text, long);
        assert_eq!(messages.hold(true), Effects::default());
        assert_eq!(messages.hold(false).countdown, None);
        // What took its place does not make it unread.
        let other = messages.show(plain("Copied.")).countdown.unwrap();
        messages.expired(other.generation);
        assert_eq!(messages.shown().unwrap().text, long);
        assert_eq!(messages.dismiss(), Effects::default());
        assert!(messages.shown().is_none());
    }

    #[test]
    fn what_waits_comes_after_an_undo_too() {
        let mut messages = Messages::new();
        messages.deleted("web-02", ticket(1));
        messages.tell(Message::plain("Next.".to_owned(), false));
        assert_eq!(messages.take_undo(), [ticket(1)]);
        assert_eq!(messages.shown().unwrap().text, "Next.");
        let begun = messages.begun().unwrap();
        assert_eq!(messages.begun(), None);
        messages.expired(begun.generation);
        assert!(messages.shown().is_none());
    }

    #[test]
    fn an_offer_stays_until_it_is_taken_or_closed() {
        let mut messages = Messages::new();
        assert_eq!(messages.take_offer(), (None, Effects::default()));
        let offer = || Message::offering("Not needed.".to_owned(), "Switch it off", "off");
        assert_eq!(messages.show(offer()), Effects::default());
        assert_eq!(messages.hold(true), Effects::default());
        assert_eq!(messages.hold(false).countdown, None);
        assert_eq!(messages.take_offer().0.as_deref(), Some("off"));
        assert!(messages.shown().is_none());
        messages.show(offer());
        messages.dismiss();
        assert_eq!(messages.take_offer().0, None);
    }

    /// Whatever comes in its place, it is there again until the user closes it.
    #[test]
    fn a_loss_of_the_vault_comes_back_until_it_is_closed() {
        let mut messages = Messages::new();
        let effects = messages.show(Message::vault_loss("Lost.".to_owned()));
        assert_eq!(effects, Effects::default(), "it does not go by itself");
        assert!(messages.tells_loss());

        let countdown = messages.deleted("web-02", ticket(1)).countdown.unwrap();
        assert!(!messages.tells_loss());
        assert_eq!(messages.expired(countdown.generation).finish, [ticket(1)]);
        assert_eq!(messages.shown().unwrap().text, "Lost.");

        messages.deleted("web-03", ticket(2));
        assert_eq!(messages.take_undo(), [ticket(2)]);
        assert!(messages.tells_loss());

        messages.show(Message::plain("Copied.".to_owned(), false));
        messages.dismiss();
        assert!(messages.tells_loss());
        messages.dismiss();
        assert!(messages.shown().is_none());
    }

    /// It takes an Undo over as every failure does, and stays when that is over.
    #[test]
    fn a_loss_of_the_vault_keeps_its_words_when_an_undo_ends() {
        let mut messages = Messages::new();
        messages.deleted("web-02", ticket(1));
        messages.show(Message::vault_loss("Lost.".to_owned()));
        assert!(messages.shown().unwrap().text.contains("web-02"));
        messages.undo_ended(ticket(1));
        assert_eq!(messages.shown().unwrap().text, "Lost.");
        assert!(messages.tells_loss());

        messages.deleted("web-03", ticket(2));
        messages.show(Message::vault_loss("Lost again.".to_owned()));
        assert_eq!(messages.take_undo(), [ticket(2)]);
        assert_eq!(messages.shown().unwrap().text, "Lost again.");
    }

    /// A source was taken out of the list: what was deleted there is final.
    #[test]
    fn a_source_that_is_gone_takes_its_undo_with_it() {
        let other = Ticket {
            source: 1,
            number: 1,
        };
        let mut messages = Messages::new();
        messages.deleted("web-02", ticket(1));
        messages.deleted("db-01", other);
        messages.sources_changed(|source| source == 1);
        let shown = messages.shown().unwrap();
        assert_eq!(shown.text, "\u{2068}db-01\u{2069} was deleted.");
        assert_eq!(shown.undo, [other]);
        messages.sources_changed(|source| source == 1);
        assert!(messages.shown().is_some());
        messages.sources_changed(|_| false);
        assert!(messages.shown().is_none());
    }

    #[test]
    fn a_message_goes_after_its_time_and_its_undo_is_made_final() {
        let mut messages = Messages::new();
        let effects = messages.deleted("web-02", ticket(1));
        let countdown = effects.countdown.unwrap();
        assert_eq!(countdown.after, MESSAGE_TIME);
        assert!(effects.finish.is_empty());
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}web-02\u{2069} was deleted."
        );
        let effects = messages.expired(countdown.generation);
        assert_eq!(effects.finish, [ticket(1)]);
        assert!(messages.shown().is_none());
    }

    #[test]
    fn holding_it_stops_the_countdown_and_leaving_it_starts_it_again() {
        let mut messages = Messages::new();
        let first = messages.deleted("web-02", ticket(1)).countdown.unwrap();
        assert_eq!(messages.hold(true).countdown, None);
        assert_eq!(messages.expired(first.generation), Effects::default());
        assert!(messages.shown().is_some());
        let again = messages.hold(false).countdown.unwrap();
        assert_ne!(again.generation, first.generation);
        assert_eq!(again.after, MESSAGE_TIME);
        assert_eq!(messages.expired(first.generation), Effects::default());
        assert!(!messages.expired(again.generation).finish.is_empty());
    }

    #[test]
    fn deletes_in_a_row_are_one_message_with_one_undo() {
        let mut messages = Messages::new();
        let first = messages.deleted("web-01", ticket(1)).countdown.unwrap();
        let effects = messages.deleted("web-02", ticket(2));
        assert!(
            effects.finish.is_empty(),
            "the first delete is not made final"
        );
        let second = effects.countdown.unwrap();
        assert_ne!(first.generation, second.generation, "the time starts again");
        messages.deleted("web-03", ticket(3));
        assert_eq!(messages.shown().unwrap().text, "3 items were deleted.");
        assert_eq!(
            messages.take_undo(),
            [ticket(3), ticket(2), ticket(1)],
            "newest first"
        );
        assert!(messages.shown().is_none());
        assert!(messages.take_undo().is_empty());
    }

    #[test]
    fn another_message_makes_the_deletes_final() {
        let mut messages = Messages::new();
        messages.deleted("web-01", ticket(1));
        messages.deleted("web-02", ticket(2));
        let effects = messages.show(Message::plain("The address was copied.".to_owned(), false));
        assert_eq!(effects.finish, [ticket(1), ticket(2)]);
        // A delete after it starts a new message.
        messages.deleted("web-03", ticket(3));
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}web-03\u{2069} was deleted."
        );
    }

    #[test]
    fn a_failed_undo_stays_and_keeps_undo_offered() {
        let mut messages = Messages::new();
        messages.deleted("web-01", ticket(1));
        assert_eq!(messages.take_undo(), [ticket(1)]);
        let effects = messages.undo_failed("web-01", "The folder is not there.", ticket(1));
        assert_eq!(
            effects.countdown, None,
            "a failure stays until it is closed"
        );
        let shown = messages.shown().unwrap();
        assert!(shown.failure);
        assert_eq!(shown.undo, [ticket(1)]);
        assert_eq!(
            shown.text,
            "\u{2068}web-01\u{2069} could not be brought back: The folder is not there. Try \
             again with Undo."
        );
        messages.undo_failed("web-02", "The folder is not there.", ticket(2));
        assert_eq!(messages.take_undo(), [ticket(2), ticket(1)]);
    }

    /// A failure never makes a delete still offered for Undo final: it takes the Undo over,
    /// says so, and stays until it is closed; a delete after it joins them all.
    #[test]
    fn a_failure_keeps_the_undo_of_the_deletes_before_it() {
        let mut messages = Messages::new();
        messages.deleted("web-01", ticket(1));
        let effects = messages.show(Message::plain(
            "\u{2068}Web\u{2069} was not deleted: it changed meanwhile.".to_owned(),
            true,
        ));
        assert!(effects.finish.is_empty());
        assert_eq!(effects.countdown, None);
        let shown = messages.shown().unwrap();
        assert_eq!(shown.undo, [ticket(1)]);
        assert_eq!(
            shown.text,
            "\u{2068}Web\u{2069} was not deleted: it changed meanwhile. Undo also brings back \
             \u{2068}web-01\u{2069}."
        );
        let effects = messages.deleted("Web", ticket(2));
        assert!(effects.finish.is_empty());
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}Web\u{2069} was deleted. Undo also brings back \u{2068}web-01\u{2069}."
        );
        messages.deleted("db-01", ticket(3));
        assert_eq!(
            messages.shown().unwrap().text,
            "2 items were deleted. Undo also brings back \u{2068}web-01\u{2069}."
        );
        // A failed Undo takes the rest over too.
        messages.show(Message::plain("Something failed.".to_owned(), true));
        messages.undo_failed("x", "The source is offline.", ticket(4));
        assert_eq!(
            messages.shown().unwrap().text,
            "\u{2068}x\u{2069} could not be brought back: The source is offline. Try again \
             with Undo. Undo also brings back 3 other items."
        );
        assert_eq!(
            messages.take_undo(),
            [ticket(4), ticket(3), ticket(2), ticket(1)]
        );
        // Closing a failure that carries Undo makes it final.
        messages.deleted("web-02", ticket(5));
        messages.show(Message::plain("Something failed.".to_owned(), true));
        assert_eq!(messages.dismiss().finish, [ticket(5)]);
    }

    #[test]
    fn a_failure_stays_until_it_is_closed() {
        let mut messages = Messages::new();
        let effects = messages.show(Message::plain(
            "web-02 was not deleted. The source is read-only.".to_owned(),
            true,
        ));
        assert_eq!(effects.countdown, None);
        assert_eq!(messages.hold(true), Effects::default());
        assert_eq!(messages.hold(false).countdown, None);
        assert_eq!(messages.dismiss(), Effects::default());
        assert!(messages.shown().is_none());
    }

    #[test]
    fn closing_makes_its_undo_final() {
        let mut messages = Messages::new();
        let countdown = messages.deleted("web-02", ticket(7)).countdown.unwrap();
        assert_eq!(messages.dismiss().finish, [ticket(7)]);
        assert_eq!(messages.expired(countdown.generation), Effects::default());
    }

    #[test]
    fn names_are_set_apart_from_the_words_around_them() {
        assert_eq!(isolate("\u{202e}evil"), "\u{2068}\u{202e}evil\u{2069}");
    }

    /// Asya Connect brought it back by itself: the message that said it could not is not true any more.
    #[test]
    fn an_undo_that_was_done_later_leaves_the_message() {
        let mut messages = Messages::new();
        messages.undo_failed("web-01", "The source is offline.", ticket(1));
        messages.undo_failed("web-02", "The source is offline.", ticket(2));
        messages.undo_ended(ticket(1));
        let shown = messages.shown().unwrap();
        assert_eq!(
            shown.text,
            format!(
                "{} could not be brought back: The source is offline. Try again with Undo.",
                isolate("web-02")
            )
        );
        assert_eq!(shown.undo, [ticket(2)]);
        // One that is not in it changes nothing.
        let before = messages.shown().cloned();
        messages.undo_ended(ticket(9));
        assert_eq!(messages.shown().cloned(), before);
        messages.undo_ended(ticket(2));
        assert_eq!(messages.shown(), None);
    }

    /// The same failure told twice is one item.
    #[test]
    fn a_ticket_is_in_a_message_once() {
        let mut messages = Messages::new();
        messages.undo_failed("web-01", "The source is offline.", ticket(1));
        messages.undo_failed("web-01", "The source is read-only.", ticket(1));
        let shown = messages.shown().unwrap();
        assert_eq!(shown.undo, [ticket(1)]);
        assert!(shown.text.contains("The source is read-only."));
        assert!(shown.text.starts_with(&isolate("web-01")));
    }

    #[test]
    fn what_a_message_took_over_leaves_it_too() {
        let mut messages = Messages::new();
        messages.undo_failed("web-01", "The source is offline.", ticket(1));
        messages.deleted("web-02", ticket(2));
        messages.undo_ended(ticket(1));
        let shown = messages.shown().unwrap();
        assert_eq!(shown.text, format!("{} was deleted.", isolate("web-02")));
        assert_eq!(shown.undo, [ticket(2)]);

        // The other way round: what it took over is all that is left.
        messages.undo_failed("db-01", "The source is offline.", ticket(3));
        messages.undo_ended(ticket(3));
        let shown = messages.shown().unwrap();
        assert_eq!(shown.text, format!("{} was deleted.", isolate("web-02")));
        assert_eq!(shown.undo, [ticket(2)]);

        // Another failure stays, without the Undo it had taken over.
        messages.show(Message::plain("Nothing was copied.".to_owned(), true));
        messages.undo_ended(ticket(2));
        let shown = messages.shown().unwrap();
        assert_eq!(shown.text, "Nothing was copied.");
        assert!(shown.undo.is_empty() && shown.carried.is_empty());

        // It was not known whether this one was deleted.
        messages.dismiss();
        messages.delete_not_known("web-03", "Nobody knows.".to_owned(), ticket(4));
        messages.undo_ended(ticket(4));
        assert_eq!(messages.shown(), None);
    }
}
