//! When nothing comes: keep-alives, "no answer for 20 s", and when a connection is given up
//! (docs/SSH.md section 7.5). Only times go in and decisions come out, so every case can be tested.

use std::time::Duration;

use asya_connect_ssh_wire::KeepAlive;
use tokio::time::Instant;

use crate::counted::Seen;

/// The user typed and nothing came for so long: ask the server.
const ASK_AFTER_TYPING: Duration = Duration::from_secs(5);

/// And for so long: say so.
const QUIET_AFTER_TYPING: Duration = Duration::from_secs(10);

/// And again after each of these.
const QUIET_EVERY: Duration = Duration::from_secs(5);

/// Who looks so much later than was meant was stopped meanwhile, as a computer that slept.
const LATE: Duration = Duration::from_secs(5);

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    /// Send a keep-alive.
    Ask,
    /// Nothing came for so many seconds since the user typed; 0 when something came again.
    Quiet(u16),
    /// Give the connection up.
    Silent,
}

/// The keep-alives of one silence.
#[derive(Debug, Clone, Copy)]
struct Asked {
    first: Instant,
    last: Instant,
}

/// A look whether the server is still there, right after the computer slept.
#[derive(Debug, Clone, Copy)]
struct Probe {
    received: u64,
    until: Instant,
}

/// The rules for one connection, from its sign-in on.
#[derive(Debug)]
pub(crate) struct Silence {
    every: Option<Duration>,
    /// Between two keep-alives.
    interval: Duration,
    /// Without a byte for so long, it is over.
    patience: Duration,
    last_in: Instant,
    asked: Option<Asked>,
    /// The typing that was asked about.
    asked_for_typing: bool,
    /// The seconds last told.
    told: u16,
    probe: Option<Probe>,
}

impl Silence {
    pub(crate) fn new(keep_alive: Option<KeepAlive>, seen: Seen) -> Self {
        let every = keep_alive
            .map(|keep| Duration::from_secs(u64::from(keep.every_seconds)))
            .filter(|every| !every.is_zero());
        let missed = keep_alive.map_or(1, |keep| u32::from(keep.missed.max(1)));
        let whole = every.unwrap_or_default();
        Self {
            every,
            // With one question only, it goes out when there is still time to answer it.
            interval: if missed == 1 { whole / 2 } else { whole },
            patience: whole * missed,
            last_in: seen.last_in,
            asked: None,
            asked_for_typing: false,
            told: 0,
            probe: None,
        }
    }

    /// Asks the server now, and gives the connection up if nothing came after `wait`.
    pub(crate) fn probe(&mut self, wait: Duration, seen: Seen, now: Instant) -> Act {
        self.probe = Some(Probe {
            received: seen.received,
            until: now + wait,
        });
        self.ask(now);
        Act::Ask
    }

    fn ask(&mut self, now: Instant) {
        self.asked = Some(Asked {
            first: self.asked.map_or(now, |asked| asked.first),
            last: now,
        });
    }

    /// Whether a keep-alive was sent that nothing came after yet.
    pub(crate) fn is_asking(&self) -> bool {
        self.asked.is_some()
    }

    /// Whether the next byte changes something that is shown or waited for.
    pub(crate) fn awaits_bytes(&self) -> bool {
        self.asked.is_some() || self.told > 0 || self.probe.is_some()
    }

    /// When the next keep-alive goes out.
    fn ask_at(&self) -> Option<Instant> {
        self.every?;
        Some(self.asked.map_or(self.last_in, |asked| asked.last) + self.interval)
    }

    /// When the connection is given up. Never before the server had an interval to answer the first
    /// question: after the computer slept, all limits are over at once.
    fn silent_at(&self) -> Option<Instant> {
        self.every?;
        let asked = self.asked?;
        Some((self.last_in + self.patience).max(asked.first + self.interval))
    }

    /// The next number of seconds to tell.
    fn quiet_at(&self, typed: Instant) -> Instant {
        let told = Duration::from_secs(u64::from(self.told));
        typed + (told + QUIET_EVERY).max(QUIET_AFTER_TYPING)
    }

    /// What is to be done now.
    pub(crate) fn step(&mut self, seen: Seen, now: Instant) -> Vec<Act> {
        let mut acts = Vec::new();
        if seen.last_in != self.last_in {
            self.last_in = seen.last_in;
            self.asked = None;
            self.asked_for_typing = false;
            if std::mem::take(&mut self.told) > 0 {
                acts.push(Act::Quiet(0));
            }
        }
        if let Some(probe) = self.probe {
            if seen.received != probe.received {
                self.probe = None;
            } else if now >= probe.until {
                return vec![Act::Silent];
            }
        }
        if let Some(at) = self.silent_at()
            && now >= at
        {
            if now - at < LATE {
                return vec![Act::Silent];
            }
            // The answer may be there and not read yet: one more question, which goes out below.
            self.asked = None;
        }
        let typing = seen.typed.filter(|_| !self.asked_for_typing);
        let typed_long_ago = typing.is_some_and(|typed| now >= typed + ASK_AFTER_TYPING);
        if typed_long_ago {
            self.asked_for_typing = true;
        }
        if typed_long_ago || self.ask_at().is_some_and(|at| now >= at) {
            self.ask(now);
            acts.push(Act::Ask);
        }
        if let Some(typed) = seen.typed
            && self.told < u16::MAX
            && now >= self.quiet_at(typed)
        {
            let steps = (now - typed).as_secs() / QUIET_EVERY.as_secs();
            self.told = u16::try_from(steps * QUIET_EVERY.as_secs()).unwrap_or(u16::MAX);
            acts.push(Act::Quiet(self.told));
        }
        acts
    }

    /// When to look again, if nothing happens until then.
    pub(crate) fn next(&self, seen: Seen) -> Option<Instant> {
        let typing = seen
            .typed
            .filter(|_| !self.asked_for_typing)
            .map(|typed| typed + ASK_AFTER_TYPING);
        // Told as far as the number goes.
        let quiet = seen
            .typed
            .filter(|_| self.told < u16::MAX)
            .map(|typed| self.quiet_at(typed));
        [
            self.ask_at(),
            self.silent_at(),
            self.probe.map(|probe| probe.until),
            typing,
            quiet,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// A server that answers nothing unless told to, and a clock that only moves to what comes next.
    struct Run {
        silence: Silence,
        seen: Seen,
        began: Instant,
        now: Instant,
    }

    impl Run {
        fn new(keep_alive: Option<(u16, u8)>) -> Self {
            let now = Instant::now();
            let seen = Seen {
                received: 0,
                last_in: now,
                typed: None,
            };
            let keep_alive = keep_alive.map(|(every_seconds, missed)| KeepAlive {
                every_seconds,
                missed,
            });
            Self {
                silence: Silence::new(keep_alive, seen),
                seen,
                began: now,
                now,
            }
        }

        fn came(&mut self) {
            self.seen = Seen {
                received: self.seen.received + 1,
                last_in: self.now,
                typed: None,
            };
        }

        /// Everything done until `seconds` after the beginning, with its second.
        fn until(&mut self, seconds: u64) -> Vec<(u64, Act)> {
            let end = self.began + SECOND * u32::try_from(seconds).unwrap();
            let mut done = Vec::new();
            loop {
                for act in self.silence.step(self.seen, self.now) {
                    done.push(((self.now - self.began).as_secs(), act));
                    if act == Act::Silent {
                        return done;
                    }
                }
                match self.silence.next(self.seen) {
                    Some(at) if at <= end => {
                        assert!(at > self.now, "it goes round in circles");
                        self.now = at;
                    }
                    _ => {
                        self.now = end;
                        return done;
                    }
                }
            }
        }
    }

    #[test]
    fn three_times_thirty_seconds() {
        let done = Run::new(Some((30, 3))).until(1000);
        assert_eq!(done, [(30, Act::Ask), (60, Act::Ask), (90, Act::Silent)]);
    }

    #[test]
    fn with_one_question_it_goes_out_at_half_time() {
        let done = Run::new(Some((30, 1))).until(1000);
        assert_eq!(done, [(15, Act::Ask), (30, Act::Silent)]);
    }

    #[test]
    fn an_answer_begins_anew() {
        let mut run = Run::new(Some((30, 3)));
        assert_eq!(run.until(61).len(), 2);
        run.came();
        assert_eq!(
            run.until(1000),
            [(91, Act::Ask), (121, Act::Ask), (151, Act::Silent)]
        );
    }

    #[test]
    fn without_keep_alive_nothing_ends_it() {
        assert!(Run::new(None).until(100_000).is_empty());
        assert!(Run::new(Some((0, 3))).until(100_000).is_empty());
    }

    #[test]
    fn typing_into_nothing() {
        let mut run = Run::new(None);
        run.until(100);
        run.seen.typed = Some(run.now);
        assert_eq!(
            run.until(121),
            [
                (105, Act::Ask),
                (110, Act::Quiet(10)),
                (115, Act::Quiet(15)),
                (120, Act::Quiet(20)),
            ]
        );
        run.came();
        assert_eq!(run.until(1000), [(121, Act::Quiet(0))]);
    }

    #[test]
    fn typing_for_hours_ends_the_count_and_not_the_connection() {
        let mut run = Run::new(None);
        run.seen.typed = Some(run.now);
        run.now += SECOND * 200_000;
        assert_eq!(
            run.silence.step(run.seen, run.now),
            [Act::Ask, Act::Quiet(u16::MAX)]
        );
        assert_eq!(run.silence.next(run.seen), None);
    }

    #[test]
    fn a_clock_that_jumped_asks_first() {
        let mut run = Run::new(Some((30, 3)));
        run.now += SECOND * 5000;
        assert_eq!(run.silence.step(run.seen, run.now), [Act::Ask]);
        assert!(run.silence.step(run.seen, run.now).is_empty());
        run.now += SECOND * 30;
        assert_eq!(run.silence.step(run.seen, run.now), [Act::Silent]);
    }

    #[test]
    fn a_question_from_before_the_jump_is_asked_again() {
        let mut run = Run::new(Some((30, 3)));
        assert_eq!(run.until(40).len(), 1);
        run.now += SECOND * 5000;
        assert_eq!(run.silence.step(run.seen, run.now), [Act::Ask]);
        run.now += SECOND * 30;
        assert_eq!(run.silence.step(run.seen, run.now), [Act::Silent]);
    }

    #[test]
    fn a_probe_is_decided_by_the_bytes_that_came() {
        let mut run = Run::new(None);
        let ten = SECOND * 10;
        assert_eq!(run.silence.probe(ten, run.seen, run.now), Act::Ask);
        assert_eq!(run.until(100), [(10, Act::Silent)]);

        let mut run = Run::new(None);
        run.silence.probe(ten, run.seen, run.now);
        run.now += SECOND;
        run.came();
        assert!(run.until(100).is_empty());
    }

    proptest! {
        /// Whatever comes when: given up only after a question, and only if nothing came for as long as
        /// was agreed.
        #[test]
        fn it_is_never_given_up_too_early(
            every in 1_u16..100,
            missed in 1_u8..6,
            gaps in prop::collection::vec(1_u64..300, 1..20),
        ) {
            let mut run = Run::new(Some((every, missed)));
            let patience = u64::from(every) * u64::from(missed);
            let mut at = 0;
            for gap in gaps {
                let before = at;
                at += gap;
                let done = run.until(at);
                if let Some((when, Act::Silent)) = done.last() {
                    prop_assert!(when - before >= patience);
                    prop_assert!(done.iter().any(|(_, act)| *act == Act::Ask));
                    return Ok(());
                }
                // One step is never late either.
                prop_assert!(gap <= patience);
                run.came();
            }
        }
    }
}
