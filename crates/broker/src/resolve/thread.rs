//! Questions to the system that block, each on a thread of its own, a bounded number at once.
//!
//! Not the runtime's blocking threads: a runtime waits for those when it ends, and a name server
//! that does not answer would then hold up the end of Asya Connect.
//!
//! **A question nobody waits for any more goes on** where the system cannot be told to stop (macOS: up to
//! half a minute for each name server that is silent). So a place among the questions that are waited
//! for is given back when the waiting ends, and the thread is counted apart:
//!
//! - for each session at most [`MAX_THREADS_PER_SESSION`], so the names of one that tries again and
//!   again cannot keep the others from asking;
//! - for all of them at most [`MAX_THREADS`].
//!
//! Chosen over `DNSServiceGetAddrInfo`, which could be stopped: it asks `mDNSResponder` past the system's
//! own order of sources (directory services have a say in `getaddrinfo`), so a name could mean one
//! thing here and another everywhere else on the same Mac.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::{Semaphore, oneshot};

use super::MAX_CONCURRENT_LOOKUPS;
use crate::broker::SessionId;
use crate::error::ResolveFailure;

/// The most threads of one session, those nobody waits for any more included. A lookup takes two, one
/// for each address family, so there is room for the next try while the last one still hangs.
const MAX_THREADS_PER_SESSION: usize = 4;

/// The most threads in all. Each waits in a system call with a stack that is mostly never touched.
const MAX_THREADS: usize = 64;

/// The threads of the sessions that have any.
type Sessions = Arc<Mutex<HashMap<SessionId, Weak<Semaphore>>>>;

/// Starts lookups. Clones share the limits.
#[derive(Debug, Clone)]
pub(super) struct Lookups {
    /// Held for as long as somebody waits for the answer.
    waited_for: Arc<Semaphore>,
    /// Held by the threads.
    threads: Arc<Semaphore>,
    sessions: Sessions,
    /// Held by the threads of the session these lookups are for.
    session: Arc<Semaphore>,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            waited_for: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
            threads: Arc::new(Semaphore::new(MAX_THREADS)),
            sessions: Sessions::default(),
            session: Arc::new(Semaphore::new(MAX_THREADS_PER_SESSION)),
        }
    }
}

impl Lookups {
    /// The same, for one session.
    pub(super) fn for_session(&self, id: SessionId) -> Self {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let known = sessions.get(&id).and_then(Weak::upgrade);
        let session = known.unwrap_or_else(|| {
            // Whoever has neither a lookup nor a thread any more is forgotten.
            sessions.retain(|_, threads| threads.strong_count() > 0);
            let new = Arc::new(Semaphore::new(MAX_THREADS_PER_SESSION));
            sessions.insert(id, Arc::downgrade(&new));
            new
        });
        Self {
            session,
            ..self.clone()
        }
    }

    /// Runs `question` on a thread and gives its answer. If this is dropped before it started, the
    /// question is never asked; if it is dropped later, the thread goes on to its end, counted as a
    /// thread until then, and the answer is thrown away.
    pub(super) async fn run<T: Send + 'static>(
        self,
        question: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ResolveFailure> {
        let place = |of: Arc<Semaphore>| async move {
            of.acquire_owned()
                .await
                .map_err(|_| ResolveFailure::Interrupted)
        };
        // The session's own first: one that waits for itself takes no place from the others.
        let session = place(self.session).await?;
        let thread = place(self.threads).await?;
        let _waited_for = place(self.waited_for).await?;
        let (answer, answered) = oneshot::channel();
        std::thread::Builder::new()
            .name("connect-names".to_owned())
            .spawn(move || {
                let result = question();
                drop((session, thread));
                // Nobody waits any more: the answer came too late.
                let _ = answer.send(result);
            })
            .map_err(|error| ResolveFailure::System {
                errno: error.raw_os_error().unwrap_or(0),
            })?;
        answered.await.map_err(|_| ResolveFailure::Interrupted)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn an_answer_comes_back() {
        assert_eq!(Lookups::default().run(|| 7).await, Ok(7));
    }

    #[tokio::test]
    async fn a_question_that_panics_is_interrupted_and_gives_its_place_back() {
        let lookups = Lookups::default();
        let result = lookups.clone().run(|| panic!("made up")).await;
        assert_eq!(result, Err::<(), _>(ResolveFailure::Interrupted));
        every_thread_is_over(&lookups).await;
    }

    /// Waits until no thread has a place any more: each gives its own back as it ends.
    async fn every_thread_is_over(lookups: &Lookups) {
        let places = u32::try_from(MAX_THREADS).unwrap();
        let all = tokio::time::timeout(
            Duration::from_secs(10),
            lookups.threads.acquire_many(places),
        );
        assert!(matches!(all.await, Ok(Ok(_))));
    }

    /// Questions that do not end by themselves.
    #[derive(Default)]
    struct Silent {
        asked: Arc<AtomicUsize>,
        /// Dropped, they end.
        ends: Vec<mpsc::Sender<()>>,
    }

    impl Silent {
        /// Asks one, and gives it up; whether it was asked at all.
        async fn ask(&mut self, lookups: &Lookups) -> bool {
            let before = self.asked.load(Ordering::SeqCst);
            let (end, ended) = mpsc::channel::<()>();
            self.ends.push(end);
            let asked = Arc::clone(&self.asked);
            let (begin, begun) = tokio::sync::oneshot::channel();
            let question = lookups.clone().run(move || {
                asked.fetch_add(1, Ordering::SeqCst);
                let _ = begin.send(());
                let _ = ended.recv();
            });
            tokio::select! {
                _ = question => panic!("it has no answer"),
                _ = begun => {}
                () = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            self.asked.load(Ordering::SeqCst) > before
        }
    }

    /// Names whose server is silent: their session has to wait for them, and no other one has.
    #[tokio::test]
    async fn a_session_with_silent_names_keeps_no_other_from_asking() {
        let lookups = Lookups::default();
        let mut silent = Silent::default();
        for _ in 0..MAX_THREADS_PER_SESSION {
            assert!(silent.ask(&lookups.for_session(SessionId(1))).await);
        }
        assert!(!silent.ask(&lookups.for_session(SessionId(1))).await);
        assert_eq!(lookups.for_session(SessionId(2)).run(|| 7).await, Ok(7));
        assert_eq!(
            lookups.waited_for.available_permits(),
            MAX_CONCURRENT_LOOKUPS,
            "a place is held for an answer nobody waits for"
        );
        drop(silent);
        every_thread_is_over(&lookups).await;
        assert_eq!(lookups.for_session(SessionId(1)).run(|| 7).await, Ok(7));
    }

    /// More silent names than were ever waited for at once do not fill every place; the threads have a
    /// limit of their own.
    #[tokio::test]
    async fn so_many_threads_hang_and_no_more() {
        let lookups = Lookups::default();
        let mut silent = Silent::default();
        for n in 0..MAX_THREADS {
            let id = SessionId(u64::try_from(n).unwrap());
            assert!(silent.ask(&lookups.for_session(id)).await, "{n}");
        }
        assert!(!silent.ask(&lookups.for_session(SessionId(1000))).await);
        assert_eq!(silent.asked.load(Ordering::SeqCst), MAX_THREADS);
        drop(silent);
        every_thread_is_over(&lookups).await;
    }

    #[tokio::test]
    async fn no_more_than_the_limit_are_waited_for_at_once() {
        let lookups = Lookups::default();
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let counts = Arc::new((now, most));
        let all = (0..MAX_CONCURRENT_LOOKUPS as u64 * 2).map(|n| {
            let counts = Arc::clone(&counts);
            lookups.for_session(SessionId(n)).run(move || {
                let now = counts.0.fetch_add(1, Ordering::SeqCst) + 1;
                counts.1.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                counts.0.fetch_sub(1, Ordering::SeqCst);
            })
        });
        let answers = futures_util::future::join_all(all).await;
        assert!(answers.iter().all(Result::is_ok));
        assert!(counts.1.load(Ordering::SeqCst) <= MAX_CONCURRENT_LOOKUPS);
    }

    /// Sessions that came and went leave nothing behind.
    #[test]
    fn a_session_without_a_thread_is_forgotten() {
        let lookups = Lookups::default();
        for n in 0..100 {
            drop(lookups.for_session(SessionId(n)));
        }
        let first = lookups.for_session(SessionId(1));
        let again = lookups.for_session(SessionId(1));
        assert!(Arc::ptr_eq(&first.session, &again.session));
        assert!(lookups.sessions.lock().unwrap().len() <= 2);
    }

    /// The end of a runtime does not wait for a question that hangs.
    #[test]
    fn a_runtime_ends_while_a_question_hangs() {
        let (end, ended) = mpsc::channel::<()>();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let hanging = Lookups::default().run(move || {
                let _ = ended.recv();
            });
            assert!(
                tokio::time::timeout(Duration::from_millis(20), hanging)
                    .await
                    .is_err()
            );
        });
        let started = std::time::Instant::now();
        drop(runtime);
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(end);
    }
}
