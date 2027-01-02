//! Questions to the system that block, each on a thread of its own, a bounded number at once.
//!
//! Not the runtime's blocking threads: a runtime waits for those when it ends, and a name server
//! that does not answer would then hold up the end of Asya Connect.

use std::sync::Arc;

use tokio::sync::{Semaphore, oneshot};

use super::MAX_CONCURRENT_LOOKUPS;
use crate::error::ResolveFailure;

/// Starts lookups. Clones share one limit.
#[derive(Debug, Clone)]
pub(super) struct Lookups {
    permits: Arc<Semaphore>,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }
}

impl Lookups {
    /// Runs `question` on a thread and gives its answer. If this is dropped before it started, the
    /// question is never asked; if it is dropped later, the thread goes on to its end, counted
    /// until then, and the answer is thrown away.
    pub(super) async fn run<T: Send + 'static>(
        self,
        question: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, ResolveFailure> {
        let permit = self
            .permits
            .acquire_owned()
            .await
            .map_err(|_| ResolveFailure::Interrupted)?;
        let (answer, answered) = oneshot::channel();
        std::thread::Builder::new()
            .name("connect-names".to_owned())
            .spawn(move || {
                let result = question();
                drop(permit);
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
        every_place_is_free(&lookups).await;
    }

    /// Waits until no thread has a place any more: each gives its own back as it ends.
    async fn every_place_is_free(lookups: &Lookups) {
        let places = u32::try_from(MAX_CONCURRENT_LOOKUPS).unwrap();
        let all = tokio::time::timeout(
            Duration::from_secs(10),
            lookups.permits.acquire_many(places),
        );
        assert!(matches!(all.await, Ok(Ok(_))));
    }

    /// Questions that never end by themselves take every place; the next one waits, is given up
    /// without being asked, and the places come back only when the threads ended.
    #[tokio::test]
    async fn no_more_than_the_limit_are_asked_and_a_late_answer_is_dropped() {
        let lookups = Lookups::default();
        let asked = Arc::new(AtomicUsize::new(0));
        let mut ends = Vec::new();
        for _ in 0..MAX_CONCURRENT_LOOKUPS {
            let (end, ended) = mpsc::channel::<()>();
            ends.push(end);
            let asked = Arc::clone(&asked);
            let given_up = tokio::time::timeout(
                Duration::from_millis(20),
                lookups.clone().run(move || {
                    asked.fetch_add(1, Ordering::SeqCst);
                    let _ = ended.recv();
                }),
            )
            .await;
            assert!(given_up.is_err());
        }
        assert_eq!(lookups.permits.available_permits(), 0);
        let one_more = Arc::clone(&asked);
        let waiting = lookups.clone().run(move || {
            one_more.fetch_add(1, Ordering::SeqCst);
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), waiting)
                .await
                .is_err()
        );
        drop(ends);
        every_place_is_free(&lookups).await;
        assert_eq!(asked.load(Ordering::SeqCst), MAX_CONCURRENT_LOOKUPS);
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
