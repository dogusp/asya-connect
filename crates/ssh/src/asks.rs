//! Questions to the main process that wait for their answers.
//!
//! The main process counts how many of a worker's questions are open and takes more than 64 for a broken
//! worker. So each kind has its own bound here, and a question stays open until **its answer came**, also
//! when nobody here waits for it any more: a server that opens and closes channels quickly would otherwise
//! bring out more than are allowed.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::oneshot;

/// Numbers for questions. Clones give different ones.
#[derive(Debug, Clone, Default)]
pub(crate) struct Numbers(Arc<AtomicU32>);

impl Numbers {
    pub(crate) fn next(&self) -> u32 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// The open questions of one kind, with answers `T`. Clones are the same ones.
pub(crate) struct Asks<T> {
    numbers: Numbers,
    most: usize,
    open: Arc<Mutex<HashMap<u32, oneshot::Sender<T>>>>,
}

impl<T> Clone for Asks<T> {
    fn clone(&self) -> Self {
        Self {
            numbers: self.numbers.clone(),
            most: self.most,
            open: Arc::clone(&self.open),
        }
    }
}

impl<T> Asks<T> {
    /// At most `most` at once.
    pub(crate) fn new(numbers: Numbers, most: usize) -> Self {
        Self {
            numbers,
            most,
            open: Arc::default(),
        }
    }

    /// Opens a question: its number, and where its answer comes. `None` if too many are open.
    pub(crate) fn open(&self) -> Option<(u32, oneshot::Receiver<T>)> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if open.len() >= self.most {
            return None;
        }
        let (answer, answered) = oneshot::channel();
        let number = self.numbers.next();
        open.insert(number, answer);
        Some((number, answered))
    }

    /// A number for something that gets no answer.
    pub(crate) fn number(&self) -> u32 {
        self.numbers.next()
    }

    /// Gives the answer to who asked, and drops it if they are gone.
    ///
    /// # Errors
    ///
    /// The answer, if this was not asked here.
    pub(crate) fn answer(&self, number: u32, answer: T) -> Result<(), T> {
        let asked = {
            let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            open.remove(&number)
        };
        match asked {
            Some(asked) => {
                let _ = asked.send(answer);
                Ok(())
            }
            None => Err(answer),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_question_stays_open_until_its_answer_came() {
        let numbers = Numbers::default();
        let asks = Asks::new(numbers.clone(), 2);
        let others: Asks<u8> = Asks::new(numbers, 1);
        let (first, answered) = asks.open().unwrap();
        let (second, gone) = asks.open().unwrap();
        let (other, _waits) = others.open().unwrap();
        assert!(first != second && second != other && first != other);
        drop(gone);
        // Nobody waits for the second one, and it counts all the same.
        assert!(asks.open().is_none());
        assert_eq!(asks.answer(other, 'x'), Err('x'));
        assert_eq!(asks.answer(second, 'y'), Ok(()));
        assert!(asks.open().is_some());
        assert_eq!(asks.answer(first, 'z'), Ok(()));
        assert_eq!(answered.await, Ok('z'));
        assert_eq!(asks.answer(first, 'z'), Err('z'));
    }
}
