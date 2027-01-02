//! The connections that came, until they are used.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asya_connect_ipc::{MAX_UNTAKEN_STREAMS, ServerStream, SocketId, StreamEnd};

use crate::counted::Meter;

/// How many ends are remembered for a connection that is not used yet, or not any more.
const MAX_ENDS: usize = 64;

/// More connections wait than any main process sends ([`MAX_UNTAKEN_STREAMS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("too many connections came without being used")]
pub struct TooManyStreams;

/// The connections that were given to this worker and wait for the command that says what they are for.
/// Clones are the same one.
///
/// On Windows a connection is a relay, and how the connection behind it ended comes as a message of its
/// own ([`ended`](Self::ended)), before or after the relay's end is seen.
pub struct Streams<S = ServerStream>(Arc<Mutex<State<S>>>);

struct State<S> {
    waiting: HashMap<SocketId, S>,
    /// The connection to the server, which wants to know how it ended.
    watched: Option<(SocketId, Meter)>,
    ends: VecDeque<(SocketId, StreamEnd)>,
}

impl<S> Streams<S> {
    /// None yet.
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(State {
            waiting: HashMap::new(),
            watched: None,
            ends: VecDeque::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, State<S>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps a connection that came. One with the same number that was never used is closed.
    ///
    /// # Errors
    ///
    /// [`TooManyStreams`], and the connection is closed.
    pub fn put(&self, id: SocketId, stream: S) -> Result<(), TooManyStreams> {
        let mut state = self.state();
        if state.waiting.len() >= MAX_UNTAKEN_STREAMS {
            return Err(TooManyStreams);
        }
        state.ends.retain(|(ended, _)| *ended != id);
        state.waiting.insert(id, stream);
        Ok(())
    }

    /// The connection behind a relay ended, for this reason. One that is not known is no mistake.
    pub fn ended(&self, id: SocketId, why: StreamEnd) {
        let mut state = self.state();
        if let Some((watched, meter)) = &state.watched
            && *watched == id
        {
            meter.ended(why);
            return;
        }
        if state.ends.len() >= MAX_ENDS {
            state.ends.pop_front();
        }
        state.ends.push_back((id, why));
    }

    /// The connection with this number, once.
    pub fn take(&self, id: SocketId) -> Option<S> {
        self.state().waiting.remove(&id)
    }

    /// Takes it, and has `meter` know how it ends.
    pub(crate) fn take_watched(&self, id: SocketId, meter: &Meter) -> Option<S> {
        let mut state = self.state();
        let stream = state.waiting.remove(&id)?;
        if let Some((_, why)) = state.ends.iter().find(|(ended, _)| *ended == id) {
            meter.ended(*why);
        }
        state.watched = Some((id, meter.clone()));
        Some(stream)
    }
}

impl<S> Clone for Streams<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<S> Default for Streams<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> fmt::Debug for Streams<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Streams")
            .field("waiting", &self.state().waiting.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::counted::End;

    #[tokio::test]
    async fn each_is_taken_once_and_their_number_is_bounded() {
        let streams = Streams::new();
        for id in 0..MAX_UNTAKEN_STREAMS {
            streams
                .put(SocketId(u32::try_from(id).unwrap()), id)
                .unwrap();
        }
        assert_eq!(streams.put(SocketId(9999), 0), Err(TooManyStreams));
        assert_eq!(streams.take(SocketId(3)), Some(3));
        assert_eq!(streams.take(SocketId(3)), None);
        streams.put(SocketId(9999), 0).unwrap();
    }

    #[tokio::test]
    async fn an_end_is_known_whenever_it_comes() {
        let streams = Streams::new();
        for id in 0..1000 {
            streams.ended(SocketId(id), StreamEnd::Closed);
        }
        assert!(streams.state().ends.len() <= MAX_ENDS);

        let before = Meter::new();
        streams.put(SocketId(1), ()).unwrap();
        streams.ended(SocketId(1), StreamEnd::Reset);
        streams.take_watched(SocketId(1), &before).unwrap();
        assert_eq!(before.end(), Some(End::Reset));

        let after = Meter::new();
        streams.put(SocketId(2), ()).unwrap();
        streams.take_watched(SocketId(2), &after).unwrap();
        assert_eq!(after.end(), None);
        streams.ended(SocketId(2), StreamEnd::TimedOut);
        assert_eq!(after.end(), Some(End::TimedOut));
    }
}
