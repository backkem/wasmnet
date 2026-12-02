//! What this part of a network holds, collection by collection, for the tests that a long run
//! holds only what it must.
use super::*;

impl VirtualClock {
    pub(crate) fn retained(&self) -> Vec<(&'static str, usize)> {
        let s = self.state();
        vec![
            ("clock.queue", s.queue.len()),
            ("clock.polls", s.polls.len()),
            ("clock.counters", s.counters.len()),
        ]
    }
}
