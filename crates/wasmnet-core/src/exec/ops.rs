//! The executor's operator events: those not applied yet, in full, and what became of them, as
//! many as the network keeps (`Network::set_op_states`).
//!
//! An operator event keeps its index for the whole run. Until it applies, its slot holds what it
//! does; once it has applied (or its anchor never came), only its state is left, and that only
//! while the history keeps it: a ring of the newest states with an absolute first index, like the
//! journal's. So a run that places an op every second holds the ops it has not applied yet and
//! its bounded history, not every op it ever placed.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use super::{CoreOp, OpState};
use crate::Keep;
use crate::clock::{EventKey, Nanos};

/// An operator event not applied yet.
pub(super) struct OpSlot {
    pub(super) op: CoreOp,
    /// For an op anchored before an event: that event's key.
    pub(super) anchor: Option<EventKey>,
}

/// What became of one operator event.
struct OpRecord {
    state: OpState,
    /// A control call's answer slot (the device answers in the op's own rounds); its refusal
    /// turns `Applied` into `Failed` when the state is read.
    reply: Option<Arc<dyn crate::ext::ControlAnswer>>,
}

pub(super) struct Ops {
    /// Not applied yet, by index.
    pending: BTreeMap<usize, OpSlot>,
    /// How many were placed: the next one's index.
    count: usize,
    /// The states from index `first` on.
    states: VecDeque<OpRecord>,
    first: usize,
    keep: Keep,
    /// How many were anchored before each event key, for anchors at or after the instant the
    /// newest anchored op was placed at.
    anchors: BTreeMap<EventKey, u32>,
}

impl Ops {
    pub(super) fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            count: 0,
            states: VecDeque::new(),
            first: 0,
            keep: Keep::All,
            anchors: BTreeMap::new(),
        }
    }

    /// Places an op; `slot` is `None` for one another site of a split network applies (it stays
    /// pending here). Returns its index.
    pub(super) fn add(&mut self, slot: Option<OpSlot>, now: Nanos) -> usize {
        let i = self.count;
        self.count += 1;
        if let Some(slot) = slot {
            if let Some(anchor) = &slot.anchor {
                // An anchor at an instant already over is never queued again: its count can go.
                self.anchors.retain(|k, _| k.at() >= now);
                *self.anchors.entry(anchor.clone()).or_insert(0) += 1;
            }
            self.pending.insert(i, slot);
        }
        self.states.push_back(OpRecord {
            state: OpState::Pending,
            reply: None,
        });
        self.trim();
        i
    }

    /// How many ops were placed so far.
    pub(super) fn count(&self) -> usize {
        self.count
    }

    /// How many ops were anchored before `anchor` so far (counted while its instant is not over).
    pub(super) fn before(&self, anchor: &EventKey) -> u32 {
        self.anchors.get(anchor).copied().unwrap_or(0)
    }

    /// Takes op `i` out to apply it: it applies once.
    pub(super) fn take(&mut self, i: usize) -> Option<OpSlot> {
        self.pending.remove(&i)
    }

    /// Sets op `i`'s state, if the history still keeps it.
    pub(super) fn set_state(&mut self, i: usize, state: OpState) {
        if let Some(r) = self.record(i) {
            r.state = state;
        }
    }

    /// Op `i`'s state, if the history still keeps it.
    pub(super) fn state(&self, i: usize) -> Option<&OpState> {
        let k = i.checked_sub(self.first)?;
        self.states.get(k).map(|r| &r.state)
    }

    /// Gives op `i` its reply slot, if the history still keeps it.
    pub(super) fn set_reply(&mut self, i: usize, reply: Arc<dyn crate::ext::ControlAnswer>) {
        if let Some(r) = self.record(i) {
            r.reply = Some(reply);
        }
    }

    fn record(&mut self, i: usize) -> Option<&mut OpRecord> {
        let k = i.checked_sub(self.first)?;
        self.states.get_mut(k)
    }

    /// The kept states, from index [`first`](Self::first) on.
    pub(super) fn states(&self) -> Vec<OpState> {
        self.states
            .iter()
            .map(|o| {
                let refused = o.reply.as_ref().and_then(|r| r.refusal());
                match (&o.state, refused) {
                    (OpState::Applied { at, events }, Some(message)) => OpState::Failed {
                        at: *at,
                        events: *events,
                        message,
                    },
                    (s, _) => s.clone(),
                }
            })
            .collect()
    }

    /// The index of the oldest kept state.
    pub(super) fn first(&self) -> usize {
        self.first
    }

    pub(super) fn keep(&self) -> Keep {
        self.keep
    }

    /// What the history keeps from now on; a smaller bound drops the oldest states now. Ops not
    /// applied yet apply either way.
    pub(super) fn set_keep(&mut self, keep: Keep) {
        self.keep = keep;
        self.trim();
    }

    fn trim(&mut self) {
        while self.keep.over(self.states.len()) {
            self.states.pop_front();
            self.first += 1;
        }
    }

    /// How many ops wait to apply, states are kept and anchors counted (for the tests that a
    /// long run holds only these).
    #[cfg(test)]
    pub(super) fn retained(&self) -> [(&'static str, usize); 3] {
        [
            ("ops.pending", self.pending.len()),
            ("ops.states", self.states.len()),
            ("ops.anchors", self.anchors.len()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot() -> Option<OpSlot> {
        Some(OpSlot {
            op: CoreOp::Stdin {
                device: 0,
                bytes: b"x".to_vec(),
            },
            anchor: None,
        })
    }

    #[test]
    fn a_ring_keeps_the_newest_states_and_every_op_not_applied_yet() {
        let mut ops = Ops::new();
        ops.set_keep(Keep::Newest(3));
        for _ in 0..10 {
            ops.add(slot(), 0);
        }
        assert_eq!((ops.count(), ops.first(), ops.states().len()), (10, 7, 3));
        // Op 2's state is gone, but it still applies.
        assert!(ops.take(2).is_some());
        assert!(ops.take(2).is_none(), "an op applies once");
        ops.set_state(2, OpState::Applied { at: 1, events: 1 });
        assert_eq!(ops.state(2), None);
        ops.set_state(8, OpState::Applied { at: 1, events: 2 });
        assert_eq!(ops.states()[1], OpState::Applied { at: 1, events: 2 });
        ops.set_keep(Keep::Nothing);
        assert_eq!((ops.first(), ops.states().len()), (10, 0));
        assert_eq!(ops.add(slot(), 0), 10);
        assert_eq!(ops.first(), 11);
    }

    #[test]
    fn keeping_all_states_still_drops_what_an_applied_op_did() {
        let mut ops = Ops::new();
        for _ in 0..100 {
            let i = ops.add(slot(), 0);
            ops.take(i);
            ops.set_state(i, OpState::Applied { at: 0, events: 0 });
        }
        assert_eq!(
            ops.retained(),
            [("ops.pending", 0), ("ops.states", 100), ("ops.anchors", 0)]
        );
        assert_eq!(ops.first(), 0);
    }
}
