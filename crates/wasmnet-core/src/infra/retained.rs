//! What this part of a network holds, collection by collection, for the tests that a long run
//! holds only what it must.
use super::*;

impl Infra {
    pub(crate) fn retained(&self) -> Vec<(&'static str, usize)> {
        let s = self.state();
        vec![
            ("infra.items", s.items.len()),
            ("infra.changes", s.changes.len()),
            ("infra.requests", s.requests.len()),
            ("infra.answers", s.answers.values().map(|v| v.len()).sum()),
            ("infra.scopes", s.scopes.len()),
            ("infra.views", s.views.values().map(|v| v.len()).sum()),
            ("infra.waiters", s.waiters.values().map(|v| v.len()).sum()),
            ("infra.command_ids", s.command_ids.len()),
            ("infra.sent", s.sent.values().map(|v| v.len()).sum()),
            ("infra.stores", s.stores.values().map(|v| v.len()).sum()),
            ("infra.queued_supplied", s.queued_supplied.len()),
            ("infra.rings", s.rings.len()),
            ("infra.seqs", s.seqs.len()),
            (
                "infra.event_waiters",
                s.event_waiters.values().map(|v| v.len()).sum(),
            ),
            ("infra.arms", s.arms.len()),
        ]
    }
}
