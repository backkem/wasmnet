//! What this part of a network holds, collection by collection, for the tests that a long run
//! holds only what it must.
use super::*;

impl Panel {
    pub(crate) fn retained(&self) -> Vec<(&'static str, usize)> {
        let s = self.state();
        vec![
            ("panel.devices", s.devices.len()),
            ("panel.links", s.links.len()),
            ("panel.frames", s.frames.len()),
            ("panel.transitions", s.transitions.len()),
            ("panel.rules", s.rules.len()),
            ("panel.outbox", s.outbox.len()),
            ("panel.taps", s.taps.len()),
            ("panel.arrivals", s.arrivals.len()),
        ]
    }
}
