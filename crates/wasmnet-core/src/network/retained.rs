//! What this part of a network holds, collection by collection, for the tests that a long run
//! holds only what it must.
use super::*;

impl<R: Runtime + ?Sized> Network<'_, R> {
    pub(crate) fn retained(&self) -> Vec<(&'static str, usize)> {
        let mut out = vec![
            ("net.devices", self.devices.len()),
            ("net.network_ops", self.network_ops.len()),
            ("net.created_links", self.created_links.len()),
            ("net.incarnations", self.incarnations.len()),
            ("net.components", self.components.len()),
            ("net.supplied", self.supplied.len()),
            ("journal.kept", self.journal.entries().len()),
            (
                "output.kept",
                self.devices
                    .iter()
                    .map(|d| d.stdout.contents().len() + d.stderr.contents().len())
                    .sum(),
            ),
            (
                "net.downed",
                self.devices.iter().map(|d| d.downed.len()).sum(),
            ),
        ];
        out.extend(self.exec.retained());
        out.extend(self.clock.retained());
        out.extend(self.panel.retained());
        out.extend(self.infra.retained());
        out
    }
}
