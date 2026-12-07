//! uplink-port: the router's port of the uplink kind, below the router in the `router-uplink`
//! image (`docs/design/uplink.md`).
//!
//! The router is the plain `router` component, unchanged. This component serves its
//! `wasmnet:link/wire` and its `wasi:config/store`:
//!
//! * **Frames.** A frame the router transmits on the uplink's port is kept here, in order, until
//!   the uplink above the router takes it (`wasmnet:uplink/port.take`); every other frame goes to
//!   the host's wire at once, unchanged, so the router's traffic on its cabled ports is what the
//!   plain router's would be.
//! * **Configuration.** The router refuses keys it does not know, so the router sees the host's
//!   configuration without the uplink's: `port<N>.uplink` and every `uplink.*` key. The uplink
//!   reads them from the host itself.
//!
//! [`split`] and [`Queue`] are the logic, tested here; `component.rs` is the glue.

#![deny(unsafe_code)]

#[cfg(not(test))]
mod component;

/// Frames kept at most for the uplink between two takes. The uplink takes after every call it
/// makes into the router, so a full queue means a router that sent far more than one call's
/// worth on one port; the oldest frame is dropped, as a NIC's ring would.
pub const QUEUE_LIMIT: usize = 4096;

/// Whether `key` is the uplink's, not the router's.
pub fn is_uplink_key(key: &str) -> bool {
    key.starts_with("uplink.") || port_of_uplink_key(key).is_some()
}

/// `port<N>.uplink` names port N.
fn port_of_uplink_key(key: &str) -> Option<u32> {
    let n = key.strip_prefix("port")?.strip_suffix(".uplink")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0'))
    {
        return None;
    }
    n.parse().ok()
}

/// Splits the host's configuration: the uplink's port (the lowest `port<N>.uplink`, whatever its
/// value: the uplink checks the value and that there is only one) and the pairs the router sees,
/// in their order.
pub fn split(pairs: Vec<(String, String)>) -> (Option<u32>, Vec<(String, String)>) {
    let port = pairs
        .iter()
        .filter_map(|(k, _)| port_of_uplink_key(k))
        .min();
    let router = pairs
        .into_iter()
        .filter(|(k, _)| !is_uplink_key(k))
        .collect();
    (port, router)
}

/// The frames kept for the uplink.
#[derive(Debug, Default)]
pub struct Queue {
    frames: std::collections::VecDeque<Vec<u8>>,
    dropped: u64,
}

impl Queue {
    /// Keeps `frame`, dropping the oldest one when [`QUEUE_LIMIT`] are kept already.
    pub fn push(&mut self, frame: Vec<u8>) {
        if self.frames.len() >= QUEUE_LIMIT {
            self.frames.pop_front();
            self.dropped += 1;
        }
        self.frames.push_back(frame);
    }

    /// Every frame kept, oldest first; the queue is empty afterwards.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        self.frames.drain(..).collect()
    }

    /// Frames dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_router_never_sees_the_uplinks_keys() {
        let (port, router) = split(pairs(&[
            ("port0.ipv4", "10.0.0.1/24"),
            ("port1.ipv4", "10.255.255.1/30"),
            ("port1.uplink", "component"),
            ("routes", "default via 10.255.255.2"),
            ("uplink.allow", "tcp"),
            ("uplinks", "x"),
        ]));
        assert_eq!(port, Some(1));
        assert_eq!(
            router,
            pairs(&[
                ("port0.ipv4", "10.0.0.1/24"),
                ("port1.ipv4", "10.255.255.1/30"),
                ("routes", "default via 10.255.255.2"),
                // Not the uplink's: the router refuses it as it always did.
                ("uplinks", "x"),
            ])
        );
    }

    #[test]
    fn without_an_uplink_port_the_config_is_the_routers() {
        let p = pairs(&[
            ("port0.ipv4", "10.0.0.1/24"),
            ("port00.uplink", "component"),
        ]);
        let (port, router) = split(p.clone());
        // `port00` is no port number: the router sees the key and refuses it.
        assert_eq!(port, None);
        assert_eq!(router, p);
    }

    #[test]
    fn a_full_queue_drops_its_oldest_frame() {
        let mut q = Queue::default();
        for n in 0..=QUEUE_LIMIT as u32 {
            q.push(n.to_be_bytes().to_vec());
        }
        assert_eq!(q.dropped(), 1);
        let frames = q.take();
        assert_eq!(frames.len(), QUEUE_LIMIT);
        assert_eq!(frames[0], 1u32.to_be_bytes());
        assert!(q.take().is_empty());
    }

    proptest! {
        /// Splitting keeps every router key, in order, and removes exactly the uplink's.
        #[test]
        fn split_keeps_the_routers_pairs_in_order(keys in proptest::collection::vec("(port[0-9]{1,2}\\.(ipv4|uplink)|uplink\\.[a-z]{1,5}|routes)", 0..12)) {
            let p: Vec<(String, String)> = keys.iter().enumerate().map(|(i, k)| (k.clone(), i.to_string())).collect();
            let (_, router) = split(p.clone());
            let expected: Vec<_> = p.into_iter().filter(|(k, _)| !is_uplink_key(k)).collect();
            prop_assert_eq!(router, expected);
        }
    }
}
