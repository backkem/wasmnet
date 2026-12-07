//! uplink: the router's way out to the host's sockets, above the router in the `router-uplink`
//! image (`docs/design/uplink.md`).
//!
//! The image is `uplink-port`, the plain `router` and this component, composed
//! (`compositions/router-uplink.wac`). This component calls the router's `device`, `counters`
//! and `commands` in the host's place and exports them as the image's own; the router's port N
//! (`port<N>.uplink = component`) is cabled to nothing but this component's stack, which ends
//! every flow routed to it and opens it again on the host:
//!
//! * [`config`]: its keys, read with the router's (it takes its addresses from router port N's
//!   prefixes).
//! * [`rules`]: who may go out. Empty by default: nothing does.
//! * [`packet`]: the frames from the router, classified, and the packets it writes itself.
//! * [`dns`]: names answered with the host's lookup.
//! * [`stun`]: the STUN Binding answer the uplink gives on its own addresses.
//! * [`engine`]: smoltcp in a transparent mode, the pre-filter, the flow table, the events and
//!   counters.
//!
//! Everything here except `component.rs` is pure logic with no bindings, tested natively and
//! inside wasmtime (`cargo xtask test-guest`).

#![deny(unsafe_code)]

#[cfg(not(test))]
mod component;

pub mod config;
pub mod dns;
pub mod engine;
pub mod packet;
pub mod rules;
pub mod stun;

pub use config::{Config, ConfigError};
pub use engine::Uplink;

/// One structured event for `wasmnet:link/log.event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// Kebab-case kind (`uplink-flow-opened`, ...).
    pub kind: &'static str,
    /// Kebab-case keys, string values.
    pub fields: Vec<(String, String)>,
}

impl Event {
    pub fn new(kind: &'static str, fields: Vec<(String, String)>) -> Self {
        Self { kind, fields }
    }

    /// The value of field `key`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}
