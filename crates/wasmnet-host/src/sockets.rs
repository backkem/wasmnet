//! The host's own sockets, for the devices an embedder grants them to: wasmtime-wasi's
//! `wasi:sockets@0.3.0` (TCP, UDP and name lookup) on the machine's network
//! (`docs/design/uplink.md`).
//!
//! Every other device keeps the deterministic linker, which serves no sockets: a component that
//! imports them does not instantiate. A host serves them at all only when it was built with
//! [`crate::HostBuilder::host_sockets`]; then a device gets them when its options carry a
//! [`HostSockets`] grant (`DeviceOptions::ext`), which only the embedder writes: the grant has no
//! option key, so an in-world controller's spec cannot carry one.
//!
//! The grant is deny by default: [`HostSockets::new`] lets nothing out, and each
//! [`allow`](HostSockets::allow) names a destination prefix (and ports) a device may connect or
//! send to, and hear datagrams from. Binding is allowed to the wildcard address and an ephemeral
//! port only (what a connect or a first send does by itself), and listening never: nothing
//! reaches a granted device unless it asked first.
//!
//! wasmtime-wasi's sockets run on tokio: they register with its reactor, and its name lookup
//! needs a runtime entered while it is polled. So a granted device's actor is polled inside
//! wasmtime-wasi's ambient runtime ([`Ambient`]); its I/O completes on tokio's threads and wakes
//! the actor from there ([`wasmnet_core::Network::set_outside_waker`] tells a paced embedder).
//! A run in which a device used them is not a replay of its seed.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use wasmnet_core::ext::DeviceSetup;
use wasmnet_core::{ActorFuture, DeviceExt, Fault, NetworkExtension};
use wasmtime_wasi::WasiCtxBuilder;
use wasmtime_wasi::sockets::SocketAddrUse;

/// One allowed destination: a prefix and a port range.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Allowed {
    net: IpAddr,
    len: u8,
    ports: RangeInclusive<u16>,
}

impl Allowed {
    fn contains(&self, addr: SocketAddr) -> bool {
        if !self.ports.contains(&addr.port()) {
            return false;
        }
        match (self.net, addr.ip()) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.len.min(32)))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.len.min(128)))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// A grant of the host's own sockets to one device: which destinations it may reach, and
/// whether it may use the host's name lookup. Deny by default. Put it in the device's
/// `DeviceOptions::ext` on a host built with [`crate::HostBuilder::host_sockets`].
///
/// An IPv4-mapped IPv6 destination (`::ffff:a.b.c.d`) matches only an IPv6 prefix that holds
/// it: grant the IPv4 prefix and the mapped one both if a device uses dual-stack sockets.
///
/// Embedder surface, unstable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostSockets {
    allow: Vec<Allowed>,
    name_lookup: bool,
}

impl HostSockets {
    /// A grant that lets nothing out and looks nothing up.
    pub fn new() -> Self {
        Self::default()
    }

    /// Also lets the device reach every port of `net/len` (`127.0.0.1, 32`; `::, 0` for every
    /// IPv6 address). A length past the family's width is the whole address.
    pub fn allow(self, net: IpAddr, len: u8) -> Self {
        self.allow_ports(net, len, 1..=u16::MAX)
    }

    /// Also lets the device reach `ports` of `net/len`.
    pub fn allow_ports(mut self, net: IpAddr, len: u8, ports: RangeInclusive<u16>) -> Self {
        self.allow.push(Allowed { net, len, ports });
        self
    }

    /// Whether the device may use the host's name lookup (`wasi:sockets/ip-name-lookup`); off
    /// by default.
    pub fn name_lookup(mut self, on: bool) -> Self {
        self.name_lookup = on;
        self
    }

    /// Whether the grant lets the device connect or send to `addr`.
    pub fn allows(&self, addr: SocketAddr) -> bool {
        self.allow.iter().any(|a| a.contains(addr))
    }

    /// Whether the grant lets a device use `addr` for `use_`: a connect or a datagram to an
    /// allowed destination, a datagram from one, a bind to the wildcard address and an ephemeral
    /// port; never a listener or an accepted connection.
    fn permits(&self, addr: SocketAddr, use_: SocketAddrUse) -> bool {
        match use_ {
            SocketAddrUse::TcpConnect | SocketAddrUse::UdpSend | SocketAddrUse::UdpReceive => {
                self.allows(addr)
            }
            SocketAddrUse::TcpBind | SocketAddrUse::UdpBind => {
                addr.ip().is_unspecified() && addr.port() == 0
            }
            _ => false,
        }
    }

    /// Sets a store's WASI context up for this grant.
    pub(crate) fn apply(&self, builder: &mut WasiCtxBuilder) {
        let grant = Arc::new(self.clone());
        builder
            .allow_tcp(true)
            .allow_udp(true)
            .allow_ip_name_lookup(self.name_lookup)
            .socket_addr_check(move |addr, use_| {
                let ok = grant.permits(addr, use_);
                Box::pin(async move { ok })
            });
    }
}

/// Carries a device's [`HostSockets`] grant from its options into its context, for the backend
/// (`DeviceExt`). Registered by [`crate::Host`]'s `install` on a host with sockets only.
pub(crate) struct SocketGrants;

impl NetworkExtension for SocketGrants {
    fn device_setup(&mut self, setup: &DeviceSetup<'_>, ext: &mut DeviceExt) {
        if let Some(grant) = setup.options.ext.get::<HostSockets>() {
            ext.insert(grant.clone());
        }
    }
}

/// A granted device's actor, polled inside wasmtime-wasi's ambient tokio runtime.
pub(crate) struct Ambient(pub(crate) ActorFuture);

impl Future for Ambient {
    type Output = Result<(), Fault>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        wasmtime_wasi::runtime::with_ambient_tokio_runtime(|| self.0.as_mut().poll(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn a_grant_is_deny_by_default() {
        let none = HostSockets::new();
        for a in [
            "127.0.0.1:80",
            "[::1]:80",
            "192.168.1.1:80",
            "169.254.169.254:80",
        ] {
            assert!(!none.allows(sa(a)), "{a}");
            assert!(!none.permits(sa(a), SocketAddrUse::TcpConnect));
            assert!(!none.permits(sa(a), SocketAddrUse::UdpSend));
        }
        // Binding the wildcard to an ephemeral port is what a connect does by itself.
        assert!(none.permits(sa("0.0.0.0:0"), SocketAddrUse::TcpBind));
        assert!(!none.permits(sa("0.0.0.0:8080"), SocketAddrUse::UdpBind));
        assert!(!none.permits(sa("127.0.0.1:0"), SocketAddrUse::TcpBind));
        assert!(!none.permits(sa("0.0.0.0:0"), SocketAddrUse::TcpListen));
    }

    #[test]
    fn a_grant_allows_what_it_names() {
        let g = HostSockets::new()
            .allow("127.0.0.1".parse().unwrap(), 32)
            .allow_ports("2001:db8::".parse().unwrap(), 32, 443..=443);
        assert!(g.allows(sa("127.0.0.1:4000")));
        assert!(!g.allows(sa("127.0.0.2:4000")));
        assert!(g.allows(sa("[2001:db8::7]:443")));
        assert!(!g.allows(sa("[2001:db8::7]:80")));
        assert!(
            !g.allows(sa("[::ffff:127.0.0.1]:4000")),
            "a mapped address is IPv6"
        );
        let all = HostSockets::new()
            .allow("0.0.0.0".parse().unwrap(), 0)
            .allow("::".parse().unwrap(), 0);
        assert!(all.allows(sa("203.0.113.1:1")) && all.allows(sa("[2001:db8::1]:1")));
        assert!(!all.permits(sa("0.0.0.0:0"), SocketAddrUse::TcpListen));
    }
}
