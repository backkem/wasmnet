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
//! port (what a connect or a first send does by itself), and listening only on an address the
//! grant names exactly ([`listen`](HostSockets::listen)), accepting there from the host's loopback
//! unless it names more ([`accept_from`](HostSockets::accept_from)): nothing else reaches a granted
//! device unless it asked first.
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

/// Whether `ip` is an IPv6 address that stands for an IPv4 one: IPv4-mapped (`::ffff:a.b.c.d`) or
/// IPv4-compatible (`::a.b.c.d`, deprecated; `::` and `::1` are not).
fn embeds_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(a) => {
            a.to_ipv4_mapped().is_some()
                || (matches!(a.segments(), [0, 0, 0, 0, 0, 0, _, _])
                    && !a.is_unspecified()
                    && !a.is_loopback())
        }
    }
}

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
/// An IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`) IPv6 address is refused for
/// every use, whatever the grant allows, so no IPv6 prefix reaches an IPv4 destination.
///
/// Embedder surface, unstable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostSockets {
    allow: Vec<Allowed>,
    name_lookup: bool,
    /// The addresses the device may listen on, exactly (port 0: any port of the address).
    listen: Vec<SocketAddr>,
    /// Whom an accepted connection may come from, besides the host's own loopback.
    accept_from: Vec<Allowed>,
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

    /// Also lets the device listen on `addr`, exactly: a bind to that address and port and a listener
    /// there, nothing else (port 0: any port of that address, the host's pick included). Connections are accepted
    /// from the host's loopback only, unless [`accept_from`](Self::accept_from) names more.
    pub fn listen(mut self, addr: SocketAddr) -> Self {
        self.listen.push(addr);
        self
    }

    /// Also lets the device accept connections from `net/len`, on the addresses it may listen on.
    pub fn accept_from(mut self, net: IpAddr, len: u8) -> Self {
        self.accept_from.push(Allowed {
            net,
            len,
            ports: 1..=u16::MAX,
        });
        self
    }

    /// Whether the grant lets the device listen on `addr`: an address it names, its port or any
    /// port where it names 0.
    fn listens_on(&self, addr: SocketAddr) -> bool {
        !embeds_ipv4(addr.ip())
            && self
                .listen
                .iter()
                .any(|l| l.ip() == addr.ip() && (l.port() == 0 || l.port() == addr.port()))
    }

    /// Whether a connection from `peer` may be accepted: from the loopback, or a prefix
    /// [`accept_from`](Self::accept_from) names; only on a grant that may listen at all.
    fn accepts(&self, peer: SocketAddr) -> bool {
        !self.listen.is_empty()
            && !embeds_ipv4(peer.ip())
            && (peer.ip().is_loopback() || self.accept_from.iter().any(|a| a.contains(peer)))
    }

    /// Whether the grant lets the device connect or send to `addr`: never to an IPv4-mapped or
    /// IPv4-compatible IPv6 address.
    pub fn allows(&self, addr: SocketAddr) -> bool {
        !embeds_ipv4(addr.ip()) && self.allow.iter().any(|a| a.contains(addr))
    }

    /// Whether the grant lets a device use `addr` for `use_`: a connect or a datagram to an
    /// allowed destination, a datagram from one, a bind to the wildcard address and an ephemeral
    /// port; a bind and a listener on an address it may listen on, and a connection accepted
    /// there from a peer it accepts; nothing else.
    fn permits(&self, addr: SocketAddr, use_: SocketAddrUse) -> bool {
        match use_ {
            SocketAddrUse::TcpConnect | SocketAddrUse::UdpSend | SocketAddrUse::UdpReceive => {
                self.allows(addr)
            }
            SocketAddrUse::TcpBind if self.listens_on(addr) => true,
            SocketAddrUse::TcpListen => self.listens_on(addr),
            SocketAddrUse::TcpAccept => self.accepts(addr),
            SocketAddrUse::TcpBind | SocketAddrUse::UdpBind => {
                addr.ip().is_unspecified() && addr.port() == 0 && !embeds_ipv4(addr.ip())
            }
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
        let all = HostSockets::new()
            .allow("0.0.0.0".parse().unwrap(), 0)
            .allow("::".parse().unwrap(), 0);
        assert!(all.allows(sa("203.0.113.1:1")) && all.allows(sa("[2001:db8::1]:1")));
        assert!(!all.permits(sa("0.0.0.0:0"), SocketAddrUse::TcpListen));
    }

    #[test]
    fn no_ipv6_prefix_reaches_an_ipv4_destination() {
        let v6 = HostSockets::new().allow("::".parse().unwrap(), 0);
        for a in [
            "[::ffff:127.0.0.1]:80",
            "[::ffff:192.168.1.1]:80",
            "[::127.0.0.1]:80",
        ] {
            assert!(!v6.allows(sa(a)), "{a}");
            for use_ in [
                SocketAddrUse::TcpConnect,
                SocketAddrUse::UdpSend,
                SocketAddrUse::UdpReceive,
                SocketAddrUse::TcpBind,
                SocketAddrUse::UdpBind,
            ] {
                assert!(!v6.permits(sa(a), use_), "{a} {use_:?}");
            }
        }
        assert!(v6.allows(sa("[2001:db8::1]:80")));
        assert!(v6.allows(sa("[::1]:80")), "IPv6's own loopback is IPv6");
        assert!(v6.permits(sa("[::]:0"), SocketAddrUse::UdpBind));
    }

    #[test]
    fn a_grant_listens_only_where_it_names_and_accepts_from_the_loopback() {
        // Deny by default: no listener, no accepted connection, whatever is allowed out.
        let out = HostSockets::new().allow("0.0.0.0".parse().unwrap(), 0);
        assert!(!out.permits(sa("127.0.0.1:8080"), SocketAddrUse::TcpBind));
        assert!(!out.permits(sa("127.0.0.1:8080"), SocketAddrUse::TcpListen));
        assert!(!out.permits(sa("127.0.0.1:50000"), SocketAddrUse::TcpAccept));
        // One address and port, exactly.
        let g = HostSockets::new().listen(sa("127.0.0.1:8080"));
        assert!(g.permits(sa("127.0.0.1:8080"), SocketAddrUse::TcpBind));
        assert!(g.permits(sa("127.0.0.1:8080"), SocketAddrUse::TcpListen));
        assert!(!g.permits(sa("127.0.0.1:8081"), SocketAddrUse::TcpListen));
        assert!(!g.permits(sa("127.0.0.2:8080"), SocketAddrUse::TcpBind));
        assert!(!g.permits(sa("0.0.0.0:8080"), SocketAddrUse::TcpListen));
        assert!(!g.permits(sa("127.0.0.1:8080"), SocketAddrUse::UdpBind));
        assert!(!g.permits(sa("127.0.0.1:8080"), SocketAddrUse::TcpConnect));
        // Port 0: any port of the address.
        let any = HostSockets::new().listen(sa("[::1]:0"));
        assert!(any.permits(sa("[::1]:51234"), SocketAddrUse::TcpListen));
        assert!(!any.permits(sa("127.0.0.1:51234"), SocketAddrUse::TcpListen));
        // Accepted from the loopback only, unless a prefix is named.
        assert!(g.permits(sa("127.0.0.1:50000"), SocketAddrUse::TcpAccept));
        assert!(g.permits(sa("[::1]:50000"), SocketAddrUse::TcpAccept));
        assert!(!g.permits(sa("192.168.1.20:50000"), SocketAddrUse::TcpAccept));
        assert!(!g.permits(sa("[::ffff:127.0.0.1]:50000"), SocketAddrUse::TcpAccept));
        let lan = g.clone().accept_from("192.168.1.0".parse().unwrap(), 24);
        assert!(lan.permits(sa("192.168.1.20:50000"), SocketAddrUse::TcpAccept));
        assert!(!lan.permits(sa("192.168.2.20:50000"), SocketAddrUse::TcpAccept));
        // A prefix alone does not let a device listen.
        let alone = HostSockets::new().accept_from("192.168.1.0".parse().unwrap(), 24);
        assert!(!alone.permits(sa("192.168.1.20:50000"), SocketAddrUse::TcpAccept));
        assert!(!alone.permits(sa("127.0.0.1:50000"), SocketAddrUse::TcpAccept));
    }
}
