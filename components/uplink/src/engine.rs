//! The uplink's logic: a smoltcp stack behind the router's port, the pre-filter in front of it,
//! the flow table, the name service, the egress rules, the journal's events and the counters.
//!
//! The engine never touches a host socket. The glue (`component.rs`) asks it what to start
//! ([`Request`]), tells it what the host answered ([`Uplink::connected`],
//! [`Uplink::lookup_done`]) and moves bytes between a flow's host socket and its smoltcp socket
//! ([`Uplink::send_room`], [`Uplink::host_bytes`], [`Uplink::inside_step`], ...). So everything
//! here is tested without an instance, with a fake host (`tests`).
//!
//! **TCP, transparently.** smoltcp's interface takes any destination (`any_ip`). A SYN for a new
//! four-tuple is judged by the egress rules and held while the host connects to its destination
//! (the inside's own destination, or the host's loopback for `uplink.host-loopback`). On
//! success a listening socket on that destination takes the held SYN at once, and the flow's
//! bytes move both ways with back-pressure: the glue reads from the host only as much as the
//! socket's send buffer takes, and takes from the socket only once the host took the last
//! chunk, so smoltcp's window closes. On a refusal the inside gets the honest answer: a rule's
//! refusal is ICMP "administratively prohibited", the host's refusal a TCP reset, an unreachable
//! host ICMP host unreachable. Nothing is answered on the outside's behalf.
//!
//! **The pre-filter** passes smoltcp only what is the uplink's: ARP and neighbor discovery for
//! its own addresses (`any_ip` would claim every address), anything to its own addresses (an
//! echo is answered, a closed port refused), and TCP of known or new flows. UDP never reaches
//! smoltcp: queries to its port 53 are the name service's, Binding requests to its STUN port
//! the STUN answer's, the rest go out on host sockets (`engine/udp.rs`: one per inside
//! endpoint). An ICMP echo to any other address is refused (no ICMP leaves an unprivileged
//! host), and so is every other protocol.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};

use crate::Event;
use crate::config::{Config, Trace};
use crate::dns::{Dns, Lookup, Step};
use crate::packet::{self, Frame, Transport, Unreachable};
use crate::rules::{self, Ask, Rule, parse_rule};

/// Bytes buffered per direction of a flow in smoltcp.
pub const TCP_BUFFER: usize = 64 * 1024;
/// `first`-mode trace sets stop growing here.
const TRACE_CAP: usize = 4096;

/// A flow's socket. It acknowledges at once, never after smoltcp's delayed-ACK time: a flow goes
/// as soon as its socket reaches TIME-WAIT and the host is done, and an ACK still owed then (to a
/// last segment with the FIN) would never leave, the inside's socket waiting for it for ever.
fn flow_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
    );
    socket.set_congestion_control(tcp::CongestionControl::Reno);
    socket.set_ack_delay(None);
    socket
}

/// What the host is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Open a host TCP connection to `to` for flow `flow`.
    Connect { flow: u64, to: SocketAddr },
    /// Look up `name` with the host's resolver.
    Lookup { name: String },
    /// Open a host UDP socket of the family (`ipv6`) for mapping `flow`, bound to the wildcard
    /// and an ephemeral port.
    Udp { flow: u64, ipv6: bool },
    /// Listen on the host at `at` for forward `forward` (`uplink.forwards`), and hand every
    /// connection accepted there to [`Uplink::accepted`].
    Listen { forward: usize, at: SocketAddr },
    /// Learn the host's default-route source address of the family without sending anything:
    /// a UDP socket connected to `to`, its local address read.
    Probe { ipv6: bool, to: SocketAddr },
}

/// How a host connect failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// The destination refused it (a reset): the inside gets a reset.
    Refused,
    /// The host's grant does not allow the destination.
    Denied,
    /// Unreachable, timed out, or another failure: ICMP host unreachable.
    Unreachable,
}

/// How long the uplink waits for an inside server to answer a forwarded connection.
pub const FORWARD_CONNECT_NS: u64 = 10_000_000_000;
/// How long a forwarded connection may move no byte once the inside ended its side, before the
/// uplink ends it: a program on the host that neither reads nor closes keeps no flow by it.
pub const FORWARD_LINGER_NS: u64 = 30_000_000_000;
/// How long after a listener the host refused the next try waits, at first and at most: each
/// refusal doubles it.
pub const LISTEN_RETRY_NS: (u64, u64) = (2_000_000_000, 60_000_000_000);
/// The uplink's own ports for forwarded connections, taken in turn.
const FORWARD_PORTS: std::ops::RangeInclusive<u16> = 49152..=65535;

/// How a forward's listener failed on the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListenError {
    /// The host's grant does not allow listening there, or its system does not.
    Denied,
    /// The host refused it otherwise (the address in use, not the host's), in the host's words.
    Bind(String),
}

/// A forward's listener on the host.
#[derive(Debug)]
struct Listener {
    /// What it bound, once it is up.
    bound: Option<SocketAddr>,
    /// The refusal last journalled: the same one again is not.
    refused: Option<ListenError>,
    /// When the host is asked again, after a refusal.
    retry_at: Option<u64>,
    /// How long the next try waits after the next refusal.
    wait: u64,
}

/// What the inside sent on a flow, for the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsideStep {
    /// These bytes (at most what was asked).
    Data(Vec<u8>),
    /// Nothing now.
    Pending,
    /// The inside will send no more (a FIN, a reset, or the flow is gone).
    End,
}

#[derive(Debug)]
enum State {
    /// The host connects; the inside's SYN (the whole frame) waits.
    Connecting {
        syn: Vec<u8>,
    },
    Open {
        socket: SocketHandle,
    },
}

#[derive(Debug)]
struct Flow {
    src: SocketAddr,
    dst: SocketAddr,
    host: SocketAddr,
    state: State,
    /// Bytes the inside sent out, and bytes the host sent in.
    bytes_out: u64,
    bytes_in: u64,
    /// The glue is done with the flow's host socket.
    host_done: bool,
    /// The host ended its direction with a reset.
    host_reset: bool,
    /// A forwarded flow's own: it came in, and the uplink opens it inside.
    inbound: Option<Inbound>,
}

/// What a forwarded flow keeps besides a flow's own: `src` is the host's peer, `dst` the inside
/// address, `host` the address listened on.
#[derive(Debug)]
struct Inbound {
    /// The uplink's own address and port the inside connection comes from.
    from: SocketAddr,
    /// When it was accepted.
    opened_at: u64,
    /// The inside server answered.
    established: bool,
    /// Why the inside connection ended before it was up.
    failed: Option<&'static str>,
    /// The flow's bytes, both ways, when they were last seen to have moved, and when that was; the
    /// time moves on by itself until the inside ended its side.
    moved: (u64, u64),
    /// The uplink ended it ([`FORWARD_LINGER_NS`]).
    lapsed: bool,
}

/// The counters, in the order `counters` lists them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub tcp_flows: u64,
    pub refused: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub dns_queries: u64,
    pub lookups: u64,
    pub dropped: u64,
    pub malformed: u64,
    pub udp_flows: u64,
    pub datagrams_out: u64,
    pub datagrams_in: u64,
    pub stun_answers: u64,
    pub forward_accepted: u64,
    pub forward_refused: u64,
}

/// smoltcp's device: frames from the router in, frames for the router out.
#[derive(Debug)]
struct Phy {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

impl Device for Phy {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((RxToken(frame), TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = self.mtu + 14;
        caps
    }
}

struct RxToken(Vec<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct TxToken<'a>(&'a mut Vec<Vec<u8>>);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0u8; len];
        let r = f(&mut frame);
        self.0.push(frame);
        r
    }
}

fn instant(ns: u64) -> Instant {
    Instant::from_micros((ns / 1000).min(i64::MAX as u64) as i64)
}

fn nanos(t: Instant) -> u64 {
    (t.total_micros().max(0) as u64).saturating_mul(1000)
}

fn smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(a) => IpAddress::Ipv4(a),
        IpAddr::V6(a) => IpAddress::Ipv6(a),
    }
}

/// The EUI-64 link-local address of `mac`.
pub fn link_local(mac: [u8; 6]) -> Ipv6Addr {
    Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        mac[0] ^ 2,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ])
}

/// The uplink.
pub struct Uplink {
    config: Config,
    mac: [u8; 6],
    link_local: Ipv6Addr,
    /// The router port's MAC, learned from its frames.
    router_mac: Option<[u8; 6]>,
    iface: Interface,
    phy: Phy,
    sockets: SocketSet<'static>,
    rules: Vec<Rule>,
    flows: BTreeMap<u64, Flow>,
    by_tuple: BTreeMap<(SocketAddr, SocketAddr), u64>,
    next_flow: u64,
    requests: VecDeque<Request>,
    events: Vec<Event>,
    traced: BTreeSet<(&'static str, IpAddr, SocketAddr)>,
    dns: Dns,
    counters: Counters,
    /// UDP mappings, by id (from the flows' ids), and by inside endpoint.
    udp: BTreeMap<u64, udp::Mapping>,
    udp_by_inside: BTreeMap<SocketAddr, u64>,
    /// The host's default-route source per family (IPv4, IPv6), for STUN answers.
    probed: (udp::Probe, udp::Probe),
    /// Each forward's listener.
    listeners: Vec<Listener>,
    /// A flow changed since the glue last asked ([`Uplink::take_changed`]).
    changed: bool,
    /// The next of the uplink's own ports to try for a forwarded flow.
    next_port: u16,
}

impl Uplink {
    /// An uplink at virtual time `now`; `seed` seeds smoltcp (initial sequence numbers, ports).
    pub fn new(config: Config, seed: u64, now: u64) -> Uplink {
        let mac = config.mac.0;
        let mut phy = Phy {
            mtu: usize::from(config.mtu),
            rx: VecDeque::new(),
            tx: Vec::new(),
        };
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        icfg.random_seed = seed;
        let mut iface = Interface::new(icfg, &mut phy, instant(now));
        let link_local = link_local(mac);
        iface.update_ip_addrs(|addrs| {
            if let Some(s) = config.ipv4 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(s.uplink), s.len));
            }
            if let Some(s) = config.ipv6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(s.uplink), s.len));
            }
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(link_local), 64));
        });
        if let Some(s) = config.ipv4 {
            let _ = iface.routes_mut().add_default_ipv4_route(s.router);
        }
        if let Some(s) = config.ipv6 {
            let _ = iface.routes_mut().add_default_ipv6_route(s.router);
        }
        iface.set_any_ip(true);
        let rules = config.allow.clone();
        let requests = config
            .forwards
            .iter()
            .enumerate()
            .map(|(forward, f)| Request::Listen {
                forward,
                at: f.listen,
            })
            .collect();
        let listeners = config
            .forwards
            .iter()
            .map(|_| Listener {
                bound: None,
                refused: None,
                retry_at: None,
                wait: LISTEN_RETRY_NS.0,
            })
            .collect();
        Uplink {
            config,
            mac,
            link_local,
            router_mac: None,
            iface,
            phy,
            sockets: SocketSet::new(Vec::new()),
            rules,
            flows: BTreeMap::new(),
            by_tuple: BTreeMap::new(),
            next_flow: 1,
            requests,
            events: Vec::new(),
            traced: BTreeSet::new(),
            dns: Dns::default(),
            counters: Counters::default(),
            udp: BTreeMap::new(),
            udp_by_inside: BTreeMap::new(),
            probed: (udp::Probe::NotAsked, udp::Probe::NotAsked),
            listeners,
            changed: false,
            next_port: *FORWARD_PORTS.start(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// One line per address, for the log when the uplink starts.
    pub fn describe(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "uplink: behind router port {}, mac {}, {} rule(s)",
            self.config.port,
            self.config.mac,
            self.rules.len()
        )];
        if let Some(s) = self.config.ipv4 {
            lines.push(format!(
                "uplink: ipv4 {}/{} via {}",
                s.uplink, s.len, s.router
            ));
        }
        if let Some(s) = self.config.ipv6 {
            lines.push(format!(
                "uplink: ipv6 {}/{} via {}",
                s.uplink, s.len, s.router
            ));
        }
        lines
    }

    fn is_own(&self, ip: IpAddr) -> bool {
        self.config.is_own(ip, self.link_local)
    }

    /// The uplink's own address of `ip`'s family (the link-local one for IPv6 without a global).
    fn own_of(&self, ip: IpAddr) -> Option<IpAddr> {
        match ip {
            IpAddr::V4(_) => self.config.ipv4.map(|s| IpAddr::V4(s.uplink)),
            IpAddr::V6(_) => Some(IpAddr::V6(
                self.config.ipv6.map_or(self.link_local, |s| s.uplink),
            )),
        }
    }

    /// Sends an IP packet the uplink wrote to the router (dropped before the router has spoken:
    /// every packet the uplink writes answers one of the router's).
    fn send(&mut self, packet: Option<Vec<u8>>) {
        if let (Some(p), Some(dst)) = (packet, self.router_mac) {
            self.phy.tx.push(packet::ether(dst, self.mac, &p));
        }
    }

    fn event(&mut self, kind: &'static str, fields: Vec<(&str, String)>) {
        self.events.push(Event::new(
            kind,
            fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        ));
    }

    /// A refusal: counted, journalled (once per flow by default), and answered with `answer`.
    fn refuse(&mut self, proto: &'static str, src: IpAddr, dst: SocketAddr, reason: &'static str) {
        self.counters.refused += 1;
        let report = match self.config.trace_refused {
            Trace::All => true,
            Trace::None => false,
            Trace::First => {
                let key = (proto, src, dst);
                !self.traced.contains(&key) && {
                    if self.traced.len() < TRACE_CAP {
                        self.traced.insert(key);
                    }
                    true
                }
            }
        };
        if report {
            self.event(
                "uplink-refused",
                vec![
                    ("proto", proto.to_owned()),
                    ("from", src.to_string()),
                    ("to", dst.to_string()),
                    ("reason", reason.to_owned()),
                ],
            );
        }
    }

    /// An ICMP unreachable about the packet in `frame`, from the uplink's address of its family.
    fn unreachable(&mut self, frame: &[u8], src: IpAddr, why: Unreachable) {
        let own = self.own_of(src);
        let p = own.and_then(|own| packet::icmp_unreachable(own, packet::ip_packet(frame), why));
        self.send(p);
    }

    /// One frame from the router, at `now`.
    pub fn receive(&mut self, now: u64, frame: Vec<u8>) {
        self.counters.rx_frames += 1;
        if let Some(src) = frame.get(6..12).and_then(|s| <[u8; 6]>::try_from(s).ok())
            && src[0] & 1 == 0
        {
            self.router_mac = Some(src);
        }
        match packet::classify(&frame) {
            Frame::Malformed => self.counters.malformed += 1,
            Frame::Other => self.counters.dropped += 1,
            Frame::Arp { target } => {
                if self.is_own(IpAddr::V4(target)) {
                    self.phy.rx.push_back(frame);
                } else {
                    self.counters.dropped += 1;
                }
            }
            Frame::Ip(ip) => self.ip(now, frame, ip),
        }
    }

    fn ip(&mut self, now: u64, frame: Vec<u8>, ip: packet::Ip) {
        let own = self.is_own(ip.dst);
        match ip.transport {
            // Neighbor discovery: solicitations for the uplink's addresses, and advertisements.
            Transport::Icmp {
                ty: 135, target, ..
            } if ip.dst.is_multicast() || own => {
                if target.is_some_and(|t| self.is_own(IpAddr::V6(t))) {
                    self.phy.rx.push_back(frame);
                } else {
                    self.counters.dropped += 1;
                }
            }
            Transport::Icmp { ty: 136, .. } => self.phy.rx.push_back(frame),
            // The name service.
            Transport::Udp {
                sport,
                dport: 53,
                payload: (a, b),
            } if own => {
                self.counters.dns_queries += 1;
                let client = SocketAddr::new(ip.src, sport);
                let server = SocketAddr::new(ip.dst, 53);
                let bytes = packet::ip_packet(&frame)
                    .get(a..b)
                    .unwrap_or_default()
                    .to_vec();
                if !rules::allowed(&self.rules, Ask::Dns { src: ip.src }) {
                    self.refuse("dns", ip.src, server, "no-rule");
                    let answer = Dns::refuse(&bytes);
                    self.send(answer.and_then(|m| packet::udp(server, client, &m)));
                    return;
                }
                match self.dns.query(now, &bytes, client, server) {
                    Step::Answer(m) => self.send(packet::udp(server, client, &m)),
                    Step::Wait { lookup } => {
                        if let Some(name) = lookup {
                            self.counters.lookups += 1;
                            self.requests.push_back(Request::Lookup { name });
                        }
                    }
                    Step::Drop => self.counters.dropped += 1,
                }
            }
            // STUN Binding requests to the uplink's own address: the host socket's address.
            Transport::Udp {
                sport,
                dport,
                payload: (a, b),
            } if own && Some(dport) == self.config.stun_port => {
                let bytes = packet::ip_packet(&frame)
                    .get(a..b)
                    .unwrap_or_default()
                    .to_vec();
                let server = SocketAddr::new(ip.dst, dport);
                self.stun(now, &frame, SocketAddr::new(ip.src, sport), server, &bytes);
            }
            // Anything else to the uplink's own addresses is smoltcp's: an echo is answered, a
            // closed port refused.
            _ if own => self.phy.rx.push_back(frame),
            _ if ip.dst.is_multicast() || ip.dst == IpAddr::V4(Ipv4Addr::BROADCAST) => {
                self.counters.dropped += 1
            }
            // An IPv6 address that stands for an IPv4 one never goes out, whatever the rules say:
            // through it an IPv6 rule would reach IPv4 destinations no IPv4 rule names.
            _ if packet::embeds_ipv4(ip.dst) => {
                let (proto, port) = match ip.transport {
                    Transport::Tcp { dport, .. } => ("tcp", dport),
                    Transport::Udp { dport, .. } => ("udp", dport),
                    Transport::Icmp { .. } => ("icmp", 0),
                    Transport::Other { .. } => ("ip", 0),
                };
                self.refuse(
                    proto,
                    ip.src,
                    SocketAddr::new(ip.dst, port),
                    "mapped-address",
                );
                self.unreachable(&frame, ip.src, Unreachable::Prohibited);
            }
            Transport::Tcp {
                sport,
                dport,
                flags,
                ..
            } => {
                let src = SocketAddr::new(ip.src, sport);
                let dst = SocketAddr::new(ip.dst, dport);
                match self
                    .by_tuple
                    .get(&(src, dst))
                    .map(|id| &self.flows[id].state)
                {
                    // A SYN sent again while the host connects: the held one answers for it.
                    Some(State::Connecting { .. }) => self.counters.dropped += 1,
                    Some(State::Open { .. }) => self.phy.rx.push_back(frame),
                    // A new flow.
                    None if flags & (packet::SYN | packet::ACK | packet::RST) == packet::SYN => {
                        self.new_flow(src, dst, frame)
                    }
                    // A segment of no flow: smoltcp resets it.
                    None => self.phy.rx.push_back(frame),
                }
            }
            Transport::Udp {
                sport,
                dport,
                payload: (a, b),
            } => {
                let bytes = packet::ip_packet(&frame)
                    .get(a..b)
                    .unwrap_or_default()
                    .to_vec();
                let (src, dst) = (
                    SocketAddr::new(ip.src, sport),
                    SocketAddr::new(ip.dst, dport),
                );
                self.udp_out(now, &frame, src, dst, bytes);
            }
            Transport::Icmp { ty, .. } => {
                // An echo request (ICMP 8, ICMPv6 128) cannot leave an unprivileged host.
                if ty == 8 || ty == 128 {
                    self.refuse("icmp", ip.src, SocketAddr::new(ip.dst, 0), "no-icmp");
                    self.unreachable(&frame, ip.src, Unreachable::Prohibited);
                } else {
                    self.counters.dropped += 1;
                }
            }
            Transport::Other { .. } => {
                self.refuse("ip", ip.src, SocketAddr::new(ip.dst, 0), "unsupported");
                self.unreachable(&frame, ip.src, Unreachable::Prohibited);
            }
        }
    }

    fn new_flow(&mut self, src: SocketAddr, dst: SocketAddr, frame: Vec<u8>) {
        let ask = Ask::Tcp {
            src: src.ip(),
            dst: dst.ip(),
            dport: dst.port(),
        };
        if !rules::allowed(&self.rules, ask) {
            self.refuse("tcp", src.ip(), dst, "no-rule");
            self.unreachable(&frame, src.ip(), Unreachable::Prohibited);
            return;
        }
        if self.flow_count() >= self.config.max_flows as usize {
            self.refuse("tcp", src.ip(), dst, "table-full");
            self.unreachable(&frame, src.ip(), Unreachable::Prohibited);
            return;
        }
        let host = self.host_of(dst);
        let id = self.next_flow;
        self.next_flow += 1;
        self.flows.insert(
            id,
            Flow {
                src,
                dst,
                host,
                state: State::Connecting { syn: frame },
                bytes_out: 0,
                bytes_in: 0,
                host_done: false,
                host_reset: false,
                inbound: None,
            },
        );
        self.by_tuple.insert((src, dst), id);
        self.requests
            .push_back(Request::Connect { flow: id, to: host });
    }

    /// Where the host connects for a flow to `dst`: the host's loopback for the
    /// `uplink.host-loopback` addresses, `dst` itself otherwise.
    fn host_of(&self, dst: SocketAddr) -> SocketAddr {
        match dst.ip() {
            IpAddr::V4(a) if Some(a) == self.config.host_loopback.0 => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dst.port())
            }
            IpAddr::V6(a) if Some(a) == self.config.host_loopback.1 => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), dst.port())
            }
            _ => dst,
        }
    }

    /// The host's listener for forward `forward` is up at `result` (the address it bound), or
    /// failed, at `now`. One the host refused is asked for again, later each time
    /// ([`LISTEN_RETRY_NS`]).
    pub fn listening(&mut self, now: u64, forward: usize, result: Result<SocketAddr, ListenError>) {
        let (Some(f), Some(listener)) = (
            self.config.forwards.get(forward).copied(),
            self.listeners.get_mut(forward),
        ) else {
            return;
        };
        match result {
            Ok(bound) => {
                listener.bound = Some(bound);
                listener.refused = None;
                self.event(
                    "uplink-forward-listening",
                    vec![("listen", bound.to_string()), ("to", f.to.to_string())],
                );
            }
            Err(e) => {
                listener.retry_at = Some(now.saturating_add(listener.wait));
                listener.wait = (listener.wait * 2).min(LISTEN_RETRY_NS.1);
                if listener.refused.as_ref() == Some(&e) {
                    return;
                }
                listener.refused = Some(e.clone());
                self.counters.forward_refused += 1;
                let (reason, error) = match e {
                    ListenError::Denied => ("host-denied", None),
                    ListenError::Bind(words) => ("host-bind", Some(words)),
                };
                let mut fields = vec![
                    ("listen", f.listen.to_string()),
                    ("to", f.to.to_string()),
                    ("reason", reason.to_owned()),
                ];
                if let Some(words) = error {
                    fields.push(("error", words));
                }
                self.event("uplink-forward-refused", fields);
            }
        }
    }

    /// The host accepted a connection from `peer` on forward `forward`'s listener, at `now`: the
    /// flow that carries it, its inside connection opening from the uplink's own address; `None`
    /// if it is refused (the flow table is full, or the forwards' part of it), and the host closes it.
    pub fn accepted(&mut self, now: u64, forward: usize, peer: SocketAddr) -> Option<u64> {
        let f = self.config.forwards.get(forward).copied()?;
        let bound = self.listeners.get(forward).and_then(|l| l.bound);
        let listen = bound.unwrap_or(f.listen);
        let refuse = |up: &mut Uplink, reason: &str| {
            up.counters.forward_refused += 1;
            up.event(
                "uplink-forward-refused",
                vec![
                    ("listen", listen.to_string()),
                    ("from", peer.to_string()),
                    ("to", f.to.to_string()),
                    ("reason", reason.to_owned()),
                ],
            );
        };
        if self.flow_count() >= self.config.max_flows as usize {
            refuse(self, "table-full");
            return None;
        }
        let forwarded = self.flows.values().filter(|f| f.inbound.is_some());
        if forwarded.count() >= self.config.max_forwarded as usize {
            refuse(self, "forwards-full");
            return None;
        }
        let own = match f.to.ip() {
            IpAddr::V4(_) => self.config.ipv4.map(|s| IpAddr::V4(s.uplink)),
            IpAddr::V6(_) => self.config.ipv6.map(|s| IpAddr::V6(s.uplink)),
        };
        let (Some(own), Some(port)) = (own, self.forward_port(f.to.ip())) else {
            refuse(self, "table-full");
            return None;
        };
        let local = SocketAddr::new(own, port);
        let mut socket = flow_socket();
        socket.set_timeout(Some(smoltcp::time::Duration::from_micros(
            FORWARD_CONNECT_NS / 1_000,
        )));
        let remote = (smol(f.to.ip()), f.to.port());
        if socket
            .connect(self.iface.context(), remote, (smol(own), port))
            .is_err()
        {
            refuse(self, "inside-refused");
            return None;
        }
        let socket = self.sockets.add(socket);
        let id = self.next_flow;
        self.next_flow += 1;
        self.flows.insert(
            id,
            Flow {
                src: peer,
                dst: f.to,
                host: listen,
                state: State::Open { socket },
                bytes_out: 0,
                bytes_in: 0,
                host_done: false,
                host_reset: false,
                inbound: Some(Inbound {
                    from: local,
                    opened_at: now,
                    established: false,
                    failed: None,
                    moved: (0, now),
                    lapsed: false,
                }),
            },
        );
        self.counters.forward_accepted += 1;
        self.event(
            "uplink-forward-accepted",
            vec![
                ("from", peer.to_string()),
                ("listen", listen.to_string()),
                ("to", f.to.to_string()),
                ("inside-from", local.to_string()),
            ],
        );
        self.run(now);
        Some(id)
    }

    /// The next of the uplink's own ports no forwarded flow to `to`'s family holds.
    fn forward_port(&mut self, to: IpAddr) -> Option<u16> {
        let span = u32::from(*FORWARD_PORTS.end() - *FORWARD_PORTS.start()) + 1;
        for _ in 0..span {
            let port = self.next_port;
            self.next_port = if port == *FORWARD_PORTS.end() {
                *FORWARD_PORTS.start()
            } else {
                port + 1
            };
            let taken = self.flows.values().any(|f| {
                f.inbound
                    .as_ref()
                    .is_some_and(|i| i.from.port() == port && i.from.is_ipv4() == to.is_ipv4())
            });
            if !taken {
                return Some(port);
            }
        }
        None
    }

    /// What the host is asked to start, oldest first.
    pub fn take_requests(&mut self) -> Vec<Request> {
        self.requests.drain(..).collect()
    }

    /// The host's connect for `flow` ended, at `now`.
    pub fn connected(&mut self, now: u64, flow: u64, result: Result<(), ConnectError>) {
        let Some(f) = self.flows.get_mut(&flow) else {
            return;
        };
        let State::Connecting { syn } =
            std::mem::replace(&mut f.state, State::Connecting { syn: Vec::new() })
        else {
            return;
        };
        let (src, dst, host) = (f.src, f.dst, f.host);
        match result {
            Ok(()) => {
                let mut socket = flow_socket();
                // A listener on the flow's destination takes the held SYN, at once, before any
                // other listener on that destination exists.
                let endpoint = IpListenEndpoint {
                    addr: Some(smol(dst.ip())),
                    port: dst.port(),
                };
                if socket.listen(endpoint).is_err() {
                    self.forget(flow);
                    return;
                }
                let socket = self.sockets.add(socket);
                if let Some(f) = self.flows.get_mut(&flow) {
                    f.state = State::Open { socket };
                }
                self.phy.rx.push_back(syn);
                self.iface
                    .poll(instant(now), &mut self.phy, &mut self.sockets);
                self.counters.tcp_flows += 1;
                self.event(
                    "uplink-flow-opened",
                    vec![
                        ("proto", "tcp".to_owned()),
                        ("from", src.to_string()),
                        ("to", dst.to_string()),
                        ("host", host.to_string()),
                    ],
                );
            }
            Err(e) => {
                self.forget(flow);
                let syn_seq = match packet::classify(&syn) {
                    Frame::Ip(packet::Ip {
                        transport: Transport::Tcp { seq, .. },
                        ..
                    }) => seq,
                    _ => 0,
                };
                match e {
                    ConnectError::Refused => {
                        self.refuse("tcp", src.ip(), dst, "host-refused");
                        self.send(packet::tcp_rst(dst, src, syn_seq.wrapping_add(1)));
                    }
                    ConnectError::Denied => {
                        self.refuse("tcp", src.ip(), dst, "host-denied");
                        self.unreachable(&syn, src.ip(), Unreachable::Prohibited);
                    }
                    ConnectError::Unreachable => {
                        self.refuse("tcp", src.ip(), dst, "unreachable");
                        self.unreachable(&syn, src.ip(), Unreachable::Host);
                    }
                }
            }
        }
    }

    fn forget(&mut self, flow: u64) {
        if let Some(f) = self.flows.remove(&flow) {
            self.by_tuple.remove(&(f.src, f.dst));
            if let State::Open { socket } = f.state {
                self.sockets.remove(socket);
            }
        }
    }

    fn socket(&mut self, flow: u64) -> Option<&mut tcp::Socket<'static>> {
        match self.flows.get(&flow)?.state {
            State::Open { socket } => Some(self.sockets.get_mut::<tcp::Socket>(socket)),
            State::Connecting { .. } => None,
        }
    }

    /// How many bytes from the host the flow's socket takes now; `None` once the inside can take
    /// nothing more (it reset, or the flow is gone): the glue stops reading from the host.
    pub fn send_room(&mut self, flow: u64) -> Option<usize> {
        let s = self.socket(flow)?;
        if !s.may_send() {
            // Still opening (SYN-RECEIVED, or SYN-SENT for a forwarded flow): nothing yet, but more
            // to come.
            return matches!(s.state(), tcp::State::SynReceived | tcp::State::SynSent).then_some(0);
        }
        Some(s.send_capacity() - s.send_queue())
    }

    /// Bytes the host sent on `flow` (at most [`send_room`](Self::send_room)).
    pub fn host_bytes(&mut self, flow: u64, data: &[u8]) {
        let n = self
            .socket(flow)
            .and_then(|s| s.send_slice(data).ok())
            .unwrap_or(0);
        if let Some(f) = self.flows.get_mut(&flow) {
            f.bytes_in += n as u64;
        }
        self.counters.bytes_in += n as u64;
    }

    /// The host ended its direction of `flow`: a FIN after the data (`reset` false), or a reset.
    pub fn host_end(&mut self, flow: u64, reset: bool) {
        if let Some(f) = self.flows.get_mut(&flow) {
            f.host_reset |= reset;
        }
        if let Some(s) = self.socket(flow) {
            if reset {
                s.abort();
            } else {
                s.close();
            }
        }
    }

    /// Up to `max` bytes the inside sent on `flow`, for the host.
    pub fn inside_step(&mut self, flow: u64, max: usize) -> InsideStep {
        let Some(s) = self.socket(flow) else {
            return if self.flows.contains_key(&flow) {
                InsideStep::Pending
            } else {
                InsideStep::End
            };
        };
        if s.can_recv() {
            let mut buf = vec![0u8; max.min(s.recv_queue())];
            let n = s.recv_slice(&mut buf).unwrap_or(0);
            buf.truncate(n);
            if let Some(f) = self.flows.get_mut(&flow) {
                f.bytes_out += n as u64;
            }
            self.counters.bytes_out += n as u64;
            return InsideStep::Data(buf);
        }
        match s.state() {
            tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => {
                InsideStep::Pending
            }
            _ if s.may_recv() => InsideStep::Pending,
            _ => InsideStep::End,
        }
    }

    /// The glue closed `flow`'s host socket and runs nothing more for it. The flow goes once
    /// smoltcp's connection is over.
    pub fn host_done(&mut self, flow: u64) {
        if let Some(f) = self.flows.get_mut(&flow) {
            f.host_done = true;
        }
    }

    /// The host's lookup of `name` answered, at `now`.
    pub fn lookup_done(&mut self, now: u64, name: &str, lookup: Lookup) {
        let answers = match &lookup {
            Lookup::Found(a) => a
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(","),
            Lookup::Unknown => "nxdomain".to_owned(),
            Lookup::Failed => "servfail".to_owned(),
        };
        self.event(
            "uplink-lookup",
            vec![("name", name.to_owned()), ("answers", answers)],
        );
        for (client, server, m) in self.dns.answered(now, self.config.dns_ttl_ns, name, lookup) {
            self.send(packet::udp(server, client, &m));
        }
    }

    /// Runs smoltcp at `now`.
    fn run(&mut self, now: u64) {
        let polled = (self.iface).poll(instant(now), &mut self.phy, &mut self.sockets);
        self.changed |= polled == PollResult::SocketStateChanged;
    }

    /// Runs smoltcp at `now`, retires the flows that are over, and gives every frame for the
    /// router, in order.
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        self.run(now);
        // Forwarded flows: the inside server answered, or the connection ended before it did (a
        // reset at once, or no answer within the connect bound).
        for f in self.flows.values_mut() {
            let (Some(i), State::Open { socket }) = (f.inbound.as_mut(), &f.state) else {
                continue;
            };
            if i.failed.is_some() {
                continue;
            }
            let s = self.sockets.get_mut::<tcp::Socket>(*socket);
            if i.established {
                // Its bytes are done, or the host's client takes them no more: ended.
                let bytes = f.bytes_out + f.bytes_in;
                if !inside_ended(s) || i.moved.0 != bytes {
                    i.moved = (bytes, now);
                } else if !i.lapsed && now.saturating_sub(i.moved.1) >= FORWARD_LINGER_NS {
                    s.abort();
                    i.lapsed = true;
                    self.changed = true;
                }
                continue;
            }
            match s.state() {
                tcp::State::SynSent => {}
                tcp::State::Closed | tcp::State::TimeWait => {
                    i.failed = Some(if now.saturating_sub(i.opened_at) >= FORWARD_CONNECT_NS {
                        "inside-unreachable"
                    } else {
                        "inside-refused"
                    });
                }
                _ => {
                    i.established = true;
                    s.set_timeout(None);
                }
            }
        }
        for (forward, l) in self.listeners.iter_mut().enumerate() {
            if l.retry_at.is_some_and(|at| at <= now) {
                l.retry_at = None;
                let at = self.config.forwards[forward].listen;
                self.requests.push_back(Request::Listen { forward, at });
            }
        }
        let over: Vec<u64> = self
            .flows
            .iter()
            .filter(|(_, f)| match f.state {
                State::Open { socket } => {
                    let s = self.sockets.get::<tcp::Socket>(socket);
                    f.host_done && matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait)
                }
                State::Connecting { .. } => false,
            })
            .map(|(id, _)| *id)
            .collect();
        for id in over {
            if let Some(f) = self.flows.get(&id) {
                if let Some(reason) = f.inbound.as_ref().and_then(|i| i.failed) {
                    self.counters.forward_refused += 1;
                    let fields = vec![
                        ("listen", f.host.to_string()),
                        ("from", f.src.to_string()),
                        ("to", f.dst.to_string()),
                        ("reason", reason.to_owned()),
                    ];
                    self.event("uplink-forward-refused", fields);
                    self.forget(id);
                    continue;
                }
                let mut fields = vec![
                    ("proto", "tcp".to_owned()),
                    ("from", f.src.to_string()),
                    ("to", f.dst.to_string()),
                    ("bytes-out", f.bytes_out.to_string()),
                    ("bytes-in", f.bytes_in.to_string()),
                    (
                        "reason",
                        match &f.inbound {
                            Some(i) if i.lapsed => "idle",
                            _ if f.host_reset => "reset",
                            _ => "closed",
                        }
                        .to_owned(),
                    ),
                ];
                if let Some(i) = &f.inbound {
                    fields.push(("inside-from", i.from.to_string()));
                    fields.push(("listen", f.host.to_string()));
                }
                self.event("uplink-flow-closed", fields);
            }
            self.forget(id);
        }
        self.expire_udp(now);
        let out = std::mem::take(&mut self.phy.tx);
        self.counters.tx_frames += out.len() as u64;
        out
    }

    /// When smoltcp next wants [`poll`](Self::poll), in virtual nanoseconds.
    pub fn next_wakeup(&mut self, now: u64) -> Option<u64> {
        if !self.phy.rx.is_empty() || !self.phy.tx.is_empty() {
            return Some(now);
        }
        let smol = self
            .iface
            .poll_at(instant(now), &self.sockets)
            .map(|t| nanos(t).max(now));
        let retry = self.listeners.iter().filter_map(|l| l.retry_at).min();
        let linger = self.flows.values().filter_map(|f| {
            let (Some(i), State::Open { socket }) = (&f.inbound, &f.state) else {
                return None;
            };
            let ended = i.established && !i.lapsed && !f.host_done;
            (ended && inside_ended(self.sockets.get::<tcp::Socket>(*socket)))
                .then(|| i.moved.1.saturating_add(FORWARD_LINGER_NS))
        });
        let linger = linger.min().map(|t| t.max(now));
        [smol, self.udp_expiry(), retry.map(|t| t.max(now)), linger]
            .into_iter()
            .flatten()
            .min()
    }

    /// The uplink ended `flow` for moving nothing after the inside did, or it is gone: the glue
    /// lets go of the host's socket, whatever that still owes its client.
    pub fn lapsed(&self, flow: u64) -> bool {
        self.flows
            .get(&flow)
            .is_none_or(|f| f.inbound.as_ref().is_some_and(|i| i.lapsed))
    }

    /// Whether a flow changed since the last call (it lapsed, or a frame reached its socket): the
    /// glue's jobs may have something to do though no frame goes out, as after a reset.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// The events since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Flows at once: TCP flows (opening or open) and UDP mappings.
    pub fn flow_count(&self) -> usize {
        self.flows.len() + self.udp.len()
    }

    /// The counters, after the router's: `uplink-*`.
    pub fn counter_list(&self) -> Vec<(String, u64)> {
        let c = &self.counters;
        let (names, waiting) = self.dns.sizes();
        [
            ("uplink-rx-frames", c.rx_frames),
            ("uplink-tx-frames", c.tx_frames),
            ("uplink-tcp-flows", c.tcp_flows),
            ("uplink-flows", self.flow_count() as u64),
            ("uplink-refused", c.refused),
            ("uplink-bytes-out", c.bytes_out),
            ("uplink-bytes-in", c.bytes_in),
            ("uplink-dns-queries", c.dns_queries),
            ("uplink-lookups", c.lookups),
            ("uplink-dns-names", names as u64),
            ("uplink-dns-waiting", waiting as u64),
            ("uplink-dropped", c.dropped),
            ("uplink-malformed", c.malformed),
            ("uplink-rules", self.rules.len() as u64),
            ("uplink-udp-flows", c.udp_flows),
            ("uplink-datagrams-out", c.datagrams_out),
            ("uplink-datagrams-in", c.datagrams_in),
            ("uplink-stun-answers", c.stun_answers),
            ("uplink-forward-accepted", c.forward_accepted),
            ("uplink-forward-refused", c.forward_refused),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// A command, if it is the uplink's (`uplink-*`): `None` for every other command, which is
    /// the router's.
    pub fn command(&mut self, command: &str, argument: &str) -> Option<Result<String, String>> {
        let argument = argument.trim();
        Some(match command {
            "uplink-allow-add" => parse_rule(argument).and_then(|rule| {
                if self.rules.contains(&rule) {
                    return Ok("unchanged".to_owned());
                }
                if self.rules.len() >= crate::config::MAX_RULES {
                    return Err("at most 256 rules".to_owned());
                }
                self.rules.push(rule);
                self.event("uplink-allow-added", vec![("rule", rule.to_string())]);
                Ok("added".to_owned())
            }),
            "uplink-allow-remove" => parse_rule(argument).map(|rule| {
                let before = self.rules.len();
                self.rules.retain(|r| *r != rule);
                if self.rules.len() == before {
                    "absent".to_owned()
                } else {
                    self.event("uplink-allow-removed", vec![("rule", rule.to_string())]);
                    "removed".to_owned()
                }
            }),
            "uplink-rules" => Ok(self
                .rules
                .iter()
                .map(Rule::to_string)
                .collect::<Vec<_>>()
                .join("\n")),
            "uplink-flows" => Ok(self
                .flows
                .values()
                .map(|f| {
                    let state = match f.state {
                        State::Connecting { .. } => "connecting".to_owned(),
                        State::Open { socket } => {
                            let s = self.sockets.get::<tcp::Socket>(socket);
                            format!("{}", s.state()).to_lowercase()
                        }
                    };
                    if let Some(i) = &f.inbound {
                        return format!(
                            "tcp-in {} -> {} listen {} from {} {} out {} in {}",
                            f.src, f.dst, f.host, i.from, state, f.bytes_out, f.bytes_in
                        );
                    }
                    format!(
                        "tcp {} -> {} host {} {} out {} in {}",
                        f.src, f.dst, f.host, state, f.bytes_out, f.bytes_in
                    )
                })
                .chain(self.udp.values().map(udp::Mapping::line))
                .collect::<Vec<_>>()
                .join("\n")),
            _ => return None,
        })
    }
}

/// The inside sends no more on this connection: it closed its side, or the connection is over.
fn inside_ended(s: &tcp::Socket) -> bool {
    matches!(
        s.state(),
        tcp::State::CloseWait
            | tcp::State::LastAck
            | tcp::State::Closing
            | tcp::State::TimeWait
            | tcp::State::Closed
    )
}

mod udp;
pub use udp::UdpStep;

#[cfg(test)]
mod tests;
