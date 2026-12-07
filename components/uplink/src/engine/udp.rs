//! UDP through the uplink: one host socket per inside endpoint, and the STUN answer.
//!
//! **Mapping.** The first datagram an inside endpoint (address and port) sends out makes a
//! mapping: one host UDP socket of its family, bound to the wildcard address and an ephemeral
//! port. Every later datagram from that endpoint leaves from the same host socket, whatever its
//! destination: endpoint-independent mapping (RFC 4787), so a real STUN server reached through the
//! uplink tells the inside the address every peer sees. Each datagram is judged by the egress
//! rules on its own.
//!
//! **Filtering.** A datagram that reaches a mapping's host socket goes to its inside endpoint,
//! from its real source, whoever sent it (endpoint-independent filtering, what ICE needs; the
//! host's grant still decides whom a socket may hear). Nothing reaches the inside without a
//! mapping: an inside endpoint that never sent has no socket.
//!
//! **Timeout.** A mapping lives `uplink.udp-timeout` (30 s) of virtual time after its last
//! datagram either way, then its socket is closed (`uplink-flow-closed`, reason `idle`).
//!
//! **STUN.** A Binding request to the uplink's own address (`uplink.stun-port`, 3478) is
//! answered, without sending anything out, with the address its sender's mapping leaves the
//! host from: the host socket's port, and as its address `uplink.stun-address` when the embedder
//! set one, else the socket's own address when it is specific, else the host's source address
//! by its default route (learned once per family, without sending anything: [`super::Request::Probe`]),
//! else the family's loopback. A request is answered for a source that may send UDP at all
//! ([`crate::rules::may_send_udp`]).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{ConnectError, Request, Uplink};
use crate::packet::{self, Unreachable};
use crate::rules::{self, Ask};
use crate::stun;

/// Datagrams kept per mapping while its host socket is busy or not bound yet; the oldest goes.
const QUEUE: usize = 64;
/// STUN requests kept per mapping while its answer waits.
const STUN_QUEUE: usize = 8;

/// What the probe of a family learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Probe {
    NotAsked,
    Asked,
    Known(Option<IpAddr>),
}

/// One UDP mapping.
#[derive(Debug)]
pub(super) struct Mapping {
    inside: SocketAddr,
    /// The first destination it sent to (none for a mapping made by a STUN request).
    first: Option<SocketAddr>,
    /// The host socket's local address, once bound.
    local: Option<SocketAddr>,
    out: VecDeque<(SocketAddr, Vec<u8>)>,
    /// STUN requests waiting for their answer: the server address asked, the transaction id.
    stun: Vec<(SocketAddr, [u8; 12])>,
    last: u64,
    bytes_out: u64,
    bytes_in: u64,
}

impl Mapping {
    /// Its line in `uplink-flows`.
    pub(super) fn line(&self) -> String {
        let to = self.first.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let host = self.local.map_or_else(|| "-".to_owned(), |a| a.to_string());
        format!(
            "udp {} -> {} host {} out {} in {}",
            self.inside, to, host, self.bytes_out, self.bytes_in
        )
    }
}

/// What a mapping's host socket should do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdpStep {
    /// Send this datagram to this host destination.
    Send(SocketAddr, Vec<u8>),
    /// Nothing now.
    Pending,
    /// The mapping is gone: close the socket.
    Closed,
}

/// Where the probe of a family connects: a documentation address (RFC 5737, RFC 3849), so the
/// route the host picks is its default one and nothing is ever sent there.
fn probe_target(ipv6: bool) -> SocketAddr {
    if ipv6 {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            9,
        )
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9)
    }
}

impl Uplink {
    /// The mapping of `inside`, made if it has none; `None` (and the refusal answered) when
    /// the flow table is full.
    fn mapping(
        &mut self,
        now: u64,
        frame: &[u8],
        inside: SocketAddr,
        dst: SocketAddr,
    ) -> Option<u64> {
        if let Some(id) = self.udp_by_inside.get(&inside) {
            return Some(*id);
        }
        if self.flow_count() >= self.config.max_flows as usize {
            self.refuse("udp", inside.ip(), dst, "table-full");
            self.unreachable(frame, inside.ip(), Unreachable::Prohibited);
            return None;
        }
        let id = self.next_flow;
        self.next_flow += 1;
        self.udp.insert(
            id,
            Mapping {
                inside,
                first: None,
                local: None,
                out: VecDeque::new(),
                stun: Vec::new(),
                last: now,
                bytes_out: 0,
                bytes_in: 0,
            },
        );
        self.udp_by_inside.insert(inside, id);
        self.requests.push_back(Request::Udp {
            flow: id,
            ipv6: inside.is_ipv6(),
        });
        Some(id)
    }

    /// A datagram from the inside to `dst`, not the uplink's own: judged, mapped, queued.
    pub(super) fn udp_out(
        &mut self,
        now: u64,
        frame: &[u8],
        src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
    ) {
        let ask = Ask::Udp {
            src: src.ip(),
            dst: dst.ip(),
            dport: dst.port(),
        };
        if !rules::allowed(&self.rules, ask) {
            self.refuse("udp", src.ip(), dst, "no-rule");
            self.unreachable(frame, src.ip(), Unreachable::Prohibited);
            return;
        }
        let Some(id) = self.mapping(now, frame, src, dst) else {
            return;
        };
        let host = self.host_of(dst);
        let len = payload.len() as u64;
        let Some(m) = self.udp.get_mut(&id) else {
            return;
        };
        m.first.get_or_insert(dst);
        if m.out.len() >= QUEUE {
            m.out.pop_front();
            self.counters.dropped += 1;
        }
        m.out.push_back((host, payload));
        m.last = now;
        m.bytes_out += len;
        self.counters.datagrams_out += 1;
        self.counters.bytes_out += len;
    }

    /// A STUN message from `client` to the uplink's own `server` address and STUN port.
    pub(super) fn stun(
        &mut self,
        now: u64,
        frame: &[u8],
        client: SocketAddr,
        server: SocketAddr,
        msg: &[u8],
    ) {
        let Some(tid) = stun::binding_request(msg) else {
            self.counters.dropped += 1;
            return;
        };
        if !rules::may_send_udp(&self.rules, client.ip()) {
            self.refuse("udp", client.ip(), server, "no-rule");
            self.unreachable(frame, client.ip(), Unreachable::Prohibited);
            return;
        }
        let Some(id) = self.mapping(now, frame, client, server) else {
            return;
        };
        if let Some(m) = self.udp.get_mut(&id) {
            if m.stun.len() >= STUN_QUEUE {
                m.stun.remove(0);
            }
            m.stun.push((server, tid));
            m.last = now;
        }
        self.answer_stun(id);
    }

    /// The address a STUN answer names for a socket bound to `local`, or `None` while the
    /// family's probe is outstanding (and asked for, the first time).
    fn stun_address(&mut self, local: SocketAddr) -> Option<IpAddr> {
        let ipv6 = local.is_ipv6();
        let configured = if ipv6 {
            self.config.stun_address.1.map(IpAddr::V6)
        } else {
            self.config.stun_address.0.map(IpAddr::V4)
        };
        if let Some(a) = configured {
            return Some(a);
        }
        if !local.ip().is_unspecified() {
            return Some(local.ip());
        }
        let probe = if ipv6 {
            &mut self.probed.1
        } else {
            &mut self.probed.0
        };
        match *probe {
            Probe::Known(Some(a)) => Some(a),
            Probe::Known(None) => Some(if ipv6 {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            }),
            Probe::Asked => None,
            Probe::NotAsked => {
                *probe = Probe::Asked;
                self.requests.push_back(Request::Probe {
                    ipv6,
                    to: probe_target(ipv6),
                });
                None
            }
        }
    }

    /// Answers the STUN requests of mapping `id` that can be answered now.
    fn answer_stun(&mut self, id: u64) {
        let Some(local) = self.udp.get(&id).and_then(|m| m.local) else {
            return;
        };
        let Some(ip) = self.stun_address(local) else {
            return;
        };
        let Some(m) = self.udp.get_mut(&id) else {
            return;
        };
        let inside = m.inside;
        let waiting = std::mem::take(&mut m.stun);
        for (server, tid) in waiting {
            let answer = stun::binding_response(tid, SocketAddr::new(ip, local.port()));
            self.counters.stun_answers += 1;
            self.send(packet::udp(server, inside, &answer));
        }
    }

    /// The host bound mapping `flow`'s socket (or could not).
    pub fn udp_bound(&mut self, flow: u64, result: Result<SocketAddr, ConnectError>) {
        let Some(m) = self.udp.get_mut(&flow) else {
            return;
        };
        let (inside, first) = (m.inside, m.first);
        match result {
            Ok(local) => {
                m.local = Some(local);
                self.counters.udp_flows += 1;
                self.event(
                    "uplink-flow-opened",
                    vec![
                        ("proto", "udp".to_owned()),
                        ("from", inside.to_string()),
                        (
                            "to",
                            first.map_or_else(|| "-".to_owned(), |a| a.to_string()),
                        ),
                        ("host", local.to_string()),
                    ],
                );
                self.answer_stun(flow);
            }
            Err(e) => {
                let reason = match e {
                    ConnectError::Denied => "host-denied",
                    _ => "unreachable",
                };
                let dst = first.unwrap_or(SocketAddr::new(inside.ip(), 0));
                self.refuse("udp", inside.ip(), dst, reason);
                self.forget_udp(flow);
            }
        }
    }

    /// The host's default-route source of a family, or nothing (the probe failed or the grant
    /// refused it).
    pub fn probed(&mut self, ipv6: bool, addr: Option<IpAddr>) {
        let usable = addr.filter(|a| !a.is_unspecified() && a.is_ipv6() == ipv6);
        if ipv6 {
            self.probed.1 = Probe::Known(usable);
        } else {
            self.probed.0 = Probe::Known(usable);
        }
        let waiting: Vec<u64> = self
            .udp
            .iter()
            .filter(|(_, m)| !m.stun.is_empty() && m.inside.is_ipv6() == ipv6)
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            self.answer_stun(id);
        }
    }

    /// The next datagram mapping `flow`'s host socket should send.
    pub fn udp_next(&mut self, flow: u64) -> UdpStep {
        match self.udp.get_mut(&flow) {
            None => UdpStep::Closed,
            Some(m) => match m.out.pop_front() {
                Some((to, data)) => UdpStep::Send(to, data),
                None => UdpStep::Pending,
            },
        }
    }

    /// Whether mapping `flow` still lives.
    pub fn udp_alive(&self, flow: u64) -> bool {
        self.udp.contains_key(&flow)
    }

    /// A datagram from `from` reached mapping `flow`'s host socket, at `now`.
    pub fn udp_in(&mut self, now: u64, flow: u64, from: SocketAddr, data: &[u8]) {
        let Some(m) = self.udp.get_mut(&flow) else {
            return;
        };
        let inside = m.inside;
        // The host's loopback is the inside's `uplink.host-loopback` address.
        let from = match from.ip() {
            IpAddr::V4(a) if a.is_loopback() => self
                .config
                .host_loopback
                .0
                .map_or(from, |l| SocketAddr::new(IpAddr::V4(l), from.port())),
            IpAddr::V6(a) if a.is_loopback() => self
                .config
                .host_loopback
                .1
                .map_or(from, |l| SocketAddr::new(IpAddr::V6(l), from.port())),
            _ => from,
        };
        let header = if inside.is_ipv6() { 48 } else { 28 };
        if from.is_ipv6() != inside.is_ipv6() || data.len() + header > usize::from(self.config.mtu)
        {
            // Another family, or more than the uplink's port carries unfragmented.
            self.counters.dropped += 1;
            return;
        }
        m.last = now;
        m.bytes_in += data.len() as u64;
        self.counters.datagrams_in += 1;
        self.counters.bytes_in += data.len() as u64;
        self.send(packet::udp(from, inside, data));
    }

    fn forget_udp(&mut self, flow: u64) {
        if let Some(m) = self.udp.remove(&flow) {
            self.udp_by_inside.remove(&m.inside);
        }
    }

    /// Closes the mappings idle for `uplink.udp-timeout` at `now`.
    pub(super) fn expire_udp(&mut self, now: u64) {
        let timeout = self.config.udp_timeout_ns;
        let idle: Vec<u64> = self
            .udp
            .iter()
            .filter(|(_, m)| m.last.saturating_add(timeout) <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in idle {
            if let Some(m) = self.udp.get(&id) {
                let fields = vec![
                    ("proto", "udp".to_owned()),
                    ("from", m.inside.to_string()),
                    (
                        "to",
                        m.first.map_or_else(|| "-".to_owned(), |a| a.to_string()),
                    ),
                    ("bytes-out", m.bytes_out.to_string()),
                    ("bytes-in", m.bytes_in.to_string()),
                    ("reason", "idle".to_owned()),
                ];
                self.event("uplink-flow-closed", fields);
            }
            self.forget_udp(id);
        }
    }

    /// When the next mapping goes idle.
    pub(super) fn udp_expiry(&self) -> Option<u64> {
        self.udp
            .values()
            .map(|m| m.last.saturating_add(self.config.udp_timeout_ns))
            .min()
    }
}
