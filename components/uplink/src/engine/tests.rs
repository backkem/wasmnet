//! The engine against a smoltcp stack on the router's side of the link (it stands for the router
//! and every device behind it: its address is the inside's) and a fake host.

use super::*;
use crate::config::Config;
use crate::engine::udp::UdpStep;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, IpProtocol, Ipv4Packet, Ipv4Repr};
use wasmnet_wire::dns::{Message, RData, rcode, rtype};

const MS: u64 = 1_000_000;
const INSIDE: &str = "10.255.255.1";
const OUT: &str = "198.51.100.7:443";

fn pairs(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut p = vec![
        ("port1.ipv4".to_owned(), "10.255.255.1/30".to_owned()),
        ("port1.ipv6".to_owned(), "fd00:ff::1/64".to_owned()),
        ("port1.uplink".to_owned(), "component".to_owned()),
    ];
    p.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    p
}

fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The uplink, the router's side as one smoltcp stack, and virtual time.
struct Net {
    up: Uplink,
    side: Interface,
    phy: Phy,
    sockets: SocketSet<'static>,
    now: u64,
}

impl Net {
    fn new(extra: &[(&str, &str)]) -> Net {
        let config = Config::from_pairs(&pairs(extra), 1).unwrap();
        let up = Uplink::new(config, 7, 0);
        let mut phy = Phy {
            mtu: 1500,
            rx: VecDeque::new(),
            tx: Vec::new(),
        };
        let mut icfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress([
            2, 0x52, 0, 0, 0, 1,
        ])));
        icfg.random_seed = 3;
        let mut side = Interface::new(icfg, &mut phy, instant(0));
        side.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(INSIDE.parse().unwrap()), 30));
            let _ = a.push(IpCidr::new(
                IpAddress::Ipv6("fd00:ff::1".parse().unwrap()),
                64,
            ));
        });
        let _ = side
            .routes_mut()
            .add_default_ipv4_route("10.255.255.2".parse().unwrap());
        let _ = side
            .routes_mut()
            .add_default_ipv6_route("fd00:ff::2".parse().unwrap());
        Net {
            up,
            side,
            phy,
            sockets: SocketSet::new(Vec::new()),
            now: 0,
        }
    }

    /// Moves frames both ways until neither side sends anything, then lets `ms` pass.
    fn settle(&mut self, ms: u64) {
        for _ in 0..64 {
            self.side
                .poll(instant(self.now), &mut self.phy, &mut self.sockets);
            let to_up = std::mem::take(&mut self.phy.tx);
            for f in &to_up {
                self.up.receive(self.now, f.clone());
            }
            let to_side = self.up.poll(self.now);
            let quiet = to_up.is_empty() && to_side.is_empty();
            self.phy.rx.extend(to_side);
            if quiet {
                break;
            }
        }
        self.now += ms * MS;
    }

    /// A TCP client on the router's side, connected to `to`.
    fn client(&mut self, to: &str, local_port: u16) -> SocketHandle {
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 4096]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        );
        let to = sa(to);
        s.connect(self.side.context(), (smol(to.ip()), to.port()), local_port)
            .unwrap();
        self.sockets.add(s)
    }

    fn sock(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    /// Frames the uplink sends the router's side now, without delivering them.
    fn events(&mut self, kind: &str) -> Vec<Event> {
        self.up
            .take_events()
            .into_iter()
            .filter(|e| e.kind == kind)
            .collect()
    }
}

#[test]
fn nothing_goes_out_without_a_rule() {
    let mut n = Net::new(&[]);
    let c = n.client(OUT, 40000);
    n.settle(1);
    assert!(n.up.take_requests().is_empty(), "no host connect");
    let refused = n.events("uplink-refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].get("reason"), Some("no-rule"));
    assert_eq!(refused[0].get("to"), Some(OUT));
    assert_eq!(n.up.counter_list()[4], ("uplink-refused".to_owned(), 1));
    // The client's SYN was answered with ICMP: smoltcp ignores it, so the socket still tries.
    assert_eq!(n.sock(c).state(), tcp::State::SynSent);
    // The SYN sent again is refused again, journalled once.
    n.settle(1_100);
    n.settle(1);
    assert!(n.events("uplink-refused").is_empty());
    assert!(n.up.counters.refused >= 2);
}

#[test]
fn a_flow_goes_out_and_back() {
    let mut n = Net::new(&[("uplink.allow", "tcp to 198.51.100.0/24 dport 443")]);
    let c = n.client(OUT, 40000);
    n.settle(1);
    let reqs = n.up.take_requests();
    assert_eq!(
        reqs,
        vec![Request::Connect {
            flow: 1,
            to: sa(OUT)
        }]
    );
    assert_eq!(
        n.sock(c).state(),
        tcp::State::SynSent,
        "held until the host connects"
    );
    n.up.connected(n.now, 1, Ok(()));
    n.settle(1);
    n.settle(1);
    assert_eq!(n.sock(c).state(), tcp::State::Established);
    let opened = n.events("uplink-flow-opened");
    assert_eq!(opened[0].get("host"), Some(OUT));
    // Inside to host.
    n.sock(c).send_slice(b"hello").unwrap();
    n.settle(1);
    assert_eq!(
        n.up.inside_step(1, 100),
        InsideStep::Data(b"hello".to_vec())
    );
    assert_eq!(n.up.inside_step(1, 100), InsideStep::Pending);
    // Host to inside, as much as there is room for.
    assert_eq!(n.up.send_room(1), Some(TCP_BUFFER));
    n.up.host_bytes(1, b"world");
    n.settle(1);
    let mut buf = [0u8; 16];
    let got = n.sock(c).recv_slice(&mut buf).unwrap();
    assert_eq!(&buf[..got], b"world");
    // The host closes; then the inside.
    n.up.host_end(1, false);
    n.settle(1);
    assert!(!n.sock(c).may_recv(), "the host's FIN reached the inside");
    n.sock(c).close();
    n.settle(1);
    assert_eq!(n.up.inside_step(1, 100), InsideStep::End);
    n.up.host_done(1);
    n.settle(1);
    n.settle(1);
    let closed = n.events("uplink-flow-closed");
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].get("bytes-out"), Some("5"));
    assert_eq!(closed[0].get("bytes-in"), Some("5"));
    assert_eq!(closed[0].get("reason"), Some("closed"));
    assert_eq!(n.up.flow_count(), 0);
}

#[test]
fn back_pressure_holds_the_hosts_bytes() {
    let mut n = Net::new(&[("uplink.allow", "tcp")]);
    let c = n.client(OUT, 40001);
    n.settle(1);
    n.up.take_requests();
    n.up.connected(n.now, 1, Ok(()));
    n.settle(1);
    n.settle(1);
    // The client never reads: the uplink's send buffer fills and stays full.
    let chunk = vec![7u8; 8192];
    let mut sent = 0;
    for _ in 0..40 {
        let room = n.up.send_room(1).unwrap();
        let k = room.min(chunk.len());
        n.up.host_bytes(1, &chunk[..k]);
        sent += k;
        n.settle(1);
    }
    assert_eq!(n.up.send_room(1), Some(0), "full");
    assert!(
        sent <= TCP_BUFFER + 4096 + 4096,
        "no more than the buffers hold: {sent}"
    );
    assert_eq!(n.sock(c).recv_queue(), 4096);
}

#[test]
fn the_hosts_refusals_are_honest() {
    let mut n = Net::new(&[("uplink.allow", "tcp")]);
    let refused = n.client(OUT, 40002);
    n.settle(1);
    n.up.take_requests();
    n.up.connected(n.now, 1, Err(ConnectError::Refused));
    n.settle(1);
    assert_eq!(
        n.sock(refused).state(),
        tcp::State::Closed,
        "a reset: connection refused"
    );
    let r = n.events("uplink-refused");
    assert_eq!(r[0].get("reason"), Some("host-refused"));
    // Unreachable: ICMP, which smoltcp's client ignores; the reason is journalled.
    let _ = n.client("203.0.113.1:80", 40003);
    n.settle(1);
    n.up.take_requests();
    n.up.connected(n.now, 2, Err(ConnectError::Unreachable));
    n.settle(1);
    assert_eq!(
        n.events("uplink-refused")[0].get("reason"),
        Some("unreachable")
    );
    assert_eq!(n.up.flow_count(), 0);
}

#[test]
fn host_loopback_and_the_flow_bound() {
    let mut n = Net::new(&[
        ("uplink.allow", "tcp"),
        ("uplink.host-loopback", "198.18.0.1"),
        ("uplink.max-flows", "1"),
    ]);
    n.client("198.18.0.1:4000", 40004);
    n.settle(1);
    assert_eq!(
        n.up.take_requests(),
        vec![Request::Connect {
            flow: 1,
            to: sa("127.0.0.1:4000")
        }]
    );
    n.client(OUT, 40005);
    n.settle(1);
    assert!(n.up.take_requests().is_empty());
    assert_eq!(
        n.events("uplink-refused")[0].get("reason"),
        Some("table-full")
    );
}

#[test]
fn ipv6_flows_go_out_as_ipv6() {
    let mut n = Net::new(&[("uplink.allow", "tcp to ::/0")]);
    let c = n.client("[2001:db8::7]:443", 40006);
    n.settle(1);
    assert_eq!(
        n.up.take_requests(),
        vec![Request::Connect {
            flow: 1,
            to: sa("[2001:db8::7]:443")
        }]
    );
    n.up.connected(n.now, 1, Ok(()));
    n.settle(1);
    n.settle(1);
    assert_eq!(n.sock(c).state(), tcp::State::Established);
    // An IPv4 flow matches no IPv6 rule.
    n.client(OUT, 40007);
    n.settle(1);
    assert!(n.up.take_requests().is_empty());
}

/// An ICMP echo request from the router's side to `dst`, as a frame.
fn echo(n: &Net, dst: Ipv4Addr) -> Vec<u8> {
    let repr = Icmpv4Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: b"ping",
    };
    let ip = Ipv4Repr {
        src_addr: INSIDE.parse().unwrap(),
        dst_addr: dst,
        next_header: IpProtocol::Icmp,
        payload_len: repr.buffer_len(),
        hop_limit: 64,
    };
    let mut p = vec![0u8; 20 + repr.buffer_len()];
    let caps = ChecksumCapabilities::default();
    let mut pkt = Ipv4Packet::new_unchecked(&mut p);
    ip.emit(&mut pkt, &caps);
    repr.emit(&mut Icmpv4Packet::new_unchecked(pkt.payload_mut()), &caps);
    let _ = n;
    packet::ether([2, 0x75, 0x70, 0, 0, 1], [2, 0x52, 0, 0, 0, 1], &p)
}

/// The ICMP type and code of every ICMP message the uplink sends now.
fn icmp_out(n: &mut Net) -> Vec<(u8, u8)> {
    n.up.poll(n.now)
        .iter()
        .filter_map(|f| {
            let ip = Ipv4Packet::new_checked(packet::ip_packet(f)).ok()?;
            (ip.next_header() == IpProtocol::Icmp).then(|| {
                let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
                (icmp.msg_type().into(), icmp.msg_code())
            })
        })
        .collect()
}

#[test]
fn echoes_out_are_refused_and_the_uplink_answers_its_own() {
    let mut n = Net::new(&[("uplink.allow", "any")]);
    // Learn the router's MAC and the uplink's neighbor first.
    n.client(OUT, 40010);
    n.settle(1);
    n.up.take_events();
    let out = echo(&n, "198.51.100.7".parse().unwrap());
    n.up.receive(n.now, out);
    assert_eq!(
        icmp_out(&mut n),
        vec![(3, 13)],
        "administratively prohibited"
    );
    assert_eq!(n.events("uplink-refused")[0].get("reason"), Some("no-icmp"));
    let own = echo(&n, "10.255.255.2".parse().unwrap());
    n.up.receive(n.now, own);
    assert_eq!(
        icmp_out(&mut n),
        vec![(0, 0)],
        "an echo reply from its own address"
    );
}

#[test]
fn arp_for_other_addresses_is_not_answered() {
    let mut n = Net::new(&[]);
    // An ARP request for 10.255.255.3 (no one's).
    let mut arp = vec![0xff; 6];
    arp.extend_from_slice(&[2, 0x52, 0, 0, 0, 1, 0x08, 0x06]);
    arp.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0x52, 0, 0, 0, 1, 10, 255, 255, 1]);
    arp.extend_from_slice(&[0, 0, 0, 0, 0, 0, 10, 255, 255, 3]);
    let arps = |frames: Vec<Vec<u8>>| {
        frames
            .iter()
            .filter(|f| f.get(12..14) == Some(&[8, 6][..]))
            .count()
    };
    n.up.receive(0, arp.clone());
    assert_eq!(arps(n.up.poll(0)), 0);
    // For its own address it answers.
    let last = arp.len() - 1;
    arp[last] = 2;
    n.up.receive(0, arp);
    assert_eq!(arps(n.up.poll(0)), 1);
}

/// A DNS query frame from the router's side to the uplink.
fn query(name: &str, qtype: u16) -> Vec<u8> {
    let m = Message::query(9, name, qtype).encode();
    let p = packet::udp(sa("10.255.255.1:5300"), sa("10.255.255.2:53"), &m).unwrap();
    packet::ether([2, 0x75, 0x70, 0, 0, 1], [2, 0x52, 0, 0, 0, 1], &p)
}

/// The DNS answers the uplink sends now.
fn answers(n: &mut Net) -> Vec<Message> {
    n.up.poll(n.now)
        .iter()
        .filter_map(|f| match packet::classify(f) {
            Frame::Ip(packet::Ip {
                transport:
                    Transport::Udp {
                        sport: 53,
                        payload: (a, b),
                        ..
                    },
                ..
            }) => Message::parse(&packet::ip_packet(f)[a..b]).ok(),
            _ => None,
        })
        .collect()
}

#[test]
fn names_are_the_hosts_lookups() {
    let mut n = Net::new(&[("uplink.allow", "dns from 10.255.255.0/30")]);
    n.up.receive(0, query("relay.example", rtype::A));
    assert_eq!(
        n.up.take_requests(),
        vec![Request::Lookup {
            name: "relay.example".to_owned()
        }]
    );
    assert!(answers(&mut n).is_empty(), "waits for the host");
    n.up.lookup_done(
        0,
        "relay.example",
        Lookup::Found(vec!["192.0.2.1".parse().unwrap()]),
    );
    let a = answers(&mut n);
    assert_eq!(a[0].answers[0].data, RData::A("192.0.2.1".parse().unwrap()));
    assert_eq!(
        n.events("uplink-lookup")[0].get("answers"),
        Some("192.0.2.1")
    );
    // A source no rule names is refused.
    let mut n = Net::new(&[]);
    n.up.receive(0, query("relay.example", rtype::A));
    assert!(n.up.take_requests().is_empty());
    assert_eq!(answers(&mut n)[0].rcode(), rcode::REFUSED);
}

#[test]
fn rules_change_by_command() {
    let mut n = Net::new(&[]);
    assert_eq!(n.up.command("uplink-rules", ""), Some(Ok(String::new())));
    assert_eq!(
        n.up.command("uplink-allow-add", "tcp to 198.51.100.0/24"),
        Some(Ok("added".to_owned()))
    );
    assert_eq!(
        n.up.command("uplink-allow-add", "tcp to 198.51.100.0/24"),
        Some(Ok("unchanged".to_owned()))
    );
    assert!(
        n.up.command("uplink-allow-add", "tcp dport x")
            .unwrap()
            .is_err()
    );
    assert_eq!(
        n.up.command("uplink-rules", ""),
        Some(Ok("tcp to 198.51.100.0/24".to_owned()))
    );
    assert_eq!(n.events("uplink-allow-added").len(), 1);
    n.client(OUT, 40020);
    n.settle(1);
    assert_eq!(n.up.take_requests().len(), 1, "the new rule lets it out");
    assert!(
        n.up.command("uplink-flows", "")
            .unwrap()
            .unwrap()
            .starts_with(
                "tcp 10.255.255.1:40020 -> 198.51.100.7:443 host 198.51.100.7:443 connecting"
            )
    );
    assert_eq!(
        n.up.command("uplink-allow-remove", "tcp to 198.51.100.0/24"),
        Some(Ok("removed".to_owned()))
    );
    assert_eq!(
        n.up.command("uplink-allow-remove", "tcp to 198.51.100.0/24"),
        Some(Ok("absent".to_owned()))
    );
    assert_eq!(n.up.command("routes", ""), None, "the router's");
}

#[test]
fn junk_from_the_router_never_panics() {
    let mut n = Net::new(&[("uplink.allow", "any")]);
    for len in 0..80usize {
        let mut f: Vec<u8> = (0..len as u8).collect();
        if len > 14 {
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45;
        }
        n.up.receive(0, f);
    }
    n.up.poll(0);
    assert!(n.up.counters.malformed > 0);
}

#[test]
fn an_ipv6_address_that_stands_for_an_ipv4_one_never_goes_out() {
    // A rule for every IPv6 destination does not reach IPv4 ones through mapped addresses.
    let mut n = Net::new(&[("uplink.allow", "tcp to ::/0")]);
    n.client("[::ffff:198.51.100.7]:443", 40030);
    n.settle(1);
    assert!(n.up.take_requests().is_empty(), "no host connect");
    let refused = n.events("uplink-refused");
    assert_eq!(refused[0].get("reason"), Some("mapped-address"));
    assert_eq!(refused[0].get("to"), Some("[::ffff:198.51.100.7]:443"));
    // An ordinary IPv6 destination still goes.
    n.client("[2001:db8::7]:443", 40031);
    n.settle(1);
    assert_eq!(n.up.take_requests().len(), 1);
}

/// A UDP datagram frame from the router's side to the uplink.
fn udp_frame(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    let p = packet::udp(sa(src), sa(dst), payload).unwrap();
    packet::ether([2, 0x75, 0x70, 0, 0, 1], [2, 0x52, 0, 0, 0, 1], &p)
}

/// Every UDP datagram the uplink sends the router's side now: (source, destination, payload).
fn datagrams(n: &mut Net) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
    n.up.poll(n.now)
        .iter()
        .filter_map(|f| match packet::classify(f) {
            Frame::Ip(packet::Ip {
                src,
                dst,
                transport:
                    Transport::Udp {
                        sport,
                        dport,
                        payload: (a, b),
                    },
            }) => Some((
                SocketAddr::new(src, sport),
                SocketAddr::new(dst, dport),
                packet::ip_packet(f)[a..b].to_vec(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn one_inside_socket_leaves_from_one_host_socket() {
    let mut n = Net::new(&[("uplink.allow", "udp")]);
    n.up.receive(
        0,
        udp_frame("10.255.255.1:5000", "203.0.113.1:3478", b"one"),
    );
    n.up.receive(0, udp_frame("10.255.255.1:5000", "198.51.100.2:9", b"two"));
    n.up.receive(
        0,
        udp_frame("10.255.255.1:5001", "198.51.100.2:9", b"three"),
    );
    assert_eq!(
        n.up.take_requests(),
        vec![
            Request::Udp {
                flow: 1,
                ipv6: false
            },
            Request::Udp {
                flow: 2,
                ipv6: false
            }
        ],
        "endpoint-independent mapping: one socket per inside endpoint"
    );
    n.up.udp_bound(1, Ok(sa("0.0.0.0:40001")));
    assert_eq!(
        n.up.udp_next(1),
        UdpStep::Send(sa("203.0.113.1:3478"), b"one".to_vec())
    );
    assert_eq!(
        n.up.udp_next(1),
        UdpStep::Send(sa("198.51.100.2:9"), b"two".to_vec())
    );
    assert_eq!(n.up.udp_next(1), UdpStep::Pending);
    let opened = n.events("uplink-flow-opened");
    assert_eq!(opened[0].get("proto"), Some("udp"));
    assert_eq!(opened[0].get("host"), Some("0.0.0.0:40001"));
    // Endpoint-independent filtering: an answer from anyone reaches the inside, from its source.
    n.up.udp_in(0, 1, sa("192.0.2.77:1234"), b"hi");
    assert_eq!(
        datagrams(&mut n),
        vec![(
            sa("192.0.2.77:1234"),
            sa("10.255.255.1:5000"),
            b"hi".to_vec()
        )]
    );
    assert!(
        n.up.command("uplink-flows", "")
            .unwrap()
            .unwrap()
            .contains("udp 10.255.255.1:5000 -> 203.0.113.1:3478 host 0.0.0.0:40001 out 6 in 2")
    );
}

#[test]
fn udp_obeys_the_rules_and_the_timeout() {
    let mut n = Net::new(&[
        ("uplink.allow", "udp to 203.0.113.0/24"),
        ("uplink.udp-timeout", "5s"),
        ("uplink.host-loopback", "198.18.0.1"),
    ]);
    n.up.receive(0, udp_frame("10.255.255.1:5000", "198.51.100.2:9", b"no"));
    assert!(n.up.take_requests().is_empty());
    assert_eq!(n.events("uplink-refused")[0].get("reason"), Some("no-rule"));
    n.up.receive(0, udp_frame("10.255.255.1:5000", "203.0.113.1:7", b"yes"));
    assert_eq!(n.up.take_requests().len(), 1);
    n.up.udp_bound(1, Ok(sa("0.0.0.0:40001")));
    // The host's loopback comes back as the inside's alias for it.
    n.up.udp_in(1_000_000, 1, sa("127.0.0.1:7"), b"lo");
    let d = datagrams(&mut n);
    assert_eq!(d[0].0, sa("198.18.0.1:7"));
    // Too big for the port: dropped.
    n.up.udp_in(1_000_000, 1, sa("203.0.113.1:7"), &[0u8; 1500]);
    assert!(datagrams(&mut n).is_empty());
    assert_eq!(n.up.next_wakeup(1_000_000), Some(5_000_000_000 + 1_000_000));
    n.up.poll(6_000_000_000);
    assert_eq!(n.up.udp_next(1), UdpStep::Closed);
    assert!(!n.up.udp_alive(1));
    let closed = n.events("uplink-flow-closed");
    assert_eq!(closed[0].get("reason"), Some("idle"));
    assert_eq!(n.up.flow_count(), 0);
}

#[test]
fn stun_is_answered_with_the_host_sockets_address() {
    let req = crate::stun::binding_request_bytes([5; 12]);
    // Configured: the embedder's address and the socket's port.
    let mut n = Net::new(&[
        ("uplink.allow", "udp"),
        ("uplink.stun-address", "127.0.0.1"),
    ]);
    n.up.receive(0, udp_frame("10.255.255.1:5000", "10.255.255.2:3478", &req));
    assert!(datagrams(&mut n).is_empty(), "waits for the socket");
    assert_eq!(n.up.take_requests().len(), 1);
    n.up.udp_bound(1, Ok(sa("0.0.0.0:40001")));
    let d = datagrams(&mut n);
    assert_eq!(d[0].0, sa("10.255.255.2:3478"));
    assert_eq!(
        crate::stun::mapped_address(&d[0].2),
        Some(sa("127.0.0.1:40001"))
    );
    // Not configured: the host's default-route source, probed once.
    let mut n = Net::new(&[("uplink.allow", "udp")]);
    n.up.receive(0, udp_frame("10.255.255.1:5000", "10.255.255.2:3478", &req));
    n.up.take_requests();
    n.up.udp_bound(1, Ok(sa("0.0.0.0:40001")));
    let probe = n.up.take_requests();
    assert!(matches!(probe[..], [Request::Probe { ipv6: false, .. }]));
    n.up.receive(0, udp_frame("10.255.255.1:5001", "10.255.255.2:3478", &req));
    n.up.take_requests();
    n.up.udp_bound(2, Ok(sa("0.0.0.0:40002")));
    assert!(n.up.take_requests().is_empty(), "probed once");
    n.up.probed(false, Some("192.168.1.5".parse().unwrap()));
    let mapped: Vec<_> = datagrams(&mut n)
        .iter()
        .filter_map(|d| crate::stun::mapped_address(&d.2))
        .collect();
    assert_eq!(mapped, [sa("192.168.1.5:40001"), sa("192.168.1.5:40002")]);
    // The probe learned nothing: loopback.
    let mut n = Net::new(&[("uplink.allow", "udp")]);
    n.up.receive(0, udp_frame("10.255.255.1:5000", "10.255.255.2:3478", &req));
    n.up.udp_bound(1, Ok(sa("0.0.0.0:40001")));
    n.up.probed(false, None);
    let d = datagrams(&mut n);
    assert_eq!(
        crate::stun::mapped_address(&d[0].2),
        Some(sa("127.0.0.1:40001"))
    );
    // A source that may send no UDP is refused.
    let mut n = Net::new(&[("uplink.allow", "tcp")]);
    n.up.receive(0, udp_frame("10.255.255.1:5000", "10.255.255.2:3478", &req));
    assert!(n.up.take_requests().is_empty());
    assert_eq!(n.events("uplink-refused")[0].get("reason"), Some("no-rule"));
}
