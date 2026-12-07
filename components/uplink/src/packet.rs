//! What arrives from the router, classified, and the few packets the uplink writes itself (ICMP
//! errors, a TCP reset, UDP datagrams). Bytes from the router are untrusted: every read is
//! bounds-checked, and a frame that does not parse is [`Frame::Malformed`], never a panic.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

/// TCP flags.
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// The hop limit of the packets the uplink writes.
const HOP_LIMIT: u8 = 64;

/// A transport header, as far as the uplink reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp {
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        /// Payload bytes (a SYN or FIN counts one more in the sequence space).
        len: u32,
    },
    Udp {
        sport: u16,
        dport: u16,
        /// The payload's range in the IP packet.
        payload: (usize, usize),
    },
    /// ICMP (IPv4) or ICMPv6: type and code; for a neighbor solicitation its target.
    Icmp {
        ty: u8,
        code: u8,
        target: Option<Ipv6Addr>,
    },
    /// Another protocol, a fragment, or an IPv6 packet with extension headers.
    Other { proto: u8 },
}

/// One IP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub transport: Transport,
}

/// One frame from the router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// An ARP packet: its target protocol address.
    Arp { target: Ipv4Addr },
    /// An IP packet; the packet itself starts at byte 14 of the frame.
    Ip(Ip),
    /// Another EtherType (a VLAN tag included): not the uplink's.
    Other,
    /// Too short, or a header that contradicts itself.
    Malformed,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn v4_at(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let o: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(o))
}

fn v6_at(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    let o: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(o))
}

/// Whether `ip` is an IPv6 address that stands for an IPv4 one: IPv4-mapped (`::ffff:a.b.c.d`) or
/// IPv4-compatible (`::a.b.c.d`, deprecated; `::` and `::1` are not).
pub fn embeds_ipv4(ip: IpAddr) -> bool {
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

/// The IP packet of a frame (everything after the Ethernet header), trimmed to its own length.
pub fn ip_packet(frame: &[u8]) -> &[u8] {
    let p = frame.get(14..).unwrap_or_default();
    let len = match p.first().map(|b| b >> 4) {
        Some(4) => be16(p, 2).map(usize::from),
        Some(6) => be16(p, 4).map(|l| usize::from(l) + 40),
        _ => None,
    };
    match len {
        Some(l) if l <= p.len() => &p[..l],
        _ => p,
    }
}

/// Classifies one frame from the router.
pub fn classify(frame: &[u8]) -> Frame {
    let Some(ethertype) = be16(frame, 12) else {
        return Frame::Malformed;
    };
    let p = frame.get(14..).unwrap_or_default();
    let parsed = match ethertype {
        ETHERTYPE_ARP => v4_at(p, 24).map(|target| Frame::Arp { target }),
        ETHERTYPE_IPV4 => ipv4(p).map(Frame::Ip),
        ETHERTYPE_IPV6 => ipv6(p).map(Frame::Ip),
        _ => Some(Frame::Other),
    };
    parsed.unwrap_or(Frame::Malformed)
}

fn ipv4(p: &[u8]) -> Option<Ip> {
    let vihl = *p.first()?;
    let ihl = usize::from(vihl & 0x0f) * 4;
    let total = usize::from(be16(p, 2)?);
    if vihl >> 4 != 4 || ihl < 20 || total < ihl || total > p.len() {
        return None;
    }
    let src = IpAddr::V4(v4_at(p, 12)?);
    let dst = IpAddr::V4(v4_at(p, 16)?);
    let proto = *p.get(9)?;
    let frag = be16(p, 6)?;
    let fragment = frag & 0x3fff != 0;
    let l4 = p.get(ihl..total)?;
    let transport = if fragment {
        Transport::Other { proto }
    } else {
        transport(proto, l4, ihl)?
    };
    Some(Ip {
        src,
        dst,
        transport,
    })
}

fn ipv6(p: &[u8]) -> Option<Ip> {
    if *p.first()? >> 4 != 6 {
        return None;
    }
    let total = 40 + usize::from(be16(p, 4)?);
    if total > p.len() {
        return None;
    }
    let src = IpAddr::V6(v6_at(p, 8)?);
    let dst = IpAddr::V6(v6_at(p, 24)?);
    let next = *p.get(6)?;
    let transport = transport(next, p.get(40..total)?, 40)?;
    Some(Ip {
        src,
        dst,
        transport,
    })
}

fn transport(proto: u8, l4: &[u8], offset: usize) -> Option<Transport> {
    Some(match proto {
        PROTO_TCP => {
            let off = usize::from(*l4.get(12)? >> 4) * 4;
            if off < 20 || off > l4.len() {
                return None;
            }
            Transport::Tcp {
                sport: be16(l4, 0)?,
                dport: be16(l4, 2)?,
                seq: be32(l4, 4)?,
                flags: *l4.get(13)?,
                len: (l4.len() - off) as u32,
            }
        }
        PROTO_UDP => {
            let len = usize::from(be16(l4, 4)?);
            if len < 8 || len > l4.len() {
                return None;
            }
            Transport::Udp {
                sport: be16(l4, 0)?,
                dport: be16(l4, 2)?,
                payload: (offset + 8, offset + len),
            }
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            let ty = *l4.first()?;
            let target = if proto == PROTO_ICMPV6 && (ty == 135 || ty == 136) {
                v6_at(l4, 8)
            } else {
                None
            };
            Transport::Icmp {
                ty,
                code: *l4.get(1)?,
                target,
            }
        }
        proto => Transport::Other { proto },
    })
}

/// The one's complement sum of `b` (odd length padded), folded but not inverted.
fn sum(mut acc: u32, b: &[u8]) -> u32 {
    let (pairs, rest) = b.as_chunks::<2>();
    for c in pairs {
        acc += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// The checksum of a transport segment `l4` over `src`, `dst` (the pseudo-header).
fn l4_checksum(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8]) -> u16 {
    let mut acc = 0;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = sum(acc, &s.octets());
            acc = sum(acc, &d.octets());
            acc += u32::from(proto) + l4.len() as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = sum(acc, &s.octets());
            acc = sum(acc, &d.octets());
            acc += l4.len() as u32 + u32::from(proto);
        }
        _ => {}
    }
    fold(sum(acc, l4))
}

/// An IP packet around `l4` (whose checksum is already set). `src` and `dst` are one family.
fn ip(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut p = vec![0u8; 20];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
            p[6] = 0x40; // don't fragment
            p[8] = HOP_LIMIT;
            p[9] = proto;
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
            let c = fold(sum(0, &p));
            p[10..12].copy_from_slice(&c.to_be_bytes());
            p.extend_from_slice(l4);
            p
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut p = vec![0u8; 40];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
            p[6] = proto;
            p[7] = HOP_LIMIT;
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
            p.extend_from_slice(l4);
            p
        }
        _ => Vec::new(),
    }
}

/// An Ethernet frame carrying `packet`.
pub fn ether(dst: [u8; 6], src: [u8; 6], packet: &[u8]) -> Vec<u8> {
    let ethertype = match packet.first().map(|b| b >> 4) {
        Some(6) => ETHERTYPE_IPV6,
        _ => ETHERTYPE_IPV4,
    };
    let mut f = Vec::with_capacity(14 + packet.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(packet);
    f
}

/// Why the uplink sends an ICMP destination unreachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    /// Refused by a rule, or by what the uplink does not carry: "communication administratively
    /// prohibited" (ICMPv4 3/13, ICMPv6 1/1).
    Prohibited,
    /// The host could not reach the destination: host unreachable (3/1), address unreachable
    /// (1/3).
    Host,
}

/// An ICMP destination unreachable from `own` (the uplink's address of the packet's family)
/// about `original` (an IP packet the router sent the uplink), quoting as much of it as the
/// minimum MTU allows. `None` when `original` is not an IP packet of `own`'s family.
pub fn icmp_unreachable(own: IpAddr, original: &[u8], why: Unreachable) -> Option<Vec<u8>> {
    match own {
        IpAddr::V4(_) => {
            let back = IpAddr::V4(v4_at(original, 12)?);
            let quote = original.get(..original.len().min(576 - 28))?;
            let code = match why {
                Unreachable::Prohibited => 13,
                Unreachable::Host => 1,
            };
            let mut m = vec![3, code, 0, 0, 0, 0, 0, 0];
            m.extend_from_slice(quote);
            let c = fold(sum(0, &m));
            m[2..4].copy_from_slice(&c.to_be_bytes());
            Some(ip(own, back, PROTO_ICMP, &m))
        }
        IpAddr::V6(_) => {
            if original.first()? >> 4 != 6 {
                return None;
            }
            let back = IpAddr::V6(v6_at(original, 8)?);
            let quote = original.get(..original.len().min(1280 - 48))?;
            let code = match why {
                Unreachable::Prohibited => 1,
                Unreachable::Host => 3,
            };
            let mut m = vec![1, code, 0, 0, 0, 0, 0, 0];
            m.extend_from_slice(quote);
            let c = l4_checksum(own, back, PROTO_ICMPV6, &m);
            m[2..4].copy_from_slice(&c.to_be_bytes());
            Some(ip(own, back, PROTO_ICMPV6, &m))
        }
    }
}

/// A TCP reset from `from` to `to` that acknowledges `ack` (a refused connection's answer to its
/// SYN). `None` for two families.
pub fn tcp_rst(from: SocketAddr, to: SocketAddr, ack: u32) -> Option<Vec<u8>> {
    if from.is_ipv4() != to.is_ipv4() {
        return None;
    }
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&from.port().to_be_bytes());
    t[2..4].copy_from_slice(&to.port().to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = RST | ACK;
    let c = l4_checksum(from.ip(), to.ip(), PROTO_TCP, &t);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    Some(ip(from.ip(), to.ip(), PROTO_TCP, &t))
}

/// A UDP datagram from `from` to `to`. `None` for two families or a payload too long for one.
pub fn udp(from: SocketAddr, to: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    if from.is_ipv4() != to.is_ipv4() || payload.len() > 65_507 {
        return None;
    }
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&from.port().to_be_bytes());
    u[2..4].copy_from_slice(&to.port().to_be_bytes());
    u[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(payload);
    let mut c = l4_checksum(from.ip(), to.ip(), PROTO_UDP, &u);
    if c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    Some(ip(from.ip(), to.ip(), PROTO_UDP, &u))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, Ipv4Packet, Ipv6Packet,
        TcpPacket, UdpPacket,
    };

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn addr(ip: IpAddr) -> IpAddress {
        match ip {
            IpAddr::V4(a) => IpAddress::Ipv4(a),
            IpAddr::V6(a) => IpAddress::Ipv6(a),
        }
    }

    #[test]
    fn a_reset_checks_out_and_classifies() {
        let (from, to) = (sa("198.51.100.7:443"), sa("10.0.0.5:40000"));
        let p = tcp_rst(from, to, 1001).unwrap();
        let ip4 = Ipv4Packet::new_checked(&p[..]).unwrap();
        assert!(ip4.verify_checksum());
        let tcp = TcpPacket::new_checked(ip4.payload()).unwrap();
        assert!(tcp.verify_checksum(&addr(from.ip()), &addr(to.ip())));
        assert!(tcp.rst() && tcp.ack());
        assert_eq!(tcp.ack_number().0, 1001);
        let f = ether(MAC, MAC, &p);
        assert_eq!(
            classify(&f),
            Frame::Ip(Ip {
                src: from.ip(),
                dst: to.ip(),
                transport: Transport::Tcp {
                    sport: 443,
                    dport: 40000,
                    seq: 0,
                    flags: RST | ACK,
                    len: 0
                }
            })
        );
        let p6 = tcp_rst(sa("[2001:db8::7]:443"), sa("[fd00::5]:40000"), 7).unwrap();
        let ip6 = Ipv6Packet::new_checked(&p6[..]).unwrap();
        let tcp = TcpPacket::new_checked(ip6.payload()).unwrap();
        assert!(tcp.verify_checksum(
            &addr("2001:db8::7".parse().unwrap()),
            &addr("fd00::5".parse().unwrap())
        ));
        assert!(tcp_rst(from, sa("[fd00::5]:1"), 0).is_none());
    }

    #[test]
    fn unreachables_quote_the_packet() {
        let original = udp(sa("10.0.0.5:5000"), sa("203.0.113.9:7"), b"hello").unwrap();
        let own: IpAddr = "10.255.255.2".parse().unwrap();
        let p = icmp_unreachable(own, &original, Unreachable::Prohibited).unwrap();
        let ip4 = Ipv4Packet::new_checked(&p[..]).unwrap();
        assert_eq!(ip4.dst_addr(), "10.0.0.5".parse::<Ipv4Addr>().unwrap());
        let icmp = Icmpv4Packet::new_checked(ip4.payload()).unwrap();
        assert!(icmp.verify_checksum());
        let repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
        assert!(matches!(repr, Icmpv4Repr::DstUnreachable { .. }));
        assert_eq!((icmp.msg_type().into(), icmp.msg_code()), (3u8, 13u8));

        let original6 = udp(sa("[fd00::5]:5000"), sa("[2001:db8::9]:7"), b"x").unwrap();
        let own6: IpAddr = "fd00:ff::2".parse().unwrap();
        let (o6, c6): (Ipv6Addr, Ipv6Addr) =
            ("fd00:ff::2".parse().unwrap(), "fd00::5".parse().unwrap());
        let p = icmp_unreachable(own6, &original6, Unreachable::Host).unwrap();
        let ip6 = Ipv6Packet::new_checked(&p[..]).unwrap();
        let icmp = Icmpv6Packet::new_checked(ip6.payload()).unwrap();
        assert!(icmp.verify_checksum(&o6, &c6));
        let repr = Icmpv6Repr::parse(&o6, &c6, &icmp, &ChecksumCapabilities::default()).unwrap();
        assert!(matches!(repr, Icmpv6Repr::DstUnreachable { .. }));
        assert!(icmp_unreachable(own6, &original, Unreachable::Host).is_none());
    }

    #[test]
    fn a_datagram_checks_out() {
        let (from, to) = (sa("10.255.255.2:53"), sa("10.0.0.5:5353"));
        let p = udp(from, to, b"answer").unwrap();
        let ip4 = Ipv4Packet::new_checked(&p[..]).unwrap();
        let u = UdpPacket::new_checked(ip4.payload()).unwrap();
        assert!(u.verify_checksum(&addr(from.ip()), &addr(to.ip())));
        let f = ether(MAC, MAC, &p);
        match classify(&f) {
            Frame::Ip(Ip {
                transport:
                    Transport::Udp {
                        payload: (a, b), ..
                    },
                ..
            }) => assert_eq!(&ip_packet(&f)[a..b], b"answer"),
            other => panic!("{other:?}"),
        }
    }

    proptest! {
        /// Whatever the router sends, classifying it never panics.
        #[test]
        fn classify_never_panics(frame in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = classify(&frame);
            let _ = ip_packet(&frame);
        }

        /// The same with a plausible header, so the parsers get past it.
        #[test]
        fn classify_never_panics_on_ip(v6 in any::<bool>(), body in proptest::collection::vec(any::<u8>(), 0..120)) {
            let mut f = vec![0u8; 12];
            f.extend_from_slice(&(if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 }).to_be_bytes());
            f.push(if v6 { 0x60 } else { 0x45 });
            f.extend_from_slice(&body);
            let _ = classify(&f);
            let _ = icmp_unreachable("10.0.0.1".parse().unwrap(), ip_packet(&f), Unreachable::Host);
            let _ = icmp_unreachable("fd00::1".parse().unwrap(), ip_packet(&f), Unreachable::Host);
        }
    }
}
