//! STUN Binding (RFC 8489), as far as the uplink answers it: a Binding request to the uplink's
//! own address is answered with the address its sender's datagrams leave the host from, so a
//! WebRTC stack inside learns a candidate with no outside server.
//!
//! Only a Binding request without attributes the uplink must understand is answered: the answer
//! is a Binding success response with an XOR-MAPPED-ADDRESS (and nothing else). A request with
//! integrity (an ICE connectivity check) is not one an address-discovery server answers; it is
//! dropped, as is every other message.

use std::net::{IpAddr, SocketAddr};

/// The magic cookie.
pub const COOKIE: u32 = 0x2112_a442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// A Binding request's transaction id, if `msg` is a well-formed Binding request with no
/// comprehension-required attribute (type below 0x8000) the uplink does not know.
pub fn binding_request(msg: &[u8]) -> Option<[u8; 12]> {
    let ty = u16::from_be_bytes([*msg.first()?, *msg.get(1)?]);
    let len = usize::from(u16::from_be_bytes([*msg.get(2)?, *msg.get(3)?]));
    let cookie = u32::from_be_bytes(msg.get(4..8)?.try_into().ok()?);
    if ty != BINDING_REQUEST || cookie != COOKIE || len % 4 != 0 || msg.len() != 20 + len {
        return None;
    }
    // Attributes: each must fit; none may be comprehension-required.
    let mut at = 20;
    while at < msg.len() {
        let aty = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
        let alen = usize::from(u16::from_be_bytes([*msg.get(at + 2)?, *msg.get(at + 3)?]));
        let padded = alen.div_ceil(4) * 4;
        if at + 4 + padded > msg.len() || aty < 0x8000 {
            return None;
        }
        at += 4 + padded;
    }
    msg.get(8..20)?.try_into().ok()
}

/// A Binding success response to transaction `tid` carrying `mapped` as its
/// XOR-MAPPED-ADDRESS.
pub fn binding_response(tid: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let port = mapped.port() ^ (COOKIE >> 16) as u16;
    let mut value = vec![0u8];
    match mapped.ip() {
        IpAddr::V4(a) => {
            value.push(1);
            value.extend_from_slice(&port.to_be_bytes());
            let x = u32::from(a) ^ COOKIE;
            value.extend_from_slice(&x.to_be_bytes());
        }
        IpAddr::V6(a) => {
            value.push(2);
            value.extend_from_slice(&port.to_be_bytes());
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&COOKIE.to_be_bytes());
            key[4..].copy_from_slice(&tid);
            let o = a.octets();
            value.extend((0..16).map(|i| o[i] ^ key[i]));
        }
    }
    let mut m = Vec::with_capacity(20 + 4 + value.len());
    m.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    m.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
    m.extend_from_slice(&COOKIE.to_be_bytes());
    m.extend_from_slice(&tid);
    m.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    m.extend_from_slice(&(value.len() as u16).to_be_bytes());
    m.extend_from_slice(&value);
    m
}

/// The XOR-MAPPED-ADDRESS of a Binding success response (for tests and tools).
pub fn mapped_address(msg: &[u8]) -> Option<SocketAddr> {
    let ty = u16::from_be_bytes([*msg.first()?, *msg.get(1)?]);
    if ty != BINDING_SUCCESS {
        return None;
    }
    let tid: [u8; 12] = msg.get(8..20)?.try_into().ok()?;
    let mut at = 20;
    while at + 4 <= msg.len() {
        let aty = u16::from_be_bytes([msg[at], msg[at + 1]]);
        let alen = usize::from(u16::from_be_bytes([msg[at + 2], msg[at + 3]]));
        let v = msg.get(at + 4..at + 4 + alen)?;
        if aty == XOR_MAPPED_ADDRESS {
            let port = u16::from_be_bytes([*v.get(2)?, *v.get(3)?]) ^ (COOKIE >> 16) as u16;
            return match v.get(1)? {
                1 => {
                    let x = u32::from_be_bytes(v.get(4..8)?.try_into().ok()?) ^ COOKIE;
                    Some(SocketAddr::new(IpAddr::V4(x.into()), port))
                }
                2 => {
                    let mut key = [0u8; 16];
                    key[..4].copy_from_slice(&COOKIE.to_be_bytes());
                    key[4..].copy_from_slice(&tid);
                    let raw = v.get(4..20)?;
                    let o: [u8; 16] = std::array::from_fn(|i| raw[i] ^ key[i]);
                    Some(SocketAddr::new(IpAddr::V6(o.into()), port))
                }
                _ => None,
            };
        }
        at += 4 + alen.div_ceil(4) * 4;
    }
    None
}

/// A Binding request with transaction id `tid` (for tests and tools).
pub fn binding_request_bytes(tid: [u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(20);
    m.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&COOKIE.to_be_bytes());
    m.extend_from_slice(&tid);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rfc_5769_ipv4_response_vector() {
        // RFC 5769 section 2.2, without its SOFTWARE, MESSAGE-INTEGRITY and FINGERPRINT: the
        // XOR-MAPPED-ADDRESS bytes are the vector's.
        let tid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let r = binding_response(tid, "192.0.2.1:32853".parse().unwrap());
        assert_eq!(
            &r[20..32],
            &[
                0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43
            ]
        );
        assert_eq!(mapped_address(&r), Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn rfc_5769_ipv6_response_vector() {
        let tid = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let addr: SocketAddr = "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
            .parse()
            .unwrap();
        let r = binding_response(tid, addr);
        assert_eq!(
            &r[20..44],
            &[
                0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3,
                0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9
            ]
        );
        assert_eq!(mapped_address(&r), Some(addr));
    }

    #[test]
    fn only_plain_binding_requests_are_answered() {
        let tid = [7u8; 12];
        assert_eq!(binding_request(&binding_request_bytes(tid)), Some(tid));
        // An optional attribute (SOFTWARE, 0x8022) is fine.
        let mut soft = binding_request_bytes(tid);
        soft[3] = 8;
        soft.extend_from_slice(&[0x80, 0x22, 0, 3, b'a', b'b', b'c', 0]);
        assert_eq!(binding_request(&soft), Some(tid));
        // A required one (USERNAME, 0x0006: an ICE check) is not.
        let mut ice = binding_request_bytes(tid);
        ice[3] = 8;
        ice.extend_from_slice(&[0x00, 0x06, 0, 4, b'u', b's', b'e', b'r']);
        assert_eq!(binding_request(&ice), None);
        let mut bad_cookie = binding_request_bytes(tid);
        bad_cookie[4] = 0;
        assert_eq!(binding_request(&bad_cookie), None);
        assert_eq!(
            binding_request(&binding_response(tid, "1.2.3.4:5".parse().unwrap())),
            None
        );
    }

    proptest! {
        #[test]
        fn parsing_never_panics(msg in proptest::collection::vec(any::<u8>(), 0..80)) {
            let _ = binding_request(&msg);
            let _ = mapped_address(&msg);
        }

        #[test]
        fn a_response_carries_its_address(tid in any::<[u8; 12]>(), v6 in any::<bool>(), a in any::<[u8; 16]>(), port in any::<u16>()) {
            let ip = if v6 { IpAddr::from(a) } else { IpAddr::from([a[0], a[1], a[2], a[3]]) };
            let addr = SocketAddr::new(ip, port);
            prop_assert_eq!(mapped_address(&binding_response(tid, addr)), Some(addr));
        }
    }
}
