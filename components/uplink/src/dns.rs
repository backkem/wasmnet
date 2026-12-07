//! The uplink's name service: DNS queries to its own address, answered with the host's lookup,
//! as a home router answers its LAN.
//!
//! A and AAAA in class IN only; every other type, class or opcode is `NOTIMP`. The host's lookup
//! gives every address of a name at once, so one lookup answers both types; it is kept for
//! `uplink.dns-ttl` (answers carry the time left as their TTL), a name that does not exist too.
//! A failed lookup is `SERVFAIL` and kept for nothing. At most [`CACHE`] names are kept (the one
//! that expires first goes); at most [`PENDING`] queries wait for lookups at once.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use wasmnet_wire::dns::{self, Message, RData, Record, rcode, rtype};

/// Names kept.
pub const CACHE: usize = 256;
/// Queries waiting for a lookup.
pub const PENDING: usize = 256;
/// Addresses in one answer, at most: a reply stays under 512 bytes.
const MAX_ANSWERS: usize = 16;
/// Recursion available.
const RA: u16 = 0x0080;

/// What the host's lookup said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Found(Vec<IpAddr>),
    /// The name does not exist (NXDOMAIN).
    Unknown,
    /// The lookup failed (SERVFAIL); not kept.
    Failed,
}

/// A query waiting for a lookup.
#[derive(Clone, Debug)]
struct Waiting {
    query: Message,
    client: SocketAddr,
    server: SocketAddr,
}

/// What a query asks of the service.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Answer at once with these bytes.
    Answer(Vec<u8>),
    /// Wait; if the bool is set, start a host lookup of the name.
    Wait { lookup: Option<String> },
    /// Drop it (not a query, or too many waiting).
    Drop,
}

/// The cache and the queries waiting for lookups.
#[derive(Debug, Default)]
pub struct Dns {
    /// Lowercased name → (answer, expires at).
    cache: BTreeMap<String, (Lookup, u64)>,
    /// Lowercased name → the queries waiting for its lookup.
    waiting: BTreeMap<String, Vec<Waiting>>,
}

/// The question of a query this service answers: its lowercased name and its type.
fn question(query: &Message) -> Result<(String, u16), u8> {
    if query.is_response() || query.opcode() != 0 {
        return Err(rcode::NOTIMP);
    }
    let [q] = query.questions.as_slice() else {
        return Err(rcode::FORMERR);
    };
    if q.qclass != dns::CLASS_IN || !matches!(q.qtype, rtype::A | rtype::AAAA) {
        return Err(rcode::NOTIMP);
    }
    if !dns::valid_name(&q.name) {
        return Err(rcode::FORMERR);
    }
    Ok((q.name.to_ascii_lowercase(), q.qtype))
}

/// The response to `query` with `lookup` and `ttl` seconds.
fn respond(query: &Message, lookup: &Lookup, ttl: u32) -> Vec<u8> {
    let (code, addrs): (u8, &[IpAddr]) = match lookup {
        Lookup::Found(a) => (rcode::NOERROR, a),
        Lookup::Unknown => (rcode::NXDOMAIN, &[]),
        Lookup::Failed => (rcode::SERVFAIL, &[]),
    };
    let mut m = Message::response_to(query, code);
    m.flags |= RA;
    if let Some(q) = query.questions.first() {
        let records = addrs.iter().filter_map(|a| match (q.qtype, a) {
            (rtype::A, IpAddr::V4(v4)) => Some(RData::A(*v4)),
            (rtype::AAAA, IpAddr::V6(v6)) => Some(RData::Aaaa(*v6)),
            _ => None,
        });
        m.answers = records
            .take(MAX_ANSWERS)
            .map(|data| Record {
                name: q.name.clone(),
                rtype: q.qtype,
                class: dns::CLASS_IN,
                ttl,
                data,
            })
            .collect();
    }
    m.encode()
}

impl Dns {
    /// A query `bytes` from `client` to `server` (the uplink's address, port 53) at `now`.
    pub fn query(
        &mut self,
        now: u64,
        bytes: &[u8],
        client: SocketAddr,
        server: SocketAddr,
    ) -> Step {
        let Ok(query) = Message::parse(bytes) else {
            return Step::Drop;
        };
        if query.is_response() {
            return Step::Drop;
        }
        let (name, _) = match question(&query) {
            Ok(q) => q,
            Err(code) => {
                let mut m = Message::response_to(&query, code);
                m.flags |= RA;
                return Step::Answer(m.encode());
            }
        };
        if let Some((lookup, expires)) = self.cache.get(&name)
            && *expires > now
        {
            let ttl = (expires - now).div_ceil(1_000_000_000);
            return Step::Answer(respond(&query, lookup, ttl.min(u64::from(u32::MAX)) as u32));
        }
        if self.waiting.values().map(Vec::len).sum::<usize>() >= PENDING {
            return Step::Drop;
        }
        let first = !self.waiting.contains_key(&name);
        self.waiting.entry(name.clone()).or_default().push(Waiting {
            query,
            client,
            server,
        });
        Step::Wait {
            lookup: first.then_some(name),
        }
    }

    /// A query refused by the egress rules: `REFUSED`, or nothing for bytes that are no query.
    pub fn refuse(bytes: &[u8]) -> Option<Vec<u8>> {
        let query = Message::parse(bytes).ok().filter(|q| !q.is_response())?;
        let mut m = Message::response_to(&query, rcode::REFUSED);
        m.flags |= RA;
        Some(m.encode())
    }

    /// The host's lookup of `name` answered: every query waiting for it, as (client, server,
    /// response).
    pub fn answered(
        &mut self,
        now: u64,
        ttl_ns: u64,
        name: &str,
        lookup: Lookup,
    ) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        let waiting = self.waiting.remove(name).unwrap_or_default();
        let ttl = if lookup == Lookup::Failed {
            0
        } else {
            (ttl_ns / 1_000_000_000).min(u64::from(u32::MAX)) as u32
        };
        let out = waiting
            .iter()
            .map(|w| (w.client, w.server, respond(&w.query, &lookup, ttl)))
            .collect();
        if lookup != Lookup::Failed {
            self.cache.retain(|_, (_, e)| *e > now);
            if self.cache.len() >= CACHE
                && let Some(first) = self
                    .cache
                    .iter()
                    .min_by_key(|(n, (_, e))| (*e, (*n).clone()))
                    .map(|(n, _)| n.clone())
            {
                self.cache.remove(&first);
            }
            self.cache
                .insert(name.to_owned(), (lookup, now.saturating_add(ttl_ns)));
        }
        out
    }

    /// Names kept, and queries waiting.
    pub fn sizes(&self) -> (usize, usize) {
        (self.cache.len(), self.waiting.values().map(Vec::len).sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const S: u64 = 1_000_000_000;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ask(name: &str, qtype: u16) -> Vec<u8> {
        Message::query(7, name, qtype).encode()
    }

    #[test]
    fn one_lookup_answers_both_types_and_is_kept() {
        let mut d = Dns::default();
        let (c, s) = (sa("10.0.0.5:5000"), sa("10.255.255.2:53"));
        assert_eq!(
            d.query(0, &ask("Relay.Example", rtype::A), c, s),
            Step::Wait {
                lookup: Some("relay.example".to_owned())
            }
        );
        // A second query for the name waits for the same lookup.
        assert_eq!(
            d.query(0, &ask("relay.example", rtype::AAAA), c, s),
            Step::Wait { lookup: None }
        );
        let found = Lookup::Found(vec![
            "192.0.2.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ]);
        let out = d.answered(S, 30 * S, "relay.example", found);
        assert_eq!(out.len(), 2);
        let a = Message::parse(&out[0].2).unwrap();
        assert_eq!(a.rcode(), rcode::NOERROR);
        assert_eq!(a.answers.len(), 1);
        assert_eq!(a.answers[0].data, RData::A("192.0.2.1".parse().unwrap()));
        assert_eq!(a.answers[0].ttl, 30);
        let aaaa = Message::parse(&out[1].2).unwrap();
        assert_eq!(
            aaaa.answers[0].data,
            RData::Aaaa("2001:db8::1".parse().unwrap())
        );
        // Kept: answered at once, with the time left.
        match d.query(11 * S, &ask("relay.example", rtype::A), c, s) {
            Step::Answer(b) => assert_eq!(Message::parse(&b).unwrap().answers[0].ttl, 20),
            other => panic!("{other:?}"),
        }
        // Expired: asked again.
        assert!(matches!(
            d.query(31 * S, &ask("relay.example", rtype::A), c, s),
            Step::Wait { lookup: Some(_) }
        ));
    }

    #[test]
    fn unknown_names_failures_and_other_types() {
        let mut d = Dns::default();
        let (c, s) = (sa("10.0.0.5:5000"), sa("10.255.255.2:53"));
        d.query(0, &ask("nowhere.example", rtype::A), c, s);
        let out = d.answered(0, 30 * S, "nowhere.example", Lookup::Unknown);
        assert_eq!(Message::parse(&out[0].2).unwrap().rcode(), rcode::NXDOMAIN);
        d.query(0, &ask("flaky.example", rtype::A), c, s);
        let out = d.answered(0, 30 * S, "flaky.example", Lookup::Failed);
        assert_eq!(Message::parse(&out[0].2).unwrap().rcode(), rcode::SERVFAIL);
        assert_eq!(d.sizes(), (1, 0), "a failure is not kept");
        match d.query(0, &ask("x.example", rtype::TXT), c, s) {
            Step::Answer(b) => assert_eq!(Message::parse(&b).unwrap().rcode(), rcode::NOTIMP),
            other => panic!("{other:?}"),
        }
        assert_eq!(d.query(0, b"\x00\x01", c, s), Step::Drop);
        let refused = Dns::refuse(&ask("x.example", rtype::A)).unwrap();
        assert_eq!(Message::parse(&refused).unwrap().rcode(), rcode::REFUSED);
    }

    #[test]
    fn the_cache_is_bounded() {
        let mut d = Dns::default();
        let (c, s) = (sa("10.0.0.5:5000"), sa("10.255.255.2:53"));
        for n in 0..CACHE + 5 {
            let name = format!("n{n}.example");
            d.query(n as u64, &ask(&name, rtype::A), c, s);
            d.answered(n as u64, 3600 * S, &name, Lookup::Unknown);
        }
        assert_eq!(d.sizes(), (CACHE, 0));
    }

    proptest! {
        /// Whatever arrives on port 53, the service never panics.
        #[test]
        fn queries_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let mut d = Dns::default();
            let _ = d.query(0, &bytes, sa("10.0.0.5:5000"), sa("10.255.255.2:53"));
            let _ = Dns::refuse(&bytes);
        }
    }
}
