//! The uplink's configuration, read from the host's `wasi:config/store` with `get-all` (the
//! router's keys and the uplink's together: the uplink reads the router's address on its port).
//!
//! The uplink's own keys are `port<N>.uplink` and `uplink.*`; `uplink-port` hides them from the
//! router. Unknown `uplink.*` keys are errors, as the router's unknown keys are.
//!
//! | key | value | default |
//! |---|---|---|
//! | `port<N>.uplink` | `component`: router port N is the uplink's (one port at most) | none: no way out |
//! | `uplink.ipv4` | the uplink's IPv4 address, in router port N's IPv4 prefix | the prefix's lowest host address that is not the router's |
//! | `uplink.ipv6` | the uplink's IPv6 address, in router port N's IPv6 prefix | likewise |
//! | `uplink.mac` | the uplink's MAC | `02:75:70:00:00:00` plus N |
//! | `uplink.allow` | egress rules, a list ([`crate::rules`]) | none: nothing goes out |
//! | `uplink.host-loopback` | inside addresses, at most one per family, whose flows go to the host's loopback (`127.0.0.1`, `::1`) | none |
//! | `uplink.dns-ttl` | how long an answer of the host's lookup is kept and the TTL it is given | `30s` |
//! | `uplink.max-flows` | flows at once, 1..=4096 | `256` |
//! | `uplink.max-forwarded` | of them, those that came in by `uplink.forwards`, 1..=4096: with less than `uplink.max-flows`, what connects to a forward cannot use up the way out's flows | as `uplink.max-flows` |
//! | `uplink.trace-refused` | `uplink-refused` events: `first` (once per flow), `all` or `none` | `first` |
//! | `uplink.udp-timeout` | how long a UDP mapping lives without a datagram either way, 1s..=3600s | `30s` |
//! | `uplink.stun-port` | the UDP port on the uplink's own addresses where it answers STUN Binding requests, or `off` | `3478` |
//! | `uplink.stun-address` | the address a STUN answer names, at most one per family | the host socket's, else the host's default-route source, else loopback |
//! | `uplink.forwards` | ways in, a list of `tcp <host address>:<port> to <inside address>:<port>` (at most 16): the uplink listens on the host's address and opens each accepted connection to the inside address from its own; the router must reach that address through another port | none: nothing comes in |

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use wasmnet_wire::{MacAddr, parse_duration};

use crate::rules::{Rule, parse_rule};

/// Most flows a configuration may allow.
pub const MAX_FLOWS: u32 = 4096;
/// Most egress rules.
pub const MAX_RULES: usize = 256;
/// Most forwards.
pub const MAX_FORWARDS: usize = 16;

/// A config value that could not be used. The component logs it and traps.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("config {key}={value:?}: expected {expected}")]
    Invalid {
        key: String,
        value: String,
        expected: String,
    },
    #[error("config {key}: unknown key")]
    Unknown { key: String },
    #[error("config: {0}")]
    Other(String),
}

fn invalid(key: &str, value: &str, expected: &str) -> ConfigError {
    ConfigError::Invalid {
        key: key.to_owned(),
        value: value.to_owned(),
        expected: expected.to_owned(),
    }
}

/// An IP prefix: an address and a length, host bits kept as written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    /// `10.0.0.0/8`, `fd00::/8`; a bare address is a host prefix.
    pub fn parse(text: &str) -> Option<Prefix> {
        let (addr, len) = match text.split_once('/') {
            Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l)),
            None => (text.parse::<IpAddr>().ok()?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match len {
            Some(l) if !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()) && l.len() <= 3 => {
                l.parse::<u8>().ok()?
            }
            Some(_) => return None,
            None => max,
        };
        (len <= max).then_some(Prefix { addr, len })
    }

    /// Whether `ip` is in the prefix (the same family only).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(p), IpAddr::V4(a)) => {
                let mask = mask32(self.len);
                u32::from(p) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(p), IpAddr::V6(a)) => {
                let mask = mask128(self.len);
                u128::from(p) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

fn mask32(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len.min(32)))
    }
}

fn mask128(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len.min(128)))
    }
}

/// How many `uplink-refused` events to report (one can be one per packet).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Trace {
    /// Once per flow (protocol, source address, destination).
    #[default]
    First,
    All,
    None,
}

/// One side of the uplink's link to the router, per family: the router's address on its port,
/// the prefix, and the uplink's own address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Side<A> {
    pub router: A,
    pub len: u8,
    pub uplink: A,
}

/// The uplink's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The router port the uplink sits behind.
    pub port: u32,
    pub mac: MacAddr,
    /// The IP MTU of the router's port (`port<N>.mtu`).
    pub mtu: u16,
    pub ipv4: Option<Side<Ipv4Addr>>,
    pub ipv6: Option<Side<Ipv6Addr>>,
    pub allow: Vec<Rule>,
    /// Inside addresses whose flows go to the host's loopback: (IPv4, IPv6).
    pub host_loopback: (Option<Ipv4Addr>, Option<Ipv6Addr>),
    pub dns_ttl_ns: u64,
    pub max_flows: u32,
    /// Of `max_flows`, the most that came in by the forwards.
    pub max_forwarded: u32,
    pub trace_refused: Trace,
    /// How long a UDP mapping lives without a datagram either way.
    pub udp_timeout_ns: u64,
    /// The UDP port of the uplink's STUN answer on its own addresses, if any.
    pub stun_port: Option<u16>,
    /// The address a STUN answer names, per family (IPv4, IPv6), if the embedder gives one.
    pub stun_address: (Option<Ipv4Addr>, Option<Ipv6Addr>),
    /// The ways in: a host address listened on, and the inside address each connection is opened to.
    pub forwards: Vec<Forward>,
}

/// The router port `pairs` give the uplink (`port<N>.uplink = component`), if any. More than one,
/// or another value, is an error.
pub fn uplink_port(pairs: &[(String, String)]) -> Result<Option<u32>, ConfigError> {
    let mut port = None;
    for (key, value) in pairs {
        let Some(n) = key
            .strip_prefix("port")
            .and_then(|k| k.strip_suffix(".uplink"))
        else {
            continue;
        };
        let n = port_number(n).ok_or_else(|| ConfigError::Unknown { key: key.clone() })?;
        if value != "component" {
            return Err(invalid(key, value, "`component`"));
        }
        if port.replace(n).is_some() {
            return Err(ConfigError::Other(
                "more than one port<N>.uplink: a router has one uplink".to_owned(),
            ));
        }
    }
    Ok(port)
}

fn port_number(n: &str) -> Option<u32> {
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0'))
    {
        return None;
    }
    n.parse().ok()
}

/// A list value: comma-separated, blanks trimmed, empty items skipped.
fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// The lowest host address of `prefix` that is not `router` (for a /31, the other one).
fn derive_v4(router: Ipv4Addr, len: u8) -> Option<Ipv4Addr> {
    if len >= 32 {
        return None;
    }
    let base = u32::from(router) & mask32(len);
    if len == 31 {
        return Some(Ipv4Addr::from(u32::from(router) ^ 1));
    }
    let size = 1u64 << (32 - u32::from(len));
    (1..size - 1)
        .map(|i| Ipv4Addr::from(base.wrapping_add(i as u32)))
        .find(|a| *a != router)
}

fn derive_v6(router: Ipv6Addr, len: u8) -> Option<Ipv6Addr> {
    if len >= 127 {
        return None;
    }
    let base = u128::from(router) & mask128(len);
    // The subnet-router anycast address (all host bits 0) is not a host address.
    (1..3u128)
        .map(|i| Ipv6Addr::from(base.wrapping_add(i)))
        .find(|a| *a != router)
}

fn side_v4(key: &str, router: &str, explicit: Option<&str>) -> Result<Side<Ipv4Addr>, ConfigError> {
    let p = Prefix::parse(router)
        .filter(|p| p.addr.is_ipv4() && router.contains('/'))
        .ok_or_else(|| invalid(key, router, "an IPv4 address with a prefix"))?;
    let IpAddr::V4(r) = p.addr else {
        return Err(invalid(key, router, "an IPv4 address"));
    };
    let uplink = match explicit {
        Some(v) => {
            let a: Ipv4Addr = v
                .parse()
                .map_err(|_| invalid("uplink.ipv4", v, "an IPv4 address"))?;
            if a == r || !p.contains(IpAddr::V4(a)) {
                return Err(invalid(
                    "uplink.ipv4",
                    v,
                    &format!("an address of {p} other than the router's"),
                ));
            }
            a
        }
        None => derive_v4(r, p.len).ok_or_else(|| {
            ConfigError::Other(format!("{key}={router}: no room for the uplink's address"))
        })?,
    };
    Ok(Side {
        router: r,
        len: p.len,
        uplink,
    })
}

fn side_v6(key: &str, router: &str, explicit: Option<&str>) -> Result<Side<Ipv6Addr>, ConfigError> {
    let p = Prefix::parse(router)
        .filter(|p| p.addr.is_ipv6() && router.contains('/'))
        .ok_or_else(|| invalid(key, router, "an IPv6 address with a prefix"))?;
    let IpAddr::V6(r) = p.addr else {
        return Err(invalid(key, router, "an IPv6 address"));
    };
    let uplink = match explicit {
        Some(v) => {
            let a: Ipv6Addr = v
                .parse()
                .map_err(|_| invalid("uplink.ipv6", v, "an IPv6 address"))?;
            if a == r || !p.contains(IpAddr::V6(a)) {
                return Err(invalid(
                    "uplink.ipv6",
                    v,
                    &format!("an address of {p} other than the router's"),
                ));
            }
            a
        }
        None => derive_v6(r, p.len).ok_or_else(|| {
            ConfigError::Other(format!("{key}={router}: no room for the uplink's address"))
        })?,
    };
    Ok(Side {
        router: r,
        len: p.len,
        uplink,
    })
}

impl Config {
    /// The uplink's configuration from the host's pairs (the router's keys included), for the
    /// uplink behind router port `port`. Every `uplink.*` key is checked; the router's own keys
    /// are the router's to check, but for the three of port N that the uplink reads.
    pub fn from_pairs(pairs: &[(String, String)], port: u32) -> Result<Config, ConfigError> {
        let map: BTreeMap<&str, &str> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for key in map.keys() {
            if let Some(name) = key.strip_prefix("uplink.")
                && !matches!(
                    name,
                    "ipv4"
                        | "ipv6"
                        | "mac"
                        | "allow"
                        | "host-loopback"
                        | "dns-ttl"
                        | "max-flows"
                        | "max-forwarded"
                        | "trace-refused"
                        | "udp-timeout"
                        | "stun-port"
                        | "stun-address"
                        | "forwards"
                )
            {
                return Err(ConfigError::Unknown {
                    key: (*key).to_owned(),
                });
            }
        }
        let get = |k: &str| map.get(k).copied();
        let k4 = format!("port{port}.ipv4");
        let k6 = format!("port{port}.ipv6");
        let ipv4 = get(&k4)
            .map(|v| side_v4(&k4, v, get("uplink.ipv4")))
            .transpose()?;
        let ipv6 = get(&k6)
            .map(|v| side_v6(&k6, v, get("uplink.ipv6")))
            .transpose()?;
        if ipv4.is_none() && get("uplink.ipv4").is_some() {
            return Err(ConfigError::Other(format!("uplink.ipv4 needs {k4}")));
        }
        if ipv6.is_none() && get("uplink.ipv6").is_some() {
            return Err(ConfigError::Other(format!("uplink.ipv6 needs {k6}")));
        }
        if ipv4.is_none() && ipv6.is_none() {
            return Err(ConfigError::Other(format!(
                "port{port}.uplink: the port needs {k4} or {k6}, for the uplink's address"
            )));
        }
        let mac = match get("uplink.mac") {
            Some(v) => v
                .parse::<MacAddr>()
                .ok()
                .filter(|m| m.0[0] & 1 == 0)
                .ok_or_else(|| invalid("uplink.mac", v, "a unicast MAC address"))?,
            None => MacAddr([0x02, 0x75, 0x70, 0, 0, port as u8]),
        };
        let mtu = match get(&format!("port{port}.mtu")) {
            Some(v) => v
                .parse::<u16>()
                .ok()
                .filter(|m| (68..=9000).contains(m))
                .ok_or_else(|| invalid(&format!("port{port}.mtu"), v, "68..=9000"))?,
            None => 1500,
        };
        let mut allow = Vec::new();
        if let Some(v) = get("uplink.allow") {
            for item in list(v) {
                let rule = parse_rule(item).map_err(|e| invalid("uplink.allow", item, &e))?;
                if !allow.contains(&rule) {
                    allow.push(rule);
                }
            }
            if allow.len() > MAX_RULES {
                return Err(invalid("uplink.allow", v, "at most 256 rules"));
            }
        }
        let mut host_loopback = (None, None);
        if let Some(v) = get("uplink.host-loopback") {
            for item in list(v) {
                match item.parse::<IpAddr>() {
                    Ok(IpAddr::V4(a)) if host_loopback.0.is_none() && usable_v4(a) => {
                        host_loopback.0 = Some(a)
                    }
                    Ok(IpAddr::V6(a)) if host_loopback.1.is_none() && usable_v6(a) => {
                        host_loopback.1 = Some(a)
                    }
                    _ => {
                        return Err(invalid(
                            "uplink.host-loopback",
                            v,
                            "unicast addresses that are not loopback, at most one per family",
                        ));
                    }
                }
            }
        }
        let dns_ttl_ns = match get("uplink.dns-ttl") {
            Some(v) => parse_duration(v)
                .filter(|d| (1_000_000_000..=86_400_000_000_000).contains(d))
                .ok_or_else(|| invalid("uplink.dns-ttl", v, "a duration from 1s to 86400s"))?,
            None => 30_000_000_000,
        };
        let flows = |key: &str, default: u32| match get(key) {
            Some(v) => v
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=MAX_FLOWS).contains(n))
                .ok_or_else(|| invalid(key, v, "1..=4096")),
            None => Ok(default),
        };
        let max_flows = flows("uplink.max-flows", 256)?;
        let max_forwarded = flows("uplink.max-forwarded", max_flows)?;
        let trace_refused = match get("uplink.trace-refused") {
            None | Some("first") => Trace::First,
            Some("all") => Trace::All,
            Some("none") => Trace::None,
            Some(v) => return Err(invalid("uplink.trace-refused", v, "first, all or none")),
        };
        let udp_timeout_ns = match get("uplink.udp-timeout") {
            Some(v) => parse_duration(v)
                .filter(|d| (1_000_000_000..=3_600_000_000_000).contains(d))
                .ok_or_else(|| invalid("uplink.udp-timeout", v, "a duration from 1s to 3600s"))?,
            None => 30_000_000_000,
        };
        let stun_port = match get("uplink.stun-port") {
            Some("off") => None,
            Some(v) => Some(
                v.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0 && *p != 53)
                    .ok_or_else(|| invalid("uplink.stun-port", v, "1..=65535 but 53, or `off`"))?,
            ),
            None => Some(3478),
        };
        let mut stun_address = (None, None);
        if let Some(v) = get("uplink.stun-address") {
            for item in list(v) {
                match item.parse::<IpAddr>() {
                    Ok(IpAddr::V4(a))
                        if stun_address.0.is_none()
                            && !a.is_unspecified()
                            && !a.is_multicast()
                            && !a.is_broadcast() =>
                    {
                        stun_address.0 = Some(a)
                    }
                    Ok(IpAddr::V6(a))
                        if stun_address.1.is_none() && !a.is_unspecified() && !a.is_multicast() =>
                    {
                        stun_address.1 = Some(a)
                    }
                    _ => {
                        return Err(invalid(
                            "uplink.stun-address",
                            v,
                            "unicast addresses, at most one per family",
                        ));
                    }
                }
            }
        }
        let forwards = forwards(&map, get("uplink.forwards"), port, ipv4, ipv6)?;
        Ok(Config {
            port,
            mac,
            mtu,
            ipv4,
            ipv6,
            allow,
            host_loopback,
            dns_ttl_ns,
            max_flows,
            max_forwarded,
            trace_refused,
            udp_timeout_ns,
            stun_port,
            stun_address,
            forwards,
        })
    }

    /// Whether `ip` is one of the uplink's own addresses (`link_local` is its IPv6 link-local).
    pub fn is_own(&self, ip: IpAddr, link_local: Ipv6Addr) -> bool {
        match ip {
            IpAddr::V4(a) => self.ipv4.is_some_and(|s| s.uplink == a),
            IpAddr::V6(a) => a == link_local || self.ipv6.is_some_and(|s| s.uplink == a),
        }
    }
}

/// `uplink.forwards`: each parsed, and refused in words unless the router reaches its inside
/// address through a port other than the uplink's (a connected prefix or a static route), from an
/// address of the uplink's own of that family, and it is not one of the router's own addresses.
fn forwards(
    map: &BTreeMap<&str, &str>,
    value: Option<&str>,
    port: u32,
    ipv4: Option<Side<Ipv4Addr>>,
    ipv6: Option<Side<Ipv6Addr>>,
) -> Result<Vec<Forward>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut forwards: Vec<Forward> = Vec::new();
    for item in list(value) {
        let refuse = |why: &str| invalid("uplink.forwards", item, why);
        let f = parse_forward(item).map_err(|e| refuse(&e))?;
        let to = f.to.ip();
        let family = if to.is_ipv4() { "ipv4" } else { "ipv6" };
        let has_side = match to {
            IpAddr::V4(_) => ipv4.is_some(),
            IpAddr::V6(_) => ipv6.is_some(),
        };
        if !has_side {
            return Err(refuse(&format!(
                "an inside address the uplink can open from: port{port}.{family} is not set"
            )));
        }
        let router_own = map.iter().any(|(k, v)| {
            k.starts_with("port")
                && (k.ends_with(".ipv4") || k.ends_with(".ipv6"))
                && Prefix::parse(v).is_some_and(|p| p.addr == to)
        });
        if router_own {
            return Err(refuse(&format!("{to} is the router's own address")));
        }
        match reached_through(map, to) {
            None => {
                return Err(refuse(&format!(
                    "the router has no route to {to}: it must be in a port's prefix or a route's"
                )));
            }
            Some((_, Some(p))) if p == port => {
                return Err(refuse(&format!(
                    "the router reaches {to} through port {port}, the uplink's own"
                )));
            }
            Some(_) => {}
        }
        if forwards.iter().any(|g| g.listen == f.listen) {
            return Err(refuse(&format!("{} is listened on twice", f.listen)));
        }
        forwards.push(f);
    }
    if forwards.len() > MAX_FORWARDS {
        return Err(invalid("uplink.forwards", value, "at most 16 forwards"));
    }
    Ok(forwards)
}

/// A forward: a host address the uplink listens on (`listen`; port 0 is any free port), and the
/// inside address each connection accepted there is opened to (`to`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    /// The host address and port listened on.
    pub listen: SocketAddr,
    /// The inside address and port each accepted connection is opened to.
    pub to: SocketAddr,
}

impl fmt::Display for Forward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tcp {} to {}", self.listen, self.to)
    }
}

/// `tcp <listen address>:<port> to <inside address>:<port>`, IPv6 addresses in brackets.
pub fn parse_forward(text: &str) -> Result<Forward, String> {
    let mut words = text.split_whitespace();
    let (Some("tcp"), Some(listen), Some("to"), Some(to), None) = (
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
    ) else {
        return Err("`tcp <address>:<port> to <address>:<port>`".to_owned());
    };
    let listen: SocketAddr = listen
        .parse()
        .map_err(|_| format!("`{listen}`: an address and a port to listen on"))?;
    let to: SocketAddr = to
        .parse()
        .map_err(|_| format!("`{to}`: an inside address and a port"))?;
    if listen.ip().is_multicast() || crate::packet::embeds_ipv4(listen.ip()) {
        return Err(format!("`{listen}`: a unicast address to listen on"));
    }
    let inside = match to.ip() {
        IpAddr::V4(a) => usable_v4(a),
        IpAddr::V6(a) => usable_v6(a) && !is_link_local(a),
    };
    if !inside || to.port() == 0 {
        return Err(format!(
            "`{to}`: a unicast inside address that is not loopback, and a port"
        ));
    }
    Ok(Forward { listen, to })
}

fn is_link_local(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

/// How the router reaches an inside address, by its own keys: through a port's connected prefix
/// or a static route (the longest match), and through which port.
fn reached_through(map: &BTreeMap<&str, &str>, ip: IpAddr) -> Option<(u8, Option<u32>)> {
    let mut best: Option<(u8, Option<u32>)> = None;
    let mut consider = |len: u8, port: Option<u32>| {
        if best.is_none_or(|(l, _)| len > l) {
            best = Some((len, port));
        }
    };
    let mut connected = Vec::new();
    for (key, value) in map {
        let Some(rest) = key.strip_prefix("port") else {
            continue;
        };
        let Some((n, kind)) = rest.split_once('.') else {
            continue;
        };
        let (Some(n), true) = (port_number(n), kind == "ipv4" || kind == "ipv6") else {
            continue;
        };
        if let Some(p) = Prefix::parse(value).filter(|_| value.contains('/')) {
            connected.push((p, n));
            if p.contains(ip) {
                consider(p.len, Some(n));
            }
        }
    }
    if let Some(routes) = map.get("routes") {
        for route in list(routes) {
            let mut words = route.split_whitespace();
            let Some(dest) = words.next() else { continue };
            let (mut via, mut port, mut tunnel) = (None, None, false);
            while let Some(w) = words.next() {
                match w {
                    "via" => via = words.next().and_then(|v| v.parse::<IpAddr>().ok()),
                    "port" => port = words.next().and_then(port_number),
                    "tunnel" => {
                        tunnel = true;
                        words.next();
                    }
                    _ => {}
                }
            }
            let dest = match dest {
                "default" => match via {
                    Some(IpAddr::V4(_)) => Prefix::parse("0.0.0.0/0"),
                    Some(IpAddr::V6(_)) => Prefix::parse("::/0"),
                    None => None,
                },
                d => Prefix::parse(d),
            };
            let Some(dest) = dest.filter(|d| d.contains(ip)) else {
                continue;
            };
            // The port a route leaves by: its own, a tunnel's (never the uplink's), or the
            // lowest port whose prefix holds its next hop.
            let out = if tunnel {
                None
            } else {
                port.or_else(|| {
                    via.and_then(|v| {
                        connected
                            .iter()
                            .filter(|(p, _)| p.contains(v))
                            .map(|(_, n)| *n)
                            .min()
                    })
                })
            };
            consider(dest.len, out);
        }
    }
    best
}
fn usable_v4(a: Ipv4Addr) -> bool {
    !(a.is_loopback() || a.is_unspecified() || a.is_broadcast() || a.is_multicast())
}

fn usable_v6(a: Ipv6Addr) -> bool {
    !(a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || crate::packet::embeds_ipv4(IpAddr::V6(a)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_uplink_takes_the_next_address_of_each_prefix() {
        let p = pairs(&[
            ("port1.ipv4", "10.255.255.1/30"),
            ("port1.ipv6", "fd00:ff::1/64"),
            ("port1.uplink", "component"),
        ]);
        assert_eq!(uplink_port(&p), Ok(Some(1)));
        let c = Config::from_pairs(&p, 1).unwrap();
        assert_eq!(c.ipv4.unwrap().uplink, Ipv4Addr::new(10, 255, 255, 2));
        assert_eq!(
            c.ipv6.unwrap().uplink,
            "fd00:ff::2".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(c.mac, MacAddr([2, 0x75, 0x70, 0, 0, 1]));
        assert!(c.allow.is_empty(), "nothing goes out by default");
        // The router at .2: the uplink takes .1.
        let p = pairs(&[("port0.ipv4", "192.0.2.2/24")]);
        let c = Config::from_pairs(&p, 0).unwrap();
        assert_eq!(c.ipv4.unwrap().uplink, Ipv4Addr::new(192, 0, 2, 1));
        // A /31 has two addresses, both hosts.
        let p = pairs(&[("port0.ipv4", "192.0.2.7/31")]);
        let c = Config::from_pairs(&p, 0).unwrap();
        assert_eq!(c.ipv4.unwrap().uplink, Ipv4Addr::new(192, 0, 2, 6));
    }

    #[test]
    fn refusals() {
        let base = [("port1.ipv4", "10.255.255.1/30")];
        let with = |k: &str, v: &str| {
            let mut p = pairs(&base);
            p.push((k.to_owned(), v.to_owned()));
            Config::from_pairs(&p, 1)
        };
        assert!(matches!(
            with("uplink.nope", "1"),
            Err(ConfigError::Unknown { .. })
        ));
        assert!(
            with("uplink.ipv4", "10.255.255.1").is_err(),
            "the router's own"
        );
        assert!(
            with("uplink.ipv4", "10.0.0.9").is_err(),
            "outside the prefix"
        );
        assert!(
            with("uplink.ipv6", "fd00::2").is_err(),
            "no IPv6 on the port"
        );
        assert!(with("uplink.allow", "tcp dport").is_err());
        assert!(with("uplink.host-loopback", "127.0.0.1").is_err());
        assert!(with("uplink.host-loopback", "10.1.0.1,10.1.0.2").is_err());
        assert!(with("uplink.dns-ttl", "0s").is_err());
        assert!(with("uplink.max-flows", "0").is_err());
        assert!(with("uplink.trace-refused", "some").is_err());
        assert!(Config::from_pairs(&pairs(&[("port1.ipv4", "10.0.0.1/32")]), 1).is_err());
        assert!(Config::from_pairs(&pairs(&[("port0.ipv4", "10.0.0.1/24")]), 1).is_err());
        assert!(uplink_port(&pairs(&[("port1.uplink", "page")])).is_err());
        assert!(
            uplink_port(&pairs(&[
                ("port1.uplink", "component"),
                ("port2.uplink", "component")
            ]))
            .is_err()
        );
    }

    #[test]
    fn host_loopback_and_rules() {
        let p = pairs(&[
            ("port1.ipv4", "10.255.255.1/30"),
            ("uplink.host-loopback", "198.18.0.1, fd00:ee::1"),
            (
                "uplink.allow",
                "tcp to 198.18.0.1/32 dport 4000, dns, tcp to 198.18.0.1/32 dport 4000",
            ),
        ]);
        let c = Config::from_pairs(&p, 1).unwrap();
        assert_eq!(
            c.host_loopback,
            (
                Some(Ipv4Addr::new(198, 18, 0, 1)),
                Some("fd00:ee::1".parse().unwrap())
            )
        );
        assert_eq!(c.allow.len(), 2, "a repeated rule is kept once");
    }

    #[test]
    fn udp_and_stun_keys() {
        let base = [("port1.ipv4", "10.255.255.1/30")];
        let with = |k: &str, v: &str| {
            let mut p = pairs(&base);
            p.push((k.to_owned(), v.to_owned()));
            Config::from_pairs(&p, 1)
        };
        let c = with("uplink.stun-address", "127.0.0.1,::1").unwrap();
        assert_eq!(
            c.stun_address,
            (Some(Ipv4Addr::LOCALHOST), Some(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(c.stun_port, Some(3478));
        assert_eq!(c.udp_timeout_ns, 30_000_000_000);
        assert_eq!(with("uplink.stun-port", "off").unwrap().stun_port, None);
        assert!(
            with("uplink.stun-port", "53").is_err(),
            "the name service's"
        );
        assert!(with("uplink.stun-port", "0").is_err());
        assert!(with("uplink.udp-timeout", "0s").is_err());
        assert!(with("uplink.stun-address", "10.0.0.1,10.0.0.2").is_err());
        assert!(with("uplink.stun-address", "0.0.0.0").is_err());
    }

    #[test]
    fn prefixes() {
        let p = Prefix::parse("10.0.0.0/8").unwrap();
        assert!(p.contains("10.9.8.7".parse().unwrap()));
        assert!(!p.contains("11.0.0.1".parse().unwrap()));
        assert!(!p.contains("::1".parse().unwrap()));
        assert!(Prefix::parse("10.0.0.0/33").is_none());
        assert!(Prefix::parse("10.0.0.0/").is_none());
        assert!(
            Prefix::parse("::/0")
                .unwrap()
                .contains("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            Prefix::parse("192.0.2.1").unwrap().to_string(),
            "192.0.2.1/32"
        );
    }

    #[test]
    fn a_forward_is_refused_at_configuration_unless_the_router_reaches_it() {
        let with = |forwards: &str, extra: &[(&str, &str)]| {
            let mut p = pairs(&[
                ("port0.ipv4", "10.0.0.254/24"),
                ("port1.ipv4", "10.255.255.1/30"),
                ("port1.uplink", "component"),
                (
                    "routes",
                    "default via 10.255.255.2,10.9.0.0/16 via 10.0.0.9",
                ),
                ("uplink.forwards", forwards),
            ]);
            p.extend(pairs(extra));
            Config::from_pairs(&p, 1)
        };
        let c = with(
            "tcp 127.0.0.1:8080 to 10.0.0.1:80, tcp [::1]:0 to 10.9.3.4:22",
            &[],
        )
        .unwrap();
        assert_eq!(
            c.forwards,
            [
                Forward {
                    listen: "127.0.0.1:8080".parse().unwrap(),
                    to: "10.0.0.1:80".parse().unwrap(),
                },
                Forward {
                    listen: "[::1]:0".parse().unwrap(),
                    to: "10.9.3.4:22".parse().unwrap(),
                },
            ]
        );
        assert_eq!(
            c.forwards[0].to_string(),
            "tcp 127.0.0.1:8080 to 10.0.0.1:80"
        );
        assert!(
            with("", &[]).unwrap().forwards.is_empty(),
            "none by default"
        );
        let refused = |forwards: &str, extra: &[(&str, &str)], words: &str| {
            let e = with(forwards, extra).unwrap_err().to_string();
            assert!(e.contains(words), "{forwards}: {e}");
        };
        // Only the default route, through the uplink, reaches it.
        refused(
            "tcp 127.0.0.1:8080 to 192.0.2.1:80",
            &[],
            "through port 1, the uplink's own",
        );
        // In the uplink's own prefix.
        refused(
            "tcp 127.0.0.1:8080 to 10.255.255.3:80",
            &[],
            "through port 1",
        );
        // The router's own address.
        refused(
            "tcp 127.0.0.1:8080 to 10.0.0.254:80",
            &[],
            "the router's own address",
        );
        // No route at all, and a family the uplink's port has no address of.
        refused(
            "tcp 127.0.0.1:8080 to 192.0.2.1:80",
            &[("routes", "")],
            "no route",
        );
        refused(
            "tcp 127.0.0.1:8080 to [fd00::1]:80",
            &[],
            "port1.ipv6 is not set",
        );
        // Malformed, an inside port 0, loopback inside, a listener twice.
        refused(
            "tcp 127.0.0.1 to 10.0.0.1:80",
            &[],
            "an address and a port to listen on",
        );
        refused(
            "udp 127.0.0.1:53 to 10.0.0.1:53",
            &[],
            "`tcp <address>:<port> to",
        );
        refused("tcp 127.0.0.1:8080 to 10.0.0.1:0", &[], "and a port");
        refused("tcp 127.0.0.1:8080 to 127.0.0.1:80", &[], "not loopback");
        refused(
            "tcp 127.0.0.1:8080 to 10.0.0.1:80,tcp 127.0.0.1:8080 to 10.0.0.2:80",
            &[],
            "listened on twice",
        );
    }
}
