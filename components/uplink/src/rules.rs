//! Who may go out: the uplink's egress rules.
//!
//! The syntax is the router's allow rules' (`docs/design/nat.md`), with one protocol more:
//!
//! ```text
//! <any|tcp|udp|dns> [from <prefix>] [to <prefix>] [dport <port>|<low>-<high>]
//! ```
//!
//! A flow goes out when a rule matches its protocol, its inside source address, its destination
//! address as the inside sent it, and its destination port. `dns` lets a source ask the uplink's
//! name service (the host's lookup) and takes `from` only. `any` matches all three. No rule, no
//! way out: the list is empty by default. Prefixes are IPv4 or IPv6, and a rule with one only
//! matches that family.

use std::fmt;
use std::net::IpAddr;

use crate::config::Prefix;

/// A rule's protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Any,
    Tcp,
    Udp,
    Dns,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Any => "any",
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Dns => "dns",
        }
    }
}

/// One egress rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub proto: Proto,
    pub from: Option<Prefix>,
    pub to: Option<Prefix>,
    /// Destination ports, inclusive.
    pub dport: Option<(u16, u16)>,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.proto.name())?;
        if let Some(p) = self.from {
            write!(f, " from {p}")?;
        }
        if let Some(p) = self.to {
            write!(f, " to {p}")?;
        }
        match self.dport {
            Some((lo, hi)) if lo == hi => write!(f, " dport {lo}"),
            Some((lo, hi)) => write!(f, " dport {lo}-{hi}"),
            None => Ok(()),
        }
    }
}

/// What asks to go out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    Tcp {
        src: IpAddr,
        dst: IpAddr,
        dport: u16,
    },
    Udp {
        src: IpAddr,
        dst: IpAddr,
        dport: u16,
    },
    Dns {
        src: IpAddr,
    },
}

impl Rule {
    /// Whether the rule lets `ask` out.
    pub fn matches(&self, ask: Ask) -> bool {
        let (proto, src, dst, dport) = match ask {
            Ask::Tcp { src, dst, dport } => (Proto::Tcp, src, Some(dst), Some(dport)),
            Ask::Udp { src, dst, dport } => (Proto::Udp, src, Some(dst), Some(dport)),
            Ask::Dns { src } => (Proto::Dns, src, None, None),
        };
        if self.proto != Proto::Any && self.proto != proto {
            return false;
        }
        if self.from.is_some_and(|p| !p.contains(src)) {
            return false;
        }
        match (self.to, dst) {
            (Some(p), Some(d)) if !p.contains(d) => return false,
            (Some(_), None) => return false,
            _ => {}
        }
        match (self.dport, dport) {
            (Some((lo, hi)), Some(p)) => (lo..=hi).contains(&p),
            (Some(_), None) => false,
            _ => true,
        }
    }
}

/// Whether any of `rules` lets `ask` out.
pub fn allowed(rules: &[Rule], ask: Ask) -> bool {
    rules.iter().any(|r| r.matches(ask))
}

/// Whether `src` may send UDP anywhere at all: a rule for `udp` or `any` whose `from` holds it,
/// whatever its destination. The uplink's STUN answer (which sends nothing out but opens a host
/// socket for `src`) asks this.
pub fn may_send_udp(rules: &[Rule], src: IpAddr) -> bool {
    rules.iter().any(|r| {
        matches!(r.proto, Proto::Udp | Proto::Any) && r.from.is_none_or(|p| p.contains(src))
    })
}

/// Parses one rule. The error says what was expected.
pub fn parse_rule(text: &str) -> Result<Rule, String> {
    let mut words = text.split_whitespace();
    let proto = match words.next() {
        Some("any") => Proto::Any,
        Some("tcp") => Proto::Tcp,
        Some("udp") => Proto::Udp,
        Some("dns") => Proto::Dns,
        _ => return Err(
            "a rule: <any|tcp|udp|dns> [from <prefix>] [to <prefix>] [dport <port>|<low>-<high>]"
                .to_owned(),
        ),
    };
    let mut rule = Rule {
        proto,
        from: None,
        to: None,
        dport: None,
    };
    while let Some(word) = words.next() {
        let value = words
            .next()
            .ok_or_else(|| format!("a value after `{word}`"))?;
        match word {
            "from" if rule.from.is_none() => {
                rule.from = Some(Prefix::parse(value).ok_or("a prefix after `from`")?);
            }
            "to" if rule.to.is_none() => {
                rule.to = Some(Prefix::parse(value).ok_or("a prefix after `to`")?);
            }
            "dport" if rule.dport.is_none() => {
                let range = match value.split_once('-') {
                    Some((lo, hi)) => (lo.parse().ok(), hi.parse().ok()),
                    None => (value.parse().ok(), value.parse().ok()),
                };
                match range {
                    (Some(lo), Some(hi)) if 0 < lo && lo <= hi => rule.dport = Some((lo, hi)),
                    _ => {
                        return Err(
                            "a port 1..=65535 or a range <low>-<high> after `dport`".to_owned()
                        );
                    }
                }
            }
            _ => return Err(format!("`from`, `to` or `dport` once each, not `{word}`")),
        }
    }
    if rule.proto == Proto::Dns && (rule.to.is_some() || rule.dport.is_some()) {
        return Err("`dns` takes `from` only".to_owned());
    }
    if rule.dport.is_some() && rule.proto == Proto::Any {
        return Err("`dport` needs `tcp` or `udp`".to_owned());
    }
    if let (Some(f), Some(t)) = (rule.from, rule.to)
        && f.addr.is_ipv4() != t.addr.is_ipv4()
    {
        return Err("`from` and `to` of one family".to_owned());
    }
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn nothing_goes_out_without_a_rule() {
        let ask = Ask::Tcp {
            src: ip("10.0.0.5"),
            dst: ip("198.51.100.7"),
            dport: 443,
        };
        assert!(!allowed(&[], ask));
        assert!(!allowed(
            &[],
            Ask::Dns {
                src: ip("10.0.0.5")
            }
        ));
    }

    #[test]
    fn rules_match_their_parts() {
        let r = parse_rule("tcp from 10.0.0.0/24 to 198.51.100.0/24 dport 443").unwrap();
        let tcp = |src, dst, dport| Ask::Tcp {
            src: ip(src),
            dst: ip(dst),
            dport,
        };
        assert!(r.matches(tcp("10.0.0.5", "198.51.100.7", 443)));
        assert!(!r.matches(tcp("10.0.1.5", "198.51.100.7", 443)));
        assert!(!r.matches(tcp("10.0.0.5", "198.51.101.7", 443)));
        assert!(!r.matches(tcp("10.0.0.5", "198.51.100.7", 80)));
        assert!(!r.matches(Ask::Udp {
            src: ip("10.0.0.5"),
            dst: ip("198.51.100.7"),
            dport: 443
        }));
        let any = parse_rule("any from 10.0.0.0/24").unwrap();
        assert!(any.matches(Ask::Dns {
            src: ip("10.0.0.9")
        }));
        assert!(any.matches(tcp("10.0.0.9", "203.0.113.1", 1)));
        assert!(
            !any.matches(tcp("fd00::9", "2001:db8::1", 1)),
            "the other family"
        );
        let v6 = parse_rule("udp to ::/0 dport 3478-3479").unwrap();
        assert!(!v6.matches(Ask::Udp {
            src: ip("10.0.0.5"),
            dst: ip("192.0.2.1"),
            dport: 3478
        }));
        assert!(v6.matches(Ask::Udp {
            src: ip("fd00::5"),
            dst: ip("2001:db8::1"),
            dport: 3479
        }));
        let dns = parse_rule("dns from fd00::/8").unwrap();
        assert!(dns.matches(Ask::Dns { src: ip("fd00::5") }));
        assert!(!dns.matches(tcp("fd00::5", "2001:db8::1", 53)));
    }

    #[test]
    fn malformed_rules_are_refused() {
        for bad in [
            "",
            "icmp",
            "tcp dport",
            "tcp dport 0",
            "tcp dport 9-8",
            "tcp from 10.0.0.0/33",
            "tcp from 10.0.0.0/8 from 10.0.0.0/8",
            "dns to 10.0.0.0/8",
            "dns dport 53",
            "any dport 1",
            "tcp from 10.0.0.0/8 to ::/0",
            "tcp sport 1",
        ] {
            assert!(parse_rule(bad).is_err(), "{bad:?}");
        }
    }

    proptest! {
        /// A rule written back parses to itself.
        #[test]
        fn a_rule_round_trips(
            proto in 0..3u8, from in proptest::option::of((any::<[u8; 4]>(), 0..=32u8)),
            to in proptest::option::of((any::<[u8; 4]>(), 0..=32u8)),
            dport in proptest::option::of((1..=65535u16, 0..100u16)),
        ) {
            let proto = [Proto::Tcp, Proto::Udp, Proto::Any][proto as usize];
            let dport = if proto == Proto::Any { None } else { dport.map(|(lo, d)| (lo, lo.saturating_add(d))) };
            let rule = Rule {
                proto,
                from: from.map(|(a, len)| Prefix { addr: IpAddr::from(a), len }),
                to: to.map(|(a, len)| Prefix { addr: IpAddr::from(a), len }),
                dport,
            };
            prop_assert_eq!(parse_rule(&rule.to_string()), Ok(rule));
        }
    }
}
