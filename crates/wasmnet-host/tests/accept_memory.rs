//! What a device with the netstack keeps for the TCP connections it has served.
//!
//! `http-get` clients make one connection per request to `http-server`, directly or through
//! `http-lb` (a proxy: it accepts each request and connects to the server for it, as a router of
//! names does); each client a burst of requests at its own start, on the network's clock. The
//! devices' linear memory and the netstack's live sockets are read after each burst.
//!
//! Needs `wac` and `wasm-tools` on `PATH` (see `support`).

mod support;

use support::{built, config};
use wasmnet_host::{DeviceId, Network};

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;

const KEPT: [&str; 6] = [
    "tcp-accepted",
    "tcp-connects",
    "tcp-open",
    "tcp-orphans",
    "tcp-orphans-reaped",
    "tcp-resets",
];

fn counters(network: &mut Network, dev: DeviceId) -> String {
    let all = network.counters(dev).unwrap().unwrap_or_default();
    all.into_iter()
        .filter(|(k, _)| KEPT.contains(&k.as_str()))
        .map(|(k, v)| format!("{}={v}", k.trim_start_matches("tcp-")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A burst: `repeat` requests `interval` apart from `start`.
#[derive(Clone, Copy)]
struct Burst {
    start: u64,
    interval: u64,
    repeat: u64,
}

impl Burst {
    fn end(&self) -> u64 {
        self.start + self.repeat * self.interval
    }
}

/// Each burst a client of its own; through the proxy or not. After each burst, `settle` later:
/// one line per device that serves (`server`, and `lb` through the proxy).
fn served(bursts: &[Burst], proxy: bool, settle: u64) -> Vec<String> {
    let b = built();
    let mut network = Network::new(&b.host, 7);
    let ports = (bursts.len() + 2).to_string();
    let sw = network
        .device_with_config("sw", &b.load("switch"), config(&[("ports", &ports)]))
        .unwrap();
    let server = network
        .device_with_config(
            "server",
            &b.load("node-http-server"),
            config(&[
                ("mac", "02:00:00:00:00:01"),
                ("ipv4", "10.0.0.1/24"),
                ("app.http-server.listen", "0.0.0.0:80"),
            ]),
        )
        .unwrap();
    let mut serving = vec![("server", server)];
    let mut devices = vec![server];
    let mut url = "http://10.0.0.1/";
    if proxy {
        let lb = network
            .device_with_config(
                "lb",
                &b.load("node-http-lb"),
                config(&[
                    ("mac", "02:00:00:00:00:02"),
                    ("ipv4", "10.0.0.2/24"),
                    ("app.http-lb.listen", "0.0.0.0:80"),
                    ("app.http-lb.backend.web", "10.0.0.1:80"),
                    ("app.http-lb.health.path", "/"),
                    ("app.http-lb.health.interval", "100000s"),
                ]),
            )
            .unwrap();
        serving.push(("lb", lb));
        devices.push(lb);
        url = "http://10.0.0.2/";
    }
    for (i, burst) in bursts.iter().enumerate() {
        let (start, every, repeat) = (
            format!("{}ms", burst.start / MS),
            format!("{}ms", burst.interval / MS),
            burst.repeat.to_string(),
        );
        let client = network
            .device_with_config(
                &format!("client-{i}"),
                &b.load("node-http-get"),
                config(&[
                    ("mac", &format!("02:00:00:00:01:{i:02x}")),
                    ("ipv4", &format!("10.0.0.{}/24", 10 + i)),
                    ("app.http-get.url", url),
                    ("app.http-get.start", &start),
                    ("app.http-get.interval", &every),
                    ("app.http-get.repeat", &repeat),
                    ("app.http-get.quiet", "true"),
                ]),
            )
            .unwrap();
        devices.push(client);
    }
    for (i, dev) in devices.into_iter().enumerate() {
        network
            .link(dev.port(0), sw.port(i as u32))
            .unwrap()
            .latency(50_000);
    }
    let mut lines = Vec::new();
    let mut done = 0;
    for burst in bursts {
        network.run_until(burst.end() + settle).unwrap();
        done += burst.repeat;
        for (name, dev) in &serving {
            lines.push(format!(
                "after {done}: {name} {} KiB; {}",
                network.cost_of(name).memory / 1024,
                counters(&mut network, *dev)
            ));
        }
    }
    lines
}

/// `n` bursts of `repeat` requests `interval` apart, a burst every `every`.
fn bursts(n: u64, repeat: u64, interval: u64, every: u64) -> Vec<Burst> {
    (0..n)
        .map(|k| Burst {
            start: 100 * MS + k * every,
            interval,
            repeat,
        })
        .collect()
}

/// Not a check: what the server (and the proxy) hold for connections fast and slow, and whether
/// what TIME-WAIT held is used again once it is let go.
#[test]
#[ignore]
fn measure_accepted_connections() {
    let cases: [(&str, Vec<Burst>, bool, u64); 5] = [
        (
            "1000, 5 ms apart, direct",
            bursts(1, 1000, 5 * MS, 1),
            false,
            0,
        ),
        (
            "40 one at a time, 12 s apart, direct",
            bursts(5, 8, 12 * SECOND, 96 * SECOND),
            false,
            0,
        ),
        (
            "five bursts of 40, 5 ms apart, 30 s between, direct",
            bursts(5, 40, 5 * MS, 30 * SECOND),
            false,
            15 * SECOND,
        ),
        (
            "40 one at a time, 12 s apart, through the proxy",
            bursts(5, 8, 12 * SECOND, 96 * SECOND),
            true,
            0,
        ),
        (
            "five bursts of 40, 5 ms apart, 30 s between, through the proxy",
            bursts(5, 40, 5 * MS, 30 * SECOND),
            true,
            15 * SECOND,
        ),
    ];
    for (label, bursts, proxy, settle) in cases {
        println!("{label}:");
        for line in served(&bursts, proxy, settle) {
            println!("  {line}");
        }
    }
}

/// The memory (KiB) in each line of `lines` for `name`.
fn memory_of(lines: &[String], name: &str) -> Vec<u64> {
    lines
        .iter()
        .filter_map(|l| {
            let rest = l.split_once(": ")?.1.strip_prefix(name)?;
            rest.trim_start().split(' ').next()?.parse().ok()
        })
        .collect()
}

/// A socket the device closed first stays through TIME-WAIT with its buffers (64 KiB each way
/// by default), and is let go after it: memory grows with the connections in TIME-WAIT at once
/// and is used again by the next ones. One at a time, 12 s apart (TIME-WAIT is 10 s), the
/// server's and the proxy's memory stay where they were after the first eight; five bursts of
/// 40, 30 s apart, stay within one socket's buffers of the first burst's.
#[test]
fn memory_follows_the_connections_in_time_wait_and_is_used_again() {
    const ONE_SOCKET_KIB: u64 = 128;
    let slow = served(&bursts(3, 8, 12 * SECOND, 96 * SECOND), true, 0);
    for name in ["server", "lb"] {
        let m = memory_of(&slow, name);
        assert_eq!(m.len(), 3, "{slow:#?}");
        assert!(
            m.iter().all(|k| *k == m[0]),
            "{name} grew one at a time: {m:?}"
        );
    }
    let fast = served(&bursts(4, 40, 5 * MS, 30 * SECOND), true, 15 * SECOND);
    for name in ["server", "lb"] {
        let m = memory_of(&fast, name);
        assert_eq!(m.len(), 4, "{fast:#?}");
        assert!(
            m.iter().all(|k| *k <= m[0] + ONE_SOCKET_KIB),
            "{name} did not use again what TIME-WAIT let go: {m:?}"
        );
        // And the first burst did hold its connections through TIME-WAIT: well above the slow.
        let rest = memory_of(&slow, name)[0];
        assert!(
            m[0] >= rest + 20 * ONE_SOCKET_KIB,
            "{name}: {m:?} against {rest}"
        );
    }
    assert!(fast.iter().all(|l| l.ends_with("orphans=0")), "{fast:#?}");
}
