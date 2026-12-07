//! The router's uplink (`router-uplink`, `docs/design/uplink.md`): a way out of the network to the
//! host's own sockets, at one edge.
//!
//! ```text
//! client (netstack + http-get) ── r0 (router-uplink) ═ host sockets ═ responder on 127.0.0.1
//! 10.0.0.10                       10.0.0.1 │ port 1, the uplink's: 10.255.255.1/30
//! ```
//!
//! The client opens an ordinary TCP connection to `198.18.0.1`, which `uplink.host-loopback`
//! maps to the host's `127.0.0.1`, and reads a loopback responder's answer, through the router.
//! Real input enters through the uplink, so these runs are paced by the wall clock (virtual time
//! no faster than real time, woken by the network's outside waker) and are not replays of their
//! seeds. The refusals are checked too: the plain router has no way out, a grant is deny by
//! default, the egress rules are empty by default, and only a host with sockets serves them, to
//! a granted device. Loopback only.
//!
//! Needs `wac` and `wasm-tools` on `PATH` (see `support`).

mod support;

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Wake, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use support::{built, config, events, field, transcript};
use wasmnet_host::{DeviceOptions, Host, HostSockets, Network};

/// A loopback TCP responder on its own thread: it answers every request with `BODY`.
struct Responder {
    addr: SocketAddr,
    /// The first line of every request it got.
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

const BODY: &str = "hello, inside";

impl Responder {
    fn start() -> Responder {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, stopping) = (requests.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => return,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&request);
                seen.lock()
                    .unwrap()
                    .push(text.lines().next().unwrap_or_default().to_owned());
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                    BODY.len()
                );
                let _ = stream.write_all(answer.as_bytes());
                let _ = stream.flush();
            }
        });
        Responder {
            addr,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The embedder's waker: a flag and a condition variable.
#[derive(Default)]
struct Woken {
    flag: Mutex<bool>,
    cv: Condvar,
}

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        *self.flag.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

/// Runs `network` paced by the wall clock until `done` says so, or `limit` passed: virtual time
/// never runs ahead of real time, and a device woken by real I/O runs at once.
fn run_paced(network: &mut Network, done: impl Fn(&Network) -> bool, limit: Duration) -> bool {
    let woken = Arc::new(Woken::default());
    network.set_outside_waker(Some(Waker::from(woken.clone())));
    let start = Instant::now();
    loop {
        let real = start.elapsed().as_nanos() as u64;
        network.woken_outside();
        network
            .run_until(real.max(network.now()))
            .unwrap_or_else(|e| panic!("{e}\n{}", transcript(&network.journal())));
        if done(network) {
            network.set_outside_waker(None);
            return true;
        }
        if start.elapsed() > limit {
            network.set_outside_waker(None);
            return false;
        }
        let now = start.elapsed().as_nanos() as u64;
        let wait = network
            .next_event_time()
            .map_or(Duration::from_millis(20), |t| {
                Duration::from_nanos(t.saturating_sub(now))
            })
            .min(Duration::from_millis(20));
        let mut flag = woken.flag.lock().unwrap();
        if !*flag {
            flag = woken.cv.wait_timeout(flag, wait).unwrap().0;
        }
        *flag = false;
    }
}

fn app_exited(network: &Network) -> bool {
    !events(&network.journal(), "client", "app-exit").is_empty()
}

const INSIDE: &str = "198.18.0.1";

/// The router-uplink's config: the LAN on port 0, the uplink behind port 1, its default route,
/// `198.18.0.1` mapped to the host's loopback, and `allow` as its egress rules.
fn r0_config(allow: &str) -> Vec<(String, String)> {
    let mut c = vec![
        ("port0.ipv4", "10.0.0.1/24"),
        ("port1.ipv4", "10.255.255.1/30"),
        ("port1.uplink", "component"),
        ("routes", "default via 10.255.255.2"),
        ("uplink.host-loopback", INSIDE),
    ];
    if !allow.is_empty() {
        c.push(("uplink.allow", allow));
    }
    c.into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// A host that may grant its sockets.
fn host() -> Host {
    Host::builder().host_sockets(true).build().expect("host")
}

fn loopback_grant() -> HostSockets {
    HostSockets::new().allow(IpAddr::V4(Ipv4Addr::LOCALHOST), 32)
}

/// The client and `r0` (whose component and grant are given), cabled, with the client fetching
/// `url` (and resolving through `dns`, if given).
fn network<'h>(
    host: &'h Host,
    r0: &str,
    r0_config: Vec<(String, String)>,
    grant: Option<HostSockets>,
    url: &str,
    dns: Option<&str>,
) -> wasmnet_host::Result<Network<'h>> {
    let b = built();
    let mut network = Network::new(host, 1);
    let mut client = vec![
        ("ipv4", "10.0.0.10/24"),
        ("ipv4-gateway", "10.0.0.1"),
        ("app.http-get.url", url),
    ];
    if let Some(d) = dns {
        client.push(("dns", d));
    }
    let client = network.device_with_config(
        "client",
        &host.load(b.path("node-http-get")).expect("load"),
        config(&client),
    )?;
    let mut options = DeviceOptions::default();
    if let Some(g) = grant {
        options.ext.set(g);
    }
    let r0 = network.device_with_options(
        "r0",
        &host.load(b.path(r0)).expect("load"),
        r0_config.into_iter().collect(),
        options,
    )?;
    network
        .link(client.port(0), r0.port(0))
        .expect("link")
        .latency(100_000);
    Ok(network)
}

#[test]
fn uplink_reaches_loopback() {
    let responder = Responder::start();
    let port = responder.addr.port();
    let host = host();
    let url = format!("http://{INSIDE}:{port}/hello");
    let rule = format!("tcp to {INSIDE}/32 dport {port}");
    let mut network = network(
        &host,
        "router-uplink",
        r0_config(&rule),
        Some(loopback_grant()),
        &url,
        None,
    )
    .expect("network");
    assert!(
        run_paced(&mut network, app_exited, Duration::from_secs(20)),
        "the client did not finish\n{}",
        transcript(&network.journal())
    );
    let journal = network.journal();
    let log = transcript(&journal);
    let done = events(&journal, "client", "http-get-done");
    assert_eq!(done.len(), 1, "{log}");
    assert_eq!(field(&done[0], "status"), "200", "{log}");
    assert_eq!(
        field(&done[0], "body-bytes"),
        BODY.len().to_string(),
        "{log}"
    );
    assert_eq!(responder.requests(), ["GET /hello HTTP/1.1"], "{log}");
    let opened = events(&journal, "r0", "uplink-flow-opened");
    assert_eq!(opened.len(), 1, "{log}");
    assert_eq!(field(&opened[0], "to"), format!("{INSIDE}:{port}"));
    assert_eq!(field(&opened[0], "host"), format!("127.0.0.1:{port}"));
    assert!(events(&journal, "r0", "uplink-refused").is_empty(), "{log}");
    // The image's counters are the router's, then the uplink's.
    let r0 = network.live_device("r0").expect("r0");
    let counters = network
        .counters(r0)
        .expect("counters")
        .expect("the image exports counters");
    let get = |name: &str| counters.iter().find(|(n, _)| n == name).map(|(_, v)| *v);
    assert_eq!(get("uplink-tcp-flows"), Some(1));
    assert!(
        get("p0-rx-frames").is_some(),
        "the router's own counters come first"
    );
}

#[test]
fn the_plain_router_has_no_way_out() {
    let responder = Responder::start();
    let port = responder.addr.port();
    let host = host();
    let url = format!("http://{INSIDE}:{port}/");
    // The same router without the uplink's keys: port 1 has no cable, so its next hop never
    // answers and the client is told the host is unreachable.
    let mut config: Vec<(String, String)> = r0_config("")
        .into_iter()
        .filter(|(k, _)| !k.contains("uplink"))
        .collect();
    config.push(("neighbor.retry".to_owned(), "100ms".to_owned()));
    let mut network = network(&host, "router", config, None, &url, None).expect("the plain router");
    network.run_until_quiescent().expect("run");
    let journal = network.journal();
    let log = transcript(&journal);
    assert!(
        events(&journal, "client", "http-get-done").is_empty(),
        "{log}"
    );
    assert_eq!(
        events(&journal, "client", "http-get-error").len(),
        1,
        "{log}"
    );
    assert!(responder.requests().is_empty());
    // And it refuses the uplink's key, as every key it does not know.
    let refused = self::network(&host, "router", r0_config("tcp"), None, &url, None);
    assert!(refused.is_err(), "the plain router took port1.uplink");
}

#[test]
fn nothing_goes_out_unless_the_rules_and_the_grant_both_let_it() {
    let responder = Responder::start();
    let port = responder.addr.port();
    let host = host();
    let url = format!("http://{INSIDE}:{port}/");
    // No egress rule: the uplink refuses (ICMP administratively prohibited).
    let mut network = network(
        &host,
        "router-uplink",
        r0_config(""),
        Some(loopback_grant()),
        &url,
        None,
    )
    .expect("network");
    assert!(run_paced(&mut network, app_exited, Duration::from_secs(20)));
    let journal = network.journal();
    let refused = events(&journal, "r0", "uplink-refused");
    assert_eq!(
        field(&refused[0], "reason"),
        "no-rule",
        "{}",
        transcript(&journal)
    );
    assert_eq!(events(&journal, "client", "http-get-error").len(), 1);
    // A rule, but a grant that allows nothing: the host refuses the connect.
    let mut network = self::network(
        &host,
        "router-uplink",
        r0_config("tcp"),
        Some(HostSockets::new()),
        &url,
        None,
    )
    .expect("network");
    assert!(run_paced(&mut network, app_exited, Duration::from_secs(20)));
    let journal = network.journal();
    let refused = events(&journal, "r0", "uplink-refused");
    assert_eq!(
        field(&refused[0], "reason"),
        "host-denied",
        "{}",
        transcript(&journal)
    );
    assert_eq!(events(&journal, "client", "http-get-error").len(), 1);
    assert!(responder.requests().is_empty(), "nothing reached the host");
}

#[test]
fn sockets_need_a_host_that_serves_them_and_a_grant() {
    let b = built();
    let plain = Host::new().expect("host");
    let r0 = plain.load(b.path("router-uplink")).expect("load");
    let mut network = Network::new(&plain, 1);
    let mut options = DeviceOptions::default();
    options.ext.set(loopback_grant());
    let e = network
        .device_with_options("r0", &r0, r0_config("tcp").into_iter().collect(), options)
        .expect_err("a host without sockets");
    assert!(e.to_string().contains("HostSockets"), "{e}");
    let host = host();
    let r0 = host.load(b.path("router-uplink")).expect("load");
    let mut network = Network::new(&host, 1);
    let e = network
        .device_with_config("r0", &r0, r0_config("tcp").into_iter().collect())
        .expect_err("no grant");
    assert!(e.to_string().contains("host_sockets(true)"), "{e}");
}

#[test]
fn names_come_from_the_hosts_lookup() {
    let responder = Responder::start();
    let host = host();
    let url = format!("http://localhost:{}/", responder.addr.port());
    let mut network = network(
        &host,
        "router-uplink",
        r0_config("dns from 10.0.0.0/24"),
        Some(loopback_grant().name_lookup(true)),
        &url,
        Some("10.255.255.2"),
    )
    .expect("network");
    let looked_up = |n: &Network| !events(&n.journal(), "r0", "uplink-lookup").is_empty();
    assert!(
        run_paced(&mut network, looked_up, Duration::from_secs(20)),
        "no lookup\n{}",
        transcript(&network.journal())
    );
    let journal = network.journal();
    let lookup = events(&journal, "r0", "uplink-lookup");
    assert_eq!(field(&lookup[0], "name"), "localhost");
    assert!(
        field(&lookup[0], "answers")
            .split(',')
            .any(|a| a == "127.0.0.1"),
        "{}",
        transcript(&journal)
    );
}
