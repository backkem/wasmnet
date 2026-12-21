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
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use support::{built, config, events, field, run_paced, transcript};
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
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
            BODY.len()
        );
        Responder::answering(answer.into_bytes())
    }

    /// A responder that answers every request with `answer`, as it is.
    fn answering(answer: Vec<u8>) -> Responder {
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
                let _ = stream.write_all(&answer);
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

/// A loopback UDP echo on its own thread: it sends every datagram back to its sender and keeps
/// each sender's address.
///
/// It reads without a timeout and is stopped by a datagram of its own. A read with a timeout
/// loses datagrams on Windows: a datagram that arrives as a timed-out receive is given up is
/// never read (Winsock's `SO_RCVTIMEO`: after a timeout the socket's state is indeterminate).
struct Echo {
    addr: SocketAddr,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Echo {
    fn start() -> Echo {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        let addr = socket.local_addr().expect("address");
        let peers = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (seen, stopping) = (peers.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                let got = socket.recv_from(&mut buf);
                if stopping.load(Ordering::SeqCst) {
                    return;
                }
                // An error (an ICMP report of an earlier answer's peer gone) reads nothing.
                if let Ok((n, from)) = got {
                    seen.lock().unwrap().push(from);
                    let _ = socket.send_to(&buf[..n], from);
                }
            }
        });
        Echo {
            addr,
            peers,
            stop,
            thread: Some(thread),
        }
    }

    fn peers(&self) -> Vec<SocketAddr> {
        self.peers.lock().unwrap().clone()
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The datagram that ends the echo's read.
        std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.send_to(b"stop", self.addr))
            .expect("stop the echo");
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The echo the UDP tests below rely on answers every datagram, wherever it falls against its
/// reads: 700 datagrams from one loopback socket, each answered before the next, at gaps of 5 to
/// 7 ms (past the 5 ms read timeout the echo once had, which lost one in a few hundred on
/// Windows and failed the uplink's UDP tests now and then).
#[test]
fn the_echo_answers_every_datagram() {
    let echo = Echo::start();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let mut buf = [0u8; 16];
    for i in 0u32..700 {
        std::thread::sleep(Duration::from_micros(5000 + u64::from(i % 5) * 500));
        socket.send_to(&i.to_be_bytes(), echo.addr).expect("send");
        let answer = socket.recv_from(&mut buf);
        assert!(
            matches!(answer, Ok((4, from)) if from == echo.addr && buf[..4] == i.to_be_bytes()),
            "datagram {i}: {answer:?}"
        );
    }
    assert_eq!(echo.peers().len(), 700);
}

#[test]
fn udp_reaches_a_loopback_echo_and_back() {
    let echo = Echo::start();
    let port = echo.addr.port().to_string();
    let host = host();
    let b = built();
    let mut network = Network::new(&host, 1);
    let client = network
        .device_with_config(
            "client",
            &host.load(b.path("node-udp-echo-client")).expect("load"),
            config(&[
                ("ipv4", "10.0.0.10/24"),
                ("ipv4-gateway", "10.0.0.1"),
                ("app.udp-echo-client.target", INSIDE),
                ("app.udp-echo-client.port", &port),
                ("app.udp-echo-client.count", "3"),
                ("app.udp-echo-client.interval", "50ms"),
                ("app.udp-echo-client.timeout", "2s"),
            ]),
        )
        .expect("client");
    let mut options = DeviceOptions::default();
    options.ext.set(loopback_grant());
    let rule = format!("udp to {INSIDE}/32 dport {port}");
    let r0 = network
        .device_with_options(
            "r0",
            &host.load(b.path("router-uplink")).expect("load"),
            r0_config(&rule).into_iter().collect(),
            options,
        )
        .expect("r0");
    network
        .link(client.port(0), r0.port(0))
        .expect("link")
        .latency(100_000);
    assert!(
        run_paced(&mut network, app_exited, Duration::from_secs(20)),
        "the client did not finish\n{}",
        transcript(&network.journal())
    );
    let journal = network.journal();
    let log = transcript(&journal);
    let exit = events(&journal, "client", "app-exit");
    assert_eq!(field(&exit[0], "status"), "ok", "{log}");
    let peers = echo.peers();
    assert_eq!(peers.len(), 3, "{log}");
    assert!(
        peers.iter().all(|p| *p == peers[0]),
        "one inside socket, one host socket: {peers:?}"
    );
    let opened = events(&journal, "r0", "uplink-flow-opened");
    assert_eq!(field(&opened[0], "proto"), "udp", "{log}");
}

const CLIENT_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x10];
/// The router's port 0 MAC: its default base, plus 0.
const R0_MAC: [u8; 6] = [2, 0x52, 0, 0, 0, 0];

/// A UDP datagram from the client's address and port 40000 to `dst`, as a frame on its cable.
fn from_client(dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let IpAddr::V4(d) = dst.ip() else {
        panic!("IPv4 only")
    };
    let mut frame = Vec::new();
    etherparse::PacketBuilder::ethernet2(CLIENT_MAC, R0_MAC)
        .ipv4([10, 0, 0, 10], d.octets(), 64)
        .udp(40000, dst.port())
        .write(&mut frame, payload)
        .expect("frame");
    frame
}

/// A STUN Binding request (RFC 8489) with transaction id `tid`.
fn binding_request(tid: [u8; 12]) -> Vec<u8> {
    let mut m = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    m.extend_from_slice(&tid);
    m
}

/// The IPv4 XOR-MAPPED-ADDRESS of a Binding success response.
fn mapped(msg: &[u8]) -> Option<SocketAddr> {
    if msg.get(..2)? != [1, 1] || msg.get(20..22)? != [0, 0x20] || *msg.get(25)? != 1 {
        return None;
    }
    let port = u16::from_be_bytes([msg[26], msg[27]]) ^ 0x2112;
    let x: [u8; 4] = msg.get(28..32)?.try_into().ok()?;
    let a = u32::from_be_bytes(x) ^ 0x2112_a442;
    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a)), port))
}

#[test]
fn stun_answers_with_the_host_socket_two_destinations_share() {
    let (one, two) = (Echo::start(), Echo::start());
    let host = host();
    let b = built();
    let mut network = Network::new(&host, 1);
    let client = network
        .device_with_config(
            "client",
            &host.load(b.path("node-udp-echo-server")).expect("load"),
            config(&[
                ("mac", "02:00:00:00:00:10"),
                ("ipv4", "10.0.0.10/24"),
                ("ipv4-gateway", "10.0.0.1"),
            ]),
        )
        .expect("client");
    let mut options = DeviceOptions::default();
    options.ext.set(loopback_grant());
    let mut r0_cfg = r0_config("udp");
    r0_cfg.push(("uplink.stun-address".to_owned(), "127.0.0.1".to_owned()));
    let r0 = network
        .device_with_options(
            "r0",
            &host.load(b.path("router-uplink")).expect("load"),
            r0_cfg.into_iter().collect(),
            options,
        )
        .expect("r0");
    network
        .link(client.port(0), r0.port(0))
        .expect("link")
        .latency(100_000);
    // From one inside socket (10.0.0.10:40000): a Binding request to the uplink, then a
    // datagram to each echo.
    let tid = [9u8; 12];
    let stun_server: SocketAddr = "10.255.255.2:3478".parse().unwrap();
    let to = |e: &Echo| SocketAddr::new(INSIDE.parse().unwrap(), e.addr.port());
    for (at, frame) in [
        (1_000_000, from_client(stun_server, &binding_request(tid))),
        (2_000_000, from_client(to(&one), b"to one")),
        (3_000_000, from_client(to(&two), b"to two")),
    ] {
        network
            .add_op(
                wasmnet_host::sim::Op::inject(client.port(0), frame),
                wasmnet_host::sim::Placement::StartOf(at),
            )
            .expect("inject");
    }
    let answered = |n: &Network| {
        support::datagrams_from(&n.frames(), r0.port(0))
            .iter()
            .filter(|d| d.dst_port == 40000)
            .count()
            >= 3
    };
    assert!(
        run_paced(&mut network, answered, Duration::from_secs(20)),
        "no answers\n{}",
        transcript(&network.journal())
    );
    let back: Vec<_> = support::datagrams_from(&network.frames(), r0.port(0))
        .into_iter()
        .filter(|d| d.dst_port == 40000)
        .collect();
    let stun = back
        .iter()
        .find_map(|d| mapped(&d.payload))
        .expect("a Binding response");
    assert_eq!(
        stun.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "uplink.stun-address"
    );
    assert!(back.iter().any(|d| d.payload == b"to one"));
    assert!(back.iter().any(|d| d.payload == b"to two"));
    // Endpoint-independent mapping: both echoes saw the one host socket the answer named.
    assert_eq!(one.peers(), [stun], "{:?}", two.peers());
    assert_eq!(two.peers(), [stun]);
}

#[test]
fn a_chunked_answer_is_read_through_the_uplink() {
    // The body in four chunks, one with an extension, then a trailer: what a server that does not
    // know its length ahead sends.
    let answer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
        5\r\nhello\r\n2;ext=1\r\n, \r\n6\r\ninside\r\n0\r\nTrailer-Field: x\r\n\r\n";
    let responder = Responder::answering(answer.to_vec());
    let port = responder.addr.port();
    let host = host();
    let url = format!("http://{INSIDE}:{port}/chunked");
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
    // Hashed as the same body with a length is (FNV-1a 64).
    let fnv = BODY.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    assert_eq!(field(&done[0], "body-fnv"), format!("{fnv:016x}"), "{log}");
    assert!(
        events(&journal, "client", "http-get-error").is_empty(),
        "{log}"
    );
}
