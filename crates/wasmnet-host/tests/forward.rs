//! The uplink's ways in (`uplink.forwards`, `docs/design/uplink.md`): a host connection to a
//! loopback address the uplink listens on, opened inside to a server.
//!
//! ```text
//! client on the host ═ 127.0.0.1:<bound> ═ r0 (router-uplink) ── server (netstack + http-server)
//!                                          10.0.0.1 │ port 1: 10.255.255.1/30   10.0.0.10:80
//! ```
//!
//! The router's uplink listens on the host's loopback address with a port the host picks, says
//! which in its journal, and opens each connection it accepts to `10.0.0.10:80` from its own
//! address; the server answers it as any client. A plain `std` client on the host reads the
//! page. Real input enters through the uplink, so these runs are paced by the wall clock and are
//! not replays of their seeds. Checked too: a grant that names no listener, a forward the inside
//! refuses, a half-close, two connections at once and one kept alive while it idles.
//!
//! Needs `wac` and `wasm-tools` on `PATH` (see `support`).

mod support;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use support::{built, config, events, field, run_paced, transcript};
use wasmnet_host::{DeviceOptions, Host, HostSockets, Network};

const PAGE: &str = "hello, outside\n";
const SERVER: &str = "10.0.0.10";
/// The uplink's own address, from which it opens every forwarded connection.
const UPLINK: &str = "10.255.255.2";

/// A host that may grant its sockets.
fn host() -> Host {
    Host::builder().host_sockets(true).build().expect("host")
}

/// A grant that may listen on any port of the loopback address, and nothing else.
fn listen_grant() -> HostSockets {
    HostSockets::new().listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
}

/// The server and `r0`, cabled: the uplink forwards `forward` and holds `grant`.
fn network<'h>(host: &'h Host, forward: &str, grant: HostSockets) -> Network<'h> {
    let b = built();
    let mut network = Network::new(host, 1);
    let server = network
        .device_with_config(
            "server",
            &host.load(b.path("node-http-server")).expect("load"),
            config(&[
                ("ipv4", "10.0.0.10/24"),
                ("ipv4-gateway", "10.0.0.1"),
                ("app.http-server.listen", "0.0.0.0:80"),
                ("app.http-server.route.index.path", "/"),
                ("app.http-server.route.index.body", PAGE),
            ]),
        )
        .expect("server");
    let mut options = DeviceOptions::default();
    options.ext.set(grant);
    let r0 = network
        .device_with_options(
            "r0",
            &host.load(b.path("router-uplink")).expect("load"),
            config(&[
                ("port0.ipv4", "10.0.0.1/24"),
                ("port1.ipv4", "10.255.255.1/30"),
                ("port1.uplink", "component"),
                ("routes", "default via 10.255.255.2"),
                ("uplink.forwards", forward),
            ]),
            options,
        )
        .expect("r0");
    network
        .link(server.port(0), r0.port(0))
        .expect("link")
        .latency(100_000);
    network
}

/// Runs `network` until the forward's listener is up, and the address it bound.
fn listening(network: &mut Network) -> SocketAddr {
    let up = |n: &Network| {
        let j = n.journal();
        !events(&j, "r0", "uplink-forward-listening").is_empty()
            && !events(&j, "server", "http-listening").is_empty()
    };
    assert!(
        run_paced(network, up, Duration::from_secs(20)),
        "no listener\n{}",
        transcript(&network.journal())
    );
    let j = network.journal();
    let up = events(&j, "r0", "uplink-forward-listening");
    field(&up[0], "listen").parse().expect("an address")
}

/// What a client said it got, or why it failed.
type Outcome = Result<Vec<String>, String>;

/// A client on the host on its own thread, which `talk` drives; its outcome once it returns.
struct Client {
    outcome: Arc<Mutex<Option<Outcome>>>,
    thread: Option<JoinHandle<()>>,
}

impl Client {
    fn start(
        at: SocketAddr,
        talk: impl FnOnce(&mut TcpStream) -> std::io::Result<Vec<String>> + Send + 'static,
    ) -> Client {
        let outcome = Arc::new(Mutex::new(None));
        let out = outcome.clone();
        let thread = std::thread::spawn(move || {
            let got = TcpStream::connect_timeout(&at, Duration::from_secs(5)).and_then(|mut s| {
                s.set_read_timeout(Some(Duration::from_secs(15)))?;
                talk(&mut s)
            });
            *out.lock().unwrap() = Some(got.map_err(|e| e.to_string()));
        });
        Client {
            outcome,
            thread: Some(thread),
        }
    }

    fn done(&self) -> bool {
        self.outcome.lock().unwrap().is_some()
    }

    fn outcome(&mut self) -> Outcome {
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.outcome.lock().unwrap().clone().expect("finished")
    }
}

/// Runs `network` until every client finished, then their outcomes.
fn run_clients(network: &mut Network, clients: &mut [Client]) -> Vec<Outcome> {
    let finished = run_paced(
        network,
        |_| clients.iter().all(Client::done),
        Duration::from_secs(30),
    );
    assert!(
        finished,
        "a client did not finish\n{}",
        transcript(&network.journal())
    );
    clients.iter_mut().map(Client::outcome).collect()
}

/// One request for `/` on `s`, and its answer: the head, then exactly the body its
/// `Content-Length` names.
fn get(s: &mut TcpStream, close: bool) -> std::io::Result<String> {
    let connection = if close { "close" } else { "keep-alive" };
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: {connection}\r\n\r\n"
    )?;
    read_answer(s)
}

fn read_answer(s: &mut TcpStream) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte)? == 0 {
            return Err(std::io::Error::other(format!(
                "closed after {:?}",
                String::from_utf8_lossy(&head)
            )));
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| std::io::Error::other(format!("no length in {head:?}")))?;
    let mut body = vec![0u8; length];
    s.read_exact(&mut body)?;
    Ok(format!("{head}{}", String::from_utf8_lossy(&body)))
}

#[test]
fn a_host_connection_reaches_the_inside_server() {
    let host = host();
    let mut network = network(
        &host,
        &format!("tcp 127.0.0.1:0 to {SERVER}:80"),
        listen_grant(),
    );
    let at = listening(&mut network);
    assert!(at.ip().is_loopback() && at.port() != 0, "{at}");
    let mut clients = [Client::start(at, |s| {
        let answer = get(s, true)?;
        // The server closes after its answer.
        let mut rest = Vec::new();
        s.read_to_end(&mut rest)?;
        Ok(vec![answer, s.local_addr()?.to_string()])
    })];
    let outcome = run_clients(&mut network, &mut clients);
    let journal = network.journal();
    let log = transcript(&journal);
    let got = outcome[0].as_ref().unwrap_or_else(|e| panic!("{e}\n{log}"));
    assert!(got[0].starts_with("HTTP/1.1 200 OK\r\n"), "{}", got[0]);
    assert!(got[0].ends_with(&format!("\r\n\r\n{PAGE}")), "{}", got[0]);
    // The server sees the uplink as its peer; the journal names the real one.
    let accepted = events(&journal, "server", "http-accepted");
    assert_eq!(accepted.len(), 1, "{log}");
    assert_eq!(
        field(&accepted[0], "peer"),
        format!("{UPLINK}:49152"),
        "{log}"
    );
    let forwarded = events(&journal, "r0", "uplink-forward-accepted");
    assert_eq!(forwarded.len(), 1, "{log}");
    assert_eq!(field(&forwarded[0], "from"), got[1], "{log}");
    assert_eq!(field(&forwarded[0], "listen"), at.to_string());
    assert_eq!(field(&forwarded[0], "to"), format!("{SERVER}:80"));
    assert_eq!(
        field(&forwarded[0], "inside-from"),
        format!("{UPLINK}:49152")
    );
    // The flow ends once both sides closed, and says what it carried.
    let closed = |n: &Network| !events(&n.journal(), "r0", "uplink-flow-closed").is_empty();
    assert!(
        run_paced(&mut network, closed, Duration::from_secs(10)),
        "{log}"
    );
    let journal = network.journal();
    let closed = events(&journal, "r0", "uplink-flow-closed");
    assert_eq!(field(&closed[0], "from"), got[1]);
    assert_eq!(field(&closed[0], "bytes-out"), (got[0].len()).to_string());
}

#[test]
fn a_grant_that_names_no_listener_refuses_the_forward() {
    let host = host();
    // It may connect anywhere, and may not listen.
    let grant = HostSockets::new().allow(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let mut network = network(&host, &format!("tcp 127.0.0.1:0 to {SERVER}:80"), grant);
    let refused = |n: &Network| !events(&n.journal(), "r0", "uplink-forward-refused").is_empty();
    assert!(
        run_paced(&mut network, refused, Duration::from_secs(20)),
        "{}",
        transcript(&network.journal())
    );
    let journal = network.journal();
    let refused = events(&journal, "r0", "uplink-forward-refused");
    assert_eq!(field(&refused[0], "reason"), "host-denied");
    assert_eq!(field(&refused[0], "listen"), "127.0.0.1:0");
    assert!(events(&journal, "r0", "uplink-forward-listening").is_empty());
}

#[test]
fn a_forward_the_inside_refuses_closes_the_host_connection() {
    let host = host();
    // Nothing listens on port 81.
    let mut network = network(
        &host,
        &format!("tcp 127.0.0.1:0 to {SERVER}:81"),
        listen_grant(),
    );
    let at = listening(&mut network);
    let mut clients = [Client::start(at, |s| {
        let _ = s.write_all(b"GET / HTTP/1.1\r\n\r\n");
        let mut rest = Vec::new();
        Ok(vec![match s.read_to_end(&mut rest) {
            Ok(n) => format!("closed after {n} bytes"),
            Err(e) => format!("{:?}", e.kind()),
        }])
    })];
    let outcome = run_clients(&mut network, &mut clients);
    let journal = network.journal();
    let log = transcript(&journal);
    let got = outcome[0].as_ref().unwrap_or_else(|e| panic!("{e}\n{log}"));
    assert!(
        got[0] == "closed after 0 bytes" || got[0] == "ConnectionReset",
        "{got:?}"
    );
    let gone = |n: &Network| !events(&n.journal(), "r0", "uplink-forward-refused").is_empty();
    assert!(
        run_paced(&mut network, gone, Duration::from_secs(10)),
        "{log}"
    );
    let journal = network.journal();
    let refused = events(&journal, "r0", "uplink-forward-refused");
    assert_eq!(field(&refused[0], "reason"), "inside-refused");
    assert_eq!(field(&refused[0], "to"), format!("{SERVER}:81"));
}

#[test]
fn a_client_that_shuts_its_sending_side_still_gets_the_page() {
    let host = host();
    let mut network = network(
        &host,
        &format!("tcp 127.0.0.1:0 to {SERVER}:80"),
        listen_grant(),
    );
    let at = listening(&mut network);
    let mut clients = [Client::start(at, |s| {
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        s.shutdown(Shutdown::Write)?;
        let mut answer = Vec::new();
        s.read_to_end(&mut answer)?;
        Ok(vec![String::from_utf8_lossy(&answer).into_owned()])
    })];
    let outcome = run_clients(&mut network, &mut clients);
    let log = transcript(&network.journal());
    let got = outcome[0].as_ref().unwrap_or_else(|e| panic!("{e}\n{log}"));
    assert!(got[0].starts_with("HTTP/1.1 200 OK\r\n"), "{got:?}\n{log}");
    assert!(got[0].ends_with(PAGE), "{got:?}");
}

#[test]
fn two_connections_at_once_and_one_kept_alive_through_an_idle_spell() {
    let host = host();
    let mut network = network(
        &host,
        &format!("tcp 127.0.0.1:0 to {SERVER}:80"),
        listen_grant(),
    );
    let at = listening(&mut network);
    let mut clients = [
        Client::start(at, |s| Ok(vec![get(s, true)?])),
        Client::start(at, |s| {
            let first = get(s, false)?;
            // Idle on a kept-alive connection, then a second request on it.
            std::thread::sleep(Duration::from_secs(3));
            let second = get(s, true)?;
            Ok(vec![first, second])
        }),
    ];
    let outcome = run_clients(&mut network, &mut clients);
    let journal = network.journal();
    let log = transcript(&journal);
    for o in &outcome {
        for answer in o.as_ref().unwrap_or_else(|e| panic!("{e}\n{log}")) {
            assert!(answer.ends_with(PAGE), "{answer:?}\n{log}");
        }
    }
    // Two connections inside, each from a port of the uplink's own; the kept-alive one carried
    // both its requests.
    let accepted = events(&journal, "server", "http-accepted");
    let mut peers: Vec<&str> = accepted.iter().map(|e| field(e, "peer")).collect();
    peers.sort_unstable();
    assert_eq!(
        peers,
        [format!("{UPLINK}:49152"), format!("{UPLINK}:49153")],
        "{log}"
    );
    assert_eq!(events(&journal, "server", "http-request").len(), 3, "{log}");
}

/// Runs `network` until r0 journalled an event of `kind`, and that event.
fn event(network: &mut Network, kind: &str) -> Vec<(String, String)> {
    let there = |n: &Network| !events(&n.journal(), "r0", kind).is_empty();
    assert!(
        run_paced(network, there, Duration::from_secs(60)),
        "no {kind}\n{}",
        transcript(&network.journal())
    );
    events(&network.journal(), "r0", kind).remove(0)
}

/// Another program has the port: refused in the system's word for it, asked for again, and open
/// once the other let it go.
#[test]
fn a_port_in_use_is_said_and_opens_once_it_is_free() {
    let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let at = held.local_addr().expect("its address");
    let host = host();
    let grant = HostSockets::new().listen(at);
    let mut network = network(&host, &format!("tcp {at} to {SERVER}:80"), grant);
    let refused = event(&mut network, "uplink-forward-refused");
    assert_eq!(field(&refused, "reason"), "host-bind");
    assert_eq!(field(&refused, "error"), "address-in-use");
    drop(held);
    assert_eq!(listening(&mut network), at);
}

/// A client that takes its answer and then neither reads nor closes: the uplink ends the flow 30 s
/// after its last byte, and the client finds its connection closed.
#[test]
fn a_client_that_never_closes_keeps_no_flow() {
    let host = host();
    let forward = format!("tcp 127.0.0.1:0 to {SERVER}:80");
    let mut network = network(&host, &forward, listen_grant());
    let at = listening(&mut network);
    let mut held = TcpStream::connect(at).expect("connected");
    held.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .expect("asked");
    let closed = event(&mut network, "uplink-flow-closed");
    assert_eq!(field(&closed, "reason"), "idle");
}
