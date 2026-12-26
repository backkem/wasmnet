//! wit-bindgen glue and the driver task: exports `wasmnet:link/{device,lifecycle,counters}` and
//! `wasmnet:control/commands` (world `wasmnet:uplink/uplink`) over the router's own exports and
//! [`crate::Uplink`], whose flows it carries on the host's `wasi:sockets@0.3.0`.
//!
//! The rules are the netstack's (`docs/design/async-under-virtual-time.md`): wakes are
//! level-triggered (a flag, then the waker), the driver registers its waker at the start of every
//! poll, no `RefCell` borrow is held across an import call or a future's drop, and diagnostics go
//! through the sync `wasmnet:link/log` only.
//!
//! **The router's calls.** The host's `receive`, `poll`, `link-state` and commands go straight to
//! the router, at the same instant and in the same order as for the plain router; then the frames
//! the router sent on the uplink's port are taken from `uplink-port` and handed to the engine,
//! and the driver is woken. The driver hands the engine's frames to the router with
//! `receive(now, N, frame)` and keeps the router's deadline from those calls itself (a virtual
//! timer that calls the router's `poll`), so nothing the router schedules is lost; the host's next
//! `poll` takes the deadline over, and one timer at a time is armed, so that a deadline put off
//! since wakes nobody.
//!
//! **The host's sockets** are jobs inside the driver task, as the netstack's TCP pumps are: per
//! flow one job connects, then moves bytes both ways; per name one job asks the host's resolver.
//! A job waits on the engine without a waker (the driver polls every job on every pass, and the
//! engine changes only in a pass or in an export that wakes the driver); its stream and future
//! operations register the driver's waker, and the host's progress wakes it, from another
//! thread on a native host.

// Generated bindings and `export!` need unsafe (raw ABI glue); our own code here does not.
#![allow(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::task::{Poll, Waker};

use wasip3::clocks::monotonic_clock;
use wasip3::sockets::ip_name_lookup;
use wasip3::sockets::types::{
    ErrorCode, IpAddressFamily, IpSocketAddress, Ipv4SocketAddress, Ipv6SocketAddress, TcpSocket,
    UdpSocket,
};
use wasip3::wit_stream;
use wit_bindgen::{StreamResult, spawn_local};

use crate::Uplink;
use crate::config::{self, Config};
use crate::dns::Lookup;
use crate::engine::{ConnectError, InsideStep, ListenError, Request, UdpStep};

wit_bindgen::generate!({
    world: "wasmnet:uplink/uplink",
    path: [
        "../../wit/deps/config",
        "../../wit/link",
        "../../wit/control",
        "../../wit/uplink",
    ],
    generate_all,
    // Not covered by any WASI binding crate: generate our own bindings for the vendored WIT.
    with: { "wasi:config/store@0.2.0-rc.1": generate },
});

use exports::wasmnet::control::commands as served_commands;
use exports::wasmnet::link::{counters as served_counters, device as served_device, lifecycle};
use wasi::config::store;
use wasmnet::control::commands as router_commands;
use wasmnet::link::log::{self, Level};
use wasmnet::link::types::PortInfo;
use wasmnet::link::{counters as router_counters, device as router};
use wasmnet::uplink::port;

/// Bytes moved per read or write of a host stream.
const CHUNK: usize = 16 * 1024;
/// Passes in one driver poll before it yields to the executor.
const MAX_ROUNDS: u32 = 64;
/// How much later than the armed timer the driver's deadline may be before the timer is another:
/// one per frame would cost more than a pass too many.
const PUT_OFF_NS: u64 = 20_000_000;

/// What the instance keeps.
struct Node {
    /// The router port the uplink sits behind, if any.
    port: Option<u32>,
    /// The engine: built by `start` when there is an uplink port.
    up: Option<Uplink>,
}

thread_local! {
    static NODE: RefCell<Option<Node>> = const { RefCell::new(None) };
    /// Level-triggered wake: set by every wake, cleared at the start of a pass.
    static WOKEN: Cell<bool> = const { Cell::new(false) };
    /// The driver's waker, replaced at the start of every poll.
    static WAKER: RefCell<Option<Waker>> = const { RefCell::new(None) };
    /// A job moved the engine in this pass: run another.
    static PROGRESS: Cell<bool> = const { Cell::new(false) };
    /// The router's deadline, while only the driver's calls told it: the host has it from its own.
    static ROUTER_AT: Cell<Option<u64>> = const { Cell::new(None) };
    /// Jobs queued by exports, for the driver to own.
    static JOBS: RefCell<Vec<Job>> = const { RefCell::new(Vec::new()) };
}

type Job = Pin<Box<dyn Future<Output = ()>>>;
type Timer = Pin<Box<dyn Future<Output = ()>>>;

fn now() -> u64 {
    monotonic_clock::now()
}

fn fatal(message: &str) -> ! {
    log::log(Level::Error, message);
    panic!("uplink: {message}")
}

/// The node, created on first use from the host's configuration and the uplink's port.
fn with_node<R>(f: impl FnOnce(&mut Node) -> R) -> R {
    let exists = NODE.with(|n| n.borrow().is_some());
    if !exists {
        // Imports first, with nothing borrowed.
        let port = port::uplink_port();
        NODE.with(|n| *n.borrow_mut() = Some(Node { port, up: None }));
    }
    NODE.with(|n| f(n.borrow_mut().as_mut().expect("created above")))
}

fn uplink_port() -> Option<u32> {
    with_node(|n| n.port)
}

/// Runs `f` on the engine, if there is one. No import may be called inside `f`.
fn with_up<R>(f: impl FnOnce(&mut Uplink) -> R) -> Option<R> {
    with_node(|n| n.up.as_mut().map(f))
}

fn wake_driver() {
    WOKEN.with(|w| w.set(true));
    let waker = WAKER.with(|w| w.borrow().clone());
    if let Some(w) = waker {
        w.wake();
    }
}

fn progress() {
    PROGRESS.with(|p| p.set(true));
}

/// Takes the frames the router sent on the uplink's port into the engine, and the engine's
/// events into the journal. Wakes the driver when there were frames.
fn take_from_router() {
    if uplink_port().is_none() {
        return;
    }
    let frames = port::take();
    if frames.is_empty() {
        return;
    }
    let t = now();
    with_up(|u| {
        for f in frames {
            u.receive(t, f);
        }
    });
    flush_events();
    wake_driver();
}

/// The engine's events, to `wasmnet:link/log` (taken first: the import is called unborrowed).
fn flush_events() {
    let events = with_up(Uplink::take_events).unwrap_or_default();
    for e in events {
        log::event(e.kind, &e.fields);
    }
}

/// Hands the engine's frames to the router and keeps its deadline. Returns whether there is more to
/// do: a frame went, or a flow changed and its job must look.
fn to_router(t: u64) -> bool {
    let Some(n) = uplink_port() else {
        return false;
    };
    let (frames, changed) = with_up(|u| (u.poll(t), u.take_changed())).unwrap_or_default();
    if frames.is_empty() {
        return changed;
    }
    for f in frames {
        router::receive(t, n, &f);
    }
    ROUTER_AT.set(router::poll(t));
    true
}

/// The one long-lived driver task (spawned by `start`).
async fn driver() {
    let mut timer: Option<(u64, Timer)> = None;
    let mut jobs: Vec<Job> = Vec::new();
    poll_fn(|cx| {
        WAKER.with(|w| *w.borrow_mut() = Some(cx.waker().clone()));
        let mut rounds = 0u32;
        loop {
            WOKEN.with(|w| w.set(false));
            let t = now();
            // The router's own deadline, from the calls the driver made.
            if ROUTER_AT.get().is_some_and(|at| at <= t) {
                ROUTER_AT.set(router::poll(t));
                take_from_router();
            }
            // Jobs first: they move bytes between the host and the engine.
            jobs.extend(JOBS.with(|j| std::mem::take(&mut *j.borrow_mut())));
            PROGRESS.with(|p| p.set(false));
            jobs.retain_mut(|job| job.as_mut().poll(cx).is_pending());
            let moved = PROGRESS.with(|p| p.replace(false));
            // The engine, then the router, then what the router sent back.
            let sent = to_router(t);
            take_from_router();
            // What the engine asks of the host.
            let requests = with_up(Uplink::take_requests).unwrap_or_default();
            let started = !requests.is_empty();
            for r in requests {
                jobs.push(match r {
                    Request::Connect { flow, to } => Box::pin(flow_job(flow, to)),
                    Request::Lookup { name } => Box::pin(lookup_job(name)),
                    Request::Udp { flow, ipv6 } => Box::pin(udp_job(flow, ipv6)),
                    Request::Probe { ipv6, to } => Box::pin(probe_job(ipv6, to)),
                    Request::Listen { forward, at } => Box::pin(listen_job(forward, at)),
                });
            }
            flush_events();
            let fresh = JOBS.with(|j| !j.borrow().is_empty());
            let more = moved || sent || fresh || started;
            if more && rounds < MAX_ROUNDS {
                rounds += 1;
                continue;
            }
            if more {
                cx.waker().wake_by_ref();
            }
            let next = with_up(|u| u.next_wakeup(t)).flatten();
            let next = [next, ROUTER_AT.get()].into_iter().flatten().min();
            let stands = |armed: u64| next.is_some_and(|at| armed <= at && at - armed < PUT_OFF_NS);
            if !timer.as_ref().is_some_and(|(armed, _)| stands(*armed)) {
                // The old one is cancelled before the next is armed.
                drop(timer.take());
                timer = next.map(|at| (at, Box::pin(monotonic_clock::wait_until(at)) as Timer));
            }
            let fired =
                (timer.as_mut()).is_some_and(|(_, timer)| timer.as_mut().poll(cx).is_ready());
            if fired {
                timer = None;
            }
            if fired || WOKEN.with(Cell::get) {
                continue;
            }
            return Poll::<()>::Pending;
        }
    })
    .await
}

/// Resolves once `f` answers. It registers no waker: the driver polls every job on every pass.
fn state<T>(mut f: impl FnMut() -> Option<T>) -> impl Future<Output = T> {
    poll_fn(move |_| match f() {
        Some(v) => Poll::Ready(v),
        None => Poll::Pending,
    })
}

enum Either<A, B> {
    Op(A),
    Check(B),
}

/// Runs `op` until it completes, or until `check` (polled without a waker, like [`state`])
/// answers; then `op` is dropped, which cancels it.
async fn unless<F: Future, T>(op: F, mut check: impl FnMut() -> Option<T>) -> Either<F::Output, T> {
    let mut op = pin!(op);
    poll_fn(|cx| {
        if let Poll::Ready(v) = op.as_mut().poll(cx) {
            return Poll::Ready(Either::Op(v));
        }
        match check() {
            Some(t) => Poll::Ready(Either::Check(t)),
            None => Poll::Pending,
        }
    })
    .await
}

/// Both futures, to the end of both.
async fn both(a: impl Future<Output = ()>, b: impl Future<Output = ()>) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut a_done, mut b_done) = (false, false);
    poll_fn(|cx| {
        if !a_done {
            a_done = a.as_mut().poll(cx).is_ready();
        }
        if !b_done {
            b_done = b.as_mut().poll(cx).is_ready();
        }
        if a_done && b_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

fn wit_addr(a: SocketAddr) -> IpSocketAddress {
    match a {
        SocketAddr::V4(v4) => {
            let o = v4.ip().octets();
            IpSocketAddress::Ipv4(Ipv4SocketAddress {
                port: v4.port(),
                address: (o[0], o[1], o[2], o[3]),
            })
        }
        SocketAddr::V6(v6) => {
            let s = v6.ip().segments();
            IpSocketAddress::Ipv6(Ipv6SocketAddress {
                port: v6.port(),
                flow_info: 0,
                address: (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]),
                scope_id: 0,
            })
        }
    }
}

fn connect_error(e: &ErrorCode) -> ConnectError {
    match e {
        ErrorCode::ConnectionRefused | ErrorCode::ConnectionReset => ConnectError::Refused,
        ErrorCode::AccessDenied => ConnectError::Denied,
        _ => ConnectError::Unreachable,
    }
}

/// One TCP flow's host side: connect, then both directions until both ended.
async fn flow_job(flow: u64, to: SocketAddr) {
    let family = if to.is_ipv4() {
        IpAddressFamily::Ipv4
    } else {
        IpAddressFamily::Ipv6
    };
    let socket = match TcpSocket::create(family) {
        Ok(s) => s,
        Err(e) => {
            with_up(|u| u.connected(now(), flow, Err(connect_error(&e))));
            progress();
            return;
        }
    };
    let result = socket.connect(wit_addr(to)).await;
    let ok = result.is_ok();
    with_up(|u| {
        u.connected(
            now(),
            flow,
            result.as_ref().map(|_| ()).map_err(connect_error),
        )
    });
    progress();
    if !ok {
        return;
    }
    both(inside_to_host(flow, &socket), host_to_inside(flow, &socket)).await;
    // Closed with nothing borrowed; then the engine may retire the flow.
    drop(socket);
    with_up(|u| u.host_done(flow));
    progress();
}

/// The inside's bytes → the host's socket. The engine's socket keeps what the host has not taken
/// (its window closes); the inside's FIN shuts the host's write half.
async fn inside_to_host(flow: u64, socket: &TcpSocket) {
    let (mut tx, rx) = wit_stream::new::<u8>();
    let done = socket.send(rx);
    let lapsed = || with_up(|u| u.lapsed(flow)).unwrap_or(true).then_some(());
    loop {
        let step = state(|| match with_up(|u| u.inside_step(flow, CHUNK)) {
            Some(InsideStep::Pending) => None,
            Some(step) => Some(step),
            None => Some(InsideStep::End),
        })
        .await;
        let InsideStep::Data(buf) = step else {
            break;
        };
        progress();
        // Until the host took every byte; what is left means the host dropped its end.
        match unless(tx.write_all(buf), lapsed).await {
            Either::Op(left) if left.is_empty() => {}
            _ => break,
        }
    }
    drop(tx);
    let _ = unless(done.into_future(), lapsed).await;
}

/// The host's bytes → the engine's socket, as much as its send buffer takes. The host's FIN or
/// reset ends the inside's direction the same way.
async fn host_to_inside(flow: u64, socket: &TcpSocket) {
    let (mut rx, done) = socket.receive();
    loop {
        let room = state(|| match with_up(|u| u.send_room(flow)) {
            Some(Some(0)) => None,
            Some(r) => Some(r),
            None => Some(None),
        })
        .await;
        let Some(room) = room else {
            // The inside can take nothing more: stop reading.
            return;
        };
        let read = rx.read(Vec::with_capacity(room.min(CHUNK)));
        let gone = || match with_up(|u| u.send_room(flow)) {
            Some(Some(_)) => None,
            _ => Some(()),
        };
        match unless(read, gone).await {
            Either::Op((StreamResult::Complete(_), chunk)) => {
                with_up(|u| u.host_bytes(flow, &chunk));
                progress();
            }
            Either::Op((StreamResult::Dropped, _)) => {
                drop(rx);
                let reset = done.await.is_err();
                with_up(|u| u.host_end(flow, reset));
                progress();
                return;
            }
            Either::Op((StreamResult::Cancelled, _)) => {}
            Either::Check(()) => return,
        }
    }
}

/// `ErrorCode::AddressInUse` as `address-in-use`: an error code in the journal's words.
fn kebab(name: &str) -> String {
    let name = name.strip_prefix("ErrorCode::").unwrap_or(name);
    let mut out = String::new();
    for c in name.chars().take_while(|c| c.is_ascii_alphanumeric()) {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push('-');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn listen_error(e: &ErrorCode) -> ListenError {
    match e {
        ErrorCode::AccessDenied => ListenError::Denied,
        other => ListenError::Bind(kebab(&format!("{other:?}"))),
    }
}

/// One forward's listener on the host: bound and listening at `at`, then every connection it
/// accepts handed to the engine, which opens it inside; refused ones are closed at once.
async fn listen_job(forward: usize, at: SocketAddr) {
    let listened = TcpSocket::create(family(at.is_ipv6())).and_then(|s| {
        s.bind(wit_addr(at))?;
        let accepted = s.listen()?;
        let bound = s.get_local_address()?;
        Ok((s, accepted, std_addr(bound)))
    });
    let (_listener, mut accepted) = match listened {
        Ok((s, accepted, bound)) => {
            with_up(|u| u.listening(now(), forward, Ok(bound)));
            progress();
            (s, accepted)
        }
        Err(e) => {
            with_up(|u| u.listening(now(), forward, Err(listen_error(&e))));
            progress();
            return;
        }
    };
    loop {
        let (status, sockets) = accepted.read(Vec::with_capacity(4)).await;
        for socket in sockets {
            let peer = socket
                .get_remote_address()
                .map(std_addr)
                .unwrap_or_else(|_| wildcard(at.is_ipv6()));
            match with_up(|u| u.accepted(now(), forward, peer)).flatten() {
                Some(flow) => {
                    JOBS.with(|j| j.borrow_mut().push(Box::pin(inbound_job(flow, socket))))
                }
                None => drop(socket),
            }
            progress();
        }
        if !matches!(status, StreamResult::Complete(_)) {
            return;
        }
    }
}

/// One forwarded connection's host side: both directions until both ended, as an outbound
/// flow's once connected.
async fn inbound_job(flow: u64, socket: TcpSocket) {
    both(inside_to_host(flow, &socket), host_to_inside(flow, &socket)).await;
    drop(socket);
    with_up(|u| u.host_done(flow));
    progress();
}

/// The address a host socket reported, as a std address.
fn std_addr(a: IpSocketAddress) -> SocketAddr {
    match a {
        IpSocketAddress::Ipv4(v4) => {
            let (a, b, c, d) = v4.address;
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), v4.port)
        }
        IpSocketAddress::Ipv6(v6) => {
            let (a, b, c, d, e, f, g, h) = v6.address;
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h)), v6.port)
        }
    }
}

fn family(ipv6: bool) -> IpAddressFamily {
    if ipv6 {
        IpAddressFamily::Ipv6
    } else {
        IpAddressFamily::Ipv4
    }
}

/// The wildcard address of a family, port 0.
fn wildcard(ipv6: bool) -> SocketAddr {
    if ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    }
}

/// One UDP mapping's host socket: bound to the wildcard, then sending what the inside sent and
/// handing in what arrives, until the mapping is gone.
async fn udp_job(flow: u64, ipv6: bool) {
    let bound = UdpSocket::create(family(ipv6)).and_then(|s| {
        s.bind(wit_addr(wildcard(ipv6)))?;
        let local = s.get_local_address()?;
        Ok((s, std_addr(local)))
    });
    let socket = match bound {
        Ok((s, local)) => {
            with_up(|u| u.udp_bound(flow, Ok(local)));
            progress();
            s
        }
        Err(e) => {
            with_up(|u| u.udp_bound(flow, Err(connect_error(&e))));
            progress();
            return;
        }
    };
    both(udp_send(flow, &socket), udp_receive(flow, &socket)).await;
    drop(socket);
    progress();
}

/// The inside's datagrams → the host.
async fn udp_send(flow: u64, socket: &UdpSocket) {
    loop {
        let step = state(|| match with_up(|u| u.udp_next(flow)) {
            Some(UdpStep::Pending) => None,
            Some(step) => Some(step),
            None => Some(UdpStep::Closed),
        })
        .await;
        let UdpStep::Send(to, data) = step else {
            return;
        };
        // A datagram the host refuses (the grant, no route) is lost, as on a wire.
        let _ = socket.send(data, Some(wit_addr(to))).await;
        progress();
    }
}

/// The host's datagrams → the inside, until the mapping is gone.
async fn udp_receive(flow: u64, socket: &UdpSocket) {
    loop {
        let gone = || (!with_up(|u| u.udp_alive(flow)).unwrap_or(false)).then_some(());
        match unless(socket.receive(), gone).await {
            Either::Op(Ok((data, from))) => {
                with_up(|u| u.udp_in(now(), flow, std_addr(from), &data));
                progress();
            }
            // An ICMP error the host reports on the socket: nothing to hand in.
            Either::Op(Err(_)) => {}
            Either::Check(()) => return,
        }
    }
}

/// The host's default-route source address of a family, learned without sending anything: a
/// UDP socket connected to `to`, its local address read. The grant must allow `to`; a refusal
/// is an answer too (nothing learned).
async fn probe_job(ipv6: bool, to: SocketAddr) {
    let learned = UdpSocket::create(family(ipv6)).and_then(|s| {
        s.connect(wit_addr(to))?;
        s.get_local_address()
    });
    let addr = learned.ok().map(|a| std_addr(a).ip());
    with_up(|u| u.probed(ipv6, addr));
    progress();
}

/// One host lookup of `name`.
async fn lookup_job(name: String) {
    let answer = ip_name_lookup::resolve_addresses(name.clone()).await;
    let lookup = match answer {
        Ok(addrs) if !addrs.is_empty() => Lookup::Found(
            addrs
                .into_iter()
                .map(|a| match a {
                    ip_name_lookup::IpAddress::Ipv4((a, b, c, d)) => {
                        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
                    }
                    ip_name_lookup::IpAddress::Ipv6((a, b, c, d, e, f, g, h)) => {
                        IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h))
                    }
                })
                .collect(),
        ),
        Ok(_) | Err(ip_name_lookup::ErrorCode::NameUnresolvable) => Lookup::Unknown,
        Err(_) => Lookup::Failed,
    };
    with_up(|u| u.lookup_done(now(), &name, lookup));
    progress();
}

struct Component;

impl served_device::Guest for Component {
    fn ports() -> Vec<PortInfo> {
        let ports = router::ports();
        let hidden = uplink_port();
        ports.into_iter().filter(|p| Some(p.id) != hidden).collect()
    }

    fn receive(now: u64, port: u32, frame: Vec<u8>) {
        router::receive(now, port, &frame);
        take_from_router();
    }

    fn poll(now: u64) -> Option<u64> {
        let next = router::poll(now);
        // The host has it now: the driver lets go of the timer it armed for it.
        if ROUTER_AT.take().is_some() {
            wake_driver();
        }
        take_from_router();
        next
    }

    fn link_state(now: u64, port: u32, up: bool) {
        router::link_state(now, port, up);
        take_from_router();
    }
}

impl lifecycle::Guest for Component {
    async fn start() {
        let Some(n) = uplink_port() else {
            // No uplink port: the image is the router, and nothing goes out.
            return;
        };
        let pairs =
            store::get_all().unwrap_or_else(|e| fatal(&format!("wasi:config get-all: {e:?}")));
        match config::uplink_port(&pairs) {
            Ok(Some(p)) if p == n => {}
            Ok(_) => fatal("the uplink's port and the configuration disagree"),
            Err(e) => fatal(&e.to_string()),
        }
        let config = Config::from_pairs(&pairs, n).unwrap_or_else(|e| fatal(&e.to_string()));
        let seed = wasip3::random::random::get_random_u64();
        let t = now();
        let up = Uplink::new(config, seed, t);
        let lines = up.describe();
        with_node(|node| node.up = Some(up));
        for line in lines {
            log::log(Level::Info, &line);
        }
        // The uplink's cable is in from the start.
        router::link_state(t, n, true);
        take_from_router();
        spawn_local(driver());
    }
}

impl served_counters::Guest for Component {
    fn counters() -> Vec<(String, u64)> {
        let mut list = router_counters::counters();
        list.extend(with_up(|u| u.counter_list()).unwrap_or_default());
        list
    }
}

impl served_commands::Guest for Component {
    fn invoke(now: u64, command: String, argument: String) -> Result<String, String> {
        if let Some(answer) = with_up(|u| u.command(&command, &argument)).flatten() {
            flush_events();
            wake_driver();
            return answer;
        }
        let answer = router_commands::invoke(now, &command, &argument);
        take_from_router();
        answer
    }
}

export!(Component);
