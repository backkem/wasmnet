# The router's uplink: a way out to the host's sockets

A network is closed: its devices reach each other over its links, and nothing else. An embedder
that runs a network for real (a node as a native process) sometimes needs a device inside to
reach the real network: a relay over TCP, a STUN server or a peer over UDP, a name the machine's
resolver knows. The uplink is that way out, at one edge: **the router**. Devices inside keep
their own stacks and open ordinary sockets to real addresses; the router routes those flows to
its uplink, which carries them on the host's sockets. No other device is ever given the host's
sockets, and a network whose routers have no uplink is what it always was.
The same edge is also a way in ([below](#ways-in)): a host address the uplink listens on,
each connection opened to a server inside.

```text
 the real network (the host's sockets, granted by the embedder)
   │
 router-uplink:  uplink ── router port N (the uplink's, cabled to nothing else)
   │                        router ports 0.. (ordinary cables)
 LAN ── devices: netstack + apps, a stock program, anything that opens a socket
```

It is a level of the network in its own right, for layers 3 and 4: transparent for any device
inside (it speaks no application protocol and asks for no proxy dialect), with rules, counters and
journal events of the router's own kind. A layer 7 way out (HTTP served by a page or a host) is
another level, and can sit beside this one later as its own component or device with its own
address and routes, not through the uplink.

## The image: three components, the router's bytes unchanged

`router-uplink.wasm` is a composition ([compositions/router-uplink.wac](../../compositions/router-uplink.wac)),
a fabric device that is not a node:

```text
host wire, config ─▶ uplink-port ─▶ router (the plain component) ─▶ uplink ─▶ the device's exports
```

A component cannot both call the router and be called by it (a composition instantiates in
order: the router's `wire` import must exist before the router, and whatever calls the router's
`receive` must come after it), so the uplink is two components around the router:

- **`uplink-port`** ([components/uplink-port](../../components/uplink-port)) sits below the
  router. It serves the router's `wasmnet:link/wire`: a frame the router transmits on the uplink's
  port is kept, every other frame goes to the host's wire at once, unchanged. It serves the
  router's `wasi:config/store` without the uplink's keys (`port<N>.uplink`, `uplink.*`), which
  the router would refuse as unknown.
- **`uplink`** ([components/uplink](../../components/uplink)) sits above. It imports the
  router's `device`, `counters` and `commands` and exports the image's own: an async device with
  counters and commands. The host's `receive`, `poll`, `link-state` and commands go straight to
  the router, at the same instant and in the same order as they would to the plain router; then
  the frames kept for the uplink's port are taken (`wasmnet:uplink/port.take`). Its `ports` are
  the router's without port N, so nothing can cable it.

The contract between them is `wasmnet:uplink@0.1.0` ([wit/uplink/uplink.wit](../../wit/uplink/uplink.wit)).
The plain `router.wasm` is not changed by any of this, byte for byte, and neither is any other
component: a network without an uplink runs, records and captures what it did before.

**The port kind.** Router port N is an ordinary port with an address (`port1.ipv4 =
10.255.255.1/30`); `port<N>.uplink = component` makes it the uplink's. The uplink takes the next
host address of each of that port's prefixes (`10.255.255.2`), or `uplink.ipv4` and
`uplink.ipv6`, and the embedder routes through it like through any neighbour
(`routes = default via 10.255.255.2`). The router needs no translation: the uplink ends every
flow, and the host's own stack is what translates to the outside.

## Flows

**TCP, transparently.** The uplink is a smoltcp stack (the netstack's version, a subset of its
features) on the router's port, in smoltcp's `any_ip` mode, with a pre-filter in front:

1. A SYN for a new four-tuple, to any destination, is judged by the egress rules (below) and
   held. The uplink asks the host to connect to the flow's own destination and port.
2. When the host's connection is up, a listening socket on that destination takes the held SYN
   at once (no other listener on that destination can exist then), and the handshake completes
   inside. A SYN sent again meanwhile is dropped: the held one answers for it.
3. Bytes move both ways with back-pressure. The uplink reads from the host only as much as its
   socket's send buffer takes, and takes from its socket only once the host took the last chunk,
   so the inside's window closes when the outside is slow, and the outside's when the inside is.
   A FIN goes on as a FIN (the host's write half is shut), a reset as a reset.
4. When both directions ended and smoltcp's connection is over, the flow is retired.

**Refusals are honest; nothing is answered on the outside's behalf.** A flow no rule lets out,
or one past `uplink.max-flows`, gets ICMP destination unreachable "communication
administratively prohibited" (ICMPv4 3/13, ICMPv6 1/1) from the uplink's address; the
netstack fails a connect in SYN-SENT on it (`remote-unreachable`). A destination that refuses the
host's connect gets the inside a TCP reset (`connection-refused`); a host the machine cannot reach
gets ICMP host unreachable (3/1, 1/3); a destination the host's grant does not allow gets
"administratively prohibited".

**Names.** A DNS query to the uplink's address, port 53, is answered with the host's lookup
(`wasi:sockets/ip-name-lookup`), as a home router answers its LAN: A and AAAA in class IN, one
lookup answering both types, kept for `uplink.dns-ttl` (30 s; answers carry the time left as
their TTL, a name that does not exist is kept too), `SERVFAIL` for a failed lookup, `NOTIMP` for
every other type, class or opcode, `REFUSED` to a source no `dns` rule names. Inside, a resolver
points at the uplink's address (the netstack's `dns = 10.255.255.2`); the router's own addresses
are the router's, which answers UDP to them itself. The netstack's own names (`hosts.*`,
`.local`) never reach the uplink.

**Echoes and other protocols.** An ICMP echo to the uplink's own address is answered (it is that
address's echo). An echo to any other address is refused with "administratively prohibited" and
journalled (`reason no-icmp`): an unprivileged host has no ICMP socket in `wasi:sockets`, and the
uplink does not fake a reply. Every other IP protocol (and IPv4 fragments) is refused the same
way (`reason unsupported`). ARP and neighbour discovery reach smoltcp only for the uplink's own
addresses (in `any_ip` mode it would otherwise claim every address).

**UDP.** One host UDP socket per inside endpoint (source address and port), of its family,
bound to the wildcard address and an ephemeral port: the first datagram an endpoint sends out
makes the mapping, and every later one leaves from the same host socket, whatever its destination
(endpoint-independent mapping, RFC 4787). So a real STUN server reached through the uplink as an
ordinary flow tells the inside the address every peer sees: a correct server-reflexive candidate.
Each datagram is judged by the egress rules on its own. A datagram that reaches the host socket
goes to the inside endpoint from its real source, whoever sent it (endpoint-independent
filtering, what ICE needs; the host's grant still decides whom the socket may hear); nothing
reaches the inside without a mapping. A mapping lives `uplink.udp-timeout` (30 s) of virtual time
after its last datagram either way, then its socket is closed (`uplink-flow-closed`, reason
`idle`). A datagram from the outside larger than the uplink's port carries unfragmented is dropped
and counted. Up to 64 datagrams wait per mapping while its socket is busy.

**STUN.** A Binding request (RFC 8489) to the uplink's own address, port `uplink.stun-port`
(3478), is answered without sending anything out, with a Binding success response whose
XOR-MAPPED-ADDRESS is where its sender's datagrams leave the host: the port of the sender's
mapping (made by the request if it has none), and as its address `uplink.stun-address` when the
embedder set one; else the host socket's own address when it is specific; else the address the
host would send from by its default route, learned once per family without sending anything (a
UDP socket connected to a documentation address, `192.0.2.1` or `2001:db8::1`, its local address
read: `wasi:sockets` 0.3 allows it, and the grant must allow that address, or nothing is learned);
else the family's loopback. So a WebRTC stack inside learns a candidate with no outside server, a
candidate on the machine's own network; the checks set `uplink.stun-address` to loopback and
depend on no interface. Only a request without comprehension-required attributes is answered (an
ICE check with USERNAME is not an address request), for a source that may send UDP at all (a
`udp` or `any` rule whose `from` holds it).

**IPv4 and IPv6.** Each family passes as itself: an IPv4 flow opens an IPv4 host socket, an IPv6
flow an IPv6 one. There is no NAT64 or NAT46. A family the host has no route for fails at the
host's connect and reaches the inside as unreachable. Names answer what the host's resolver
answers, per type, whatever families the host can reach. An IPv6 destination that stands for an
IPv4 one (IPv4-mapped `::ffff:a.b.c.d`, IPv4-compatible `::a.b.c.d`) never goes out, whatever the
rules say (`reason mapped-address`): through it a rule for IPv6 would reach IPv4 destinations no
IPv4 rule names. The host's grant refuses such addresses too, for every use.

**The host's loopback.** Inside, `127.0.0.1` and `::1` are each device's own. `uplink.host-loopback`
names inside addresses (at most one per family, off by default) whose flows go to the host's
`127.0.0.1` and `::1`, port for port, as passt and slirp map the host's loopback: a service on
the machine itself (a relay in development, a check on one machine) is reachable by an address
routed to the uplink. It is the first of two locks: the host's grant must allow the loopback
destination too.

## Who may go out

**The egress rules** are the router's allow rules' syntax with one protocol more
([components/uplink/src/rules.rs](../../components/uplink/src/rules.rs)):

```text
<any|tcp|udp|dns> [from <prefix>] [to <prefix>] [dport <port>|<low>-<high>]
```

A flow goes out when a rule matches its protocol, its inside source address, its destination as
the inside sent it and its destination port; `dns` lets a source ask the name service and takes
`from` only; `any` is all three. The list is empty by default: **nothing goes out** until the
embedder says what may. Rules come from `uplink.allow` and change while the image runs through
its commands, as the router's routes do.

**The host's grant** is the second lock, on the host's side ([below](#the-hosts-grant)): the
destinations the device may reach at all. A flow leaves only when both allow it.

**Commands** (the image's `wasmnet:control/commands`; every command that is not the uplink's
goes to the router unchanged):

- `uplink-allow-add <rule>`: `ok("added")` or `ok("unchanged")`; an error for a malformed rule.
  Journalled as `uplink-allow-added {rule}`. Applies to flows that start from then on.
- `uplink-allow-remove <rule>`: `ok("removed")` or `ok("absent")`; `uplink-allow-removed {rule}`.
  Flows already open stay open.
- `uplink-rules`: the rules, one per line, in the order they were added.
- `uplink-flows`: one line per flow, `tcp <from> -> <to> host <host> <state> out <n> in <n>`,
  then one per UDP mapping, `udp <from> -> <first destination or -> host <socket or -> out <n>
  in <n>`.

**Events** (`wasmnet:link/log.event`, in the router device's journal):
`uplink-flow-opened {proto, from, to, host}`, `uplink-flow-closed {proto, from, to, bytes-out,
bytes-in, reason}` (`closed`, `reset`, or `idle` for a UDP mapping and a forwarded flow left
behind), `uplink-refused {proto, from, to, reason}` (`no-rule`, `table-full`, `host-refused`, `host-denied`, `unreachable`,
`no-icmp`, `unsupported`, `mapped-address`; once per flow by default, `uplink.trace-refused`),
`uplink-lookup {name, answers}` (the addresses, `nxdomain` or `servfail`), and the rule changes
above. At start the image logs the uplink's port, MAC, addresses and rule count.

**Counters** come after the router's own, in this order: `uplink-rx-frames`, `uplink-tx-frames`,
`uplink-tcp-flows` (opened, in all), `uplink-flows` (now), `uplink-refused`, `uplink-bytes-out`,
`uplink-bytes-in`, `uplink-dns-queries`, `uplink-lookups`, `uplink-dns-names`,
`uplink-dns-waiting`, `uplink-dropped`, `uplink-malformed`, `uplink-rules`, `uplink-udp-flows`
(mappings opened, in all), `uplink-datagrams-out`, `uplink-datagrams-in`, `uplink-stun-answers`,
`uplink-forward-accepted`, `uplink-forward-refused` ([ways in](#ways-in)).
`uplink-flows` counts TCP flows (forwarded ones included) and UDP mappings together, and
`uplink.max-flows` bounds them all.

## Ways in

A forward is the way out's mirror at layer 4: a host address and port the uplink listens on,
and the inside address each connection accepted there is opened to. A box serves something
inside (a web server, a relay) and a program on the machine reaches it at a loopback port, with
nothing of the inside's protocol known to the uplink or the host.

```text
uplink.forwards = tcp 127.0.0.1:8080 to 10.0.0.10:80
```

**Configuration only.** Forwards come from `uplink.forwards` (at most 16, TCP only) and do not
change while the image runs. Each is checked when the image starts, and refused in words unless
the router reaches the inside address through a port other than the uplink's (a connected prefix
or a static route), the uplink has an address of that family on its port, and the address is not
one of the router's own; a listener named twice is refused too.

**The listener.** At start the uplink asks its host to bind and listen on each forward's
address; port 0 is a port the host picks. `uplink-forward-listening {listen, to}` names the
address actually bound, so an embedder (or a check) can listen on port 0 and read the port from
the journal. A listener the host refuses is `uplink-forward-refused {listen, to, reason}` with
`host-denied` (the grant names no such listener, or the system keeps the port to itself) or
`host-bind` and the host's `error` (`address-in-use`, `address-not-bindable`). The uplink asks again
2 s later, then 4 s, doubling to a minute, for as long as it is refused: another program may let the
port go, and nothing else tells. The same refusal again is not journalled; `uplink-forward-listening`
is, when it opens.

**Each connection.** The uplink opens the inside connection itself, as a client: from its own
address on its port (`10.255.255.2` in the examples) and a port of its own taken in turn from
49152 to 65535, skipping one a forwarded flow still holds. **The inside server sees the uplink's
address as its peer, never the host's.** The real peer is named in the journal only:
`uplink-forward-accepted {from, listen, to, inside-from}` when it is accepted, and the flow's
`uplink-flow-closed` with `inside-from` and `listen` added when it ends. Until the inside server
answers, nothing is read from the host connection. Then bytes move as on a flow out, both ways,
each direction ended on its own: a client that shuts its sending side after its request still
gets the answer, and the host connection is closed once the inside closed and every byte was
delivered.

**Refused.** A connection the inside resets (nothing listens on that port) is closed on the host
and journalled `uplink-forward-refused {listen, from, to, reason inside-refused}`; one the inside
does not answer in 10 s is `inside-unreachable`. A connection past `uplink.max-flows` is closed at
once (`table-full`): forwarded flows count with the flows out and the UDP mappings. So is one past
`uplink.max-forwarded` (`forwards-full`): any program that reaches the listener can hold
connections to it, and set below `uplink.max-flows` this keeps it from using up the way out's.

**What ends a flow.** Either side closing or resetting, or the inside's TCP giving up on
retransmissions. Nothing of the uplink's own ends a quiet one: a connection kept alive and idle
stays open, as long as both its ends keep it (the uplink sends no keep-alive of its own). Once the
inside ended its side, though, the flow waits for the host's client alone, which may never read or
close: when no byte moved either way for 30 s after that, the uplink resets the inside, closes the
host's connection whatever it still owes, and journals the flow closed with reason `idle`.

**Who may come in.** Two locks again: the forward, which the embedder configures, and the host's
grant, which must name the listener ([`listen`](#the-hosts-grant)). Connections are accepted from
the host's loopback only unless the grant names more; one from elsewhere is refused by the host
before the uplink sees it. Loopback is shared by everything on the machine: any program there can
reach a forward on `127.0.0.1`.

**Commands and counters.** `uplink-flows` lists a forwarded flow as `tcp-in <peer> -> <inside>
listen <address> from <the uplink's address> <state> out <n> in <n>`, where `out` counts the
inside's bytes sent to the host. Two counters follow `uplink-stun-answers`:
`uplink-forward-accepted` and `uplink-forward-refused`.

## The host's grant

`wasmnet-host` serves `wasi:sockets@0.3.0` to no device unless the embedder asks
([crates/wasmnet-host/src/sockets.rs](../../crates/wasmnet-host/src/sockets.rs)):

```rust
let host = Host::builder().host_sockets(true).build()?;
let mut options = DeviceOptions::default();
options.ext.set(HostSockets::new().allow(IpAddr::V4(Ipv4Addr::LOCALHOST), 32));
network.device_with_options("r0", &host.load("router-uplink.wasm")?, config, options)?;
```

- **Two linkers.** `host_sockets(true)` builds a second linker per engine: the deterministic one
  plus wasmtime-wasi's own `wasi:sockets@0.3.0` (TCP, UDP, name lookup). A device whose options
  carry a `HostSockets` grant is linked with it; every other device keeps the deterministic
  linker and fails to instantiate on a sockets import, with a sentence that says how sockets are
  granted. Without `host_sockets` nothing changes: no linker serves sockets and no grant is read.
- **Only the embedder grants.** A network extension that `Host` installs (only on a host with
  sockets) carries the grant from the device's options into its context. It declares no option
  key, so an in-world controller's spec cannot carry a grant.
- **Deny by default.** `HostSockets::new()` lets nothing out and looks nothing up. Each `allow`
  (`allow_ports`) names a destination prefix a device may connect or send to (and hear datagrams
  from); `name_lookup(true)` lets it use the host's resolver. Binding is allowed to the wildcard
  address and an ephemeral port (what a connect or a first send does by itself), and to what
  `listen` names exactly: one address and port, or any port of the address where it names 0,
  where the device may also listen. A connection is accepted there from the host's loopback
  only, unless `accept_from` names a prefix; wasmtime-wasi drops one the grant refuses before
  the device sees it. Nothing else reaches a granted device unless it asked first. An IPv4-mapped or
  IPv4-compatible IPv6 address is refused for every use, whatever the grant allows, so no IPv6
  prefix reaches an IPv4 destination (wasmtime-wasi 50 refuses them too, as `invalid-argument`).
- **Least host code.** There is no interface of ours between the uplink and the host: the uplink
  imports the standard `wasi:sockets`, and the host serves wasmtime-wasi's implementation, about
  250 lines of grant, wiring and their tests. wasmtime-wasi creates its sockets inside its own
  tokio runtime; its name lookup also needs a runtime entered while it is polled, so a granted
  device's actor is polled inside `wasmtime_wasi::runtime::with_ambient_tokio_runtime`. The
  sockets' progress completes on tokio's threads and wakes the device's actor from there;
  `Network::set_outside_waker` tells a paced embedder to run.

### What a transparent way out reaches once allowed

The uplink carries whatever the rules and the grant let through to wherever the machine can
reach. Before allowing a prefix, an embedder should think about what is there:

- **The machine's own loopback** (`127.0.0.0/8`, `::1`): services that listen only for the
  machine itself, often without authentication because of it. `uplink.host-loopback` reaches
  them only if the grant also allows the loopback destination.
- **Its LAN** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`): a home router's
  admin page, printers, other machines' services.
- **Link-local and cloud metadata addresses** (`169.254.0.0/16`, `fe80::/10`): on a cloud
  machine `169.254.169.254` hands out credentials.

The grant's allow-list is where an embedder keeps those out (a public relay's address and port,
not `0.0.0.0/0`). wasmnet has no policy of its own beyond deny by default.

## Pacing, replay and the browser

**Pacing.** Real input arrives in real time, so a network with a used uplink is run paced: virtual
time no faster than real time, the loop sleeping until the network's next event or its outside
waker, then `woken_outside` and `run_until(now)` (`run_paced` in
[crates/wasmnet-host/tests/uplink.rs](../../crates/wasmnet-host/tests/uplink.rs) is one in 40
lines). Run as fast as virtual time allows, the inside's timers would fire long before a real
answer arrives.

**Replay.** A run that takes real input through the uplink is not a replay of its seed: when the
host's answers arrive, and what they are, is outside the network. Frames on the network's links
are captured as always, and the uplink's events say what went out and came back; the frames
between the router and the uplink, inside the device, are not a link's and are not captured. A
recorded mode (the host's answers kept as inputs with the instants they were served at, and served
from that record in a replay) is later work, not built.

**No browser mode.** A page has no TCP or UDP sockets of its own, so the page binding serves no
`wasi:sockets` and does not run this image: its device fails to instantiate there on the missing
import, unless an embedder serves those imports itself (`NetworkOptions.deviceImports`). HTTP
out of a page is a layer 7 matter, for a level of its own.

## Sizes

Built by `cargo xtask build` at this revision: `uplink.wasm` 742,403 bytes, `uplink-port.wasm`
90,282 bytes, `router-uplink.wasm` 1,596,530 bytes (the router's 757,651 included).

## Not covered

Not in this rung: an honest ICMP echo out where the platform allows one without privileges
(Linux's `ping_group_range`, macOS's datagram ICMP sockets, Windows' `IcmpSendEcho`), which
needs host code beyond `wasi:sockets`; raw protocols; a connect timeout of the uplink's own
on a flow out (today the host's); forwards changed by commands while the image runs, and UDP
forwards; a recorded mode for replays.
