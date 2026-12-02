# The link model

A link is a point-to-point cable between two device ports. The patch panel
([crates/wasmnet-core/src/link.rs](../../crates/wasmnet-core/src/link.rs)) owns it: devices call
`wire.transmit`, and the panel decides when, and whether, the frame reaches the other end. It
never parses a frame beyond the length of its Ethernet header (for the MTU), and it never calls
into a device: it only queues a delivery.

A link has two **directions**, named by the sending end (0 = `a`, 1 = `b`, as in `LinkStats`).
Each direction has its own **impairments** (`Impairments`): a rate with a bounded transmit
queue, seeded loss and jitter. They default to off, and a link with none of them behaves exactly
as one without the feature: same deliveries, same keys, same captures, no random numbers drawn.

## What happens to one transmission

In order, for a frame transmitted on a wired Ethernet port at virtual time `now`:

1. **Operator rules and the transmit hook** may drop, replace or delay it
   ([event-order.md](event-order.md)). To keep two devices on one switch apart, or cut a
   segment into groups, the switch's own blocks are the simpler tool: a frame they stop never
   leaves the switch ([wit/switch/switch.wit](../../wit/switch/switch.wit)).
2. **Carrier and MTU.** On a down link it is dropped (`dropped_down`); with a payload over the
   link MTU it is dropped (`oversize`). Neither enters the wire.
3. **The transmit queue** (only while the direction's transmitter is busy). The transmitter
   serialises one frame at a time, in transmit order. A frame that finds it busy waits; if
   `queue` frames are already waiting, it is dropped at the tail (`dropped_queue`, fate
   `dropped` with reason `queue-full`). It never entered the wire: no capture record.
4. **Serialisation.** With a rate of `R` bits per second, a frame of `n` bytes occupies the
   transmitter for `ceil(n * 8 * 10^9 / R)` ns, from the moment it reaches the head of the queue
   (`start = max(now, the previous frame's finish)`). `n` is the frame as transmitted: Ethernet
   header and payload, no preamble, FCS or inter-frame gap. Without a rate, `finish = start`.
5. **Loss.** With a loss probability `p`, one draw decides whether the frame is lost on the
   wire. A lost frame entered the wire: it is captured outbound on the sender's interface,
   counted in `frames` and `bytes` and in `lost_random`, and its fate is `lost`. It still
   occupied the transmitter. Nothing is queued for it.
6. **Arrival** at `finish + latency + j + d`, where `j` is the jitter draw (uniform in
   `[0, jitter]` ns) and `d` an operator delay; with jitter, `finish + latency + j` is raised to
   the previous frame's arrival if it would come first. It is captured inbound on the
   receiver's interface when it arrives, unless the link went down meanwhile (then it is
   `lost`).

The capture's outbound timestamp is always `now`, the moment the device handed the frame to the
link (it entered the queue), so each capture stays in time order; the inbound timestamp is the
arrival of its last bit at the far end.

## The choices

- **Queue discipline: FIFO with tail drop, bounded in frames** (like a `pfifo` queue or a NIC's
  transmit ring), per direction. `queue` counts the frames waiting behind the one being
  serialised, so a frame that finds the transmitter idle is never dropped, whatever its size;
  `queue = 0` keeps no backlog at all. The default is `DEFAULT_QUEUE` (1000 frames, Linux's
  default `txqueuelen`). The queue matters only with a rate: without one the transmitter is never
  busy. A small queue is what TCP's congestion control has to live with: the netstack's Reno
  probes until the queue drops a frame and then halves its window, so a bulk transfer through
  a 4-frame queue at 10 Mbit/s keeps the link busy up to its last window
  ([netstack.md](netstack.md#tcp-congestion-control)).
- **Loss is Bernoulli per frame**, in parts per million (`loss_ppm`, 0 ..= 1 000 000), drawn
  for frames that passed the queue. Probability 0 and 1 draw nothing: 0 never loses, 1 always
  does.
- **Jitter is uniform in `[0, jitter]`** and comes on top of the latency, so a frame never
  arrives earlier than `finish + latency`. **Jitter never reorders a direction:** while a
  direction has jitter, each frame arrives no earlier than the frame transmitted before it on
  that direction (frames at one instant arrive in transmit order). A rate together with jitter
  means: the sender's queue and serialisation first, then a variable path delay; the jitter does
  not hold up the transmitter. Changing the latency or the jitter while frames are in flight can
  reorder them, as a latency change always could; an operator delay (a frame rule) can too.
- **A link going down** loses every frame in flight or waiting, and empties the queue: the
  transmitter is idle again from that instant.
- **Cables** (links of a registered cable kind) ignore impairments.

## Random numbers

Each direction draws from two streams of its own, one for loss and one for jitter, each a
`SimRng` seeded with `derive_seed(network seed, link name, "link-loss-<end>")` or
`"link-jitter-<end>"`. The link name is `<device>.<port>-<device>.<port>` (with a `-2`, `-3`, ...
suffix for the same ports wired again), so adding, removing or reordering other devices and
links does not shift a link's numbers. Every frame that passes the queue draws its jitter
(when the direction has jitter), lost or not, so changing a link's loss does not shift its
jitter. A stream is created on its first draw; a direction whose loss and jitter are off never
draws, and neither does a loss of 0 or 1 000 000 ppm.

## Setting them

- At build time: `LinkMut::impair(Impairments)` for both directions, or
  `LinkMut::impair_from(end, Impairments)` for one. `Impairments::rate`, `queue`, `loss_ppm` and
  `jitter` build a value: `Impairments::default().rate(10_000_000).queue(64)`.
- While the network runs (embedder surface, unstable): `Op::impair(link, impairments)`
  by link id and `Op::impair_named` by link name (a link an earlier op wires; journalled as
  `link-changed`), one direction with `.with_from(end)`. They apply to frames transmitted
  from then on; frames already queued keep their schedule.
- `LinkInfo::impairments` reads them back, per sending end; `LinkStats` counts `dropped_queue`
  and `lost_random` next to the other counters.
- The browser binding links with impairments through `wasmnet_web::Network::link_impaired`
  (the export `wn_link_impaired`).

## Split networks

Site sync ([sites.md](sites.md)) uses the smallest WAN-link latency as its lookahead: a frame
transmitted at `t` must not be due before `t + latency`. Impairments keep that promise. Queueing,
serialisation and jitter only add delay, and every decision (queue, loss, jitter) is made at
`wire.transmit`, on the sender's site, from the sending direction's own state and streams, so
each site decides exactly the frames it sends. A WAN link may therefore carry impairments, and a
split network with impaired links (site-local or crossing sites) gives the same records as the
unsplit one; `crates/wasmnet-host/tests/impairments.rs` checks this with real TCP over an
impaired WAN link and an impaired site-local link. Changing impairments while a split network
runs is an operator event, and split networks refuse those.

## Counters

`LinkStats` counts per sending end: `frames` and `bytes` that entered the wire, and the drops
and losses above. Each is counted at the instant it happened: everything at transmit, except
`lost` (a link that went down while the frame was in flight), counted at the instant the frame
would have arrived. Every count uses the whole frame, whatever the capture keeps.

- **As of now.** `Network::link_stats` reads the counters at the network's current position:
  between runs (`run_until`, a `run_stoppable` stop) that is every event processed so far, the
  current instant's included. Two reads subtracted (`LinkStats::since`) give the traffic of
  the interval between them, without parsing a capture; `LinkStats::add` sums.
- **Per interval.** A link can also keep a series: buckets of a fixed width, each the
  `LinkStats` counted in it (`LinkMut::series(SeriesOptions::new(width, keep))`, or
  `Network::set_series_defaults` for every link created from then on). Only buckets in which
  something was counted exist, and the link keeps the last `keep` of them, so its memory is
  bounded. `Network::link_series` returns `(bucket start, counters)`, oldest first; while no
  bucket was dropped, the buckets add up to `link_stats`. A series reads nothing and draws
  nothing: setting one changes no record.

## What a network records

A network keeps five kinds of record: each Ethernet link's capture (one pcap-ng file, two
interfaces), the frame log (a record per transmission, with its fate), the journal (every
`wasmnet:link/log` record and every line a device prints with `journal_stdio`), each device's
output (its stdout and stderr bytes) and the history of its operator events (what became of
each, `Network::op_states`). One policy says how much of each is kept in memory, `Keep`, with
the same three states for every kind, each in its own unit:

| `Keep` | what is kept | a record not kept |
|---|---|---|
| `All` (the default) | every record: what a network kept before the policy | (the journal past `MAX_ENTRIES` and a device's output past `CAPTURE_LIMIT` refuse new ones, as they always did) |
| `Newest(n)` | the newest `n`, a ring: the oldest go as new ones come | counted |
| `Nothing` | none | counted; nothing of it is built |

| Kind | unit | set by | default for what is made later |
|---|---|---|---|
| a capture | packets | `CaptureOptions::keep`, per link (`LinkMut::capture`, `Network::set_capture`) | `Network::set_capture_defaults` |
| the frame log | records | `Network::set_frame_log`; a link in it or not, `CaptureOptions::log` | the same |
| the journal | entries | `Network::set_journal` | (one journal) |
| a device's output | bytes | `DeviceOptions::output`, `Network::set_output` | `Network::set_output_defaults` |
| the operator events' history | states, one an op | `Network::set_op_states` | (one history) |

The history is a record like the others: an op keeps its index (the one `add_op` answered) and
the history keeps the states of a run of consecutive ones, from `op_states_first` on. What it
bounds is only what is reported: an op not applied yet is held in full until it applies, however
little the history keeps, and what an applied op did (its bytes, its call, the network change)
is never kept, under any setting; only its state is. So an embedder that places an op every
second (a page typing into a console, changing a link) holds the ops still ahead of it and the
states it chose to keep, not every op of the run.

What a network keeps changes nothing a device does. Devices get whole frames, counters count
whole frames, and the journal (as a reader takes it), the outcome and every device's costs are
the same under every setting (`crates/wasmnet-host/tests/measure.rs`, and the page test's step
"a bounded run's records stay flat"); the same seed keeps the same bytes of what is kept. A
record not kept still takes its tag's number, so every other record's tag is the same too.
Keeping nothing costs nothing per record but a count: a frame on a link whose capture and the
frame log keep nothing costs the panel what it costs with no recording at all (the ignored
measure `link::tests::frame_path_cost`: 192 ns a frame, against 832 ns keeping everything).

Every setting can change at any time, also while the network runs (between runs), and applies
from the next record. A change of what is recorded is not an operator event and is not
journalled: a run is the same whatever its recording does. A smaller ring drops its oldest at
once. Switched to `Nothing`, the frame log, the journal and an output drop what they kept (their
records keep an index, and what they keep is a run of consecutive ones); a capture keeps the
packets it took and takes no more until it is set again, so switching it off and on leaves a
gap, which its statistics count (below).

Which is baked in and which is a hook: the policy and its three states for the five kinds are
the core's (every embedder needs to bound a long run, and no extension point would do it with
less code); shipping records elsewhere as they are made is an extension point, not built yet
("Records shipped elsewhere", below); an exporter, to OpenTelemetry or a file, is a crate of
its own on that point.

### A link's capture and the frame log

`CaptureOptions` says what a link's capture and its frame-log records keep, per link
(`LinkMut::capture` when it is built, `Network::set_capture` later) or for every link created
from then on, those a controller wires through `wasmnet:infra` included
(`Network::set_capture_defaults`), which the embedder cannot set one by one. The default keeps
everything and names nothing, so a network that sets no option records exactly the bytes it
always did.

- **`snap_len`**: at most this many bytes of each frame (0: whole frames). The capture's
  interfaces carry it as their `snaplen`, and each packet keeps its original length (the
  Enhanced Packet Block's original length, which Wireshark shows as "frame length"). The frame
  log keeps the same first bytes in `FrameRecord::bytes`, with the frame's whole length in
  `FrameRecord::len`.
- **`record = false`**: no frame bytes anywhere, a shorthand for two things: the capture keeps
  nothing (`keep` at `Keep::Nothing`: the same bytes, `CaptureOptions::capture_keep`), and the
  frame log keeps each transmission's record (link, ends, time, fate, length) with empty
  `bytes`. The records themselves remain; to make none, take the link out of the frame log
  (`log`) or keep nothing there.
- **`name_ends`**: the capture header names the link's two ends. Each interface's
  `if_description` is a `pcap::LinkEnd` (`wasmnet_wire::pcap`, the reader beside the encoder,
  re-exported as `wasmnet_core::pcap`), in the format
  `wasmnet-link-end/1 link=<link> end=<a|b> device=<device> port=<port> peer-device=<device> peer-port=<port> created-at=<ns>`
  (values percent-encoded; `LinkEnd::parse` reads it, ignoring keys a later version adds). A
  device removed and added again gets new links with new names (`-2`, ...), but their captures
  name the same `device`, so a tool joins them by it and orders them by `created-at`. Off by
  default: it adds options to the header, so turning it on changes the capture's bytes.
- **`keep`**: how many packets the capture keeps (a frame that arrives is two packets, the
  sender's outbound one and the receiver's inbound one): every one, the newest `n` (a ring) or
  none. Default `Keep::All`.
- **`log`**: whether the link's transmissions go to the frame log. Off, they make no record and
  take no index there; the link's capture and counters are its own. Default on.

**A capture that misses packets.** A capture that kept fewer packets than its ends saw (a
ring, or recording off for all or part of the run) is still one valid pcap-ng file: its
section and interface blocks, the packets it kept, byte for byte as the whole capture has
them, and at its end, where a standard reader looks for them, one Interface Statistics Block
per end, at that end's newest packet, with three counts from the start of the capture:
`isb_ifrecv`, the packets the end saw; `isb_filteraccept`, those the capture took (recording off
acts as a filter that takes none); `isb_osdrop`, those it took and then dropped from its head.
Wireshark shows them in the interface's statistics; `pcap::Interface::statistics` reads them,
and `Network::capture_statistics` gives them without reading the capture. So a ring dropped
`isb_osdrop` packets before the first one kept, and a capture switched off for a while missed
`isb_ifrecv - isb_filteraccept`, between packets whose timestamps say when. A capture that kept
every packet has no statistics block: its bytes are exactly what they were before the policy.
A link whose capture recorded nothing from the start (`record = false`) is its header and those
blocks once it carried a frame.

**The frame log.** `Network::set_frame_log` says how many records it keeps, for the whole
network. A record keeps its index: `Records::frames_len` counts every record made (on a link
in the frame log), `Network::frames_dropped` is the index of the oldest kept, and
`Records::frames_from(i)` answers the records kept from index `i` on (from the oldest kept, if
`i` was dropped). A record dropped while its frame is in flight is not brought back; the frame
arrives all the same. The capture and the frame log are bounded apart because they serve
apart: a tool that reads captures needs no frame log, and one that reads the frame log no
capture. A link that records no bytes still adds one fixed-size record per transmission, so a
long run that reads neither bounds both.

Set the options before a link's first frame to change its header (snap length, names): it is
written again then. Once the capture holds a packet, `record`, `keep` and `log` still change.
Cables have neither a capture nor a frame log, so the options do not concern them.

### The journal and a device's output

**The journal** keeps, by default, every entry up to `journal::MAX_ENTRIES` (2^20) and then
counts the ones it drops (`journal_dropped`). With `Network::set_journal(Keep::Newest(n))` it is
a ring: each entry keeps its index, `Network::journal_first` is the index of the oldest kept,
and `journal_from(i)` answers the entries kept from `i` on. The journal is the run's evidence,
so a ring must not weaken what is compared: a reader that takes the entries as they come
(`Records::journal_from` at each stop of `run_stoppable`, or after every `run_until`, and the
page binding's `onJournal`, which reads after every step) sees every one whatever the journal
keeps, and the count or digest it makes over them is the whole journal's; the measure test
checks it with a ring of 16 entries. A reader that falls behind a ring sees the gap: the entries
it is answered start past the index it asked for. The network's own controllers see every
entry, kept or not.

**A device's output** keeps, by default, every byte up to `CAPTURE_LIMIT` (16 MiB a stream),
after which a write is refused, so a long run used to end with the device no longer heard.
Keeping the newest `n` bytes or none, no write is refused and every line is journalled (with
`journal_stdio`), so a device is heard however long the run. A reader that follows a device's
raw output, such as a terminal's screen whose prompt ends in no newline, reads it by offset:
`Network::output_from(device, stderr, i)` answers the bytes from offset `i` on and the offset of
the first of them (`i`, or the oldest kept if `i` was dropped), copying only what is new.

### A split network

A split network keeps whole records, because site sync merges every site's whole frame log,
journal and captures: `Network::remote_device` refuses a network that keeps less than all of
them, `set_frame_log`, `set_journal`, `set_op_states` and `set_capture` refuse a split network
(its sites also agree on op indices and report every op), and a capture
bound set on one at build time panics. A capture's statistics blocks merge: each site counts
its own end's packets, and the merged capture of a link between two sites carries both counts.

### Records shipped elsewhere: the direction

Keeping is not the only use of a record. A native embedder may want a long run's captures on
disk as they grow (nothing streams them out today), a page may want them in its own storage,
and an operator may want them in an observability system (OpenTelemetry). That is an extension
point, not a feature: the core should hand each record, as it is made, to something outside it,
and know nothing of where it goes. The design, not built yet:

- a `RecordSink` the embedder registers on a network, called in processing order on the
  simulation's thread, with the panel and journal unlocked, for: a frame-log record made (its
  index and record), a fate set (the index and the fate), a capture packet (link, end,
  timestamp, bytes as the capture keeps them, direction), a journal entry (its index, its tag),
  output (device, stream, offset, bytes) and a link's carrier change;
- deterministic like everything else: the same seed calls a sink with the same records in the
  same order, so a sink that writes a file writes the same bytes;
- independent of `Keep`: `Keep::Nothing` with a sink is shipping with no memory kept; the
  built-in stores stay, because they also serve reads (`frames`, `pcap`, `journal`), which a
  write-only sink does not;
- an exporter (pcap-ng to a file, OpenTelemetry logs and traces) is then a crate of its own on
  the public API, and the page binding forwards to a JavaScript sink the same way.

The smallest hook would be the journal's: the core already calls an internal observer with
every entry (the network's controllers use it); making it public would ship the journal. It is
not public yet: nothing here needs it, and a sink for every kind is the shape to grow into.

### Notes in a capture

A person who opens a capture in Wireshark sees bytes, not intent: that UDP 6081 between two
routers is a tunnel, or that TCP 8080 is an embedder's own HTTP. An embedder can say so in the
capture itself: `LinkMut::capture_notes` when it builds the link, or
`Network::set_capture_notes(link, notes)` at any time, before, during or after a run (a
capture read later holds the notes in force then). Each note is one `opt_comment` of the
capture's Section Header Block, in order: Wireshark shows them under Statistics → Capture File
Properties ("Capture file comments"), and `capinfos` prints them. The section header rather
than an interface description, because a capture is one link and a note says what the link
carries, not what one end sees. At most `pcap::MAX_NOTES` (16) notes of at most
`pcap::MAX_NOTE_BYTES` (1024) bytes of UTF-8 each, none empty: `LinkMut::capture_notes` panics
past that, `Network::set_capture_notes` refuses it. `pcap::parse` returns them as
`Capture::comments`, and `LinkInfo::capture_notes` holds them. A capture without notes has
exactly the bytes it had before notes existed.

The library notes nothing by itself. What a port carries is a device's configuration (a
router's tunnel port, an app's listen address), which the embedder wrote, and the host may not
read frames to guess protocols; a device declaring its ports' protocols would need a new import
in `wasmnet:link` for what the embedder already knows. [tunnels.md](tunnels.md#notes-for-a-capture)
lists the notes for tunnels, and [netstack.md](netstack.md#what-a-node-carries) what a node's
port carries.

A split network carries the notes in the captures themselves: each site writes them into the
captures of its own links, and a link between two sites gets the notes of the first site's
half, so a split run's captures are byte for byte the unsplit run's when both sites set the
same notes (`crates/wasmnet-host/tests/measure.rs`). In a browser the link options' `capture`
object takes `notes`, a list of strings.
