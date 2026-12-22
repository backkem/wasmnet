# A wall step: the wall clock moved forward, virtual time left alone

Status: designed, with a test that fails until it is built
(`a_wall_step_comes_before_every_input_and_timer_of_its_step` in
[network_tests.rs](../../crates/wasmnet-core/src/network_tests.rs)). `Op::WallStep` is declared, and
`Network::add_op` refuses it until then.

## The problem

A network's wall clock is its epoch plus virtual time (`VirtualClock::wall_now`). An embedder that
runs devices against the real world paces virtual time by a monotonic clock of its machine:
virtual time is the time since the embedder started. Some monotonic clocks stop while the machine
sleeps. On Linux and Android, `CLOCK_MONOTONIC` does not count suspend, and Rust's `Instant` reads
it. After a phone sleeps for an hour, virtual time has not moved, and every device's wall clock
reads an hour behind the real one. It stays behind until the network is started again.

Moving virtual time forward by the sleep would be wrong. It would fire at once every timer that
fell due during the sleep, as if the devices had been running. It would also count the sleep in
the monotonic clock that the devices measure their own intervals by.

## The design

- **`Op::WallStep { by }`**, a network operator event. It moves the epoch forward by `by`. From the
  op on, every device's wall clock reads `by` later. Virtual time, the queue and every timer are
  untouched.
- **Never back.** `by` is a `Duration`, so it cannot be negative. An embedder whose wall clock is
  *ahead* of the real one has no op to call, and says so itself (below).
- **Where it goes.** The embedder places the op at `Placement::StartOf(network.now() + 1)`, before
  it runs the network on. That is the first instant of the step, and it comes before every event
  the step will process:
  - the inputs the embedder placed at the step's instant (a frame, a line), including those it
    read and placed before it compared the clocks;
  - every timer that falls due in the step.

  The test checks exactly that order. It places a line for the device first, then the step at
  `now + 1`. The line, and a timer due later, both read the moved wall clock.
- **What is journalled.** The network records `wall-stepped` with `by-ms` and `wall-ms` (the wall
  clock after the step, in ms since the Unix epoch), at the op's instant. Like every operator
  event, the op goes into the network's list of ops. A run that is given the same ops at the same
  places is the same run, so the step can be played again.
- **A split network.** Every site keeps its own clock. The op concerns no device, so today a split
  network would refuse it. Instead, it is queued on every site: every site adds the same ops in
  the same order (`Network::add_op`), so every site's wall clock moves at the same key.
- **The browser.** `wasmnet-web`'s runtime reads the same `VirtualClock`. It gains nothing it
  needs, because a page's clock (`performance.now`) does not stop while the machine sleeps. The op
  is there if a host needs it.

## What the embedder does (not in wasmnet)

At each step, before it runs the network, the embedder compares its machine's real wall clock with
`wall_now()` at the step's instant:

- **Behind by more than a threshold** (2 s): it places one `WallStep` for the whole difference and
  says so in one line.
- **Ahead by more than the threshold**: it places nothing, since the epoch never goes back. It says
  so in one line, once per change of the difference (not at every step). This happens when the
  machine's clock was set back, by a user or by NTP after it ran fast.
- **Within the threshold**: it does nothing.

The wall clock the network keeps is then never more than the threshold behind the real one,
measured at the start of a step. The small differences do not add up. Each comparison is between
the real wall clock and the network's wall clock, both absolute; it does not compare against the
previous step. So the drift between the two clocks never builds past the threshold: as soon as it
reaches it, one step takes all of it away. The bound ahead is not the threshold. After the real
clock is set back, the network's wall clock stays ahead by the size of that change. It falls back
in line only as fast as the real clock runs faster than virtual time (normally not at all), or at
a restart, when the epoch is read again.

## Not chosen

- **Virtual time from a clock that counts suspend** (`CLOCK_BOOTTIME`). It would fire every
  overdue timer at the wake, as one burst, and devices would read the sleep as their own run
  time.
- **The epoch read again at every step** (wall = the real clock). The wall clock would then follow
  the real one backwards too, and would be no clock of the run's: a replay could not give it again
  from the ops.
- **A step back.** A version or a stamp written under the ahead clock stays ahead in any case. A
  wall clock that went back would let a later write be stamped earlier than one before it.
