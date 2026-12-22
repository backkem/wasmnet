# A wall step: the wall clock moved forward, virtual time left alone

`Op::WallStep { by }` moves a network's wall clock forward at run time, for an embedder whose
monotonic clock stops while the machine sleeps. The code is `VirtualClock::step_wall`
([clock.rs](../../crates/wasmnet-core/src/clock.rs)) and the op in
[network.rs](../../crates/wasmnet-core/src/network.rs); its tests are the three `wall_step` tests
in [network_tests.rs](../../crates/wasmnet-core/src/network_tests.rs).

## The problem

A network's wall clock is its epoch plus virtual time (`VirtualClock::wall_now`). An embedder that
runs devices against the real world paces virtual time by a monotonic clock of its machine:
virtual time is the time since the embedder started, as Rust's `Instant` measures it. Whether
`Instant` counts a sleep depends on the platform (std says so: it is not specified):

| Platform | `Instant` reads | Counts a sleep |
| --- | --- | --- |
| Linux, Android | `CLOCK_MONOTONIC` | no |
| macOS | `CLOCK_UPTIME_RAW` | no |
| Windows | `QueryPerformanceCounter` | yes (Microsoft: "including the time when the machine was in a sleep state such as standby, hibernate, or connected standby") |

So on a Linux or macOS laptop, or on a phone, after the machine sleeps for an hour, virtual time
has not moved. Every device's wall clock then reads an hour behind the real one, and stays behind
until the network is started again.

A page is no different. `performance.now()` should tick through a sleep (High Resolution Time,
Level 2), but only browsers on Windows do (MDN, `Performance.now()`, "Ticking during sleep"). A
page paced by it falls behind on Linux, macOS and Android as well.

On Windows the wall clock stays right, and virtual time jumps instead. An embedder that runs the
network up to *now* after an hour's sleep runs an hour of virtual time in one call. Every timer
that fell due fires in order at its own virtual instant, and every device does an hour's work at
once.

Moving virtual time forward by the sleep, everywhere, would be wrong for the same reason. It
would fire at once every timer that fell due during the sleep, as if the devices had been running.
It would also count the sleep in the monotonic clock that the devices measure their own intervals
by.

## The design

- **`Op::WallStep { by }`**, a network operator event. It moves the epoch forward by `by`. From the
  op on, every device's wall clock reads `by` later. Virtual time, the queue and every timer are
  untouched.
- **Never back.** `by` is a `Duration`, so it cannot be negative. An embedder whose wall clock is
  *ahead* of the real one has no op to call, and says so itself (below).
- **Too far.** A step after which the wall clock would no longer fit in `u64` nanoseconds since the
  Unix epoch (the year 2554) fails as an op, in words (`OpState::Failed`), and changes nothing.
- **Where it goes.** The embedder places the op at `Placement::StartOf(network.now() + 1)`, before
  it runs the network on. That is the first instant of the step, and it comes before every event
  the step will process:
  - the inputs the embedder placed at the step's instant (a frame, a line), including those it
    read and placed before it compared the clocks;
  - every timer that falls due in the step.

  `a_wall_step_comes_before_every_input_and_timer_of_its_step` checks exactly that order. It
  places a line for the device first, then the step at `now + 1`. The line, and a timer due later,
  both read the moved wall clock.
- **What is journalled.** The network records `wall-stepped` with `by-ms` and `wall-ms` (the wall
  clock after the step, in ms since the Unix epoch), at the op's instant, under the name
  `WALL_STEP_DEVICE` (`wasmnet`). Like every operator event, the op goes into the network's list of
  ops. A run that is given the same ops at the same places is the same run, so the step can be
  played again.
- **A split network.** Every site keeps its own clock. A timed step is queued on every site, and
  every site applies it: every site adds the same ops in the same order (`Network::add_op`), so
  every site's wall clock moves at the same key. A step placed before an event is refused there,
  as any untimed op is.
- **The browser.** `wasmnet-web`'s runtime reads the same `VirtualClock`, so a page's embedder can
  place the same op. Its comparison is the page's to make: `Date.now()` against `wall_now_ns`.

## What the embedder does (not in wasmnet)

At each step, before it runs the network, the embedder compares its machine's real wall clock with
`wall_now()` at the step's instant:

- **Behind by more than a threshold** (2 s): it places one `WallStep` for the whole difference and
  says so in one line.
- **Ahead by more than the threshold**: it places nothing, since the epoch never goes back. It says
  so in one line, once per change of the difference (not at every step). This happens when the
  machine's clock was set back, by a user or by NTP after it ran fast.
- **Within the threshold**: it does nothing.

### The bounds

- **Behind.** The wall clock the network keeps is never more than the threshold behind the real
  one, measured at the start of a step. The small differences do not add up. Each comparison is
  between two absolute readings, the real wall clock and the network's, and never against the last
  step, so the drift never builds past the threshold: as soon as it reaches it, one step takes all
  of it away.
- **Frozen in between.** A process frozen after its comparison and before it runs the network runs
  that one step with the old wall clock, and only with what was handed in before the freeze. The
  comparison at the next step moves the clock.
- **Ahead.** The bound is not the threshold. After the real clock is set back by `B`, the network's
  wall clock stays `B` ahead until a restart, when the epoch is read again. Real time catches up
  only as fast as it runs faster than virtual time, which is normally not at all.

### The price: a clock set forward by mistake

A machine's clock set a year ahead by mistake, then set back, used to leave a running embedder's
network as it was: the epoch was read once, at the start. With the step, the network follows the
clock forward, and it stays a year ahead until a restart (the ahead bound above). What the devices
write in that time is dated a year ahead too. A replicated store whose versions are
hybrid logical clocks moves every peer that takes such a write a year ahead. Its writes are then
ordered by the logical clock alone until real time passes that reading. Nothing bounds this but the
store's own limit. The step adds no bound: any constant for how far ahead is too far would be a
guess.

### Why the real wall clock, and not the sleep from the machine's own clocks

The sleep could be measured as `CLOCK_BOOTTIME` less `CLOCK_MONOTONIC` on Linux and Android, or
`mach_continuous_time` less `mach_absolute_time` on macOS. Nobody can set those clocks, so a clock
set forward by mistake would not be followed. The cost:

- a system call of each platform's own, written by hand in a module of unsafe code, and on Windows
  none at all (`Instant` already counts the sleep);
- the step would follow only a sleep. A wall clock that was wrong at the start and is then put
  right forward (NTP's first sync after a boot without a real-time clock) would never be followed,
  and the network would stay behind.

The comparison with the real wall clock that std gives (`SystemTime::now()`) is the same on every
platform, needs no code of the platform's own, and follows every forward correction. Its price is
the one above.

## Not chosen

- **Virtual time from a clock that counts suspend** (`CLOCK_BOOTTIME`). It would fire every
  overdue timer at the wake, as one burst, and devices would read the sleep as their own run time
  (Windows' behaviour today).
- **The epoch read again at every step** (wall = the real clock). The wall clock would then follow
  the real one backwards too, and would be no clock of the run's: a replay could not give it again
  from the ops.
- **A step back.** A version or a stamp written under the ahead clock stays ahead in any case. A
  wall clock that went back would let a later write be stamped earlier than one before it.
