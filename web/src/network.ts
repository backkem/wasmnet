// A wasmnet network in the browser: the simulator (`wasmnet_web.wasm`, the Rust crate
// crates/wasmnet-web compiled to wasm32-unknown-unknown) with devices that are components
// transpiled by jco and hosted by the codelib-web kit.
//
//   const net = await Network.create(simulator, { seed: 42n, components });
//   const sw = await net.device('sw', 'switch', { ports: '4' });
//   const web = await net.device('web', 'node-http-server', { ... });
//   net.link(web.port(0), sw.port(1), 150_000n);
//   const outcome = await net.run();          // to quiescence, or { deadline }
//   net.journal(); net.links(); net.pcap(link);
//
// The split: the simulator owns virtual time, the event queue, links, pcap taps and the
// journal; this file instantiates the devices and serves their imports. A device's WASI comes
// from the kit's `wasiImports` over a `World` that asks the simulator (clock, timers, seeded
// entropy, stdout, config, arguments and environment); its `wasmnet:link` imports go straight
// to the simulator, and so do its `wasmnet:infra` calls, as generic values (codec.ts): the
// simulator serves them, so nothing here knows what a call does. A device's commands
// (`wasmnet:control/commands`) and reconfiguration (`wasmnet:reconfigure`) are called when the
// simulator asks, like `receive`. No decision is made in this file.
//
// The boundary is documented in crates/wasmnet-web/src/ffi.rs (exports `wn_*`, imports
// `wasmnet_js.*`, who allocates, re-entry) and codec.rs (the encodings). One `Network` per
// Worker: jco's runtime and the kit's event loop are global. It runs one network at a time;
// `reset(seed)` replaces it with a fresh one (docs/design/browser.md, "Networks in sequence").

import { instantiate, unversioned, type Imports } from './codelib-web/dist/load.js';
import { settle, touch, until } from './codelib-web/dist/loop.js';
import { wasiImports } from './codelib-web/dist/wasi/index.js';
import type { RandomStream, World } from './codelib-web/dist/worlds.js';
import * as codec from './codec.js';
import type { CaptureOptions, CommandAnswer, DeviceCost, DeviceOptions, JournalEntry, Keep, LinkOptions, Op, OpState, Outcome, PortInfo } from './codec.js';

export type { CaptureOptions, CommandAnswer, DeviceCost, DeviceOptions, Impairments, JournalEntry, Keep, LinkOptions, Op, OpState, Outcome } from './codec.js';

/** A portable export's answer (`Network.invoke`): its value, a `result`'s error, or why it was refused. */
export type InvokeAnswer = { value: unknown } | { error: unknown } | { refused: string };

/** Where a component's transpiled glue is, and its core modules if already compiled. */
export interface ComponentSource {
  /** URL of the module `codelib-web transpile` wrote (`<stem>.js`). */
  url: string;
  /** Its core modules, compiled, by file name (see the kit's `compileModules`). */
  modules?: Record<string, WebAssembly.Module>;
  /**
   * The component's import names (`wasmnet:infra/devices@0.1.2`, ...), if known: the simulator
   * then refuses a component that imports `wasmnet:infra` for a device without the grant before
   * it is instantiated, as the native host does. Without them every infra call of such a device
   * is `denied` instead.
   */
  imports?: string[];
  /**
   * Its digest reference, `sha256:<hex>` of the component's bytes: a component a controller
   * supplies with these bytes runs from this source (no `NetworkOptions.supply` needed).
   */
  digest?: string;
  /**
   * Its device exports (`ports`, `receive`, `link-state`, `poll`, `counters`) may answer with a
   * promise: a composition wrapped for JSPI by its transpile, whose sync export waits for a
   * sibling. Such a device is called through `Suspending` imports, and the simulator waits for
   * each answer inside its step (docs/design/browser.md, "Exports that answer with a promise"). A
   * device whose `ports()` answers with a promise is treated so without it. Other devices are
   * called synchronously, at no extra cost.
   */
  suspends?: boolean;
}

/**
 * A device as `NetworkOptions.deviceImports` and `instantiateCore` see it: which device, and
 * its virtual clock, so that an import served to it can answer at a later virtual instant.
 */
export interface DeviceDescriptor {
  /** Its index (creation order). */
  index: number;
  name: string;
  /** The key of `NetworkOptions.components` it is made from. */
  component: string;
  /** Virtual time now (ns): what the device's own clock reads. */
  now(): bigint;
  /**
   * Calls `wake` once virtual time reaches `at` (ns; an instant already past fires at the
   * device's next poll), on the timer table the device's own WASI timers use: inside the
   * simulator's step, when the device's actor serves its timers. Two timers of the device due at
   * one instant fire in the order they were set. `wake` should only record what is due and
   * resolve promises (the guest's code waiting on them runs when the event loop settles, at the
   * same instant); it may call `now`, `timer` and `sleepUntil`, never a `Network` method. A timer
   * belongs to the device's instance: one set before the device stopped (or a `reset`) never fires.
   */
  timer(at: bigint, wake: () => void): void;
  /** `timer` as a promise: resolves at virtual instant `at`. */
  sleepUntil(at: bigint): Promise<void>;
}

export interface NetworkOptions {
  /** Seeds every device's entropy (and nothing else: time is virtual). */
  seed: bigint | number;
  /** The components devices can be made from, by the key `device()` names. */
  components: Record<string, ComponentSource>;
  /**
   * Makes a component a controller supplied (`wasmnet:infra/components`) instantiable: given its
   * digest and bytes (already checked by the simulator: digest, admission, imports), the source
   * to load it from, for example the embedder's own transpile of it. Without it, a supplied
   * component runs only if one of `components` has its `digest`.
   */
  supply?: (digest: string, bytes: Uint8Array) => ComponentSource | Promise<ComponentSource>;
  /**
   * More import modules for the simulator module (an embedder's own build of it imports what
   * its extensions need from the page): merged beside `wasmnet_js`. A function that must wait
   * is passed wrapped in `WebAssembly.Suspending`, and the export that reaches it is called
   * with `callExport(name, bytes, { promising: true })`.
   */
  imports?: Record<string, Record<string, unknown>>;
  /**
   * Extra imports for one device's component, by interface (`example:disk/blocks`, without or
   * with a version), asked each time the device is instantiated: an embedder's capability served
   * in JavaScript to the devices it chooses. They are merged over the binding's own, so they can
   * also replace one (the binding's are what the simulator serves alike on wasmtime; a replaced
   * one is the embedder's, and runs in this page only). The descriptor carries the device's
   * virtual clock (`DeviceDescriptor.now`, `timer`, `sleepUntil`): an import may answer with a
   * promise that resolves a virtual delay after the call (a WASI 0.3 async function's answer).
   */
  deviceImports?: (device: DeviceDescriptor) => Imports | undefined;
  /**
   * The kit's hook for compiling a component's core module that `ComponentSource.modules` does not
   * have (default: fetch it next to the component's JS), passed through.
   */
  compile?: (url: URL) => Promise<WebAssembly.Module>;
  /**
   * The kit's hook for instantiating a component's core modules, passed through (default:
   * `WebAssembly.instantiate`). The binding still sees every instance it returns, to count the
   * device's memories. It is told whose core modules these are (`device`, the descriptor
   * `deviceImports` gets) and is called for each of them, in the order the component
   * instantiates them: one device's code tier can keep that device's own instances.
   */
  instantiateCore?: (module: WebAssembly.Module, imports: WebAssembly.Imports | undefined, device: DeviceDescriptor) => WebAssembly.Instance | Promise<WebAssembly.Instance>;
}

/** One end of a link: a device's port. */
export interface PortRef {
  device: number;
  port: number;
}

/** A device of the network. */
export interface Device {
  /** Creation order: the first device is 0. */
  index: number;
  name: string;
  port(id: number): PortRef;
}

/** A link of the network. */
export interface Link {
  index: number;
  /** After its two ends: `<device>:<port>-<device>:<port>`. */
  name: string;
}

/**
 * A frame the network sent towards an edge port (`Network.setEdge`): the port (`device`,
 * `port`, so the frame is itself a `PortRef`), the virtual time it was transmitted at, and its
 * bytes as they entered the wire.
 */
export interface EdgeFrame extends PortRef {
  at: bigint;
  bytes: Uint8Array;
}

export interface RunOptions {
  /** Stop at this virtual time (ns) instead of running to quiescence. */
  deadline?: bigint;
  /** Called with the journal's new entries after every step. */
  onJournal?: (entries: JournalEntry[]) => void;
  /**
   * Called with the frames sent towards the edge ports (`setEdge`), in transmit order, after
   * every step and after the event loop settled, before virtual time moves on: a frame transmitted
   * at instant `t` is handed over while `now()` is still `t`. It may put frames in (`op` with
   * kind `inject`). Without it the frames wait for `edgeFrames()`.
   */
  onEdge?: (frames: EdgeFrame[]) => void;
}

/** The simulator module's exports (crates/wasmnet-web/src/ffi.rs). */
interface Exports {
  memory: WebAssembly.Memory;
  wn_alloc(len: number): number;
  wn_free(ptr: number, len: number): void;
  wn_result_ptr(): number;
  wn_result_len(): number;
  wn_network_new(seed: bigint): number;
  wn_add_device(name: number, nameLen: number, component: number, componentLen: number, config: number, configLen: number, options: number, optionsLen: number): Promise<number>;
  wn_command(dev: number, command: number, commandLen: number, argument: number, argumentLen: number): Promise<number>;
  wn_set_catalog(names: number, len: number): number;
  wn_set_supply_admission(patterns: number, len: number): number;
  wn_set_capture_defaults(options: number, len: number): number;
  wn_set_capture(link: number, options: number, len: number): number;
  wn_set_frame_log(keep: number, len: number): number;
  wn_set_journal(keep: number, len: number): number;
  wn_set_op_states(keep: number, len: number): number;
  wn_set_output_defaults(keep: number, len: number): number;
  wn_set_output(dev: number, keep: number, len: number): number;
  wn_schedule_command(dev: number, at: bigint, command: number, commandLen: number, argument: number, argumentLen: number): number;
  wn_invoke(dev: number, call: number, len: number): Promise<number>;
  wn_schedule_invoke(dev: number, at: bigint, call: number, len: number): number;
  wn_exports(dev: number): number;
  wn_args(dev: number): number;
  wn_env(dev: number): number;
  wn_infra(dev: number, call: number, len: number): number;
  wn_infra_wait(dev: number, call: number, len: number): number;
  wn_link(devA: number, portA: number, devB: number, portB: number, latency: bigint): number;
  wn_link_with(devA: number, portA: number, devB: number, portB: number, options: number, len: number): number;
  wn_add_op(op: number, len: number): number;
  wn_set_edge(dev: number, port: number, on: number): number;
  wn_edge_frames(): number;
  wn_op_states(): number;
  wn_op_states_first(): number;
  wn_costs(): number;
  wn_stdin(dev: number): number;
  wn_step(until: bigint): Promise<number>;
  wn_take_dirty(): number;
  wn_next_event(): bigint;
  wn_now(): bigint;
  wn_finish(deadline: bigint): Promise<number>;
  wn_journal(from: number): number;
  wn_journal_first(): number;
  wn_link_count(): number;
  wn_link_name(link: number): number;
  wn_pcap(link: number): number;
  wn_counters(dev: number): Promise<number>;
  wn_stdout(dev: number, stderr: number): number;
  wn_output_from(dev: number, stderr: number, from: bigint): number;
  wn_wall_now(): bigint;
  wn_transmit(dev: number, port: number, frame: number, len: number): void;
  wn_log(dev: number, level: number, msg: number, len: number): void;
  wn_event(dev: number, event: number, len: number): void;
  wn_output(dev: number, stderr: number, data: number, len: number): void;
  wn_config_get(dev: number, key: number, len: number): number;
  wn_config_all(dev: number): number;
  wn_random_u64(dev: number, which: number): bigint;
  wn_random_fill(dev: number, which: number, buf: number, len: number): void;
  wn_insecure_seed(dev: number, out: number): void;
  wn_timer(dev: number, at: bigint): number;
  wn_call_done(dev: number, call: number, end: number, msg: number, len: number): void;
  // Portable interfaces extensions serve (crates/wasmnet-web/src/ffi.rs).
  wn_import(dev: number, call: number, len: number): number;
  wn_import_drop(dev: number, name: number, len: number, handle: number): void;
  wn_interfaces(): number;
  // An embedder's own build of this module (`wasmnet_web::install!`) sets its installer here.
  wn_install?(): void;
}

/** The parts of a transpiled device's exports this file calls (jco camel-cases names). */
interface Root {
  device: {
    ports(): PortInfo[];
    receive(now: bigint, port: number, frame: Uint8Array): void;
    poll(now: bigint): bigint | undefined;
    linkState(now: bigint, port: number, up: boolean): void;
  };
  lifecycle?: { start(): Promise<void> };
  counters?: { counters(): [string, bigint][] };
  /** `wasmnet:control/commands`: `ok` returns, a refusal throws (jco's `ComponentError`). */
  commands?: { invoke(now: bigint, command: string, argument: string): string };
  /** `wasmnet:reconfigure/reconfigure`: a refusal throws `{ tag: 'restart' | 'invalid', val }`. */
  reconfigure?: { reconfigure(now: bigint, config: [string, string][]): void };
  /** jco's own: `stop` ends the instance, its tasks and what they wait for. */
  _util?: { stop?(): void };
  [app: string]: unknown;
}

/** The functions of `wasmnet:infra` the simulator serves, by interface (jco's names). */
const INFRA: Record<string, string[]> = {
  devices: ['apply', 'start', 'stop', 'remove', 'control', 'wire', 'unwire', 'controlAnswer', 'get', 'list', 'watch', 'logs'],
  components: ['supply', 'release', 'list'],
  events: ['read', 'arm'],
};

/** The functions of `wasmnet:infra` that wait (async in WIT): the simulator answers them later. */
const INFRA_WAITS: Record<string, string[]> = { changes: ['wait', 'waitAny'] };

const kebab = (s: string) => s.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
const camel = (s: string) => s.replace(/-([a-z0-9])/g, (_, c: string) => c.toUpperCase());
const pascal = (s: string) => camel(s).replace(/^[a-z]/, (c) => c.toUpperCase());
/** A portable interface the simulator's extensions serve, as `wn_interfaces` lists it. */
interface PortableInterface {
  name: string;
  functions: string[];
  resources: string[];
}

/** Marks a resource class's construction from a handle the server answered (not the WIT constructor). */
const FROM_HANDLE = Symbol('from handle');

/** A `result`'s `err` that jco threw as a `ComponentError`: its payload. Anything else is a trap, thrown on. */
function errPayload(err: unknown): unknown {
  const e = err as { constructor?: { name?: string }; payload?: unknown } | null;
  if (e?.constructor?.name === 'ComponentError') return e.payload;
  throw err;
}

interface Instance {
  name: string;
  component: string;
  root: Root;
  /** Its core instances' memories (each once), measured for the simulator (`js_memory`). */
  memories: Set<WebAssembly.Memory>;
  /** A composed node's apps (`app-<name>` exports), sorted by name: their start order. */
  apps: { name: string; run: () => Promise<unknown> }[];
  /** Every interface it exports, by name without a version, sorted (`js_export` calls them). */
  exports: string[];
  /** Its export function `<interface>#<function>`, by WIT name (the kit's lookup). */
  exportFn(name: string): (...args: unknown[]) => unknown;
  /** Its device exports may answer with a promise (`ComponentSource.suspends`, or its `ports()` did). */
  suspends: boolean;
  /** Its life: over once the simulator released it (`js_release`). */
  life: Life;
}

/**
 * One device instance's life, from its instantiation to its release: the device stopped, crashed
 * or was removed, or its network was replaced. A stopped device started again is a new life at the
 * same index.
 */
interface Life {
  over: boolean;
  /** The simulator's device-side exports as this instance's guest sees them (`deviceSide`). */
  x: Exports;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const U64 = (v: bigint) => BigInt.asUintN(64, v);

function message(err: unknown): string {
  if (err instanceof Error) return err.stack ?? err.message;
  return String(err);
}

/** Whether a jco export returned a promise: an export the transpile step wrapped for JSPI. */
function isPromise(v: unknown): v is Promise<unknown> {
  return typeof (v as { then?: unknown } | null)?.then === 'function';
}

/**
 * WebAssembly JSPI, which the page needs anyway (jco's async runtime does). The simulator's
 * exports that run or add devices (`wn_add_device`, `wn_step`, `wn_finish`, `wn_command`,
 * `wn_invoke`, `wn_counters`) are `promising`, and `js_instantiate` is `Suspending`: a device the network
 * creates while it runs (an operator event, a controller's `apply` or `start`) is instantiated
 * on demand, and the step waits for it. V8 suspends at every `Suspending` call, even one that
 * answers at once, so every export that may reach `js_instantiate` must be `promising`.
 */
type AnyFn = (...args: never[]) => unknown;
const jspi = WebAssembly as unknown as {
  Suspending: new (f: AnyFn) => AnyFn;
  promising: (f: AnyFn) => AnyFn;
};

/** The exports that may wait for a `Suspending` import: wrapped with `promising`. */
const PROMISING = ['wn_add_device', 'wn_step', 'wn_finish', 'wn_command', 'wn_invoke', 'wn_counters'] as const;

/**
 * The exports a device's guest reaches (its imports call them), by device index. A guest that is
 * over must not reach them: its index names the device started again, or a device of the network
 * that replaced its own. Those that answer something throw for it; those that only report are
 * dropped.
 */
const DEVICE_ANSWERS = ['wn_now', 'wn_wall_now', 'wn_random_u64', 'wn_random_fill', 'wn_insecure_seed', 'wn_config_get', 'wn_config_all', 'wn_args', 'wn_env', 'wn_stdin', 'wn_infra', 'wn_infra_wait', 'wn_import', 'wn_timer'] as const;
const DEVICE_REPORTS = ['wn_transmit', 'wn_log', 'wn_event', 'wn_output', 'wn_import_drop', 'wn_call_done'] as const;
const REPLACED = 'the network this device belonged to was replaced';
const STOPPED = 'this device was stopped';

export class Network {
  private readonly x: Exports;
  /** The components `NetworkOptions` named: what a fresh network starts with. */
  private readonly components: Record<string, ComponentSource>;
  /** Those and, by digest, the components controllers of this network supplied. */
  private sources: Record<string, ComponentSource>;
  /**
   * Which network of this module instance is current: every device's imports and every async
   * call carry the generation they were made in, and nothing of an older one reaches the
   * simulator (`reset`).
   */
  private generation = 0;
  private readonly options: Pick<NetworkOptions, 'deviceImports' | 'compile' | 'instantiateCore'>;
  private readonly supply: NetworkOptions['supply'];
  /** Devices by index; a slot is filled while `wn_add_device` asks for it. */
  private readonly instances: Instance[] = [];
  /** An instance waiting for `js_instantiate` to claim it. */
  private pending: { index: number; instance: Instance } | null = null;
  /** What an import left for the simulator's `js_take`. */
  private stash: Uint8Array = new Uint8Array();
  /** Virtual timers by the simulator's id: the guest's wake-up. */
  private readonly timers = new Map<number, { life: Life; wake: () => void }>();
  /** `changes.wait` calls by the simulator's id: their promise's resolution. */
  private readonly waits = new Map<number, { life: Life; done: (reply: codec.InfraReply) => void }>();
  /** Guest stdin reads waiting for bytes, by device. */
  private readonly stdinWaiters = new Map<number, () => void>();
  private journalNext = 0;
  private panicked: string | null = null;
  /** The simulator module's exports as they are (`callExport`). */
  private readonly raw: Record<string, AnyFn>;
  private readonly promisingExports = new Map<string, AnyFn>();
  /**
   * The portable interfaces the current network's extensions serve (`wn_interfaces`, which the
   * simulator answers at any time, also inside a step); read again after a replacement.
   */
  private interfaces: PortableInterface[] | null = null;

  private constructor(instance: WebAssembly.Instance, options: NetworkOptions) {
    const raw = instance.exports as unknown as Record<string, AnyFn>;
    this.raw = raw;
    const wrapped: Record<string, unknown> = { ...raw };
    for (const name of PROMISING) wrapped[name] = jspi.promising(raw[name]!);
    this.x = wrapped as unknown as Exports;
    this.components = { ...options.components };
    this.sources = { ...options.components };
    this.options = { deviceImports: options.deviceImports, compile: options.compile, instantiateCore: options.instantiateCore };
    this.supply = options.supply;
    this.x.wn_install?.();
    if (this.x.wn_network_new(U64(BigInt(options.seed))) !== 0) throw new Error(this.resultText());
  }

  /**
   * Replaces this module instance's network with an empty one with `seed`, as a fresh page would
   * have it: the installer runs again, devices are numbered from 0 and the journal starts empty.
   * Everything of the old network goes (its devices, links, journal, captures, operator events,
   * catalog and supply admission, what it records (captures, frame log, journal, output), and the components its
   * controllers supplied); its guests'
   * pending work never reaches the new one (their timers and waits are dropped, a stdin read ends,
   * a call of theirs is refused). What belongs to the module instance stays: the simulator, the
   * installer and the embedder's own state in it, `NetworkOptions`, the components `addComponent`
   * added and the components' compiled modules. Refused while a network call runs (a step, a device being added): finish the run
   * first. An embedder's own export does the same with `wasmnet_web::install::new_network`.
   */
  reset(seed: bigint | number): void {
    if (this.x.wn_network_new(U64(BigInt(seed))) !== 0) throw new Error(this.resultText());
  }

  /** `js_network_replaced`: drops everything kept for the old network (one implementation for `reset` and an embedder's export). */
  private replaced(): void {
    this.generation += 1;
    this.instances.length = 0;
    this.pending = null;
    this.stash = new Uint8Array();
    this.timers.clear();
    this.waits.clear();
    const reads = [...this.stdinWaiters.values()];
    this.stdinWaiters.clear();
    this.journalNext = 0;
    this.interfaces = null;
    this.sources = { ...this.components };
    // A waiting stdin read is patient work for the kit's loop: end it, so that nothing of the
    // old network is left pending (its read sees the end of stdin, without asking the simulator).
    for (const wake of reads) wake();
  }

  /** Throws when the network was replaced since `generation`. */
  private current(generation: number, what: string): void {
    if (generation !== this.generation) throw new Error(`the network was replaced while ${what}`);
  }

  /**
   * A new life, with the device-side exports for its guest: each refuses (or drops) a call once
   * the instance was released or its network replaced, so a late call of an old guest never
   * reaches the device of the same index after it.
   */
  private deviceSide(): Life {
    const generation = this.generation;
    const life: Life = { over: false, x: this.x };
    const live = () => !life.over && generation === this.generation;
    const x: Record<string, unknown> = { ...this.x };
    for (const name of DEVICE_ANSWERS) {
      const f = this.x[name] as unknown as AnyFn;
      x[name] = (...args: never[]) => {
        if (!live()) throw new Error(generation === this.generation ? STOPPED : REPLACED);
        return f(...args);
      };
    }
    for (const name of DEVICE_REPORTS) {
      const f = this.x[name] as unknown as AnyFn;
      x[name] = (...args: never[]) => (live() ? f(...args) : undefined);
    }
    life.x = x as unknown as Exports;
    return life;
  }

  /**
   * `js_release`: device `dev`'s instance is over. What it waited for is dropped, and jco is told
   * to stop it. Without that jco's scheduler goes on asking whether a suspended task of it may run,
   * for ever: the entry it keeps in the kit's event loop holds the tasks, and they the instance and
   * its memories (docs/design/browser.md, "A device that is over").
   */
  private release(dev: number): void {
    const d = this.instances[dev];
    delete this.instances[dev];
    if (!d) return;
    // First: what stopping it runs (its resources' destructors) must not reach the simulator.
    d.life.over = true;
    for (const [id, t] of this.timers) if (t.life === d.life) this.timers.delete(id);
    for (const [id, w] of this.waits) if (w.life === d.life) this.waits.delete(id);
    // A waiting stdin read is patient work for the kit's loop: end it (it reads the end of stdin).
    const read = this.stdinWaiters.get(dev);
    this.stdinWaiters.delete(dev);
    read?.();
    try {
      d.root._util?.stop?.();
    } catch (err) {
      // An embedder's resource that failed to go: the instance is stopped all the same.
      console.error(`${d.name}: ${message(err)}`);
    }
  }

  /** The current network's portable interfaces (read on first use after it was made). */
  private servedInterfaces(): PortableInterface[] {
    if (this.interfaces === null) {
      const served = codec.decodeInfraReply(this.result(this.x.wn_interfaces()));
      this.interfaces = ('value' in served ? served.value : []) as PortableInterface[];
    }
    return this.interfaces;
  }

  /**
   * Loads the simulator (`wasmnet_web.wasm`: a URL, its bytes or a compiled module) and creates
   * an empty network with `options.seed`.
   */
  static async create(simulator: string | URL | BufferSource | WebAssembly.Module, options: NetworkOptions): Promise<Network> {
    let module: WebAssembly.Module;
    if (simulator instanceof WebAssembly.Module) module = simulator;
    else if (typeof simulator === 'string' || simulator instanceof URL) module = await WebAssembly.compileStreaming(fetch(simulator));
    else module = await WebAssembly.compile(simulator);
    let self: Network | null = null;
    const imports = { ...(options.imports ?? {}), wasmnet_js: Network.jsImports(() => self!) };
    const instance = await WebAssembly.instantiate(module, imports);
    self = new Network(instance, options);
    return self;
  }

  // ---- bytes across the boundary ------------------------------------------------------------

  /** A view of the simulator's memory (re-made each time: memory may have grown). */
  private view(ptr: number, len: number): Uint8Array {
    return new Uint8Array(this.x.memory.buffer, ptr >>> 0, len >>> 0);
  }

  /** As [`withBytes`], writing the message straight into the simulator's memory (one copy of a large byte string). */
  private withWriter<T>(w: codec.Writer, f: (ptr: number, len: number) => T): T {
    const len = w.length;
    const ptr = this.x.wn_alloc(len);
    w.writeInto(this.view(ptr, len));
    try {
      return f(ptr, len);
    } finally {
      this.x.wn_free(ptr, len);
    }
  }

  /** `withWriter` for an export that may wait (`promising`): the message lives until it answers. */
  private async withWriterAsync<T>(w: codec.Writer, f: (ptr: number, len: number) => Promise<T>): Promise<T> {
    const len = w.length;
    const ptr = this.x.wn_alloc(len);
    w.writeInto(this.view(ptr, len));
    try {
      return await f(ptr, len);
    } finally {
      this.x.wn_free(ptr, len);
    }
  }

  private withBytes<T>(bytes: Uint8Array, f: (ptr: number, len: number) => T): T {
    const ptr = this.x.wn_alloc(bytes.length);
    this.view(ptr, bytes.length).set(bytes);
    try {
      return f(ptr, bytes.length);
    } finally {
      this.x.wn_free(ptr, bytes.length);
    }
  }

  /** `withBytes` for an export that may wait (`promising`): the bytes live until it answers. */
  private async withBytesAsync<T>(bytes: Uint8Array, f: (ptr: number, len: number) => Promise<T>): Promise<T> {
    const ptr = this.x.wn_alloc(bytes.length);
    this.view(ptr, bytes.length).set(bytes);
    try {
      return await f(ptr, bytes.length);
    } finally {
      this.x.wn_free(ptr, bytes.length);
    }
  }

  private result(len = this.x.wn_result_len()): Uint8Array {
    return this.view(this.x.wn_result_ptr(), len).slice();
  }

  private resultText(): string {
    return decoder.decode(this.result());
  }

  /** Leaves `bytes` for `js_take`; answers their length. */
  private put(bytes: Uint8Array): number {
    this.stash = bytes;
    return bytes.length;
  }

  /** Leaves an error message for `js_take`; answers its negative length. */
  private fail(err: unknown): number {
    const text = message(err) || 'error';
    return -this.put(encoder.encode(text));
  }

  private instance(dev: number): Instance {
    const d = this.instances[dev];
    if (!d) throw new Error(`no device ${dev}`);
    return d;
  }

  // ---- what the simulator imports (module `wasmnet_js`) -------------------------------------

  private static jsImports(net: () => Network): Record<string, (...args: never[]) => unknown> {
    const n = net;
    return {
      js_take: (ptr: number) => {
        const self = n();
        self.view(ptr, self.stash.length).set(self.stash);
        self.stash = new Uint8Array();
      },
      js_stash_len: () => n().stash.length,
      // A number when `device()` prepared the instance, a promise when the network creates the
      // device while it runs: then the step waits (JSPI) while it is instantiated.
      js_instantiate: new jspi.Suspending(((dev: number, ptr: number, len: number) => n().claim(dev, ptr, len)) as AnyFn),
      js_imports: (ptr: number, len: number) => {
        const self = n();
        const key = decoder.decode(self.view(ptr, len));
        return self.put(codec.encodeImports(self.sources[key]?.imports));
      },
      js_memory: (dev: number) => {
        const d = n().instances[dev];
        if (!d) return -1n;
        let total = 0;
        for (const m of d.memories) total += m.buffer.byteLength;
        return BigInt(total);
      },
      js_stdin_ready: (dev: number) => {
        const self = n();
        const wake = self.stdinWaiters.get(dev);
        self.stdinWaiters.delete(dev);
        touch();
        wake?.();
      },
      js_release: (dev: number) => {
        n().release(dev);
      },
      js_compile: new jspi.Suspending(((dp: number, dl: number, bp: number, bl: number) => n().compile(dp, dl, bp, bl)) as AnyFn),
      ...Network.deviceCall(n, 'receive', (self, dev: number, port: number, now: bigint, ptr: number, len: number) => {
        // The frame is copied before anything may wait: the simulator frees it after the call.
        const frame = self.view(ptr, len).slice();
        return [self.instance(dev).root.device.receive(U64(now), port, frame), () => 0];
      }),
      ...Network.deviceCall(n, 'link_state', (self, dev: number, port: number, up: number, now: bigint) => [
        self.instance(dev).root.device.linkState(U64(now), port, up !== 0),
        () => 0,
      ]),
      ...Network.deviceCall(
        n,
        'poll',
        (self, dev: number, now: bigint) => [self.instance(dev).root.device.poll(U64(now)), (next) => (next === undefined ? -1n : BigInt.asIntN(64, next as bigint))],
        (self, err) => {
          self.fail(err);
          return -2n;
        },
      ),
      ...Network.deviceCall(n, 'counters', (self, dev: number) => {
        const counters = self.instance(dev).root.counters;
        if (!counters) throw new Error('no counters export');
        return [counters.counters(), (v) => self.put(codec.encodeCounters(v as [string, bigint][]))];
      }),
      js_start: (dev: number, call: number) => {
        const self = n();
        try {
          const lifecycle = self.instance(dev).root.lifecycle;
          if (!lifecycle) throw new Error('no lifecycle export');
          self.track(dev, call, lifecycle.start(), false);
          return 0;
        } catch (err) {
          return self.fail(err);
        }
      },
      js_run_app: (dev: number, app: number, call: number) => {
        const self = n();
        try {
          const a = self.instance(dev).apps[app];
          if (!a) throw new Error(`no app ${app}`);
          self.track(dev, call, a.run(), true);
          return 0;
        } catch (err) {
          return self.fail(err);
        }
      },
      js_timer_fire: (timer: number) => {
        const self = n();
        const due = self.timers.get(timer);
        self.timers.delete(timer);
        due?.wake();
      },
      // One of the device's export functions by name (commands and configuration changes in
      // place come this way): its value, a `result`'s error (jco throws `ComponentError`), or a
      // trap (anything else thrown: the device's fault).
      // `Suspending`: an export jco made async (or wrapped for JSPI) answers a promise, which the
      // call waits for while driving the event loop (`until`); a plain one answers at once.
      js_export: new jspi.Suspending((async (dev: number, _now: bigint, ptr: number, len: number) => {
        const self = n();
        try {
          const { fn, args } = codec.decodeInfraCall(self.view(ptr, len).slice());
          let f: (...a: unknown[]) => unknown;
          try {
            f = self.instance(dev).exportFn(fn);
          } catch (err) {
            // No such function: the call is refused, the device goes on.
            return self.put(codec.encodeInfraReply({ failed: message(err) }));
          }
          let reply: codec.InfraReply;
          try {
            const v = f(...args);
            reply = { value: isPromise(v) ? await until(v) : v };
          } catch (err) {
            reply = { error: errPayload(err) };
          }
          return self.put(codec.encodeInfraReply(reply));
        } catch (err) {
          return self.fail(err);
        }
      }) as AnyFn),
      js_wait_done: (wait: number, ptr: number, len: number) => {
        const self = n();
        const waiting = self.waits.get(wait);
        self.waits.delete(wait);
        waiting?.done(codec.decodeInfraReply(self.view(ptr, len).slice()));
      },
      js_network_replaced: (_seed: bigint) => {
        n()?.replaced();
      },
      js_panic: (ptr: number, len: number) => {
        const self = n();
        self.panicked = decoder.decode(self.view(ptr, len));
        console.error(`wasmnet simulator panicked: ${self.panicked}`);
      },
    };
  }

  /** A sync device export's answer; a promise means it was transpiled for JSPI, and the device was not marked to suspend. */
  private sync<T>(v: T, what: string): T {
    if (isPromise(v)) throw new Error(`${what} returned a promise: this device is called synchronously (mark its ComponentSource \`suspends\`)`);
    return v;
  }

  /**
   * One of a device's sync exports as two imports of the simulator: `js_<name>` calls it and
   * refuses a promise, `js_<name>_suspending` (`Suspending`) waits for the promise it answers,
   * driving the event loop as `js_export` does. The simulator calls a device through one or the
   * other, by whether it suspends (`ComponentSource.suspends`, or a `ports()` that answered with a
   * promise): devices that do not pay nothing for the others.
   */
  private static deviceCall<A extends unknown[]>(
    n: () => Network,
    name: string,
    call: (self: Network, ...args: A) => [unknown, (answer: unknown) => unknown],
    failed: (self: Network, err: unknown) => unknown = (self, err) => self.fail(err),
  ): Record<string, (...args: never[]) => unknown> {
    const what = name.replace('_', '-');
    const plain = (...args: A) => {
      const self = n();
      try {
        const [answer, done] = call(self, ...args);
        return done(self.sync(answer, what));
      } catch (err) {
        return failed(self, err);
      }
    };
    const suspending = async (...args: A) => {
      const self = n();
      try {
        const [answer, done] = call(self, ...args);
        return done(isPromise(answer) ? await until(answer) : answer);
      } catch (err) {
        return failed(self, err);
      }
    };
    return {
      [`js_${name}`]: plain as unknown as AnyFn,
      [`js_${name}_suspending`]: new jspi.Suspending(suspending as unknown as AnyFn),
    };
  }

  /** Reports an async export call's end to the simulator: 0 ok, 1 an app's `err`, 2 a trap. */
  private track(dev: number, call: number, p: Promise<unknown>, app: boolean): void {
    // Its end belongs to the instance it runs in: dropped if that one is over by then.
    const x = this.instance(dev).life.x;
    p.then(
      () => {
        touch();
        this.callDone(x, dev, call, 0, '');
      },
      (err: unknown) => {
        touch();
        // jco throws a returned `result::err` as a ComponentError; anything else is a trap.
        const appError = app && (err as { constructor?: { name?: string } } | null)?.constructor?.name === 'ComponentError';
        this.callDone(x, dev, call, appError ? 1 : 2, appError ? '' : message(err));
      },
    );
  }

  private callDone(x: Exports, dev: number, call: number, end: number, text: string): void {
    this.withBytes(encoder.encode(text), (p, l) => x.wn_call_done(dev, call, end, p, l));
  }

  /**
   * `js_instantiate`: hands the instance `device()` prepared to the simulator, or (a device the
   * network creates while it runs) instantiates the component it names now and answers once it
   * exists. Which device, from what, and when is the simulator's decision.
   */
  private claim(dev: number, ptr: number, len: number): number | Promise<number> {
    let plan: ReturnType<typeof codec.decodePlan>;
    try {
      plan = codec.decodePlan(this.view(ptr, len).slice());
    } catch (err) {
      return this.fail(err);
    }
    const p = this.pending;
    if (p && p.index === dev && p.instance.component === plan.component) {
      this.pending = null;
      return this.answer(dev, p.instance);
    }
    return this.load(dev, plan.name, plan.component).then(
      (instance) => this.answer(dev, instance),
      (err: unknown) => this.fail(err),
    );
  }


  /**
   * `js_compile`: a supplied component becomes instantiable under its digest. The simulator
   * checked the bytes already; this only finds where to load them from.
   */
  private compile(dp: number, dl: number, bp: number, bl: number): Promise<number> {
    const digest = decoder.decode(this.view(dp, dl));
    const bytes = this.view(bp, bl).slice();
    const known = () => {
      const source = Object.values(this.sources).find((s) => s.digest === digest);
      if (!source) throw new Error(`no compiled form of it on this page (NetworkOptions.supply, or a component with its digest)`);
      return source;
    };
    return Promise.resolve()
      .then(() => (this.supply ? this.supply(digest, bytes) : known()))
      .then(
        (source) => {
          this.sources[digest] = source;
          return 0;
        },
        (err: unknown) => this.fail(err instanceof Error ? err.message : err),
      );
  }

  /** Instantiates `component` as device `dev` called `name`, its imports served for `dev`. */
  private async load(dev: number, name: string, component: string): Promise<Instance> {
    const source = this.sources[component];
    if (!source) throw new Error(`no component ${component} (known: ${Object.keys(this.sources).join(', ')})`);
    // Every core instance it makes, for its memories: what the simulator counts and bounds.
    const memories = new Set<WebAssembly.Memory>();
    const life = this.deviceSide();
    const clock = this.clock(dev, life);
    const device: DeviceDescriptor = { index: dev, name, component, ...clock };
    const own = this.options.instantiateCore;
    const instantiateCore = async (module: WebAssembly.Module, imports?: WebAssembly.Imports) => {
      const instance = own ? await own(module, imports, device) : await WebAssembly.instantiate(module, imports);
      for (const e of Object.values(instance.exports)) if (e instanceof WebAssembly.Memory) memories.add(e);
      return instance;
    };
    const extra = this.options.deviceImports?.(device) ?? {};
    const imports = { ...this.imports(dev, clock, life) };
    // By unversioned name, as the kit keys imports, merged over the binding's own.
    for (const [k, v] of Object.entries(extra)) imports[unversioned(k)] = { ...(imports[unversioned(k)] ?? {}), ...v };
    const compile = this.options.compile;
    const loaded = await instantiate(source.url, imports, { ...(source.modules ? { modules: source.modules } : {}), ...(compile ? { compile } : {}), instantiateCore });
    const root = loaded.exports as unknown as Root;
    // A composed node exports one `app-<name>` instance per app; the kit lists them by WIT name
    // (`app-http-get#run`), whatever jco keys them by.
    const apps = loaded
      .exportNames('app-')
      .filter((n) => n.endsWith('#run'))
      .map((n) => ({ name: n.slice('app-'.length, -'#run'.length), run: loaded.exportFn(n) as () => Promise<unknown> }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    // Every interface it exports (the kit lists each by its full name, functions as `#`-names).
    // A call names the interface without its version: look it up by the full name, so two
    // interfaces of one short name never mix.
    const full = new Map(loaded.exportNames().filter((e) => !e.includes('#') && e.includes(':')).map((e) => [unversioned(e), e]));
    const exports = [...full.keys()].sort();
    const exportFn = (e: string) => {
      const hash = e.indexOf('#');
      const iface = full.get(e.slice(0, hash));
      return loaded.exportFn(iface ? `${iface}${e.slice(hash)}` : e);
    };
    return { name, component, root, apps, memories, exports, exportFn, suspends: source.suspends === true, life };
  }

  /** The `instance` message for device `dev`'s instance: its ports and what it exports. */
  private answer(dev: number, instance: Instance): number | Promise<number> {
    try {
      this.instances[dev] = instance;
      const ports = instance.root.device.ports();
      if (!isPromise(ports)) return this.instanceMessage(instance, ports as PortInfo[]);
      // A device whose `ports()` answers with a promise suspends (`ComponentSource.suspends`):
      // `js_instantiate` waits for it, as it does for a component it loads.
      instance.suspends = true;
      return until(ports).then(
        (p) => this.instanceMessage(instance, p as PortInfo[]),
        (err: unknown) => this.fail(err),
      );
    } catch (err) {
      return this.fail(err);
    }
  }

  private instanceMessage(instance: Instance, ports: PortInfo[]): number {
    try {
      const { root, apps } = instance;
      return this.put(
        codec.encodeInstance(
          ports,
          {
            counters: root.counters !== undefined,
            lifecycle: root.lifecycle !== undefined,
            commands: root.commands !== undefined,
            reconfigure: root.reconfigure !== undefined,
            suspends: instance.suspends,
          },
          apps.map((a) => a.name),
          instance.exports,
        ),
      );
    } catch (err) {
      return this.fail(err);
    }
  }

  // ---- a device's imports ---------------------------------------------------------------------

  /**
   * Device `dev`'s virtual clock: what its WASI clocks and timers read, and what
   * `DeviceDescriptor` hands an embedder's per-device imports. One timer table for both; a timer
   * of an instance that is over never fires.
   */
  private clock(dev: number, life: Life): Pick<DeviceDescriptor, 'now' | 'timer' | 'sleepUntil'> {
    const x = life.x;
    const generation = this.generation;
    const timer = (at: bigint, wake: () => void) => {
      touch();
      if (!life.over && generation === this.generation) this.timers.set(x.wn_timer(dev, U64(at)), { life, wake });
    };
    return {
      now: () => U64(x.wn_now()),
      timer,
      sleepUntil: (at: bigint) =>
        new Promise<void>((resolve) =>
          timer(at, () => {
            touch();
            resolve();
          }),
        ),
    };
  }

  /** Device `dev`'s world, as the kit's WASI reads it: everything from the simulator. */
  private world(dev: number, clock: Pick<DeviceDescriptor, 'now' | 'timer'>, life: Life): World {
    const x = life.x;
    const generation = this.generation;
    const self = this;
    const stream = (s: RandomStream) => (s === 'secure' ? 0 : 1);
    const output = (stderr: number) => (bytes: Uint8Array) => {
      touch();
      this.withBytes(bytes, (p, l) => x.wn_output(dev, stderr, p, l));
    };
    return {
      now: clock.now,
      wallNow: () => U64(x.wn_wall_now()),
      timer: clock.timer,
      randomU64: (s) => U64(x.wn_random_u64(dev, stream(s))),
      randomFill: (s, out) => {
        const ptr = x.wn_alloc(out.length);
        try {
          x.wn_random_fill(dev, stream(s), ptr, out.length);
          out.set(this.view(ptr, out.length));
        } finally {
          x.wn_free(ptr, out.length);
        }
      },
      insecureSeed: () => {
        const ptr = x.wn_alloc(16);
        try {
          x.wn_insecure_seed(dev, ptr);
          const v = new DataView(x.memory.buffer, ptr >>> 0, 16);
          return [v.getBigUint64(0, true), v.getBigUint64(8, true)];
        } finally {
          x.wn_free(ptr, 16);
        }
      },
      stdout: output(0),
      stderr: output(1),
      config: {
        get: (key) => {
          const len = this.withBytes(encoder.encode(key), (p, l) => x.wn_config_get(dev, p, l));
          return len < 0 ? undefined : decoder.decode(this.result(len));
        },
        all: () => {
          const len = x.wn_config_all(dev);
          return len < 0 ? [] : codec.decodeConfig(this.result(len));
        },
      },
      // Read when the guest asks (the simulator registers the device after the instance exists).
      get args() {
        return codec.decodeStrs(self.result(x.wn_args(dev)));
      },
      get env() {
        return codec.decodeConfig(self.result(x.wn_env(dev)));
      },
      // What `Op::Stdin` wrote, queued by the simulator; a read with nothing queued waits for
      // more (the kit treats that promise as patient: under a virtual clock input may never come).
      // The guest of an instance that is over reads the end of its stdin (`undefined`), asking nothing.
      stdin: () => {
        const read = (): Uint8Array | undefined | Promise<Uint8Array | undefined> => {
          if (life.over || generation !== self.generation) return undefined;
          const chunk = self.result(x.wn_stdin(dev));
          return chunk.length > 0 ? chunk : new Promise<void>((wake) => self.stdinWaiters.set(dev, wake)).then(read);
        };
        return read();
      },
    };
  }

  /** One `wasmnet:infra` call, served by the simulator; its error is thrown, as jco expects. */
  private infra(x: Exports, dev: number, fn: string, args: unknown[]): unknown {
    touch();
    const len = this.withBytes(codec.encodeInfraCall(fn, args), (p, l) => x.wn_infra(dev, p, l));
    const reply = codec.decodeInfraReply(this.result(len));
    if ('value' in reply) return reply.value;
    if ('error' in reply) throw { payload: reply.error };
    throw new Error(reply.failed);
  }

  /** A `wasmnet:infra` call that waits (`changes.wait`, `changes.wait-any`): settles when the simulator answers it (during a later step). */
  private infraWait(life: Life, dev: number, fn: string, args: unknown[]): Promise<unknown> {
    touch();
    const settle = (reply: codec.InfraReply): Promise<unknown> => {
      if ('value' in reply) return Promise.resolve(reply.value);
      if ('error' in reply) return Promise.reject({ payload: reply.error });
      return Promise.reject(new Error(reply.failed));
    };
    const id = this.withBytes(codec.encodeInfraCall(fn, args), (p, l) => life.x.wn_infra_wait(dev, p, l));
    if (id < 0) return settle(codec.decodeInfraReply(this.result()));
    return new Promise<codec.InfraReply>((done) => this.waits.set(id, { life, done })).then(settle);
  }

  /**
   * Calls an export of an embedder's own build of the simulator module
   * (`wasmnet_web::export!`): bytes in, bytes out; an error it answers is thrown. Between steps,
   * or from an import the module calls. With `promising`, the export may reach an import
   * wrapped in `WebAssembly.Suspending` (`NetworkOptions.imports`): the answer is a promise.
   */
  callExport(name: string, bytes?: Uint8Array): Uint8Array;
  callExport(name: string, bytes: Uint8Array, options: { promising: true }): Promise<Uint8Array>;
  callExport(name: string, bytes: Uint8Array = new Uint8Array(), options: { promising?: boolean } = {}): Uint8Array | Promise<Uint8Array> {
    const raw = this.raw[name];
    if (typeof raw !== 'function') throw new Error(`the simulator module has no export ${name}`);
    let f = raw;
    if (options.promising) {
      f = this.promisingExports.get(name) ?? (jspi.promising(raw) as AnyFn);
      this.promisingExports.set(name, f);
    }
    const ptr = this.x.wn_alloc(bytes.length);
    this.view(ptr, bytes.length).set(bytes);
    const done = (len: number): Uint8Array => {
      this.x.wn_free(ptr, bytes.length);
      if (len < 0) throw new Error(this.resultText());
      return this.result(len);
    };
    const answer = (f as unknown as (p: number, l: number) => number | Promise<number>)(ptr, bytes.length);
    return options.promising ? Promise.resolve(answer).then(done) : done(answer as number);
  }

  /** One call of a portable interface (`interface#function`), served by the simulator; its error is thrown, as jco expects. */
  private portable(x: Exports, dev: number, call: string, args: unknown[]): unknown {
    touch();
    const len = this.withWriter(codec.infraCallWriter(call, args), (p, l) => x.wn_import(dev, p, l));
    const reply = codec.decodeInfraReply(this.result(len));
    if ('value' in reply) return reply.value;
    if ('error' in reply) throw { payload: reply.error };
    throw new Error(reply.failed);
  }

  /**
   * The imports of the portable interfaces the simulator's extensions serve, built from their
   * names alone (`wn_interfaces`): a function per function, calling `wn_import`; a class per
   * resource, per device, whose instances carry the server's handle (they extend
   * `codec.ResourceHandle`, so they cross as handles); a handle the server answers comes back
   * as an instance of its class, at the top of an answer or inside an `option`.
   */
  private portableImports(x: Exports, dev: number): Imports {
    const interfaces = this.servedInterfaces();
    const classes = new Map<string, new (...args: unknown[]) => codec.ResourceHandle>();
    const wrap = (v: unknown): unknown => {
      if (v instanceof codec.ResourceHandle) {
        const cls = classes.get(v.resource);
        return cls ? new cls(FROM_HANDLE, v.handle) : v;
      }
      return v;
    };
    const out: Imports = {};
    for (const i of interfaces) {
      const obj: Record<string, unknown> = {};
      const self = this;
      for (const r of i.resources) {
        const ctor = i.functions.includes(`[constructor]${r}`) ? `${i.name}#[constructor]${r}` : null;
        // jco constructs it for the WIT constructor (`new Note(name)`): the server makes the note.
        const cls = class extends codec.ResourceHandle {
          constructor(...args: unknown[]) {
            const made = args[0] === FROM_HANDLE ? args[1] : ctor ? (self.portable(x, dev, ctor, args) as codec.ResourceHandle).handle : undefined;
            if (typeof made !== 'number') throw new Error(`${r} has no constructor`);
            super(r, made);
          }
        };
        Object.defineProperty(cls, 'name', { value: pascal(r) });
        const dispose = function (this: codec.ResourceHandle) {
          self.withBytes(encoder.encode(`${i.name}#${r}`), (p, l) => x.wn_import_drop(dev, p, l, this.handle));
        };
        const proto = cls.prototype as unknown as Record<symbol, unknown>;
        proto[Symbol.for('dispose')] = dispose;
        const symbolDispose = (Symbol as { dispose?: symbol }).dispose;
        if (symbolDispose) proto[symbolDispose] = dispose;
        classes.set(r, cls);
        obj[pascal(r)] = cls;
      }
      for (const f of i.functions) {
        const call = (args: unknown[]) => wrap(this.portable(x, dev, `${i.name}#${f}`, args));
        const m = /^\[(constructor|method|static)\]([^.]+)(?:\.(.+))?$/.exec(f);
        if (!m) {
          obj[camel(f)] = (...args: unknown[]) => call(args);
          continue;
        }
        const [, kind, res, name] = m;
        const cls = classes.get(res!) as unknown as { prototype: Record<string, unknown> } & Record<string, unknown>;
        if (!cls) continue;
        if (kind === 'method') cls.prototype[camel(name!)] = function (this: codec.ResourceHandle, ...args: unknown[]) {
          return call([this, ...args]);
        };
        else if (kind === 'static') cls[camel(name!)] = (...args: unknown[]) => call(args);
      }
      out[i.name.split('@')[0]!] = obj;
    }
    return out;
  }

  private imports(dev: number, clock: Pick<DeviceDescriptor, 'now' | 'timer'>, life: Life): Imports {
    const x = life.x;
    const infra: Imports = { 'wasmnet:infra/types': {} };
    for (const [iface, fns] of Object.entries(INFRA)) {
      infra[`wasmnet:infra/${iface}`] = Object.fromEntries(fns.map((f) => [f, (...args: unknown[]) => this.infra(x, dev, `${iface}.${kebab(f)}`, args)]));
    }
    for (const [iface, fns] of Object.entries(INFRA_WAITS)) {
      infra[`wasmnet:infra/${iface}`] = Object.fromEntries(fns.map((f) => [f, (...args: unknown[]) => this.infraWait(life, dev, `${iface}.${kebab(f)}`, args)]));
    }
    return {
      ...wasiImports(this.world(dev, clock, life)),
      ...infra,
      ...this.portableImports(x, dev),
      'wasmnet:link/types': {},
      'wasmnet:link/wire': {
        transmit: (port: number, frame: Uint8Array) => {
          touch();
          this.withBytes(frame, (p, l) => x.wn_transmit(dev, port, p, l));
        },
      },
      'wasmnet:link/log': {
        log: (level: string, text: string) => {
          touch();
          const code = codec.LEVELS.indexOf(level as codec.Level);
          this.withBytes(encoder.encode(text), (p, l) => x.wn_log(dev, code < 0 ? 4 : code, p, l));
        },
        event: (kind: string, fields: [string, string][]) => {
          touch();
          this.withBytes(codec.encodeEvent(kind, fields), (p, l) => x.wn_event(dev, p, l));
        },
      },
    };
  }

  // ---- the network API --------------------------------------------------------------------------

  /**
   * Instantiates `component` (a key of `options.components`) as a device called `name`, with
   * flat `key = value` config (nested keys dotted, as natively) and `options` (its arguments
   * and environment, a `wasmnet:infra` grant, its stdout and stderr lines in the journal: see
   * `DeviceOptions`).
   */
  async device(name: string, component: string, config: Record<string, string> = {}, options: DeviceOptions = {}): Promise<Device> {
    // The device's index: the network numbers devices in creation order, and every device it
    // created (also while running) has its slot here.
    const index = this.instances.length;
    const generation = this.generation;
    const instance = await this.load(index, name, component);
    this.current(generation, `${name} was being made`);
    this.pending = { index, instance };
    const pairs = Object.entries(config).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const n = encoder.encode(name);
    const c = encoder.encode(component);
    const got = await this.withBytesAsync(n, (np, nl) =>
      this.withBytesAsync(c, (cp, cl) =>
        this.withBytesAsync(codec.encodeConfig(pairs), (gp, gl) =>
          this.withBytesAsync(codec.encodeValue(codec.plainOptions(options)), (op, ol) => this.x.wn_add_device(np, nl, cp, cl, gp, gl, op, ol)),
        ),
      ),
    );
    this.pending = null;
    if (got < 0) {
      this.instances.length = index;
      throw new Error(this.resultText());
    }
    return { index: got, name, port: (port) => ({ device: got, port }) };
  }

  /**
   * Adds a component devices can be made from under `key`, after `create`: for a component the
   * page fetches only when it is wanted (a heavy device a visitor asks for). From then on it is
   * one of the components `NetworkOptions.components` named: `device()` and the catalog
   * (`setCatalog`) take its key, and a `reset` keeps it. Refused for a key already known (one of
   * `options.components`, one added before, or a supplied component's digest): what a device was
   * made from does not change under it.
   */
  addComponent(key: string, source: ComponentSource): void {
    if (key in this.sources || key in this.components) throw new Error(`a component ${key} is already known`);
    this.components[key] = source;
    this.sources[key] = source;
  }

  /**
   * The components in-world controllers may create devices from (`devices.apply`), by their keys
   * in `options.components`: a controller's spec names one of them, and the page instantiates it
   * when the network asks.
   */
  setCatalog(components: readonly string[]): void {
    const got = this.withBytes(new codec.Writer().strs(components).finish(), (p, l) => this.x.wn_set_catalog(p, l));
    if (got < 0) throw new Error(this.resultText());
  }

  /**
   * What the captures of links created from now on keep: the links this page wires without
   * their own `capture` option, and those its devices make through `wasmnet:infra` (a router's
   * uplink, a replica's cable), which only this reaches. `keep`: every packet, the newest that
   * many, or none; a capture that misses any packet ends with statistics blocks that count them
   * (docs/design/links.md, "What a network records").
   */
  setCaptureDefaults(capture: CaptureOptions): void {
    const got = this.withBytes(codec.encodeValue(capture), (p, l) => this.x.wn_set_capture_defaults(p, l));
    if (got < 0) throw new Error(this.resultText());
  }

  /**
   * What one link's capture keeps from its next frame, also while the network runs (between
   * runs): recording switched off (`keep: 'nothing'`) and on again leaves a gap its statistics
   * blocks count. Not journalled: the run is the same whatever it records.
   */
  setCapture(link: Link | number, capture: CaptureOptions): void {
    const index = typeof link === 'number' ? link : link.index;
    const got = this.withBytes(codec.encodeValue(capture), (p, l) => this.x.wn_set_capture(index, p, l));
    if (got < 0) throw new Error(this.resultText());
  }

  /** Sends one `Keep` to the export `set` (a `value`), throwing what the simulator refuses. */
  private keep(keep: Keep, set: (p: number, l: number) => number): void {
    if (typeof keep === 'number' && (!Number.isInteger(keep) || keep < 0)) throw new Error(`keep: a whole number, 'all' or 'nothing', not ${keep}`);
    if (this.withBytes(codec.encodeValue(keep), set) < 0) throw new Error(this.resultText());
  }

  /**
   * What the frame log keeps: every record ('all', the default), the newest that many, or none.
   * Every link's transmissions add to it, whatever its capture keeps, unless the link's
   * `capture.log` is false.
   */
  setFrameLog(keep: Keep): void {
    this.keep(keep, (p, l) => this.x.wn_set_frame_log(p, l));
  }

  /**
   * What the journal keeps: every entry ('all', the default, up to 2^20), the newest that many
   * (a ring), or none. Each entry keeps its index, and `run`'s `onJournal` takes them as they
   * come, so a reader of `onJournal` sees every one whatever is kept; `journalFirst()` says how
   * many the journal dropped from its head.
   */
  setJournal(keep: Keep): void {
    this.keep(keep, (p, l) => this.x.wn_set_journal(p, l));
  }

  /** What the output of devices created from now on keeps, in bytes, unless their options say. */
  setOutputDefaults(keep: Keep): void {
    this.keep(keep, (p, l) => this.x.wn_set_output_defaults(p, l));
  }

  /**
   * What one device's stdout and stderr keep from now on, in bytes. Keeping fewer than all, no
   * write is refused and every line is journalled (with `journalStdio`).
   */
  setOutput(device: Device | number, keep: Keep): void {
    const dev = typeof device === 'number' ? device : device.index;
    this.keep(keep, (p, l) => this.x.wn_set_output(dev, p, l));
  }

  /** The index of the oldest journal entry kept: how many the journal dropped from its head. */
  journalFirst(): number {
    return this.x.wn_journal_first();
  }

  /**
   * Admits the components controllers supply by their imports: every import must match one of
   * `patterns` (`wasi:*`, `wasmnet:link/*`; the simulator's `ImportPolicy`). Without it every
   * supply is refused.
   */
  setSupplyAdmission(patterns: readonly string[]): void {
    const got = this.withBytes(new codec.Writer().strs(patterns).finish(), (p, l) => this.x.wn_set_supply_admission(p, l));
    if (got < 0) throw new Error(this.resultText());
  }

  /**
   * Wires two ports with a point-to-point link of one-way `latency` (virtual ns), with `options`
   * (MTU, impairments by direction, capture options: `LinkOptions`, read by the simulator).
   */
  link(a: PortRef, b: PortRef, latency: bigint | number, options: LinkOptions = {}): Link {
    const got = this.withBytes(codec.encodeValue({ ...options, latency: BigInt(latency) }), (p, l) => this.x.wn_link_with(a.device, a.port, b.device, b.port, p, l));
    if (got < 0) throw new Error(this.resultText());
    return { index: got, name: this.linkName(got) };
  }

  /** One step: every event at or before `until`. False once a device crashed. */
  private async step(until: bigint): Promise<boolean> {
    const r = await this.x.wn_step(until);
    if (r < 0) throw new Error(this.resultText());
    return r === 1;
  }

  /**
   * Runs to quiescence, or to `options.deadline`, and reports how it ended. Between steps the
   * kit's event loop settles, so the guests' async work (an app's `run`, a timer's wake-up) runs
   * at the instant it belongs to; virtual time moves only once JavaScript is idle.
   */
  async run(options: RunOptions = {}): Promise<Outcome> {
    const { deadline, onJournal, onEdge } = options;
    const handOver = () => {
      if (!onEdge) return;
      const frames = this.edgeFrames();
      if (frames.length > 0) onEdge(frames);
    };
    const report = () => {
      if (onJournal) {
        const fresh = this.journalFrom(this.journalNext);
        if (fresh.length > 0) onJournal(fresh);
      }
      handOver();
    };
    const generation = this.generation;
    let ok = await this.step(U64(this.x.wn_now()));
    while (ok) {
      report();
      // `reset` between two steps (from `onJournal`, or anything that ran while this waited):
      // this run's network is gone, and its guests' pending work is not this run's to settle.
      this.current(generation, 'it ran');
      await settle();
      this.current(generation, 'it ran');
      if (this.panicked !== null) break;
      // What the guests sent while the loop settled, before time moves past its instant.
      handOver();
      this.current(generation, 'it ran');
      if (this.x.wn_take_dirty() !== 0) {
        ok = await this.step(U64(this.x.wn_now()));
        continue;
      }
      const next = this.x.wn_next_event();
      if (next < 0n || (deadline !== undefined && next > deadline)) break;
      ok = await this.step(next);
    }
    if (this.panicked !== null) throw new Error(`the simulator panicked: ${this.panicked}`);
    const len = await this.x.wn_finish(deadline === undefined ? -1n : BigInt.asIntN(64, deadline));
    if (len < 0) throw new Error(this.resultText());
    const outcome = codec.decodeOutcome(this.result(len));
    report();
    return outcome;
  }

  /** Current virtual time (ns). */
  now(): bigint {
    return U64(this.x.wn_now());
  }

  /**
   * Makes `port` an edge of the network (`on`, the default), or no longer one: every frame
   * transmitted towards it is copied for `edgeFrames()` (or `run`'s `onEdge`), in transmit
   * order, with the virtual time it was transmitted at. A frame is put in at the same port with
   * an operator event, as if the port's device had sent it:
   * `op({ kind: 'inject', device: port.device, port: port.port, bytes, at })`.
   *
   * The device holding an edge port stands in for the outside (a switch with one port): the
   * network still carries every frame to it, so a run records the same bytes with edges as
   * without them. The copy is taken as the frame enters the wire: its link's latency,
   * impairments, MTU and state do not apply to it. A frame put in at an instant after `now()` is
   * replayed by placing the same operator event, in the same order, in a network without the
   * edge. Refuses a device or port that does not exist.
   */
  setEdge(port: PortRef, on = true): void {
    if (this.x.wn_set_edge(port.device, port.port, on ? 1 : 0) < 0) throw new Error(this.resultText());
  }

  /** Takes the frames sent towards the edge ports since they were last taken, in transmit order. */
  edgeFrames(): EdgeFrame[] {
    const len = this.x.wn_edge_frames();
    if (len < 0) throw new Error(this.resultText());
    return codec.decodeValue(this.result(len)) as EdgeFrame[];
  }

  /** The journal from entry `from` on (all of it by default). */
  journalFrom(from = 0): JournalEntry[] {
    const next = this.x.wn_journal(from);
    const entries = codec.decodeJournal(this.result());
    if (next > this.journalNext) this.journalNext = next;
    return entries;
  }

  /** Every journal entry so far. */
  journal(): JournalEntry[] {
    return this.journalFrom(0);
  }

  private linkName(index: number): string {
    if (this.x.wn_link_name(index) < 0) throw new Error(this.resultText());
    return this.resultText();
  }

  /** Every link, in creation order. */
  links(): Link[] {
    const out: Link[] = [];
    for (let i = 0; i < this.x.wn_link_count(); i++) out.push({ index: i, name: this.linkName(i) });
    return out;
  }

  /** The link's pcap-ng capture so far (timestamps in virtual ns). */
  pcap(link: Link | number): Uint8Array {
    const index = typeof link === 'number' ? link : link.index;
    const len = this.x.wn_pcap(index);
    if (len < 0) throw new Error(this.resultText());
    return this.result(len);
  }

  /** The device's counters (`wasmnet:link/counters`), or null if it exports none. */
  async counters(device: Device | number): Promise<[string, bigint][] | null> {
    const dev = typeof device === 'number' ? device : device.index;
    const len = await this.x.wn_counters(dev);
    if (len === -2) return null;
    if (len < 0) throw new Error(this.resultText());
    return codec.decodeCounters(this.result(len));
  }

  /**
   * Runs `command` with `argument` in the device's `wasmnet:control/commands` export now,
   * between runs: its answer, or null if the device takes no commands. Throws if the device
   * trapped (the network failed) or refused the call (a paused device).
   */
  async command(device: Device | number, command: string, argument = ''): Promise<CommandAnswer | null> {
    const dev = typeof device === 'number' ? device : device.index;
    const len = await this.withBytesAsync(encoder.encode(command), (cp, cl) =>
      this.withBytesAsync(encoder.encode(argument), (ap, al) => this.x.wn_command(dev, cp, cl, ap, al)),
    );
    if (len === -2) return null;
    if (len < 0) throw new Error(this.resultText());
    return codec.decodeCommandAnswer(this.result(len));
  }

  /**
   * Sends `command` with `argument` to the device at the start of virtual instant `at` (ns), as
   * an operator event, during a later `run()`. Throws if the device takes no commands.
   */
  scheduleCommand(device: Device | number, at: bigint | number, command: string, argument = ''): void {
    const dev = typeof device === 'number' ? device : device.index;
    const got = this.withBytes(encoder.encode(command), (cp, cl) =>
      this.withBytes(encoder.encode(argument), (ap, al) => this.x.wn_schedule_command(dev, U64(BigInt(at)), cp, cl, ap, al)),
    );
    if (got < 0) throw new Error(this.resultText());
  }

  /**
   * Every interface the device exports, without a version and sorted
   * (`wasmnet:link/device`, `wasmnet-test:pad/inspect`, ...): what `invoke` can reach. The same
   * list as on wasmtime (`Network::device_exports`).
   */
  exports(device: Device | number): string[] {
    const dev = typeof device === 'number' ? device : device.index;
    const len = this.x.wn_exports(dev);
    if (len < 0) throw new Error(this.resultText());
    return codec.decodeStrs(this.result(len));
  }

  /**
   * Calls one of the device's export functions by name now, between runs (a portable export):
   * `fn` is `interface#function`, the interface without a version
   * (`wasmnet:control/commands#invoke`), `args` in jco's shapes. Answers `{ value }` (a
   * `result`'s `ok` bare), `{ error }` (a `result`'s `err`), `{ refused }` (the device has no
   * such function, or the call was refused), or null if the device does not export the
   * interface. Throws if the device trapped (the network failed) or the network refused the call
   * (a paused device). The same call runs on wasmtime (`Network::invoke`).
   */
  async invoke(device: Device | number, fn: string, args: readonly unknown[] = []): Promise<InvokeAnswer | null> {
    const dev = typeof device === 'number' ? device : device.index;
    const len = await this.withWriterAsync(codec.infraCallWriter(fn, args), (p, l) => this.x.wn_invoke(dev, p, l));
    if (len === -2) return null;
    if (len < 0) throw new Error(this.resultText());
    const reply = codec.decodeInfraReply(this.result(len));
    return 'failed' in reply ? { refused: reply.failed } : reply;
  }

  /**
   * Calls `fn` with `args` in the device at the start of virtual instant `at` (ns), as an
   * operator event, during a later `run()`; answers the op's index (its state in `opStates()`
   * shows a refusal). Throws if the device does not export the interface.
   */
  scheduleInvoke(device: Device | number, at: bigint | number, fn: string, args: readonly unknown[] = []): number {
    const dev = typeof device === 'number' ? device : device.index;
    const got = this.withWriter(codec.infraCallWriter(fn, args), (p, l) => this.x.wn_schedule_invoke(dev, U64(BigInt(at)), p, l));
    if (got < 0) throw new Error(this.resultText());
    return got;
  }


  /**
   * Adds an operator event (`Op`: its `kind`, `at` and fields, read by the simulator, which
   * refuses an unknown kind or field); answers its index in `opStates()`.
   */
  op(op: Op): number {
    const got = this.withBytes(codec.encodeValue(op), (p, l) => this.x.wn_add_op(p, l));
    if (got < 0) throw new Error(this.resultText());
    return got;
  }

  /**
   * The operator events' states, in the order they were added: every one, or those
   * `setOpStates` keeps, from index `opStatesFirst()` on.
   */
  opStates(): OpState[] {
    const len = this.x.wn_op_states();
    if (len < 0) throw new Error(this.resultText());
    return codec.decodeValue(this.result(len)) as OpState[];
  }

  /** The index of the oldest operator event whose state is kept: how many the history dropped. */
  opStatesFirst(): number {
    return this.x.wn_op_states_first();
  }

  /**
   * What the history of operator events keeps: every op's state ('all', the default), the
   * newest that many (a ring), or none. An op not applied yet applies either way, and what an
   * applied op did is never kept, only its state.
   */
  setOpStates(keep: Keep): void {
    this.keep(keep, (p, l) => this.x.wn_set_op_states(p, l));
  }

  /** Every device's cost so far: its memory and peak memory (bytes), calls and polls. */
  costs(): DeviceCost[] {
    const len = this.x.wn_costs();
    if (len < 0) throw new Error(this.resultText());
    return codec.decodeValue(this.result(len)) as DeviceCost[];
  }

  /** What the device wrote to stdout (or stderr) so far: every byte, or those its output keeps. */
  output(device: Device | number, stream: 'stdout' | 'stderr' = 'stdout'): Uint8Array {
    const dev = typeof device === 'number' ? device : device.index;
    const len = this.x.wn_stdout(dev, stream === 'stderr' ? 1 : 0);
    if (len < 0) throw new Error(this.resultText());
    return this.result(len);
  }

  /**
   * The device's stdout (or stderr) from byte offset `from` on: `from` and the bytes, or, if the
   * output dropped `from`, the offset of the oldest byte kept and the bytes from there (those
   * between were missed). A reader that follows a device's raw output (a terminal's screen)
   * asks from `from + bytes.length` next; each call copies only what is new.
   */
  outputFrom(device: Device | number, from: bigint, stream: 'stdout' | 'stderr' = 'stdout'): { from: bigint; bytes: Uint8Array } {
    const dev = typeof device === 'number' ? device : device.index;
    const len = this.x.wn_output_from(dev, stream === 'stderr' ? 1 : 0, U64(from));
    if (len < 0) throw new Error(this.resultText());
    const all = this.result(len);
    const start = new DataView(all.buffer, all.byteOffset, 8).getBigUint64(0, true);
    return { from: start, bytes: all.subarray(8) };
  }
}
