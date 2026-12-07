//! The wasmtime backend of the sim core: [`Host`] implements [`wasmnet_core::Runtime`].
//!
//! One device is one `Store` with deterministic WASI ([`HostState`]), instantiated from a
//! compiled component. `ports()` runs right away in a short `run_concurrent` of its own; then
//! the device's actor ([`DeviceActor`]) keeps exactly one `run_concurrent` alive for the
//! device's whole life (`docs/design/async-under-virtual-time.md`).

use wasmnet_core::{DeclaredPort, DeviceContext, DeviceInstance, Runtime, Stalled, block_on};
use wasmtime::Store;
use wasmtime::component::Component;

use crate::actor::{App, DeviceActor};
use crate::bindings::exports::wasmnet::link::{counters, device, lifecycle};
use crate::wasi::HostState;
use crate::{Host, HostSockets, runtime_error};

/// Why device `name` gets no sockets: what grants them.
fn no_sockets(name: &str) -> String {
    format!(
        "{name} imports wasi:sockets: only a host built with HostBuilder::host_sockets(true) \
         serves them, and only to a device whose options carry a HostSockets grant"
    )
}

impl Runtime for Host {
    type Component = Component;

    fn instantiate(
        &self,
        ctx: DeviceContext,
        component: &Component,
    ) -> wasmnet_core::Result<DeviceInstance> {
        let name = ctx.name.as_str();
        crate::infra::require_grant(name, component, ctx.infra.is_some())
            .map_err(wasmnet_core::Error::Refused)?;
        // The host's own sockets, for a device the embedder granted them to (only a host with
        // sockets carries a grant into the device's context).
        let grant = ctx.ext.get::<HostSockets>().cloned();
        let mut state = HostState::new(
            &ctx.clock,
            ctx.seed,
            name,
            &ctx.args.iter().map(String::as_str).collect::<Vec<_>>(),
            &ctx.env,
            ctx.stdout.clone(),
            ctx.stderr.clone(),
            grant.as_ref(),
        );
        if self.system_random {
            state.use_system_random();
        }
        state.wire = Some(ctx.wire.clone());
        state.journal = Some(ctx.journal.clone());
        state.config = ctx.config.clone();
        state.infra = ctx.infra.clone();
        self.init_store(&mut state)?;
        self.init_device(&mut state, &ctx)?;
        // The component's own engine: metered, or not (see `Host::load_unmetered`); with a grant,
        // that engine's linker with the host's sockets.
        let (linker, metered) = match grant {
            Some(_) => self
                .sockets_linker_for(component)
                .ok_or_else(|| wasmnet_core::Error::Refused(no_sockets(name)))?,
            None => self.linker_for(component),
        };
        let mut store = Store::new(component.engine(), state);
        // Its linear memory: measured for its cost report, bounded if it has a limit.
        store.data_mut().memory = Some(crate::wasi::MemoryBudget::new(
            ctx.memory,
            ctx.inbox.cost().clone(),
        ));
        store.limiter(|s| s.memory.as_mut().expect("a memory budget"));
        // Its fuel book: the actor refills and accounts through it, a served call applies the
        // device's fuel span through it.
        store.data_mut().fuel = Some(crate::fuel::Book::new(
            ctx.fuel_per_instant,
            metered,
            ctx.inbox.cost().clone(),
            ctx.ext.fuel_span().clone(),
        ));
        self.store_created(&mut store);
        if metered {
            store
                .set_fuel(ctx.fuel_per_instant)
                .map_err(runtime_error)?;
        }

        let pre = linker.instantiate_pre(component).map_err(|e| {
            // A device that imports sockets it was not granted: say how they are granted.
            let imports_sockets = self
                .imports(component)
                .iter()
                .any(|i| i.starts_with("wasi:sockets/"));
            if imports_sockets && grant.is_none() {
                wasmnet_core::Error::Refused(no_sockets(name))
            } else {
                runtime_error(e)
            }
        })?;
        let device_indices = device::GuestIndices::new(&pre).map_err(runtime_error)?;
        let lifecycle_indices = lifecycle::GuestIndices::new(&pre).ok();
        let counters_indices = counters::GuestIndices::new(&pre).ok();
        let deadlock = |what: &'static str| {
            move |stalled: Stalled| wasmnet_core::Error::Deadlock {
                at: stalled.at,
                outstanding: vec![(name.to_owned(), what.to_owned())],
            }
        };
        let instance = block_on(&ctx.clock, pre.instantiate_async(&mut store))
            .map_err(deadlock("instantiate"))?
            .map_err(runtime_error)?;
        let device = device_indices
            .load(&mut store, &instance)
            .map_err(runtime_error)?;
        let lifecycle = lifecycle_indices
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(runtime_error)?;
        let counters = counters_indices
            .map(|i| i.load(&mut store, &instance))
            .transpose()
            .map_err(runtime_error)?;
        let has_counters = counters.is_some();
        // Optional exports control calls go to: device commands, served by the host itself,
        // then those the extensions serve.
        let mut exports = Vec::new();
        let mut controls: Vec<Box<dyn crate::extension::ControlHandler>> = Vec::new();
        if let Some(c) = crate::control::Commands::find(&pre, &mut store, &instance, &ctx.clock)
            .map_err(runtime_error)?
        {
            exports.push(wasmnet_core::COMMANDS_EXPORT.to_owned());
            controls.push(Box::new(c));
        }
        if let Some(r) =
            crate::reconfigure::Reconfigure::find(&pre, &mut store, &instance, &ctx.clock)
                .map_err(runtime_error)?
        {
            exports.push(wasmnet_core::RECONFIGURE_EXPORT.to_owned());
            controls.push(Box::new(r));
        }
        for e in self.extension_hooks() {
            if let Some((export, handler)) = e
                .instance_ready(&pre, &mut store, &instance)
                .map_err(runtime_error)?
            {
                exports.push(export);
                controls.push(handler);
            }
        }
        // Last: any export function by name (portable exports), for the calls no typed handler
        // took.
        controls.push(Box::new(crate::exports::Exports::find(
            component, &mut store, &instance,
        )));
        let apps = load_apps(component, &mut store, &instance).map_err(runtime_error)?;
        let app_names = apps
            .iter()
            .map(|a| a.export.trim_start_matches("app-").to_owned())
            .collect();
        let ports = block_on(
            &ctx.clock,
            store.run_concurrent(async |acc| device.call_ports(acc).await),
        )
        .map_err(deadlock("ports"))?
        .map_err(runtime_error)?
        .map_err(runtime_error)?;
        let ports = ports
            .into_iter()
            .map(|p| DeclaredPort {
                id: p.id,
                name: p.name,
                mac: p.mac,
                mtu: p.mtu,
            })
            .collect();

        let actor = DeviceActor {
            idx: ctx.index,
            store,
            device,
            lifecycle,
            counters,
            controls,
            apps,
            journal: ctx.journal,
            inbox: ctx.inbox,
            status: ctx.status,
            clock: ctx.clock,
        };
        let mut future = actor.into_future();
        if grant.is_some() {
            // Its sockets run on tokio: polled inside wasmtime-wasi's ambient runtime.
            future = Box::pin(crate::sockets::Ambient(future));
        }
        Ok(DeviceInstance::new(ports, future)
            .has_counters(has_counters)
            .exports(interface_exports(component, exports))
            .apps(app_names))
    }

    fn install(&self, network: &mut wasmnet_core::Network<'_, Self>) {
        // A host with sockets reads a device's grant from its options; any other reads none.
        if self.serves_sockets() {
            network.add_extension(crate::sockets::SocketGrants);
        }
        for e in self.extension_hooks() {
            e.install(network);
        }
    }

    /// Wasmtime's reports end with their root cause (`Caused by:` and the chain, the trap
    /// last, such as `wasm trap: all fuel consumed by WebAssembly`): that line, else the first.
    fn summarize(&self, message: &str) -> String {
        let cause = message
            .rsplit_once("Caused by:")
            .and_then(|(_, rest)| rest.lines().map(str::trim).rfind(|l| !l.is_empty()));
        wasmnet_core::infra::one_line(cause.unwrap_or(message))
    }

    /// Compiles supplied bytes on the main (metered) engine, through the compile cache when
    /// the host has one ([`crate::CompileCache::load_bytes`]), and refuses a component that
    /// imports anything this host's linker does not serve, so that its creation fails with the
    /// import named, before anything is instantiated.
    fn compile_supplied(&self, digest: &str, bytes: &[u8]) -> Result<Component, String> {
        let compiled = match &self.cache {
            Some(cache) => cache.load_bytes(&self.engine, bytes),
            None => Component::from_binary(&self.engine, bytes).map_err(crate::runtime_error),
        };
        let component = compiled.map_err(|e| {
            wasmnet_core::supply::not_compiled(digest, &self.summarize(&e.to_string()))
        })?;
        self.linker.instantiate_pre(&component).map_err(|e| {
            // The outermost message names the import (its causes name only the part).
            wasmnet_core::supply::not_linked(digest, &wasmnet_core::infra::one_line(&e.to_string()))
        })?;
        Ok(component)
    }
}
/// The apps of a composed node: every export named `app-<name>` must be an instance with a
/// `run: async func() -> result` (an app's renamed `wasi:cli/run@0.3.x`). Sorted by
/// name, which is the order they start in.
fn load_apps(
    component: &Component,
    store: &mut Store<HostState>,
    instance: &wasmtime::component::Instance,
) -> wasmtime::Result<Vec<App>> {
    let mut exports: Vec<String> = component
        .component_type()
        .exports(component.engine())
        .map(|(name, _)| name.to_owned())
        .filter(|name| name.starts_with("app-"))
        .collect();
    exports.sort();
    exports
        .into_iter()
        .map(|export| {
            let run = instance
                .get_export_index(&mut *store, None, &export)
                .and_then(|app| instance.get_export_index(&mut *store, Some(&app), "run"))
                .ok_or_else(|| {
                    wasmtime::format_err!("export `{export}` has no `run` (an app's wasi:cli/run)")
                })?;
            let run = instance.get_typed_func::<(), (Result<(), ()>,)>(&mut *store, run)?;
            Ok(App { export, run })
        })
        .collect()
}

/// Every interface `component` exports, by name without a version, with `served` (the exports
/// the host's and the extensions' handlers found), sorted and once each: what the network
/// reports as the device's exports (the page reports the same list).
fn interface_exports(component: &Component, served: Vec<String>) -> Vec<String> {
    let mut names: Vec<String> = component
        .component_type()
        .exports(component.engine())
        .map(|(name, _)| name)
        .filter(|name| name.contains(':'))
        .map(|name| wasmnet_core::export::unversioned(name).to_owned())
        .chain(served)
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use wasmnet_core::Runtime;

    #[test]
    fn a_wasmtime_report_summarizes_to_its_cause() {
        let host = crate::Host::new().expect("host");
        let m = "error while executing at wasm backtrace:\n    0:  0xd4c9f - netstack.wasm!calloc\n\nCaused by:\n    wasm trap: all fuel consumed by WebAssembly\n";
        assert_eq!(
            host.summarize(m),
            "wasm trap: all fuel consumed by WebAssembly"
        );
        assert_eq!(host.summarize("no free port\nmore"), "no free port");
    }
}
