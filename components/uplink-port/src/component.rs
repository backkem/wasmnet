//! wit-bindgen glue: exports `wasmnet:link/wire`, `wasi:config/store` and `wasmnet:uplink/port`
//! (world `wasmnet:uplink/uplink-port`) over [`crate::split`] and [`crate::Queue`].

// Generated bindings and `export!` need unsafe (raw ABI glue); our own code here does not.
#![allow(unsafe_code)]

use std::cell::RefCell;

use crate::Queue;

wit_bindgen::generate!({
    world: "wasmnet:uplink/uplink-port",
    path: [
        "../../wit/deps/config",
        "../../wit/link",
        "../../wit/control",
        "../../wit/uplink",
    ],
    generate_all,
    with: { "wasi:config/store@0.2.0-rc.1": generate },
});

use exports::wasi::config::store as served;
use exports::wasmnet::link::wire as router_wire;
use exports::wasmnet::uplink::port;
use wasi::config::store;
use wasmnet::link::wire;

/// What the instance keeps: the host's configuration split once, and the uplink's frames.
struct State {
    /// The uplink's port, `None` when the configuration names none (or cannot be read).
    port: Option<u32>,
    /// The pairs the router sees, or the host's error.
    router: Result<Vec<(String, String)>, store::Error>,
    queue: Queue,
}

thread_local! {
    // A component instance is single-threaded, so this is the instance's state.
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let state = s.get_or_insert_with(|| match store::get_all() {
            Ok(pairs) => {
                let (port, router) = crate::split(pairs);
                State {
                    port,
                    router: Ok(router),
                    queue: Queue::default(),
                }
            }
            Err(e) => State {
                port: None,
                router: Err(e),
                queue: Queue::default(),
            },
        });
        f(state)
    })
}

fn error(e: &store::Error) -> served::Error {
    match e {
        store::Error::Upstream(s) => served::Error::Upstream(s.clone()),
        store::Error::Io(s) => served::Error::Io(s.clone()),
    }
}

struct Component;

impl router_wire::Guest for Component {
    fn transmit(port: u32, frame: Vec<u8>) {
        let mine = with(|s| {
            if s.port == Some(port) {
                s.queue.push(frame);
                None
            } else {
                Some(frame)
            }
        });
        // The host's import is called with no borrow held.
        if let Some(frame) = mine {
            wire::transmit(port, &frame);
        }
    }
}

impl served::Guest for Component {
    fn get(key: String) -> Result<Option<String>, served::Error> {
        with(|s| match &s.router {
            Ok(pairs) => Ok(pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.clone())),
            Err(e) => Err(error(e)),
        })
    }

    fn get_all() -> Result<Vec<(String, String)>, served::Error> {
        with(|s| s.router.clone().map_err(|e| error(&e)))
    }
}

impl port::Guest for Component {
    fn uplink_port() -> Option<u32> {
        with(|s| s.port)
    }

    fn take() -> Vec<Vec<u8>> {
        with(|s| s.queue.take())
    }
}

export!(Component);
