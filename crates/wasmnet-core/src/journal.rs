//! The network journal: every `wasmnet:link/log` record, stamped with virtual time and device name.
//!
//! Devices call the sync `log.log`/`log.event` imports, and the host appends one [`JournalEntry`]
//! per call, in call order. Because calls happen in causal-key order on one thread
//! (`docs/design/event-order.md`), the journal is deterministic like everything else. It is
//! bounded: keeping every entry (the default), past [`MAX_ENTRIES`] records the host keeps only
//! a count of what it dropped; with a ring (`Network::set_journal`) it keeps the newest and
//! counts the oldest it dropped, and each entry keeps its index.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::Keep;
use crate::clock::{Nanos, Tag, VirtualClock};

/// The journal keeps at most this many records per network.
pub const MAX_ENTRIES: usize = 1 << 20;
/// Longer log messages and field values are truncated to this many bytes (at a char boundary).
pub const MAX_TEXT: usize = 16 << 10;

/// Severity of a log line (mirrors `wasmnet:link/log.level`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    /// Lowercase name: `trace`, `debug`, `info`, `warn` or `error`.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Trace => "trace",
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

/// What a device recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Record {
    /// A human-readable line from `log.log`.
    Log { level: Level, message: String },
    /// A structured event from `log.event`, fields in the order the device gave them.
    Event {
        kind: String,
        fields: Vec<(String, String)>,
    },
    /// One line the device wrote to stdout or stderr (without its line ending), stamped when
    /// the line was completed. Only for devices that asked for it
    /// ([`crate::DeviceOptions::journal_stdio`]); a last line without a newline is not
    /// journalled ([`crate::Network::stdout`] has every byte).
    Output { stream: Stream, line: String },
}

/// A standard output stream of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    /// `stdout` or `stderr`.
    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
        }
    }

    /// The stream called `stdout` or `stderr`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "stdout" => Some(Stream::Stdout),
            "stderr" => Some(Stream::Stderr),
            _ => None,
        }
    }
}

/// One journal record, stamped by the host.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct JournalEntry {
    /// Virtual time of the call.
    pub at: Nanos,
    /// The device's name in the network.
    pub device: String,
    pub record: Record,
}

impl JournalEntry {
    /// `record`, made by `device` at virtual time `at`.
    pub fn new(at: Nanos, device: impl Into<String>, record: Record) -> Self {
        Self {
            at,
            device: device.into(),
            record,
        }
    }
}

/// Shared, append-only journal of one network. With a clock, every record is also stamped with the
/// processing context it was made in ([`Tag`]), for merging the journals of a multi-site network.
#[derive(Clone, Default)]
pub(crate) struct Journal {
    inner: Arc<Mutex<JournalState>>,
    clock: Option<VirtualClock>,
}

/// Sees every record made, as it is appended, in the appending context, whether or not the
/// journal keeps it.
pub(crate) type Observer = Arc<dyn Fn(&JournalEntry) + Send + Sync>;

/// Sees every `wasmnet:link/log.event` call of a device, in the device's processing context,
/// whether or not the journal still keeps records.
pub(crate) type EventSink = Arc<dyn Fn(&JournalEntry) + Send + Sync>;

#[derive(Default)]
struct JournalState {
    /// The entries kept, oldest first; the first is entry `first` of every entry made.
    entries: VecDeque<JournalEntry>,
    tags: VecDeque<Tag>,
    first: usize,
    /// How many entries it keeps: with [`Keep::All`], up to [`MAX_ENTRIES`] and then none.
    keep: Keep,
    /// Entries refused once the journal held [`MAX_ENTRIES`] (keeping all).
    dropped: u64,
    observer: Option<Observer>,
    events: Option<EventSink>,
}

impl JournalState {
    /// Whether the next entry is kept.
    fn keeps(&self) -> bool {
        match self.keep {
            Keep::All => self.entries.len() < MAX_ENTRIES,
            keep => !keep.is_nothing(),
        }
    }

    /// Drops the oldest entries until `keep` holds.
    fn trim(&mut self) {
        while self.keep.over(self.entries.len()) {
            self.entries.pop_front();
            self.tags.pop_front();
            self.first += 1;
        }
    }
}

impl Journal {
    /// A journal whose records are tagged with `clock`'s processing context.
    pub(crate) fn new(clock: VirtualClock) -> Self {
        Self {
            inner: Arc::default(),
            clock: Some(clock),
        }
    }

    fn state(&self) -> MutexGuard<'_, JournalState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Calls `observer` with every record made from now on, kept or not, right before it is
    /// appended (the journal is not locked meanwhile, so the observer may read it).
    pub(crate) fn set_observer(&self, observer: Observer) {
        self.state().observer = Some(observer);
    }

    /// What the journal keeps from now on; a smaller bound drops the oldest entries at once.
    pub(crate) fn set_keep(&self, keep: Keep) {
        let mut s = self.state();
        s.keep = keep;
        s.trim();
    }

    pub(crate) fn keep(&self) -> Keep {
        self.state().keep
    }

    /// The index of the oldest entry kept: the entries dropped from the head.
    pub(crate) fn first(&self) -> usize {
        self.state().first
    }

    /// Calls `sink` with every event a device journals through `wasmnet:link/log.event` from
    /// now on ([`JournalEnd::event`]), before it is appended, kept or not.
    pub(crate) fn set_event_sink(&self, sink: EventSink) {
        self.state().events = Some(sink);
    }

    /// Journals `entry`: the observer sees it whatever is kept, then it is kept, dropped from
    /// the head later, or (keeping nothing, or past [`MAX_ENTRIES`] keeping all) only counted.
    /// An entry not kept still counts its tag, so every other entry's tag is the same whatever
    /// the journal keeps.
    pub(crate) fn push(&self, entry: JournalEntry) {
        let (kept, observer) = {
            let s = self.state();
            (s.keeps(), s.observer.clone())
        };
        let tag = match &self.clock {
            Some(clock) if kept => Some(clock.tag()),
            Some(clock) => {
                clock.skip_tag();
                None
            }
            None => None,
        };
        if let Some(observe) = observer {
            observe(&entry);
        }
        let mut s = self.state();
        if kept {
            s.entries.push_back(entry);
            s.tags.extend(tag);
            s.trim();
        } else if s.keep == Keep::All {
            s.dropped += 1;
        } else {
            s.first += 1;
        }
    }

    /// The entries kept, oldest first.
    pub(crate) fn entries(&self) -> Vec<JournalEntry> {
        self.state().entries.iter().cloned().collect()
    }

    /// Entries `from..` (a live view's increment): those kept, from the oldest kept if it is
    /// later than `from`.
    pub(crate) fn entries_from(&self, from: usize) -> Vec<JournalEntry> {
        let s = self.state();
        s.entries
            .iter()
            .skip(from.saturating_sub(s.first))
            .cloned()
            .collect()
    }

    /// The tag of every entry kept (empty for a journal without a clock).
    pub(crate) fn tags(&self) -> Vec<Tag> {
        self.state().tags.iter().cloned().collect()
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.state().dropped
    }

    /// The index the next entry kept will get: every entry kept or dropped from the head.
    pub(crate) fn len(&self) -> usize {
        let s = self.state();
        s.first + s.entries.len()
    }

    /// Entries `from..` with their tags, as [`entries_from`](Self::entries_from).
    pub(crate) fn tagged_entries_from(&self, from: usize) -> Vec<(JournalEntry, Option<Tag>)> {
        let s = self.state();
        s.entries
            .iter()
            .enumerate()
            .skip(from.saturating_sub(s.first))
            .map(|(i, e)| (e.clone(), s.tags.get(i).cloned()))
            .collect()
    }
}

/// Where a device's log records go: the network journal, under the device's name.
#[derive(Clone)]
pub struct JournalEnd {
    pub(crate) journal: Journal,
    pub(crate) device: String,
}

pub fn truncate(mut s: String) -> String {
    if s.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

impl JournalEnd {
    /// Appends a host-made record (for example `app-exit`) under the device's name.
    pub fn push(&self, at: Nanos, record: Record) {
        self.journal.push(JournalEntry {
            at,
            device: self.device.clone(),
            record,
        });
    }
}

impl JournalEnd {
    /// A `wasmnet:link/log.log` call at `at` (the message is truncated to [`MAX_TEXT`]).
    pub fn log(&self, at: Nanos, level: Level, message: String) {
        self.push(
            at,
            Record::Log {
                level,
                message: truncate(message),
            },
        );
    }

    /// A `wasmnet:link/log.event` call at `at` (kind, keys and values truncated to
    /// [`MAX_TEXT`]).
    pub fn event(&self, at: Nanos, kind: String, fields: Vec<(String, String)>) {
        let fields = fields
            .into_iter()
            .map(|(k, v)| (truncate(k), truncate(v)))
            .collect();
        let entry = JournalEntry {
            at,
            device: self.device.clone(),
            record: Record::Event {
                kind: truncate(kind),
                fields,
            },
        };
        // Not locked while the sink runs: it may wake controllers, which may read the journal.
        let sink = self.journal.state().events.clone();
        if let Some(sink) = sink {
            sink(&entry);
        }
        self.journal.push(entry);
    }

    /// The device's name in the network.
    pub fn device(&self) -> &str {
        &self.device
    }

    /// A composed node's app `app` returned from its `run` at `at` (`ok`: it returned `ok`):
    /// the log line `app <app> exited: ok|error` and the event `app-exit {app, status}`, as
    /// every backend journals it.
    pub fn app_exit(&self, at: Nanos, app: &str, ok: bool) {
        let status = if ok { "ok" } else { "error" };
        self.push(
            at,
            Record::Log {
                level: Level::Info,
                message: format!("app {app} exited: {status}"),
            },
        );
        self.push(
            at,
            Record::Event {
                kind: "app-exit".to_owned(),
                fields: vec![
                    ("app".to_owned(), app.to_owned()),
                    ("status".to_owned(), status.to_owned()),
                ],
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_at_a_char_boundary() {
        let s = "é".repeat(MAX_TEXT); // 2 bytes each
        let t = truncate(s);
        assert!(t.len() <= MAX_TEXT && t.len() >= MAX_TEXT - 1);
        assert!(t.chars().all(|c| c == 'é'));
        assert_eq!(truncate("short".to_owned()), "short");
    }

    #[test]
    fn journal_is_bounded() {
        let j = Journal::default();
        let entry = JournalEntry {
            at: 0,
            device: "d".to_owned(),
            record: Record::Log {
                level: Level::Info,
                message: String::new(),
            },
        };
        let observed = Arc::new(Mutex::new(0u64));
        let seen = observed.clone();
        j.set_observer(Arc::new(move |_| *seen.lock().unwrap() += 1));
        j.push(entry.clone());
        assert_eq!(j.entries(), std::slice::from_ref(&entry));
        assert_eq!(j.dropped(), 0);
        // Up to the bound, then only counted; the observer sees every one.
        for _ in 1..MAX_ENTRIES + 3 {
            j.push(entry.clone());
        }
        assert_eq!(j.entries().len(), MAX_ENTRIES);
        assert_eq!(j.dropped(), 3);
        assert_eq!(*observed.lock().unwrap(), MAX_ENTRIES as u64 + 3);
    }

    fn entry(n: usize) -> JournalEntry {
        JournalEntry::new(
            n as Nanos,
            "d",
            Record::Log {
                level: Level::Info,
                message: n.to_string(),
            },
        )
    }

    /// `n` entries into a journal with a clock that keeps `keep`, each read as it comes by a
    /// reader that asks from where it stopped: the journal, and what the reader saw.
    fn journalled(n: usize, keep: Keep) -> (Journal, Vec<(JournalEntry, Option<Tag>)>) {
        let j = Journal::new(VirtualClock::new(std::time::Duration::ZERO));
        j.set_keep(keep);
        let mut read = Vec::new();
        let mut next = 0;
        for i in 0..n {
            j.push(entry(i));
            let fresh = j.tagged_entries_from(next);
            next = j.len();
            read.extend(fresh);
        }
        (j, read)
    }

    #[test]
    fn a_ring_keeps_the_newest_with_their_indices_and_a_reader_sees_every_entry() {
        let n = 10;
        let (whole, all) = journalled(n, Keep::All);
        assert_eq!((whole.len(), whole.first()), (n, 0));
        for keep in [
            Keep::Newest(3),
            Keep::Newest(1),
            Keep::Newest(0),
            Keep::Nothing,
        ] {
            let (ring, read) = journalled(n, keep);
            let kept = keep.limit().map_or(n, |k| k as usize);
            // The newest, with their tags; every index counted.
            assert_eq!(ring.entries(), whole.entries()[n - kept..], "{keep:?}");
            assert_eq!(ring.tags(), whole.tags()[n - kept..], "{keep:?}");
            assert_eq!((ring.len(), ring.first(), ring.dropped()), (n, n - kept, 0));
            // A reader taking each entry as it comes sees every one (but those never kept),
            // with the same tags: what it counts or digests is the whole journal's.
            if kept > 0 {
                assert_eq!(read, all, "{keep:?}");
            }
            // From an index already dropped: from the oldest kept.
            assert_eq!(ring.entries_from(0), whole.entries()[n - kept..]);
        }
        // A smaller ring drops at once, and nothing drops everything: what is kept stays a run
        // of consecutive indices.
        let (j, _) = journalled(n, Keep::All);
        j.set_keep(Keep::Newest(2));
        assert_eq!(
            (j.entries(), j.first()),
            (whole.entries()[n - 2..].to_vec(), n - 2)
        );
        j.set_keep(Keep::Nothing);
        j.push(entry(n));
        assert_eq!((j.entries().len(), j.len(), j.first()), (0, n + 1, n + 1));
        j.set_keep(Keep::All);
        j.push(entry(n + 1));
        assert_eq!(j.entries_from(n + 1), [entry(n + 1)]);
    }
}
