//! Captured stdout and stderr of one device, optionally journalled line by line.
//!
//! [`OutputCapture`] keeps the bytes a guest writes: by default every one (up to
//! [`CAPTURE_LIMIT`]), or the newest few or none ([`Keep`], `docs/design/links.md`, "What a
//! network records"), each byte at its offset from the stream's start. When it has a
//! [`JournalEnd`], each completed line also becomes a [`Record::Output`] in the network journal,
//! stamped with the virtual time at which its newline was written. A runtime backend feeds it
//! from the guest's stdio streams inside the device's event loop, so the stamps are as
//! deterministic as everything else.
//!
//! Guest stdout is the natural channel for unmodified programs: with the journal, a test can
//! assert on, say, `wget -O -` output with virtual timestamps.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::Keep;
use crate::clock::VirtualClock;
use crate::journal::{JournalEnd, MAX_TEXT, Record, Stream, truncate};

/// Max bytes captured per stream keeping every byte ([`Keep::All`], the default); a guest
/// writing more gets a stream error (p2) or a short write (p3), like wasmtime-wasi's
/// `MemoryOutputPipe`. A stream that keeps the newest bytes or none takes every write.
pub const CAPTURE_LIMIT: usize = 16 << 20;

/// Where completed lines go.
struct Lines {
    journal: JournalEnd,
    clock: VirtualClock,
    stream: Stream,
    /// The current line so far (bounded: a longer line is cut at [`MAX_TEXT`]).
    partial: Vec<u8>,
}

#[derive(Default)]
struct State {
    /// The bytes kept; the first is byte `first` of the stream.
    bytes: VecDeque<u8>,
    first: u64,
    keep: Keep,
    lines: Option<Lines>,
}

impl State {
    /// Drops the oldest bytes until `keep` holds.
    fn trim(&mut self) {
        if let Some(limit) = self.keep.limit() {
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            let over = self.bytes.len().saturating_sub(limit);
            self.bytes.drain(..over);
            self.first += over as u64;
        }
    }
}

/// One captured output stream. Cloning gives another handle to the same buffer.
#[derive(Clone, Default)]
pub struct OutputCapture {
    state: Arc<Mutex<State>>,
}

impl OutputCapture {
    /// A pipe that only captures.
    pub fn new() -> Self {
        Self::default()
    }

    /// A pipe that also journals each completed line as `stream`.
    pub fn journalled(journal: JournalEnd, clock: VirtualClock, stream: Stream) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                bytes: VecDeque::new(),
                first: 0,
                keep: Keep::All,
                lines: Some(Lines {
                    journal,
                    clock,
                    stream,
                    partial: Vec::new(),
                }),
            })),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The bytes kept: everything written so far, keeping all.
    pub fn contents(&self) -> Vec<u8> {
        self.state().bytes.iter().copied().collect()
    }

    /// The bytes kept from offset `from` of the stream on, and the offset of the first of them:
    /// `from`, or the oldest byte kept if `from` was dropped (the bytes between were missed).
    /// A reader that follows the stream asks from the end of what it read last
    /// ([`len`](Self::len)); each call copies only what is new.
    pub fn contents_from(&self, from: u64) -> (u64, Vec<u8>) {
        let s = self.state();
        let start = from.max(s.first);
        let skip = usize::try_from(start - s.first).unwrap_or(usize::MAX);
        (start, s.bytes.iter().skip(skip).copied().collect())
    }

    /// How many bytes were taken so far, kept or dropped: the offset the next one gets.
    pub fn len(&self) -> u64 {
        let s = self.state();
        s.first + s.bytes.len() as u64
    }

    /// Whether nothing was taken yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The offset of the oldest byte kept: how many were dropped from the head.
    pub fn first(&self) -> u64 {
        self.state().first
    }

    /// What it keeps from now on ([`Keep`] in bytes); a smaller bound drops the oldest at once.
    pub fn set_keep(&self, keep: Keep) {
        let mut s = self.state();
        s.keep = keep;
        s.trim();
    }

    /// What it keeps.
    pub fn keep(&self) -> Keep {
        self.state().keep
    }

    /// How many more bytes fit: before the capture limit keeping all, [`CAPTURE_LIMIT`] (always
    /// room) otherwise.
    pub fn remaining(&self) -> usize {
        let s = self.state();
        match s.keep {
            Keep::All => CAPTURE_LIMIT.saturating_sub(s.bytes.len()),
            _ => CAPTURE_LIMIT,
        }
    }

    /// Appends as much of `data` as fits (keeping all, up to the capture limit; otherwise all
    /// of it, the oldest bytes going as [`Keep`] says); returns how many bytes were taken (a
    /// backend turns a short write into the stream error its WASI flavour expects).
    /// [`Self::remaining`] says how much still fits. Every line of what was taken is journalled,
    /// kept or not.
    pub fn append(&self, data: &[u8]) -> usize {
        let mut s = self.state();
        let n = match s.keep {
            Keep::All => data.len().min(CAPTURE_LIMIT.saturating_sub(s.bytes.len())),
            _ => data.len(),
        };
        let data = &data[..n];
        if s.keep.is_nothing() {
            s.first += n as u64;
        } else {
            s.bytes.extend(data);
            s.trim();
        }
        if let Some(lines) = &mut s.lines {
            for &b in data {
                if b == b'\n' {
                    lines.complete();
                } else if lines.partial.len() < MAX_TEXT {
                    lines.partial.push(b);
                }
            }
        }
        n
    }
}

impl Lines {
    fn complete(&mut self) {
        let mut raw = std::mem::take(&mut self.partial);
        if raw.last() == Some(&b'\r') {
            raw.pop();
        }
        let line = truncate(String::from_utf8_lossy(&raw).into_owned());
        self.journal.push(
            self.clock.now(),
            Record::Output {
                stream: self.stream,
                line,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::Journal;

    #[test]
    fn lines_are_journalled_when_complete_and_bytes_kept() {
        let journal = Journal::default();
        let clock = VirtualClock::new(std::time::Duration::ZERO);
        let end = JournalEnd {
            journal: journal.clone(),
            device: "d".to_owned(),
        };
        let pipe = OutputCapture::journalled(end, clock.clone(), Stream::Stdout);
        assert_eq!(pipe.append(b"hel"), 3);
        clock.advance_to(5);
        pipe.append(b"lo\r\nwor");
        clock.advance_to(9);
        pipe.append(b"ld\n\npartial");
        let lines: Vec<(u64, String)> = journal
            .entries()
            .into_iter()
            .map(|e| match e.record {
                Record::Output { stream, line } => {
                    assert_eq!(stream, Stream::Stdout);
                    (e.at, line)
                }
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            lines,
            [
                (5, "hello".to_owned()),
                (9, "world".to_owned()),
                (9, String::new())
            ]
        );
        assert_eq!(pipe.contents(), b"hello\r\nworld\n\npartial");
        assert!(journal.entries().iter().all(|e| e.device == "d"));
        // A plain pipe journals nothing.
        let plain = OutputCapture::new();
        plain.append(b"x\n");
        assert_eq!(plain.contents(), b"x\n");
    }

    /// A journalled pipe keeping `keep`, and its journal.
    fn pipe(keep: Keep) -> (OutputCapture, Journal) {
        let journal = Journal::default();
        let end = JournalEnd {
            journal: journal.clone(),
            device: "d".to_owned(),
        };
        let pipe = OutputCapture::journalled(
            end,
            VirtualClock::new(std::time::Duration::ZERO),
            Stream::Stdout,
        );
        pipe.set_keep(keep);
        (pipe, journal)
    }

    #[test]
    fn a_ring_keeps_the_newest_bytes_at_their_offsets_and_journals_every_line() {
        let (ring, journal) = pipe(Keep::Newest(5));
        assert_eq!(ring.append(b"hello\nworld\n$ "), 14);
        assert_eq!(ring.contents(), b"ld\n$ ");
        assert_eq!((ring.len(), ring.first()), (14, 9));
        // A reader following the stream from where it stopped: only what is new, and from the
        // oldest kept when it fell behind.
        assert_eq!(ring.contents_from(12), (12, b"$ ".to_vec()));
        assert_eq!(ring.contents_from(14), (14, Vec::new()));
        assert_eq!(ring.contents_from(0), (9, b"ld\n$ ".to_vec()));
        assert_eq!(journal.entries().len(), 2, "both lines, though not kept");
        // A whole pipe answers the same from any offset it holds.
        let (whole, _) = pipe(Keep::All);
        whole.append(b"hello\nworld\n$ ");
        assert_eq!(whole.contents_from(12), ring.contents_from(12));
        // A smaller bound drops at once.
        whole.set_keep(Keep::Newest(2));
        assert_eq!(whole.contents_from(0), (12, b"$ ".to_vec()));
    }

    #[test]
    fn keeping_nothing_or_the_newest_never_refuses_a_write() {
        let big = vec![b'x'; CAPTURE_LIMIT];
        let (whole, _) = pipe(Keep::All);
        assert_eq!(whole.append(&big), CAPTURE_LIMIT);
        assert_eq!((whole.append(b"y\n"), whole.remaining()), (0, 0));
        for keep in [Keep::Nothing, Keep::Newest(8)] {
            let (p, journal) = pipe(keep);
            assert_eq!(p.append(&big), CAPTURE_LIMIT);
            assert_eq!(p.append(b"y\n"), 2, "{keep:?}");
            assert_eq!(p.remaining(), CAPTURE_LIMIT);
            assert_eq!(p.len(), CAPTURE_LIMIT as u64 + 2);
            // The line past the limit is journalled: the device is still heard.
            assert_eq!(journal.entries().len(), 1);
            let kept = p.contents();
            assert_eq!(kept.len(), keep.limit().unwrap() as usize);
        }
    }
}
