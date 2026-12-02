//! One link's pcap-ng capture: its header, then its packets, every one of them, the newest few
//! or none (`docs/design/links.md`, "What a network records").

use std::collections::VecDeque;

use wasmnet_wire::{Direction, InterfaceId, InterfaceStatistics, PcapNgEncoder};

use crate::Keep;
use crate::clock::Nanos;

/// What one end of a link saw and what its capture did with it.
#[derive(Clone, Copy, Default)]
struct Counts {
    /// Packets handed to the capture (`isb_ifrecv`).
    seen: u64,
    /// Packets it took (`isb_filteraccept`): all those seen while it kept any.
    accepted: u64,
    /// Packets it took and then dropped from its head (`isb_osdrop`).
    dropped: u64,
    /// The newest packet's timestamp: the statistics block's.
    last: Nanos,
}

impl Counts {
    /// Whether the capture misses any packet the end saw.
    fn missing(&self) -> bool {
        self.seen != self.accepted || self.dropped > 0
    }
}

/// A link's capture. The header (the Section Header Block and one Interface Description Block
/// per end) is fixed when the capture is made; packets follow in the order they were written.
/// What it does not keep it counts: when it misses any packet an end saw, the file ends with an
/// Interface Statistics Block per end (`isb_ifrecv`, `isb_filteraccept`, `isb_osdrop`), where a
/// standard reader looks for them.
#[derive(Clone)]
pub(super) struct LinkCapture {
    /// Encodes each block; between writes its buffer is empty.
    enc: PcapNgEncoder,
    ifaces: [InterfaceId; 2],
    header: Vec<u8>,
    /// The Enhanced Packet Blocks kept, oldest first, back to back.
    packets: VecDeque<u8>,
    /// How many blocks `packets` holds.
    kept: usize,
    counts: [Counts; 2],
}

impl LinkCapture {
    /// A capture with `enc`'s blocks so far (the header) and its interfaces, one per end.
    pub(super) fn new(mut enc: PcapNgEncoder, ifaces: [InterfaceId; 2]) -> Self {
        let header = enc.take_bytes();
        Self {
            enc,
            ifaces,
            header,
            packets: VecDeque::new(),
            kept: 0,
            counts: [Counts::default(); 2],
        }
    }

    /// This capture with `other`'s counts: a header written again before the first packet
    /// keeps what was seen meanwhile.
    pub(super) fn with_counts_of(mut self, other: &LinkCapture) -> Self {
        self.counts = other.counts;
        self
    }

    /// A packet seen by end `end` at `at`: written and then the newest `keep` kept, or only
    /// counted when `keep` keeps nothing. Only a frame over 4 GiB could fail to encode; it is
    /// counted as seen and not taken.
    pub(super) fn write(
        &mut self,
        end: usize,
        at: Nanos,
        frame: &[u8],
        direction: Direction,
        keep: Keep,
    ) {
        let c = &mut self.counts[end];
        c.seen += 1;
        c.last = at;
        if keep.is_nothing() {
            return;
        }
        if self
            .enc
            .write_packet_directed(self.ifaces[end], at, frame, direction)
            .is_ok()
        {
            self.packets.extend(self.enc.bytes());
            self.kept += 1;
            self.counts[end].accepted += 1;
        }
        self.enc.clear();
        self.trim(keep);
    }

    /// Whether a packet was ever taken (the header is fixed from then on).
    pub(super) fn has_packets(&self) -> bool {
        self.counts.iter().any(|c| c.accepted > 0)
    }

    /// Drops the oldest packets until at most the newest `n` remain; keeping nothing keeps the
    /// packets taken before (recording switched off: a gap the statistics count).
    pub(super) fn trim(&mut self, keep: Keep) {
        let Keep::Newest(n) = keep else {
            return;
        };
        while u64::try_from(self.kept).unwrap_or(u64::MAX) > n {
            // Every block here is an Enhanced Packet Block this capture wrote: its length at 4,
            // its interface at 8.
            let len = self.word(4) as usize;
            let iface = self.word(8) as usize;
            self.packets.drain(..len.min(self.packets.len()));
            self.kept -= 1;
            if let Some(c) = self.counts.get_mut(iface) {
                c.dropped += 1;
            }
        }
    }

    /// The little-endian word at `at` of the oldest kept block.
    fn word(&self, at: usize) -> u32 {
        let mut b = [0; 4];
        for (dst, src) in b.iter_mut().zip(self.packets.range(at..)) {
            *dst = *src;
        }
        u32::from_le_bytes(b)
    }

    /// What each end saw, what the capture took and what it dropped, as its statistics blocks
    /// say them.
    pub(super) fn statistics(&self) -> [InterfaceStatistics; 2] {
        self.counts
            .map(|c| InterfaceStatistics::new(c.seen, c.accepted, c.dropped))
    }

    /// The capture as a pcap-ng file: the header, the packets kept, then, if it misses any
    /// packet an end saw, an Interface Statistics Block per end at that end's newest packet.
    /// A capture that kept every packet is the header and every packet, as they were written.
    pub(super) fn bytes(&self) -> Vec<u8> {
        let (a, b) = self.packets.as_slices();
        let mut out = Vec::with_capacity(self.header.len() + a.len() + b.len());
        out.extend_from_slice(&self.header);
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        if self.counts.iter().any(Counts::missing) {
            for (iface, c) in self.ifaces.iter().zip(&self.counts) {
                let mut enc = self.enc.clone();
                let stats = InterfaceStatistics::new(c.seen, c.accepted, c.dropped);
                if enc
                    .write_interface_statistics(*iface, c.last, stats)
                    .is_ok()
                {
                    out.extend_from_slice(enc.bytes());
                }
            }
        }
        out
    }
}
