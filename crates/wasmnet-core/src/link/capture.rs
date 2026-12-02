//! One link's pcap-ng capture: its header, then its packets, every one of them or the newest
//! `keep` (`docs/design/links.md`, "What a link records").

use std::collections::VecDeque;

use wasmnet_wire::{Direction, InterfaceId, PcapNgEncoder};

use crate::clock::Nanos;

/// A link's capture. The header (the Section Header Block and one Interface Description Block
/// per end) is fixed when the capture is made; packets follow in the order they were written.
/// With a bound, the oldest packets go as new ones come, and the capture says how many each
/// interface dropped in an Interface Statistics Block (`isb_osdrop`) after the header.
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
    /// Per interface: how many of its packets were dropped, and the timestamp of the newest.
    dropped: [(u64, Nanos); 2],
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
            dropped: [(0, 0); 2],
        }
    }

    /// Writes a packet seen by end `end` at `at`, then keeps the newest `keep` (all with
    /// `None`). Only a frame over 4 GiB could fail to encode; it is not captured.
    pub(super) fn write(
        &mut self,
        end: usize,
        at: Nanos,
        frame: &[u8],
        direction: Direction,
        keep: Option<u32>,
    ) {
        if self
            .enc
            .write_packet_directed(self.ifaces[end], at, frame, direction)
            .is_ok()
        {
            self.packets.extend(self.enc.bytes());
            self.kept += 1;
        }
        self.enc.clear();
        self.trim(keep);
    }

    /// Drops the oldest packets until at most `keep` remain (none with `None`).
    pub(super) fn trim(&mut self, keep: Option<u32>) {
        let Some(keep) = keep else {
            return;
        };
        while self.kept > keep as usize {
            // Every block here is an Enhanced Packet Block this capture wrote: its length at 4,
            // its interface at 8, its timestamp at 12 (high) and 16 (low).
            let len = self.word(4) as usize;
            let iface = self.word(8) as usize;
            let at = (u64::from(self.word(12)) << 32) | u64::from(self.word(16));
            self.packets.drain(..len.min(self.packets.len()));
            self.kept -= 1;
            if let Some(d) = self.dropped.get_mut(iface) {
                *d = (d.0 + 1, at);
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

    /// How many packets were dropped, per end.
    pub(super) fn dropped(&self) -> [u64; 2] {
        self.dropped.map(|d| d.0)
    }

    /// The capture as a pcap-ng file: the header, an Interface Statistics Block for each
    /// interface that dropped packets (at the newest dropped one's timestamp), then the
    /// packets kept. Without drops, the header and every packet, as they were written.
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut out = self.header.clone();
        for (iface, &(n, at)) in self.ifaces.iter().zip(&self.dropped) {
            if n > 0 {
                let mut enc = self.enc.clone();
                if enc.write_interface_statistics(*iface, at, n).is_ok() {
                    out.extend_from_slice(enc.bytes());
                }
            }
        }
        let (a, b) = self.packets.as_slices();
        out.reserve(a.len() + b.len());
        out.extend_from_slice(a);
        out.extend_from_slice(b);
        out
    }
}
