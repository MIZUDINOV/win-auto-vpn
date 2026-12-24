//! Collects fragments until the datagram is complete.
//!
//! Ports are only present in the first fragment, so no fragment can be routed
//! before that. The original packets are kept and sent on unchanged when the
//! datagram turns out to belong to the tunnel.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::packet::{Fragment, Header};

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DATAGRAMS: usize = 64;
const MAX_PIECES: usize = 64;
const MAX_BYTES: usize = 65_535;

type Key = (IpAddr, IpAddr, u8, u32);

struct Partial {
    started: Instant,
    pieces: Vec<(usize, Vec<u8>)>,
    originals: Vec<Vec<u8>>,
    total: Option<usize>,
    bytes: usize,
}

pub struct Complete {
    /// Transport header and payload in one piece.
    pub datagram: Vec<u8>,
    pub originals: Vec<Vec<u8>>,
}

#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<Key, Partial>,
}

impl Reassembler {
    pub fn push(&mut self, packet: &[u8], h: &Header, f: Fragment) -> Option<Complete> {
        let now = Instant::now();
        self.partial
            .retain(|_, p| now.duration_since(p.started) < TIMEOUT);
        let key = (h.src, h.dst, h.proto, f.id);
        if !self.partial.contains_key(&key) && self.partial.len() >= MAX_DATAGRAMS {
            return None;
        }
        let data = &packet[h.payload..h.total];
        let p = self.partial.entry(key).or_insert_with(|| Partial {
            started: now,
            pieces: Vec::new(),
            originals: Vec::new(),
            total: None,
            bytes: 0,
        });
        p.bytes += data.len();
        let end = f.offset + data.len();
        let bad = data.is_empty()
            || p.bytes > MAX_BYTES
            || end > MAX_BYTES
            || p.pieces.len() >= MAX_PIECES
            || (f.more && !data.len().is_multiple_of(8));
        if bad {
            self.partial.remove(&key);
            return None;
        }
        if !f.more {
            p.total = Some(end);
        }
        p.pieces.push((f.offset, data.to_vec()));
        p.originals.push(packet[..h.total].to_vec());
        if p.total != Some(p.bytes) {
            return None;
        }

        let mut p = self.partial.remove(&key)?;
        p.pieces.sort_by_key(|(offset, _)| *offset);
        let mut datagram = Vec::with_capacity(p.bytes);
        for (offset, data) in &p.pieces {
            // Overlaps and gaps are never produced by a sane sender.
            if *offset != datagram.len() {
                return None;
            }
            datagram.extend_from_slice(data);
        }
        Some(Complete {
            datagram,
            originals: p.originals,
        })
    }
}
