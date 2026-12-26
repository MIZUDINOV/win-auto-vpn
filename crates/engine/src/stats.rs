use std::sync::atomic::{AtomicU64, Ordering};

/// Totals in bytes, measured on IP packets.
#[derive(Default)]
pub struct Stats {
    pub tunnel_up: Counter,
    pub tunnel_down: Counter,
    /// Datagrams from the server, including keepalives and handshakes.
    pub server_datagrams: Counter,
    pub direct_up: Counter,
    pub direct_down: Counter,
    /// Direct connections that could not be made; a number, not bytes.
    pub direct_failures: Counter,
}

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn add(&self, bytes: usize) {
        self.0.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
