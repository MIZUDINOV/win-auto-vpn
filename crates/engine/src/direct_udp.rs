//! Direct UDP with full-cone NAT: one outgoing socket per local socket.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::task::AbortHandle;
use vpn_core::Verdict;
use vpn_platform::owner::UdpSockets;
use vpn_platform::tun::Tun;

use crate::classify::{Classifier, Owner};
use crate::egress::Egress;
use crate::packet;
use crate::stats::Stats;

const MAX_LOGGED_FAILURES: u64 = 100;
const IDLE: Duration = Duration::from_secs(180);
/// After this pause the owner is checked again before the next packet.
const RECHECK: Duration = Duration::from_millis(500);
const MAX_ENTRIES: usize = 8192;
const MAX_REMOTES: usize = 256;
const REMOTE_ACTIVE: Duration = Duration::from_secs(60);

struct Entry {
    /// `None`: the owner is unknown, so the traffic belongs to the tunnel.
    owner: Option<Owner>,
    last: Instant,
    relay: Option<Relay>,
}

struct Relay {
    socket: Arc<UdpSocket>,
    reader: AbortHandle,
    /// Recent remote addresses.
    remotes: HashMap<IpAddr, Instant>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

pub struct DirectUdp {
    entries: Mutex<HashMap<SocketAddr, Entry>>,
    classifier: Classifier,
    egress: Arc<Egress>,
    tun: Arc<Tun>,
    stats: Arc<Stats>,
    runtime: Handle,
    mtu: usize,
    next_id: Arc<AtomicU32>,
}

impl DirectUdp {
    pub fn new(
        classifier: Classifier,
        egress: Arc<Egress>,
        tun: Arc<Tun>,
        stats: Arc<Stats>,
        runtime: Handle,
        mtu: usize,
    ) -> Self {
        Self {
            entries: Mutex::default(),
            classifier,
            egress,
            tun,
            stats,
            runtime,
            mtu,
            next_id: Arc::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Route for the socket bound to `local`.
    pub fn verdict(&self, local: SocketAddr) -> Verdict {
        let now = Instant::now();
        let mut entries = self.lock();
        if let Some(e) = entries.get_mut(&local)
            && now.duration_since(e.last) < RECHECK
        {
            e.last = now;
            return verdict(e.owner);
        }
        drop(entries);

        let owner = self.classifier.udp(local);
        let mut entries = self.lock();
        match entries.get_mut(&local) {
            Some(e) if e.owner == owner => e.last = now,
            _ => {
                if entries.len() >= MAX_ENTRIES && !entries.contains_key(&local) {
                    return Verdict::Tunnel;
                }
                // Replacing the entry closes the previous owner's relay.
                entries.insert(
                    local,
                    Entry {
                        owner,
                        last: now,
                        relay: None,
                    },
                );
            }
        }
        verdict(owner)
    }

    /// Sends a datagram directly. Failures drop it, as a network would.
    pub fn send(&self, local: SocketAddr, remote: SocketAddr, payload: &[u8]) {
        let mut entries = self.lock();
        let Some(e) = entries.get_mut(&local) else {
            return;
        };
        if e.relay.is_none() {
            match self.open(local) {
                Ok(r) => e.relay = Some(r),
                Err(err) => {
                    self.stats.direct_failures.add(1);
                    if self.stats.direct_failures.get() <= MAX_LOGGED_FAILURES {
                        tracing::warn!("direct UDP socket: {err}");
                    }
                    return;
                }
            }
        }
        if let Some(r) = &mut e.relay {
            // Not `try_send_to`: tokio refuses the first packet of a new
            // socket because it does not know yet that the socket is writable.
            let _ = SockRef::from(&*r.socket).send_to(payload, &remote.into());
            if r.remotes.len() < MAX_REMOTES || r.remotes.contains_key(&remote.ip()) {
                r.remotes.insert(remote.ip(), e.last);
            }
        }
    }

    fn open(&self, local: SocketAddr) -> std::io::Result<Relay> {
        let _guard = self.runtime.enter();
        let socket = Arc::new(self.egress.udp(local.is_ipv6())?);
        let (rx, tun, stats, mtu) = (
            socket.clone(),
            self.tun.clone(),
            self.stats.clone(),
            self.mtu,
        );
        let ids = self.next_id.clone();
        let reader = self.runtime.spawn(async move {
            let mut buf = vec![0; 65_535];
            let mut failures = 0;
            loop {
                match rx.recv_from(&mut buf).await {
                    Ok((len, from)) => {
                        failures = 0;
                        let from = SocketAddr::new(from.ip(), from.port());
                        let id = ids.fetch_add(1, Ordering::Relaxed);
                        for p in packet::udp_packets(from, local, &buf[..len], mtu, id) {
                            stats.direct_down.add(p.len());
                            tun.send(&p);
                        }
                    }
                    // Windows reports ICMP "port unreachable" for an earlier
                    // packet here; the socket itself keeps working.
                    Err(e) => {
                        failures += 1;
                        if failures > 100 {
                            tracing::debug!("direct UDP receive: {e}");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        });
        Ok(Relay {
            socket,
            reader: reader.abort_handle(),
            remotes: HashMap::new(),
        })
    }

    /// Drops idle entries, those without a known owner so that they are looked
    /// up again, and those whose port now belongs to another process.
    /// Called once a second.
    pub fn sweep(&self) {
        let now = Instant::now();
        self.lock()
            .retain(|_, e| e.owner.is_some() && now.duration_since(e.last) < IDLE);
        let direct: Vec<(SocketAddr, Owner)> = self
            .lock()
            .iter()
            .filter_map(|(a, e)| Some((*a, e.owner.filter(|o| o.verdict == Verdict::Direct)?)))
            .collect();
        if direct.is_empty() {
            return;
        }
        let Ok(sockets) = UdpSockets::read() else {
            return;
        };
        for (addr, owner) in direct {
            if sockets.owner(addr) != Some(owner.key.pid) {
                let mut entries = self.lock();
                if entries.get(&addr).is_some_and(|e| e.owner == Some(owner)) {
                    entries.remove(&addr);
                }
            }
        }
    }

    /// Addresses that direct programs have been talking to lately.
    pub fn active_remotes(&self) -> HashSet<IpAddr> {
        self.lock()
            .values()
            .filter_map(|e| e.relay.as_ref())
            .flat_map(|r| &r.remotes)
            .filter(|(_, t)| t.elapsed() < REMOTE_ACTIVE)
            .map(|(ip, _)| *ip)
            .collect()
    }

    /// Closes outgoing sockets of one address family after a change of its
    /// physical interface; they are reopened on the next packet.
    pub fn reset(&self, v6: bool) {
        close_relays(&mut self.lock(), v6);
    }

    pub fn clear(&self) {
        self.lock().clear();
    }
}

fn close_relays(entries: &mut HashMap<SocketAddr, Entry>, v6: bool) {
    for (local, e) in entries {
        if local.is_ipv6() == v6 {
            e.relay = None;
        }
    }
}

fn verdict(owner: Option<Owner>) -> Verdict {
    owner.map_or(Verdict::Tunnel, |o| o.verdict)
}

/// Destinations that make no sense outside the local link.
pub fn is_link_scoped(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_multicast() || a.is_broadcast() || a.is_link_local() || a.is_unspecified()
        }
        IpAddr::V6(a) => a.is_multicast() || a.is_unicast_link_local() || a.is_unspecified(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_change_of_ipv6_leaves_ipv4_relays_open() {
        let v4: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let v6: SocketAddr = "[fd00::2]:5000".parse().unwrap();
        let mut entries = HashMap::new();
        for local in [v4, v6] {
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let relay = Relay {
                socket,
                reader: tokio::spawn(std::future::pending::<()>()).abort_handle(),
                remotes: HashMap::new(),
            };
            let entry = Entry {
                owner: None,
                last: Instant::now(),
                relay: Some(relay),
            };
            entries.insert(local, entry);
        }
        close_relays(&mut entries, true);
        assert!(entries[&v4].relay.is_some());
        assert!(entries[&v6].relay.is_none());
        close_relays(&mut entries, false);
        assert!(entries[&v4].relay.is_none());
    }
}
