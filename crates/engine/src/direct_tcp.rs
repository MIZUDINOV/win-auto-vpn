//! Direct TCP through the Windows network stack.
//!
//! Packets of an excluded program are rewritten so that Windows sees them as
//! connections from `peer` to our listener on the TUN adapter:
//!
//! ```text
//! program A:p -> R:q      becomes   peer:n -> listener
//! listener -> peer:n      becomes   R:q -> A:p
//! ```
//!
//! The first SYN is held back until the real connection to `R:q` succeeds, so
//! the program sees refusals and timeouts just as it would without a VPN.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use socket2::SockRef;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::task::JoinSet;
use vpn_platform::tun::Tun;

use crate::egress::Egress;
use crate::packet::{self, Header};
use crate::stats::Stats;

/// Service addresses on the TUN adapter: the listener and the made-up peer.
pub const LISTENER_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const PEER_V4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
pub const LISTENER_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x9c21, 0x5e0b, 0, 0, 0, 0, 1);
pub const PEER_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x9c21, 0x5e0b, 0, 0, 0, 0, 2);

const MAX_LOGGED_FAILURES: u64 = 100;
const FIRST_PORT: u16 = 10_000;
const LAST_PORT: u16 = 60_000;
/// Time for Windows to complete the local handshake.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
/// Closed flows keep passing the last FIN and ACK packets for a while.
const LINGER: Duration = Duration::from_secs(30);

const BUFFER: usize = 64 * 1024;

pub type FlowKey = (SocketAddr, SocketAddr);

enum State {
    /// Connecting to the real destination.
    Connecting,
    /// Connected; waiting for the listener to accept the local side.
    Ready(TcpStream, Instant),
    Open,
    Closed(Instant),
}

struct Flow {
    key: FlowKey,
    seq: u32,
    state: State,
}

#[derive(Default)]
struct Nat {
    /// Indexed by address family and the port of the made-up peer.
    flows: HashMap<(bool, u16), Flow>,
    ports: HashMap<FlowKey, u16>,
    next: u16,
}

impl Nat {
    fn insert(&mut self, key: FlowKey, seq: u32) -> Option<u16> {
        let v6 = key.0.is_ipv6();
        for _ in FIRST_PORT..=LAST_PORT {
            self.next = if (FIRST_PORT..LAST_PORT).contains(&self.next) {
                self.next + 1
            } else {
                FIRST_PORT
            };
            if !self.flows.contains_key(&(v6, self.next)) {
                self.ports.insert(key, self.next);
                self.flows.insert(
                    (v6, self.next),
                    Flow {
                        key,
                        seq,
                        state: State::Connecting,
                    },
                );
                return Some(self.next);
            }
        }
        None
    }

    fn remove(&mut self, v6: bool, port: u16) {
        if let Some(f) = self.flows.remove(&(v6, port))
            && self.ports.get(&f.key) == Some(&port)
        {
            self.ports.remove(&f.key);
        }
    }
}

pub struct DirectTcp {
    nat: Mutex<Nat>,
    listen_v4: SocketAddr,
    listen_v6: Option<SocketAddr>,
    egress: Arc<Egress>,
    tun: Arc<Tun>,
    stats: Arc<Stats>,
    runtime: Handle,
    /// Dropping this stops every connection.
    tasks: Mutex<JoinSet<()>>,
}

impl DirectTcp {
    /// The service addresses must already be assigned to the adapter.
    pub async fn start(
        egress: Arc<Egress>,
        tun: Arc<Tun>,
        stats: Arc<Stats>,
        ipv6: bool,
    ) -> io::Result<Arc<Self>> {
        let v4 = TcpListener::bind((LISTENER_V4, 0)).await?;
        let v6 = if ipv6 {
            Some(TcpListener::bind((LISTENER_V6, 0)).await?)
        } else {
            None
        };
        let this = Arc::new(Self {
            nat: Mutex::default(),
            listen_v4: v4.local_addr()?,
            listen_v6: v6.as_ref().map(TcpListener::local_addr).transpose()?,
            egress,
            tun,
            stats,
            runtime: Handle::current(),
            tasks: Mutex::default(),
        });
        for listener in [Some(v4), v6].into_iter().flatten() {
            this.spawn(accept(Arc::downgrade(&this), listener));
        }
        Ok(this)
    }

    fn lock(&self) -> MutexGuard<'_, Nat> {
        self.nat.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        tasks.spawn_on(task, &self.runtime);
    }

    fn listener(&self, v6: bool) -> Option<SocketAddr> {
        if v6 {
            self.listen_v6
        } else {
            Some(self.listen_v4)
        }
    }

    pub fn is_service_address(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => a == LISTENER_V4 || a == PEER_V4,
            IpAddr::V6(a) => a == LISTENER_V6 || a == PEER_V6,
        }
    }

    /// Handles a packet of a known direct flow. Returns false if there is none.
    pub fn forward(&self, p: &mut [u8], h: &Header, src: SocketAddr, dst: SocketAddr) -> bool {
        let v6 = src.is_ipv6();
        let mut nat = self.lock();
        let Some(&port) = nat.ports.get(&(src, dst)) else {
            return false;
        };
        let Some(flow) = nat.flows.get(&(v6, port)) else {
            return false;
        };
        let flags = h.tcp_flags(p);
        if flags & (packet::FLAG_SYN | packet::FLAG_ACK) == packet::FLAG_SYN
            && h.tcp_seq(p) != flow.seq
        {
            // The program reuses the port for a new connection, possibly in
            // another process, so it has to be classified again.
            nat.remove(v6, port);
            return false;
        }
        // Repeated SYNs are ignored until the real connection is up.
        let connecting = matches!(flow.state, State::Connecting);
        drop(nat);
        if !connecting {
            self.to_listener(p, h, port);
        }
        true
    }

    fn to_listener(&self, p: &mut [u8], h: &Header, port: u16) {
        let peer = if h.src.is_ipv6() {
            SocketAddr::from((PEER_V6, port))
        } else {
            SocketAddr::from((PEER_V4, port))
        };
        if let Some(listener) = self.listener(h.src.is_ipv6()) {
            self.stats.direct_up.add(h.total);
            packet::rewrite_tcp(p, h, peer, listener);
            self.tun.send(&p[..h.total]);
        }
    }

    /// Handles a packet from our listener to the made-up peer.
    pub fn reply(&self, p: &mut [u8], h: &Header, src: SocketAddr, dst: SocketAddr) {
        if Some(src) != self.listener(src.is_ipv6()) {
            return;
        }
        let key = self
            .lock()
            .flows
            .get(&(dst.is_ipv6(), dst.port()))
            .map(|f| f.key);
        if let Some((program, remote)) = key {
            self.stats.direct_down.add(h.total);
            packet::rewrite_tcp(p, h, remote, program);
            self.tun.send(&p[..h.total]);
        }
    }

    /// Starts a new direct connection from its SYN packet.
    pub fn open(self: &Arc<Self>, syn: &[u8], h: &Header, src: SocketAddr, dst: SocketAddr) {
        let seq = h.tcp_seq(syn);
        let Some(port) = self.lock().insert((src, dst), seq) else {
            return;
        };
        let (weak, h) = (Arc::downgrade(self), *h);
        let mut syn = syn[..h.total].to_vec();
        let egress = self.egress.clone();
        self.spawn(async move {
            let result = egress.connect(dst).await;
            let Some(this) = weak.upgrade() else { return };
            let mut nat = this.lock();
            let id = (src.is_ipv6(), port);
            // The program may have given up and reused the port meanwhile.
            let Some(flow) = nat
                .flows
                .get_mut(&id)
                .filter(|f| f.key == (src, dst) && f.seq == seq)
            else {
                return;
            };
            match result {
                Ok(stream) => {
                    flow.state = State::Ready(stream, Instant::now());
                    drop(nat);
                    this.to_listener(&mut syn, &h, port);
                }
                Err(e) => {
                    nat.remove(id.0, port);
                    drop(nat);
                    this.stats.direct_failures.add(1);
                    // Enough to see a pattern without filling the disk.
                    if this.stats.direct_failures.get() <= MAX_LOGGED_FAILURES {
                        tracing::warn!("direct TCP to {dst} failed: {e}");
                    }
                    // A timeout stays silent, as it would on a real network.
                    if e.kind() != io::ErrorKind::TimedOut {
                        this.tun.send(&packet::tcp_reset(dst, src, seq));
                    }
                }
            }
        });
    }

    fn accepted(self: &Arc<Self>, local: TcpStream, from: SocketAddr) {
        // Anything that did not come through the NAT table is refused.
        if from.ip() != IpAddr::V4(PEER_V4) && from.ip() != IpAddr::V6(PEER_V6) {
            return;
        }
        let id = (from.is_ipv6(), from.port());
        let mut nat = self.lock();
        let Some(flow) = nat.flows.get_mut(&id) else {
            return;
        };
        let key = flow.key;
        let remote = match std::mem::replace(&mut flow.state, State::Open) {
            State::Ready(stream, _) => stream,
            other => {
                flow.state = other;
                return;
            }
        };
        drop(nat);
        let weak = Arc::downgrade(self);
        self.spawn(async move {
            relay(local, remote).await;
            if let Some(this) = weak.upgrade()
                && let Some(f) = this.lock().flows.get_mut(&id).filter(|f| f.key == key)
            {
                f.state = State::Closed(Instant::now());
            }
        });
    }

    /// Removes finished flows. Called once a second.
    pub fn sweep(&self) {
        let mut nat = self.lock();
        let old: Vec<_> = nat
            .flows
            .iter()
            .filter(|(_, f)| match &f.state {
                State::Closed(t) => t.elapsed() > LINGER,
                State::Ready(_, t) => t.elapsed() > ACCEPT_TIMEOUT,
                State::Connecting | State::Open => false,
            })
            .map(|(id, _)| *id)
            .collect();
        for (v6, port) in old {
            nat.remove(v6, port);
        }
    }

    pub fn stop(&self) {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .abort_all();
        *self.lock() = Nat::default();
    }
}

async fn accept(this: Weak<DirectTcp>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, from)) => match this.upgrade() {
                Some(t) => t.accepted(stream, from),
                None => return,
            },
            Err(e) => {
                tracing::warn!("direct TCP accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn relay(mut local: TcpStream, mut remote: TcpStream) {
    let _ = local.set_nodelay(true);
    let result =
        tokio::io::copy_bidirectional_with_sizes(&mut local, &mut remote, BUFFER, BUFFER).await;
    if result.is_err() {
        // Pass an aborted connection on as a reset, not as a clean end.
        for s in [&local, &remote] {
            let _ = SockRef::from(s).set_linger(Some(Duration::ZERO));
        }
    }
}
