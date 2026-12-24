//! Packet engine: takes packets from the TUN adapter and sends each one either
//! into WireGuard or directly to the internet.

mod classify;
mod direct_tcp;
mod direct_udp;
mod dns;
mod egress;
mod packet;
mod reassembly;
mod router;
mod stats;
mod wireguard;

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::runtime::Handle;
use vpn_core::wgconf::TunnelConfig;
use vpn_platform::netif::Physical;
use vpn_platform::tun::Tun;

pub use classify::Classifier;
pub use direct_tcp::{LISTENER_V4, LISTENER_V6, PEER_V4, PEER_V6};
pub use router::service_networks;
pub use stats::Stats;

use direct_tcp::DirectTcp;
use direct_udp::DirectUdp;
use dns::DirectDns;
use egress::Egress;
use router::Router;
use wireguard::WireGuard;

pub struct Engine {
    tun: Arc<Tun>,
    router: Arc<Router>,
    egress: Arc<Egress>,
    wireguard: Option<WireGuard>,
    sweeper: tokio::task::JoinHandle<()>,
    thread: Option<JoinHandle<()>>,
    /// The reader may never go idle under load, so it checks this as well.
    stop: Arc<AtomicBool>,
}

impl Engine {
    /// The adapter must already have its addresses. No traffic flows until the
    /// caller adds routes.
    pub async fn start(
        tun: Arc<Tun>,
        config: &TunnelConfig,
        endpoint: SocketAddr,
        physical: Physical,
        classifier: Classifier,
    ) -> io::Result<Self> {
        let stats = Arc::new(Stats::default());
        let egress = Arc::new(Egress::new(physical));
        let wireguard =
            WireGuard::start(config, endpoint, egress.clone(), tun.clone(), stats.clone()).await?;
        let tcp = DirectTcp::start(egress.clone(), tun.clone(), stats.clone(), config.ipv6).await?;
        let udp = Arc::new(DirectUdp::new(
            classifier.clone(),
            egress.clone(),
            tun.clone(),
            stats.clone(),
            Handle::current(),
            config.mtu.into(),
        ));
        let dns = DirectDns::new(
            classifier.clone(),
            egress.clone(),
            tun.clone(),
            stats.clone(),
            Handle::current(),
            config.mtu.into(),
        );
        let router = Arc::new(Router {
            classifier,
            tcp,
            udp,
            dns,
            stats,
            tunnel: Box::new(wireguard.sender()),
            tunnel_on: AtomicBool::new(true),
            ipv6: config.ipv6,
            fragments: Default::default(),
            tunnelled: Default::default(),
        });

        let sweeper = tokio::spawn({
            let router = router.clone();
            async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    router.sweep();
                }
            }
        });
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::Builder::new().name("tun".into()).spawn({
            let (tun, router) = (tun.clone(), router.clone());
            let stop = stop.clone();
            move || {
                while !stop.load(Ordering::Relaxed) {
                    if let Err(e) = tun.receive(|p| router.handle(p)) {
                        tracing::info!("TUN reader stopped: {e}");
                        break;
                    }
                }
            }
        })?;
        Ok(Self {
            tun,
            router,
            egress,
            wireguard: Some(wireguard),
            sweeper,
            thread: Some(thread),
            stop,
        })
    }

    pub async fn handshake(&self, timeout: Duration) -> io::Result<()> {
        match &self.wireguard {
            Some(w) => w.handshake(timeout).await,
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    /// False once the adapter has failed and packets are no longer read.
    pub fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Addresses that direct programs have been sending UDP to lately.
    pub fn direct_udp_remotes(&self) -> HashSet<IpAddr> {
        self.router.udp.active_remotes()
    }

    pub fn stats(&self) -> &Stats {
        &self.router.stats
    }

    /// Moves outgoing sockets to another physical interface.
    pub async fn set_physical(&self, p: Physical) -> io::Result<()> {
        self.egress.set(p);
        self.router.udp.reset();
        if p == Physical::default() {
            return Ok(());
        }
        match &self.wireguard {
            Some(w) => w.rebind().await,
            None => Ok(()),
        }
    }

    /// Restarts WireGuard with a new socket and handshake, on the same server.
    pub async fn restart_tunnel(&self) -> io::Result<()> {
        match &self.wireguard {
            Some(w) => w.rebind().await,
            None => Ok(()),
        }
    }

    /// Ends the VPN but keeps direct connections working.
    pub async fn stop_tunnel(&mut self) {
        self.router.tunnel_on.store(false, Ordering::Relaxed);
        if let Some(w) = self.wireguard.take() {
            w.stop().await;
        }
    }

    pub async fn stop(mut self) {
        self.stop_tunnel().await;
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.sweeper.abort();
        self.router.tcp.stop();
        self.router.udp.clear();
        self.stop.store(true, Ordering::Relaxed);
        self.tun.shutdown();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}
