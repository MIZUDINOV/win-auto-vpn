//! Brings the VPN up and down.
//!
//! Everything changed in Windows belongs to a value in [`Active`] and is
//! undone when that value is dropped, so a failure or a cancelled connection
//! at any step rolls back by itself.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::oneshot;
use vpn_core::wgconf::TunnelConfig;
use vpn_engine::{Classifier, Engine, LISTENER_V4, LISTENER_V6, PEER_V4, PEER_V6};
use vpn_platform::firewall;
use vpn_platform::netif::{self, Physical};
use vpn_platform::tun::Tun;
use vpn_platform::wfp::KillSwitch;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Worse than any normal route: only sockets already tied to the adapter
/// still use it.
const LAST_RESORT_METRIC: u32 = 9_000;

struct FirewallRule;

impl Drop for FirewallRule {
    fn drop(&mut self) {
        // COM wants a thread of its own, away from the async runtime.
        let done = std::thread::spawn(firewall::remove_rules).join();
        if !matches!(done, Ok(Ok(()))) {
            tracing::warn!("the firewall rules were not removed");
        }
    }
}

/// Fields are dropped in this order: the kill switch goes last, so nothing
/// leaks while the rest is being taken down.
pub struct Active {
    pub engine: Engine,
    tun: Arc<Tun>,
    _firewall: FirewallRule,
    kill_switch: Option<KillSwitch>,
    physical: Physical,
    ipv6: bool,
}

fn context(what: &'static str) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}

impl Active {
    /// Sending to `cancel` or dropping its sender ends the attempt with a full
    /// clean-up, unlike aborting the task.
    pub async fn connect(
        config: TunnelConfig,
        allow_lan: bool,
        classifier: Classifier,
        mut cancel: oneshot::Receiver<()>,
    ) -> io::Result<Self> {
        let physical = netif::physical(None)?;
        if physical == Physical::default() {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "Нет подключения к интернету",
            ));
        }
        tracing::info!(
            "connecting to {}:{}, physical interfaces {physical:?}, ipv6={}, allow_lan={allow_lan}, mtu={}",
            config.endpoint.host,
            config.endpoint.port,
            config.ipv6,
            config.mtu
        );
        // The network stays as it was until the server answers, so a dead VPN
        // blocks nobody. Only then are the kill switch and routes turned on.
        let endpoint = tokio::select! {
            r = resolve(&config, physical) => r?,
            _ = &mut cancel => return Err(cancelled()),
        };

        tracing::info!("server address {endpoint}");

        let exe = std::env::current_exe()?;
        let tun = tokio::task::spawn_blocking(Tun::create)
            .await
            .map_err(io::Error::other)?
            .map_err(context("Не удалось создать сетевой адаптер"))?;
        let tun = Arc::new(tun);
        tracing::info!("adapter created");
        let luid = tun.luid();
        tokio::task::block_in_place(|| set_up_adapter(luid, &config))
            .map_err(context("Не удалось настроить адаптер"))?;
        let rule = add_firewall_rule(exe.clone(), config.ipv6)
            .await
            .map_err(context("Не удалось настроить брандмауэр"))?;

        tracing::info!("adapter and firewall are set up, waiting for the server");

        let engine = Engine::start(tun.clone(), &config, endpoint, physical, classifier).await?;
        let mut active = Self {
            engine,
            tun,
            _firewall: rule,
            kill_switch: None,
            physical,
            ipv6: config.ipv6,
        };
        let opened = tokio::select! {
            r = active.open_tunnel(&config, &exe, allow_lan) => r,
            _ = &mut cancel => Err(cancelled()),
        };
        match opened {
            Ok(()) => Ok(active),
            Err(e) => {
                tracing::info!("connection given up, undoing all changes");
                active.stop().await;
                Err(e)
            }
        }
    }

    /// Moves traffic into the tunnel once the server has answered.
    async fn open_tunnel(
        &mut self,
        config: &TunnelConfig,
        exe: &Path,
        allow_lan: bool,
    ) -> io::Result<()> {
        self.engine
            .handshake(HANDSHAKE_TIMEOUT)
            .await
            .map_err(|e| {
                tracing::warn!("handshake: {e}");
                io::Error::new(
                    e.kind(),
                    format!("Сервер {} не отвечает", config.endpoint.host),
                )
            })?;

        tracing::info!("the server has answered");

        let luid = self.tun.luid();
        // First, so that nothing slips past while the routes are changing.
        let kill_switch = KillSwitch::enable(exe, allow_lan)
            .and_then(|k| k.allow_tun(luid).map(|()| k))
            .map_err(context("Не удалось включить защиту"))?;
        self.kill_switch = Some(kill_switch);
        tracing::info!("kill switch is on");
        let network = || {
            for net in halves(config.ipv6) {
                netif::add_route(luid, net, 0)?;
            }
            netif::set_dns(luid, &config.dns, false)?;
            if config.ipv6 {
                netif::set_dns(luid, &config.dns, true)?;
            }
            Ok(())
        };
        network().map_err(context("Не удалось направить трафик в VPN"))?;
        tracing::info!("routes and DNS lead into the VPN");
        Ok(())
    }

    /// Reacts to a change of Wi-Fi, Ethernet or similar. Returns whether there
    /// is any connection to the internet.
    pub async fn refresh_physical(&mut self) -> io::Result<bool> {
        let now = netif::physical(Some(self.tun.luid()))?;
        if now != self.physical {
            tracing::info!("physical interface changed: {now:?}");
            // After a failure the next call must try again.
            self.physical = Physical::default();
            self.engine.set_physical(now).await?;
            self.physical = now;
        }
        Ok(now != Physical::default())
    }

    /// Turns the VPN off but keeps the adapter for direct connections of games
    /// that are still running.
    pub async fn keep_games_only(&mut self) -> io::Result<()> {
        let luid = self.tun.luid();
        for net in defaults(self.ipv6) {
            netif::add_route(luid, net, LAST_RESORT_METRIC)?;
        }
        // Most games do not bind their UDP socket to an address, so Windows
        // picks the interface for every packet. Without these routes a running
        // match would move to another adapter and the server would lose it.
        for ip in self.engine.direct_udp_remotes() {
            netif::add_route(luid, ip.into(), 0)?;
        }
        for net in halves(self.ipv6) {
            netif::delete_route(luid, net)?;
        }
        netif::set_dns(luid, &[], false)?;
        if self.ipv6 {
            netif::set_dns(luid, &[], true)?;
        }
        self.engine.stop_tunnel().await;
        self.kill_switch = None;
        Ok(())
    }

    /// Takes everything down and waits until the adapter is gone, so that the
    /// next connection can create it again.
    pub async fn stop(self) {
        let Self {
            engine,
            tun,
            _firewall,
            kill_switch,
            ..
        } = self;
        engine.stop().await;
        for _ in 0..40 {
            if Arc::strong_count(&tun) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = tokio::task::spawn_blocking(move || {
            drop(tun);
            drop(_firewall);
        })
        .await;
        drop(kill_switch);
        tracing::info!("adapter, routes, DNS and kill switch are removed");
    }
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "cancelled")
}

fn set_up_adapter(luid: u64, config: &TunnelConfig) -> io::Result<()> {
    netif::configure(luid, false, config.mtu)?;
    if config.ipv6 {
        netif::configure(luid, true, config.mtu)?;
    }
    for a in &config.addresses {
        netif::add_address(luid, *a, true)?;
    }
    for (ip, prefix) in vpn_engine::service_networks(config.ipv6) {
        let net = IpNet::new(ip, prefix).map_err(io::Error::other)?;
        netif::add_address(luid, net, false)?;
    }
    Ok(())
}

async fn add_firewall_rule(exe: PathBuf, ipv6: bool) -> io::Result<FirewallRule> {
    let mut pairs: Vec<(IpAddr, IpAddr)> = vec![(LISTENER_V4.into(), PEER_V4.into())];
    if ipv6 {
        pairs.push((LISTENER_V6.into(), PEER_V6.into()));
    }
    tokio::task::spawn_blocking(move || {
        let guard = FirewallRule;
        firewall::allow(&exe, &pairs).map(|()| guard)
    })
    .await
    .map_err(io::Error::other)?
}

async fn resolve(config: &TunnelConfig, physical: Physical) -> io::Result<SocketAddr> {
    let e = &config.endpoint;
    let failed = || {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("Не удалось найти сервер {}", e.host),
        )
    };
    let found = tokio::time::timeout(
        RESOLVE_TIMEOUT,
        tokio::net::lookup_host((e.host.as_str(), e.port)),
    )
    .await
    .map_err(|_| failed())?
    .map_err(|_| failed())?;
    found
        .filter(|a| {
            if a.is_ipv4() {
                physical.v4.is_some()
            } else {
                physical.v6.is_some()
            }
        })
        .min_by_key(SocketAddr::is_ipv6)
        .ok_or_else(failed)
}

/// Two halves of the address space win over any default route.
fn halves(ipv6: bool) -> Vec<IpNet> {
    let mut nets = vec![v4(0, 1), v4(128, 1)];
    if ipv6 {
        nets.extend([v6(0, 1), v6(0x8000, 1)]);
    }
    nets
}

fn defaults(ipv6: bool) -> Vec<IpNet> {
    let mut nets = vec![v4(0, 0)];
    if ipv6 {
        nets.push(v6(0, 0));
    }
    nets
}

fn v4(first: u8, prefix: u8) -> IpNet {
    IpNet::new_assert(Ipv4Addr::new(first, 0, 0, 0).into(), prefix)
}

fn v6(first: u16, prefix: u8) -> IpNet {
    IpNet::new_assert(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0).into(), prefix)
}
