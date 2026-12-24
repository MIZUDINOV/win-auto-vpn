//! WireGuard transport on top of gotatun.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use gotatun::device::{self, Device, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::udp::socket::{SockOpt, UdpSocket};
use gotatun::udp::{UdpRecv, UdpTransportFactory, UdpTransportFactoryParams};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use tokio::sync::mpsc;
use vpn_core::wgconf::TunnelConfig;
use vpn_platform::tun::Tun;

use crate::egress::Egress;
use crate::packet::Header;
use crate::stats::Stats;

const QUEUE: usize = 4096;
const BATCH: usize = 64;
const UDP_BUFFER: usize = 4 * 1024 * 1024;

/// Creates sockets on the physical interface that is current at that moment.
struct PinnedUdp {
    egress: Arc<Egress>,
    stats: Arc<Stats>,
    v6: bool,
}

impl UdpTransportFactory for PinnedUdp {
    type Send = UdpSocket;
    type Recv = Receiver;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(UdpSocket, Receiver)> {
        let ip: IpAddr = if self.v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        let opts = SockOpt {
            recv_buffer_size: Some(UDP_BUFFER),
            send_buffer_size: Some(UDP_BUFFER),
            only_v6: self.v6.then_some(true),
        };
        let socket = UdpSocket::bind(SocketAddr::new(ip, params.port), opts)?;
        // Nothing is sent before `bind` returns, so nothing escapes the pin.
        self.egress.pin(socket.socket(), self.v6)?;
        let receiver = Receiver {
            socket: socket.clone(),
            stats: self.stats.clone(),
        };
        Ok((socket, receiver))
    }
}

/// gotatun gives up on the first receive error, but Windows also reports an
/// ICMP "port unreachable" that way, for example while the server restarts.
struct Receiver {
    socket: UdpSocket,
    stats: Arc<Stats>,
}

impl UdpRecv for Receiver {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            match self.socket.recv_from(pool).await {
                Ok(received) => {
                    self.stats.server_datagrams.add(1);
                    return Ok(received);
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                    tokio::task::yield_now().await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Packets from the router to WireGuard.
struct FromRouter {
    rx: mpsc::Receiver<Packet<Ip>>,
    batch: Vec<Packet<Ip>>,
    mtu: u16,
}

impl IpRecv for FromRouter {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        if self.rx.recv_many(&mut self.batch, BATCH).await == 0 {
            // The router is gone; the device is about to be stopped.
            std::future::pending::<()>().await;
        }
        Ok(self.batch.drain(..))
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

/// Packets from WireGuard to Windows.
struct ToTun {
    tun: Arc<Tun>,
    stats: Arc<Stats>,
    /// Our addresses in the VPN. Anything else from the server is dropped.
    addresses: Vec<IpAddr>,
}

impl IpSend for ToTun {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let bytes = packet.into_bytes();
        if let Some(h) = Header::parse(&bytes)
            && self.addresses.contains(&h.dst)
        {
            self.stats.tunnel_down.add(h.total);
            self.tun.send(&bytes[..h.total]);
        }
        Ok(())
    }
}

pub struct WireGuard {
    device: Device<(PinnedUdp, ToTun, FromRouter)>,
    peer: PublicKey,
    tx: mpsc::Sender<Packet<Ip>>,
}

impl WireGuard {
    pub async fn start(
        config: &TunnelConfig,
        endpoint: SocketAddr,
        egress: Arc<Egress>,
        tun: Arc<Tun>,
        stats: Arc<Stats>,
    ) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel(QUEUE);
        let public = PublicKey::from(config.peer_public_key);
        let mut peer = Peer::new(public)
            .with_endpoint(endpoint)
            .with_allowed_ip(any(false));
        if config.ipv6 {
            peer = peer.with_allowed_ip(any(true));
        }
        if let Some(psk) = &config.preshared_key {
            peer = peer.with_preshared_key(psk.0);
        }
        peer.keepalive = config.keepalive;

        let device = device::build()
            .with_udp(PinnedUdp {
                egress,
                stats: stats.clone(),
                v6: endpoint.is_ipv6(),
            })
            .with_ip_pair(
                ToTun {
                    tun,
                    stats,
                    addresses: config.addresses.iter().map(|a| a.addr()).collect(),
                },
                FromRouter {
                    rx,
                    batch: Vec::with_capacity(BATCH),
                    mtu: config.mtu,
                },
            )
            .with_private_key(StaticSecret::from(config.private_key.0))
            .with_peer(peer)
            .build()
            .await
            .map_err(io::Error::other)?;
        Ok(Self {
            device,
            peer: public,
            tx,
        })
    }

    /// Queues a packet; drops it when the queue is full.
    pub fn sender(&self) -> impl Fn(&[u8]) -> bool + Send + Sync + 'static {
        let tx = self.tx.clone();
        move |bytes| {
            Packet::copy_from(bytes)
                .try_into_ip()
                .is_ok_and(|p| tx.try_send(p).is_ok())
        }
    }

    /// Waits until the server has answered a handshake.
    pub async fn handshake(&self, timeout: Duration) -> io::Result<()> {
        tokio::time::timeout(timeout, self.device.force_handshake(&self.peer))
            .await?
            .map_err(io::Error::other)
    }

    /// Opens a new socket on the current physical interface.
    pub async fn rebind(&self) -> io::Result<()> {
        self.device.suspend().await;
        self.device.resume().await.map_err(io::Error::other)
    }

    pub async fn stop(self) {
        self.device.stop().await;
    }
}

/// The default route of one address family.
fn any(v6: bool) -> IpNetwork {
    let ip: IpAddr = if v6 {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    IpNetwork::new(ip, 0).expect("zero is a valid prefix length")
}
