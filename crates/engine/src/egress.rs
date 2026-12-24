//! Sockets that leave through the physical interface.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use vpn_platform::netif::{self, Physical};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const UDP_BUFFER: usize = 1024 * 1024;

/// Current physical interface indexes; zero means there is none.
#[derive(Default)]
pub struct Egress {
    v4: AtomicU32,
    v6: AtomicU32,
}

impl Egress {
    pub fn new(p: Physical) -> Self {
        let e = Self::default();
        e.set(p);
        e
    }

    pub fn set(&self, p: Physical) {
        self.v4.store(p.v4.unwrap_or(0), Ordering::Relaxed);
        self.v6.store(p.v6.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn physical(&self) -> Physical {
        let get = |slot: &AtomicU32| Some(slot.load(Ordering::Relaxed)).filter(|i| *i != 0);
        Physical {
            v4: get(&self.v4),
            v6: get(&self.v6),
        }
    }

    pub fn index(&self, v6: bool) -> io::Result<u32> {
        let slot = if v6 { &self.v6 } else { &self.v4 };
        match slot.load(Ordering::Relaxed) {
            0 => Err(io::ErrorKind::NetworkUnreachable.into()),
            i => Ok(i),
        }
    }

    /// Fails instead of falling back to the routing table, which would send
    /// the traffic back into the TUN adapter.
    pub fn pin(&self, s: &impl std::os::windows::io::AsRawSocket, v6: bool) -> io::Result<()> {
        netif::bind_to_interface(s, v6, self.index(v6)?)
    }

    pub async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = if to.is_ipv6() {
            TcpSocket::new_v6()?
        } else {
            TcpSocket::new_v4()?
        };
        self.pin(&socket, to.is_ipv6())?;
        socket.set_nodelay(true)?;
        tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(to)).await?
    }

    /// Must run inside a tokio runtime.
    pub fn udp(&self, v6: bool) -> io::Result<UdpSocket> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if v6 {
            s.set_only_v6(true)?;
        }
        self.pin(&s, v6)?;
        let _ = s.set_recv_buffer_size(UDP_BUFFER);
        let _ = s.set_send_buffer_size(UDP_BUFFER);
        s.set_nonblocking(true)?;
        let any: SocketAddr = if v6 {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };
        s.bind(&any.into())?;
        UdpSocket::from_std(s.into())
    }
}
