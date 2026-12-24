//! Which process owns a local socket.

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// Reads a table of the form `{ count: u32, rows: [Row] }`.
///
/// # Safety
/// `Row` must be the row type that `fetch` writes, and any bit pattern must be
/// valid for it.
unsafe fn table<Row: Copy>(
    fetch: impl Fn(Option<*mut c_void>, &mut u32) -> u32,
) -> io::Result<Vec<Row>> {
    const { assert!(align_of::<Row>() <= 8) };
    let mut size = 16 * 1024u32;
    // The table can grow between two calls, so retry a few times.
    for _ in 0..6 {
        size += 4 * 1024;
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let code = fetch(Some(buf.as_mut_ptr().cast()), &mut size);
        if code == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        if code != NO_ERROR.0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let bytes = buf.len() * 8;
        let first = 4usize.next_multiple_of(align_of::<Row>());
        let fits = (bytes - first) / size_of::<Row>();
        let base = buf.as_ptr().cast::<u8>();
        // SAFETY: the buffer is aligned for u32 and at least 4 bytes long; the
        // row count is clamped to what the buffer can hold.
        return Ok(unsafe {
            let count = (base.cast::<u32>().read() as usize).min(fits);
            std::slice::from_raw_parts(base.add(first).cast::<Row>(), count).to_vec()
        });
    }
    Err(io::Error::other("socket table keeps growing"))
}

fn tcp_table<Row: Copy>(family: u32) -> io::Result<Vec<Row>> {
    // SAFETY: callers pair the family with its documented row type.
    unsafe {
        table(|buf, size| GetExtendedTcpTable(buf, size, false, family, TCP_TABLE_OWNER_PID_ALL, 0))
    }
}

fn udp_table<Row: Copy>(family: u32) -> io::Result<Vec<Row>> {
    // SAFETY: callers pair the family with its documented row type.
    unsafe {
        table(|buf, size| GetExtendedUdpTable(buf, size, false, family, UDP_TABLE_OWNER_PID, 0))
    }
}

/// Ports are stored in network order in the low half of a DWORD.
fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

/// Owner of a TCP connection, matched by its full address pair.
pub fn tcp(local: SocketAddr, remote: SocketAddr) -> io::Result<Option<u32>> {
    Ok(match (local.ip(), remote.ip()) {
        (IpAddr::V4(l), IpAddr::V4(r)) => tcp_table::<MIB_TCPROW_OWNER_PID>(AF_INET.0.into())?
            .iter()
            .find(|e| {
                port(e.dwLocalPort) == local.port()
                    && port(e.dwRemotePort) == remote.port()
                    && v4(e.dwLocalAddr) == l
                    && v4(e.dwRemoteAddr) == r
            })
            .map(|e| e.dwOwningPid),
        (IpAddr::V6(l), IpAddr::V6(r)) => tcp_table::<MIB_TCP6ROW_OWNER_PID>(AF_INET6.0.into())?
            .iter()
            .find(|e| {
                port(e.dwLocalPort) == local.port()
                    && port(e.dwRemotePort) == remote.port()
                    && e.ucLocalAddr == l.octets()
                    && e.ucRemoteAddr == r.octets()
            })
            .map(|e| e.dwOwningPid),
        _ => None,
    })
}

/// Snapshot of all UDP sockets.
pub struct UdpSockets {
    v4: Vec<MIB_UDPROW_OWNER_PID>,
    v6: Vec<MIB_UDP6ROW_OWNER_PID>,
}

impl UdpSockets {
    pub fn read() -> io::Result<Self> {
        Ok(Self {
            v4: udp_table(AF_INET.0.into())?,
            v6: udp_table(AF_INET6.0.into())?,
        })
    }

    /// Owner of the socket that sent from `local`. An exact address wins over
    /// a wildcard. Different processes sharing the port give `None`, because
    /// there is no way to tell which one sent the packet.
    pub fn owner(&self, local: SocketAddr) -> Option<u32> {
        let same_port_v6 = |addr: Ipv6Addr| {
            self.v6
                .iter()
                .filter(move |e| {
                    port(e.dwLocalPort) == local.port() && e.ucLocalAddr == addr.octets()
                })
                .map(|e| e.dwOwningPid)
        };
        match local.ip() {
            IpAddr::V4(ip) => {
                let same_port = |addr: Ipv4Addr| {
                    self.v4
                        .iter()
                        .filter(move |e| {
                            port(e.dwLocalPort) == local.port() && v4(e.dwLocalAddr) == addr
                        })
                        .map(|e| e.dwOwningPid)
                };
                only(same_port(ip))
                    .or_else(|| only(same_port(Ipv4Addr::UNSPECIFIED)))
                    // Dual-stack sockets (Java, .NET) send IPv4 but are listed
                    // in the IPv6 table only.
                    .or_else(|| only(same_port_v6(ip.to_ipv6_mapped())))
                    .or_else(|| only(same_port_v6(Ipv6Addr::UNSPECIFIED)))
                    .unwrap_or(None)
            }
            IpAddr::V6(ip) => only(same_port_v6(ip))
                .or_else(|| only(same_port_v6(Ipv6Addr::UNSPECIFIED)))
                .unwrap_or(None),
        }
    }
}

/// `None`: no match. `Some(None)`: several different owners.
fn only(mut pids: impl Iterator<Item = u32>) -> Option<Option<u32>> {
    let first = pids.next()?;
    Some(pids.all(|p| p == first).then_some(first))
}
