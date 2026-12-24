//! Interfaces, addresses, routes and DNS.
//!
//! Every change made here belongs to the TUN adapter and disappears together
//! with it. Other adapters are only read, never modified.

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use ipnet::IpNet;
use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE,
};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
    IpDadStatePreferred, MIB_IPPROTO_NETMGMT, RouterDiscoveryDisabled, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET, SOCKET, SOCKET_ADDRESS, setsockopt,
};
use windows::core::PWSTR;

use crate::check;

/// Indexes of the interfaces that lead to the internet without the VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Physical {
    pub v4: Option<u32>,
    pub v6: Option<u32>,
}

fn luid(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

fn luid_value(l: NET_LUID_LH) -> u64 {
    // SAFETY: every bit pattern of this union is a valid u64.
    unsafe { l.Value }
}

pub fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    std::net::SocketAddr::new(ip, 0).into()
}

/// Finds the best default route that does not use the adapter `tun`.
pub fn physical(tun: Option<u64>) -> io::Result<Physical> {
    let mut best: [Option<(u32, u32)>; 2] = [None; 2];
    let mut table = std::ptr::null_mut();
    // SAFETY: on success `table` points to a table with `NumEntries` rows that
    // stays valid until FreeMibTable.
    unsafe {
        check(GetIpForwardTable2(AF_UNSPEC, &mut table).0)?;
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        for r in rows {
            if r.DestinationPrefix.PrefixLength != 0
                || tun == Some(luid_value(r.InterfaceLuid))
                || r.Loopback != 0
            {
                continue;
            }
            let family = r.DestinationPrefix.Prefix.si_family;
            let mut row = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceLuid: r.InterfaceLuid,
                ..Default::default()
            };
            if check(GetIpInterfaceEntry(&mut row).0).is_err() || row.Connected == 0 {
                continue;
            }
            let metric = r.Metric.saturating_add(row.Metric);
            let slot = &mut best[usize::from(family == AF_INET6)];
            if slot.is_none_or(|(m, _)| metric < m) {
                *slot = Some((metric, r.InterfaceIndex));
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(Physical {
        v4: best[0].map(|b| b.1),
        v6: best[1].map(|b| b.1),
    })
}

/// Calls back on route changes until dropped.
pub struct RouteWatch {
    handle: HANDLE,
    callback: *mut Callback,
}

type Callback = Box<dyn Fn() + Send + Sync>;

// SAFETY: the handle and the boxed `Send + Sync` callback may move freely.
unsafe impl Send for RouteWatch {}
// SAFETY: a shared reference gives no access to either field.
unsafe impl Sync for RouteWatch {}

impl RouteWatch {
    pub fn start(on_change: impl Fn() + Send + Sync + 'static) -> io::Result<Self> {
        unsafe extern "system" fn changed(
            context: *const c_void,
            _row: *const MIB_IPFORWARD_ROW2,
            _kind: MIB_NOTIFICATION_TYPE,
        ) {
            // SAFETY: `context` is the callback, freed only after the
            // notification has been cancelled.
            unsafe { (*context.cast::<Callback>())() }
        }
        let callback: *mut Callback = Box::into_raw(Box::new(Box::new(on_change)));
        let mut handle = HANDLE::default();
        // SAFETY: `callback` stays allocated until the notification is gone.
        let code = unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(changed), callback.cast(), 0, &mut handle)
        };
        if let Err(e) = check(code.0) {
            // SAFETY: registration failed, so nobody else holds the pointer.
            drop(unsafe { Box::from_raw(callback) });
            return Err(e);
        }
        Ok(Self { handle, callback })
    }
}

impl Drop for RouteWatch {
    fn drop(&mut self) {
        // SAFETY: cancelling waits for running callbacks, after which the box
        // has no other users. If it fails, the box is leaked on purpose.
        unsafe {
            if CancelMibChangeNotify2(self.handle).0 == 0 {
                drop(Box::from_raw(self.callback));
            }
        }
    }
}

/// Adds an address to the TUN adapter. `source` tells whether programs may
/// use it as their own address.
pub fn add_address(tun: u64, net: IpNet, source: bool) -> io::Result<()> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: the row is initialised by the API and then filled in.
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid(tun);
        row.Address = sockaddr(net.addr());
        row.OnLinkPrefixLength = net.prefix_len();
        row.DadState = IpDadStatePreferred;
        row.SkipAsSource = u8::from(!source);
        ignore_existing(CreateUnicastIpAddressEntry(&row).0)
    }
}

pub fn add_route(tun: u64, net: IpNet, metric: u32) -> io::Result<()> {
    // SAFETY: the row is initialised by the API and then filled in.
    unsafe { ignore_existing(CreateIpForwardEntry2(&route(tun, net, metric)).0) }
}

pub fn delete_route(tun: u64, net: IpNet) -> io::Result<()> {
    // SAFETY: as above; the row identifies the route by prefix and adapter.
    unsafe { check(DeleteIpForwardEntry2(&route(tun, net, 0)).0) }
}

fn route(tun: u64, net: IpNet, metric: u32) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: writes defaults into a valid row.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid(tun);
    row.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: sockaddr(net.network()),
        PrefixLength: net.prefix_len(),
    };
    row.NextHop = sockaddr(match net {
        IpNet::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpNet::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    });
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

fn ignore_existing(code: u32) -> io::Result<()> {
    if code == ERROR_OBJECT_ALREADY_EXISTS.0 {
        return Ok(());
    }
    check(code)
}

/// Sets the MTU and a low metric so that the adapter's DNS is preferred. May
/// block for up to two seconds.
pub fn configure(tun: u64, v6: bool, mtu: u16) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: if v6 { AF_INET6 } else { AF_INET },
        InterfaceLuid: luid(tun),
        ..Default::default()
    };
    // SAFETY: the row is filled by the first call and passed back changed.
    unsafe {
        // Windows attaches IPv4 and IPv6 to a new adapter with a short delay.
        let mut code = GetIpInterfaceEntry(&mut row).0;
        for _ in 0..40 {
            if code != ERROR_NOT_FOUND.0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            code = GetIpInterfaceEntry(&mut row).0;
        }
        check(code)?;
        // Addresses are usable at once, and routers cannot be learned.
        row.DadTransmits = 0;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        // The API rejects the value it returns itself unless this is zero.
        row.SitePrefixLength = 0;
        row.UseAutomaticMetric = 0;
        row.Metric = 1;
        row.NlMtu = mtu.into();
        check(SetIpInterfaceEntry(&mut row).0)
    }
}

/// Sets the DNS servers of the TUN adapter for one address family.
pub fn set_dns(tun: u64, servers: &[IpAddr], v6: bool) -> io::Result<()> {
    let list: Vec<String> = servers
        .iter()
        .filter(|s| s.is_ipv6() == v6)
        .map(IpAddr::to_string)
        .collect();
    let mut list = crate::wide(list.join(","));
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER) | if v6 { u64::from(DNS_SETTING_IPV6) } else { 0 },
        ..Default::default()
    };
    settings.NameServer = PWSTR(list.as_mut_ptr());
    let mut guid = windows::core::GUID::zeroed();
    // SAFETY: `list` outlives the call; all pointers are valid.
    unsafe {
        check(ConvertInterfaceLuidToGuid(&luid(tun), &mut guid).0)?;
        check(SetInterfaceDnsSettings(guid, &settings).0)
    }
}

/// DNS servers of an interface other than the TUN adapter. Blocks briefly.
/// Servers on this computer or with a link-local address are left out: a
/// socket tied to the interface cannot reach them.
pub fn dns_servers(p: Physical) -> io::Result<Vec<IpAddr>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        // Eight-byte units keep the structures aligned.
        buf.resize((size as usize).div_ceil(8), 0);
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `first` points to at least `size` writable bytes.
        let code = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(first), &mut size)
        };
        if code == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        check(code)?;
        let mut found = Vec::new();
        let mut adapter = first.cast_const();
        // SAFETY: the API built linked lists that end with null and point
        // into `buf`, which is neither moved nor changed while they are read.
        unsafe {
            while let Some(a) = adapter.as_ref() {
                let index = a.Anonymous1.Anonymous.IfIndex;
                let mut dns = a.FirstDnsServerAddress.cast_const();
                while let Some(d) = dns.as_ref() {
                    match ip_of(&d.Address) {
                        Some(ip @ IpAddr::V4(_)) if p.v4 == Some(index) => found.push(ip),
                        Some(ip @ IpAddr::V6(_)) if p.v6 == Some(a.Ipv6IfIndex) => found.push(ip),
                        _ => {}
                    }
                    dns = d.Next;
                }
                adapter = a.Next;
            }
        }
        found.retain(|ip| match ip {
            IpAddr::V4(a) => !a.is_loopback() && !a.is_unspecified(),
            // fec0::/10 holds placeholders that Windows adds by itself.
            IpAddr::V6(a) => {
                !a.is_loopback() && !a.is_unicast_link_local() && a.segments()[0] & 0xffc0 != 0xfec0
            }
        });
        return Ok(found);
    }
    Err(io::Error::other("the list of adapters keeps growing"))
}

/// # Safety
/// `a` must be empty or point to a socket address of the length it states.
unsafe fn ip_of(a: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if a.lpSockaddr.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller; the family tells the real type.
    unsafe {
        match (*a.lpSockaddr).sa_family {
            AF_INET => Some(IpAddr::V4(
                (*a.lpSockaddr.cast::<SOCKADDR_IN>()).sin_addr.into(),
            )),
            AF_INET6 => Some(IpAddr::V6(
                (*a.lpSockaddr.cast::<SOCKADDR_IN6>()).sin6_addr.into(),
            )),
            _ => None,
        }
    }
}

/// Makes a socket send through one interface, whatever the routes say. This
/// keeps our own traffic out of the TUN adapter.
pub fn bind_to_interface(
    socket: &impl std::os::windows::io::AsRawSocket,
    v6: bool,
    index: u32,
) -> io::Result<()> {
    let socket = SOCKET(socket.as_raw_socket() as usize);
    // IPv4 expects network byte order, IPv6 expects host byte order.
    let (level, option, value) = if v6 {
        (IPPROTO_IPV6.0, IPV6_UNICAST_IF, index.to_ne_bytes())
    } else {
        (IPPROTO_IP.0, IP_UNICAST_IF, index.to_be_bytes())
    };
    // SAFETY: the socket is borrowed for the whole call.
    if unsafe { setsockopt(socket, level, option, Some(&value)) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
