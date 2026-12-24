//! Parsing, rewriting and building of IP packets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

const V6_FRAGMENT: u8 = 44;
const V4_HEADER: usize = 20;
const V6_HEADER: usize = 40;
const FRAGMENT_HEADER: usize = 8;
const UDP_HEADER: usize = 8;

pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_ACK: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment {
    pub id: u32,
    /// Byte offset of this piece in the original payload.
    pub offset: usize,
    pub more: bool,
}

/// Validated view of the headers.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    /// Where the transport header (or fragment data) starts.
    pub payload: usize,
    /// Packet length according to the IP header.
    pub total: usize,
    pub fragment: Option<Fragment>,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

impl Header {
    pub fn parse(p: &[u8]) -> Option<Self> {
        match p.first()? >> 4 {
            4 => Self::parse_v4(p),
            6 => Self::parse_v6(p),
            _ => None,
        }
    }

    fn parse_v4(p: &[u8]) -> Option<Self> {
        if p.len() < V4_HEADER {
            return None;
        }
        let payload = usize::from(p[0] & 0x0f) * 4;
        let total = usize::from(be16(p, 2));
        if payload < V4_HEADER || total < payload || total > p.len() {
            return None;
        }
        let frag = be16(p, 6);
        let (more, offset) = (frag & 0x2000 != 0, usize::from(frag & 0x1fff) * 8);
        Some(Self {
            src: Ipv4Addr::new(p[12], p[13], p[14], p[15]).into(),
            dst: Ipv4Addr::new(p[16], p[17], p[18], p[19]).into(),
            proto: p[9],
            payload,
            total,
            fragment: (more || offset != 0).then(|| Fragment {
                id: be16(p, 4).into(),
                offset,
                more,
            }),
        })
    }

    fn parse_v6(p: &[u8]) -> Option<Self> {
        if p.len() < V6_HEADER {
            return None;
        }
        let total = V6_HEADER + usize::from(be16(p, 4));
        if total > p.len() {
            return None;
        }
        let addr = |at: usize| {
            let mut o = [0; 16];
            o.copy_from_slice(&p[at..at + 16]);
            IpAddr::from(Ipv6Addr::from(o))
        };
        let mut header = Self {
            src: addr(8),
            dst: addr(24),
            proto: p[6],
            payload: V6_HEADER,
            total,
            fragment: None,
        };
        // Other extension headers stay as `proto` and are treated as opaque.
        if header.proto == V6_FRAGMENT {
            if total < V6_HEADER + FRAGMENT_HEADER {
                return None;
            }
            let f = &p[V6_HEADER..];
            let raw = be16(f, 2);
            header.proto = f[0];
            header.payload += FRAGMENT_HEADER;
            header.fragment = Some(Fragment {
                id: u32::from_be_bytes([f[4], f[5], f[6], f[7]]),
                offset: usize::from(raw & 0xfff8),
                more: raw & 1 != 0,
            });
        }
        Some(header)
    }

    /// Source and destination with ports, for an unfragmented TCP or UDP
    /// packet whose transport header is complete.
    pub fn endpoints(&self, p: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
        let min = match self.proto {
            TCP => 20,
            UDP => UDP_HEADER,
            _ => return None,
        };
        if self.fragment.is_some() || self.total - self.payload < min {
            return None;
        }
        Some((
            SocketAddr::new(self.src, be16(p, self.payload)),
            SocketAddr::new(self.dst, be16(p, self.payload + 2)),
        ))
    }

    pub fn tcp_flags(&self, p: &[u8]) -> u8 {
        p[self.payload + 13]
    }

    pub fn tcp_seq(&self, p: &[u8]) -> u32 {
        let s = self.payload + 4;
        u32::from_be_bytes([p[s], p[s + 1], p[s + 2], p[s + 3]])
    }

    /// UDP payload, limited by the length field of the UDP header.
    pub fn udp_payload<'a>(&self, p: &'a [u8]) -> Option<&'a [u8]> {
        udp_body(&p[self.payload..self.total])
    }
}

/// Payload of a UDP datagram that starts with its header.
pub fn udp_body(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < UDP_HEADER {
        return None;
    }
    datagram.get(UDP_HEADER..usize::from(be16(datagram, 4)))
}

fn sum(data: &[u8], mut acc: u32) -> u32 {
    let (words, rest) = data.as_chunks::<2>();
    for w in words {
        acc += u32::from(u16::from_be_bytes(*w));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn transport_checksum(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let mut acc = u32::from(proto) + segment.len() as u32;
    for ip in [src, dst] {
        acc = match ip {
            IpAddr::V4(a) => sum(&a.octets(), acc),
            IpAddr::V6(a) => sum(&a.octets(), acc),
        };
    }
    fold(sum(segment, acc))
}

/// Replaces both endpoints of a TCP packet and recomputes its checksums.
/// Checksums from Windows may be left for hardware to fill in, so they are
/// computed from scratch instead of being adjusted.
pub fn rewrite_tcp(p: &mut [u8], h: &Header, src: SocketAddr, dst: SocketAddr) {
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
            p[10..12].fill(0);
            let c = fold(sum(&p[..h.payload], 0));
            p[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
        }
        _ => return,
    }
    let segment = &mut p[h.payload..h.total];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[16..18].fill(0);
    let c = transport_checksum(src.ip(), dst.ip(), TCP, segment);
    segment[16..18].copy_from_slice(&c.to_be_bytes());
}

/// A reset that answers the connection attempt with sequence number `seq`.
pub fn tcp_reset(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    let mut segment = vec![0; 20];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[8..12].copy_from_slice(&seq.wrapping_add(1).to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = FLAG_RST | FLAG_ACK;
    let c = transport_checksum(src.ip(), dst.ip(), TCP, &segment);
    segment[16..18].copy_from_slice(&c.to_be_bytes());
    ip_packet(src.ip(), dst.ip(), TCP, &segment, None)
}

/// Wraps a datagram into one or more IP packets no larger than `mtu`.
/// Returns nothing if it cannot be represented.
pub fn udp_packets(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    mtu: usize,
    id: u32,
) -> Vec<Vec<u8>> {
    let Ok(len) = u16::try_from(UDP_HEADER + payload.len()) else {
        return Vec::new();
    };
    if src.is_ipv4() != dst.is_ipv4() {
        return Vec::new();
    }
    let mut d = Vec::with_capacity(len.into());
    d.extend_from_slice(&src.port().to_be_bytes());
    d.extend_from_slice(&dst.port().to_be_bytes());
    d.extend_from_slice(&len.to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    // Zero means "no checksum", so a computed zero is sent as all ones.
    let c = match transport_checksum(src.ip(), dst.ip(), UDP, &d) {
        0 => 0xffff,
        c => c,
    };
    d[6..8].copy_from_slice(&c.to_be_bytes());

    let header = if src.is_ipv4() { V4_HEADER } else { V6_HEADER };
    if header + d.len() <= mtu {
        return vec![ip_packet(src.ip(), dst.ip(), UDP, &d, None)];
    }
    let extra = if src.is_ipv4() { 0 } else { FRAGMENT_HEADER };
    // Fragment offsets are counted in units of 8 bytes.
    let step = (mtu - header - extra) / 8 * 8;
    let last = (d.len() - 1) / step;
    d.chunks(step)
        .enumerate()
        .map(|(i, piece)| {
            let f = Fragment {
                id,
                offset: i * step,
                more: i != last,
            };
            ip_packet(src.ip(), dst.ip(), UDP, piece, Some(f))
        })
        .collect()
}

fn ip_packet(src: IpAddr, dst: IpAddr, proto: u8, body: &[u8], frag: Option<Fragment>) -> Vec<u8> {
    let mut p;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            p = vec![0; V4_HEADER];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&((V4_HEADER + body.len()) as u16).to_be_bytes());
            if let Some(f) = frag {
                p[4..6].copy_from_slice(&(f.id as u16).to_be_bytes());
                let raw = (f.offset / 8) as u16 | if f.more { 0x2000 } else { 0 };
                p[6..8].copy_from_slice(&raw.to_be_bytes());
            }
            p[8] = 64;
            p[9] = proto;
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
            let c = fold(sum(&p, 0));
            p[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let extra = if frag.is_some() { FRAGMENT_HEADER } else { 0 };
            p = vec![0; V6_HEADER + extra];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&((extra + body.len()) as u16).to_be_bytes());
            p[6] = proto;
            p[7] = 64;
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
            if let Some(f) = frag {
                p[6] = V6_FRAGMENT;
                p[40] = proto;
                let raw = f.offset as u16 | u16::from(f.more);
                p[42..44].copy_from_slice(&raw.to_be_bytes());
                p[44..48].copy_from_slice(&f.id.to_be_bytes());
            }
        }
        _ => return Vec::new(),
    }
    p.extend_from_slice(body);
    p
}
