//! Decides for every packet from Windows where it goes.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use vpn_core::Verdict;

use crate::classify::Classifier;
use crate::direct_tcp::DirectTcp;
use crate::direct_udp::{DirectUdp, is_link_scoped};
use crate::packet::{self, Header, TCP, UDP};
use crate::reassembly::Reassembler;
use crate::stats::Stats;

const DNS: u16 = 53;

pub type TunnelSend = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

pub struct Router {
    pub classifier: Classifier,
    pub tcp: Arc<DirectTcp>,
    pub udp: Arc<DirectUdp>,
    pub stats: Arc<Stats>,
    pub tunnel: TunnelSend,
    /// Off while only the direct connections of running games are kept alive.
    pub tunnel_on: AtomicBool,
    pub ipv6: bool,
    pub fragments: Mutex<Reassembler>,
}

impl Router {
    /// Called on the TUN thread for each packet, so it must not block.
    pub fn handle(&self, p: &mut [u8]) {
        let Some(h) = Header::parse(p) else { return };
        if h.src.is_ipv6() && !self.ipv6 {
            return;
        }
        // Discovery on the local link has no meaning inside the VPN.
        if is_link_scoped(h.dst) {
            return;
        }
        if let Some(f) = h.fragment {
            self.fragment(p, &h, f);
            return;
        }
        let Some((src, dst)) = h.endpoints(p) else {
            // ICMP and other protocols have no owner to look up.
            self.to_tunnel(&p[..h.total]);
            return;
        };
        if DirectTcp::is_service_address(h.src) || DirectTcp::is_service_address(h.dst) {
            if h.proto == TCP {
                self.tcp.reply(p, &h, src, dst);
            }
            return;
        }
        if dst.port() == DNS {
            // Usually sent by the system resolver on behalf of any program.
            self.to_tunnel(&p[..h.total]);
            return;
        }
        match h.proto {
            TCP => self.tcp(p, &h, src, dst),
            UDP => match self.udp.verdict(src) {
                Verdict::Tunnel => self.to_tunnel(&p[..h.total]),
                Verdict::Direct => {
                    if let Some(payload) = h.udp_payload(p) {
                        self.stats.direct_up.add(h.total);
                        self.udp.send(src, dst, payload);
                    }
                }
            },
            _ => {}
        }
    }

    fn tcp(&self, p: &mut [u8], h: &Header, src: SocketAddr, dst: SocketAddr) {
        if self.tcp.forward(p, h, src, dst) {
            return;
        }
        let flags = h.tcp_flags(p);
        let opening = flags & (packet::FLAG_SYN | packet::FLAG_ACK) == packet::FLAG_SYN;
        // The verdict is taken on the first packet only. Later packets of a
        // connection that is not in the direct table belong to the tunnel.
        if opening
            && self
                .classifier
                .tcp(src, dst)
                .is_some_and(|o| o.verdict == Verdict::Direct)
        {
            self.tcp.open(p, h, src, dst);
        } else {
            self.to_tunnel(&p[..h.total]);
        }
    }

    fn fragment(&self, p: &[u8], h: &Header, f: packet::Fragment) {
        if h.proto != UDP {
            self.to_tunnel(&p[..h.total]);
            return;
        }
        let complete = self
            .fragments
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(p, h, f);
        let Some(c) = complete else { return };
        let Some(payload) = packet::udp_body(&c.datagram) else {
            return;
        };
        let port = |at: usize| u16::from_be_bytes([c.datagram[at], c.datagram[at + 1]]);
        let src = SocketAddr::new(h.src, port(0));
        let dst = SocketAddr::new(h.dst, port(2));
        if dst.port() != DNS && self.udp.verdict(src) == Verdict::Direct {
            self.stats.direct_up.add(payload.len());
            self.udp.send(src, dst, payload);
        } else {
            for original in &c.originals {
                self.to_tunnel(original);
            }
        }
    }

    fn to_tunnel(&self, p: &[u8]) {
        if self.tunnel_on.load(Ordering::Relaxed) && (self.tunnel)(p) {
            self.stats.tunnel_up.add(p.len());
        }
    }
}

/// Addresses that the adapter needs for direct TCP.
pub fn service_networks(ipv6: bool) -> Vec<(IpAddr, u8)> {
    let mut nets = vec![(crate::direct_tcp::LISTENER_V4.into(), 30)];
    if ipv6 {
        nets.push((crate::direct_tcp::LISTENER_V6.into(), 126));
    }
    nets
}
