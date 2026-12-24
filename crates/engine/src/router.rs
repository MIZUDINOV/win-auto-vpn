//! Decides for every packet from Windows where it goes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use vpn_core::Verdict;

use crate::classify::Classifier;
use crate::direct_tcp::{DirectTcp, FlowKey};
use crate::direct_udp::{DirectUdp, is_link_scoped};
use crate::dns::{self, DirectDns};
use crate::packet::{self, Header, TCP, UDP};
use crate::reassembly::Reassembler;
use crate::stats::Stats;

/// Longer than Windows keeps repeating a SYN.
const SYN_MEMORY: Duration = Duration::from_secs(30);
const MAX_SYNS: usize = 16_384;

pub type TunnelSend = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

pub struct Router {
    pub classifier: Classifier,
    pub tcp: Arc<DirectTcp>,
    pub udp: Arc<DirectUdp>,
    pub dns: DirectDns,
    pub stats: Arc<Stats>,
    pub tunnel: TunnelSend,
    /// Off while only the direct connections of running games are kept alive.
    pub tunnel_on: AtomicBool,
    pub ipv6: bool,
    pub fragments: Mutex<Reassembler>,
    /// Recent connection attempts sent into the tunnel, by sequence number.
    pub tunnelled: Mutex<HashMap<FlowKey, (u32, Instant)>>,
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
        if dst.port() == dns::PORT {
            // Usually sent by the system resolver on behalf of any program.
            if h.proto == UDP
                && self.tunnel_on.load(Ordering::Relaxed)
                && let Some(query) = h.udp_payload(p)
                && self.dns.handle(src, dst, query)
            {
                return;
            }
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
        if opening {
            let seq = h.tcp_seq(p);
            let mut tunnelled = self
                .tunnelled
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // A repeated SYN must follow the first one. Its owner may have been
            // unknown then, and the server may be answering already.
            let repeated = tunnelled.get(&(src, dst)).is_some_and(|(s, _)| *s == seq);
            if !repeated {
                let owner = self.classifier.tcp(src, dst);
                if owner.is_some_and(|o| o.verdict == Verdict::Direct) {
                    tunnelled.remove(&(src, dst));
                    drop(tunnelled);
                    self.tcp.open(p, h, src, dst);
                    return;
                }
                if tunnelled.len() < MAX_SYNS {
                    tunnelled.insert((src, dst), (seq, Instant::now()));
                }
            }
        }
        self.to_tunnel(&p[..h.total]);
    }

    /// Called once a second.
    pub fn sweep(&self) {
        self.tcp.sweep();
        self.udp.sweep();
        self.dns.sweep();
        self.tunnelled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, (_, t)| t.elapsed() < SYN_MEMORY);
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
        if dst.port() != dns::PORT && self.udp.verdict(src) == Verdict::Direct {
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
