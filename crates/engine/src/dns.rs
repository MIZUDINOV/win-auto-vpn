//! DNS of direct programs while the VPN does not answer.
//!
//! Questions normally go into the tunnel, whoever asks. When the tunnel stays
//! silent, those of direct programs are passed to the DNS servers of the
//! physical network, so that a dead VPN does not break them. Questions of all
//! other programs never leave this way.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::time::timeout_at;
use vpn_core::Verdict;
use vpn_platform::netif;
use vpn_platform::tun::Tun;

use crate::classify::Classifier;
use crate::egress::Egress;
use crate::packet;
use crate::stats::Stats;

pub const PORT: u16 = 53;
const HEADER: usize = 12;
/// Windows repeats an unanswered question after about a second.
const REPEATED_AFTER: Duration = Duration::from_millis(700);
const QUESTION_MEMORY: Duration = Duration::from_secs(10);
const MAX_QUESTIONS: usize = 4096;
const SERVER_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SERVERS: usize = 3;
const MAX_ACTIVE: usize = 64;
/// No outage: the counter of server datagrams never gets this far.
const HEALTHY: u64 = u64::MAX;

type Question = (String, u16);

struct Asked {
    first: Instant,
    /// Datagrams from the VPN server by that moment.
    datagrams: u64,
}

pub struct DirectDns {
    classifier: Classifier,
    egress: Arc<Egress>,
    tun: Arc<Tun>,
    stats: Arc<Stats>,
    runtime: Handle,
    mtu: usize,
    asked: Mutex<HashMap<Question, Asked>>,
    /// Count of server datagrams when the outage was noticed. It lasts until
    /// that count changes.
    silent_at: AtomicU64,
    active: Arc<Semaphore>,
    next_id: AtomicU32,
}

impl DirectDns {
    pub fn new(
        classifier: Classifier,
        egress: Arc<Egress>,
        tun: Arc<Tun>,
        stats: Arc<Stats>,
        runtime: Handle,
        mtu: usize,
    ) -> Self {
        Self {
            classifier,
            egress,
            tun,
            stats,
            runtime,
            mtu,
            asked: Mutex::default(),
            silent_at: AtomicU64::new(HEALTHY),
            active: Arc::new(Semaphore::new(MAX_ACTIVE)),
            next_id: AtomicU32::new(0),
        }
    }

    /// Takes over a question sent from `src` to the server `dst`. Returns
    /// false if it belongs to the tunnel.
    pub fn handle(&self, src: SocketAddr, dst: SocketAddr, query: &[u8]) -> bool {
        let Some(question) = question(query) else {
            return false;
        };
        if !self.unanswered(&question) {
            return false;
        }
        // Some programs have their own resolver and ask by themselves.
        let direct = self.classifier.is_direct_name(&question.0)
            || self
                .classifier
                .udp(src)
                .is_some_and(|o| o.verdict == Verdict::Direct);
        if direct {
            self.forward(src, dst, query.to_vec(), question);
        }
        direct
    }

    fn unanswered(&self, q: &Question) -> bool {
        let datagrams = self.stats.server_datagrams.get();
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(a) = asked.get(q)
            && a.first.elapsed() < QUESTION_MEMORY
        {
            // The VPN server may be alive while its DNS is not, so a repeated
            // question is enough.
            if a.first.elapsed() > REPEATED_AFTER {
                if a.datagrams == datagrams {
                    self.silent_at.store(datagrams, Ordering::Relaxed);
                }
                return true;
            }
        } else if asked.len() < MAX_QUESTIONS {
            let first = Instant::now();
            asked.insert(q.clone(), Asked { first, datagrams });
        }
        self.silent_at.load(Ordering::Relaxed) == datagrams
    }

    fn forward(&self, src: SocketAddr, dst: SocketAddr, query: Vec<u8>, question: Question) {
        // Windows will repeat a question that is dropped here.
        let Ok(permit) = self.active.clone().try_acquire_owned() else {
            return;
        };
        self.stats.direct_up.add(query.len());
        let (egress, tun, stats) = (self.egress.clone(), self.tun.clone(), self.stats.clone());
        let (mtu, id) = (self.mtu, self.next_id.fetch_add(1, Ordering::Relaxed));
        self.runtime.spawn(async move {
            let _permit = permit;
            let physical = egress.physical();
            let servers = tokio::task::spawn_blocking(move || netif::dns_servers(physical)).await;
            let Ok(Ok(servers)) = servers else { return };
            for ip in servers.into_iter().take(MAX_SERVERS) {
                let server = SocketAddr::new(ip, PORT);
                match ask(&egress, server, &query, &question).await {
                    Ok(answer) => {
                        // Looks like an answer from the server that was asked.
                        for p in packet::udp_packets(dst, src, &answer, mtu, id) {
                            stats.direct_down.add(p.len());
                            tun.send(&p);
                        }
                        return;
                    }
                    Err(e) => tracing::debug!("direct DNS: {e}"),
                }
            }
        });
    }

    /// Called once a second.
    pub fn sweep(&self) {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, a| a.first.elapsed() < QUESTION_MEMORY);
    }
}

async fn ask(
    egress: &Egress,
    server: SocketAddr,
    query: &[u8],
    expected: &Question,
) -> std::io::Result<Vec<u8>> {
    let socket = egress.udp(server.is_ipv6())?;
    socket.send_to(query, server).await?;
    let limit = tokio::time::Instant::now() + SERVER_TIMEOUT;
    let mut buf = vec![0; 65_535];
    loop {
        let (len, from) = timeout_at(limit, socket.recv_from(&mut buf)).await??;
        let answer = &buf[..len];
        // Anything else is forged or late.
        if (from.ip(), from.port()) == (server.ip(), PORT)
            && len >= HEADER
            && answer[..2] == query[..2]
            && answer[2] & 0x80 != 0
            && question(answer).as_ref() == Some(expected)
        {
            return Ok(answer.to_vec());
        }
    }
}

/// The name in lower case and the type, if there is exactly one question.
fn question(p: &[u8]) -> Option<Question> {
    if p.get(4..6)? != [0, 1] {
        return None;
    }
    let mut name = String::new();
    let mut at = HEADER;
    loop {
        let len = usize::from(*p.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        // The first name in a message cannot be compressed.
        if len > 63 || name.len() > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(p.get(at..at + len)?).ok()?);
        at += len;
    }
    let kind = p.get(at..at + 2)?;
    Some((name.to_lowercase(), u16::from_be_bytes([kind[0], kind[1]])))
}
