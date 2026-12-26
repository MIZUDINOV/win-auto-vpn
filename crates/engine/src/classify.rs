//! Finds the process behind a new connection and its verdict.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use vpn_core::process::ProcessStart;
use vpn_core::{ProcessKey, ProcessTable, Verdict};
use vpn_platform::owner::{self, UdpSockets};
use vpn_platform::process;

/// Parents to look up when a whole branch of the process tree is unknown.
const MAX_ANCESTORS: usize = 8;
/// Longer than Windows keeps repeating one DNS question.
const NAME_MEMORY: Duration = Duration::from_secs(30);
const MAX_NAMES: usize = 4096;
const MAX_SEEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub key: ProcessKey,
    pub verdict: Verdict,
}

/// Protocol and program; `None` stands for all unknown programs.
type Seen = (&'static str, Option<ProcessKey>);

#[derive(Clone)]
pub struct Classifier {
    table: Arc<Mutex<ProcessTable>>,
    /// Names that direct programs have looked up lately.
    names: Arc<Mutex<HashMap<String, Instant>>>,
    /// Processes whose first connection is in the log already.
    seen: Arc<Mutex<HashSet<Seen>>>,
}

impl Classifier {
    pub fn new(table: Arc<Mutex<ProcessTable>>) -> Self {
        Self {
            table,
            names: Arc::default(),
            seen: Arc::default(),
        }
    }

    /// Remembers what a direct program asks the system resolver for. The
    /// packet itself comes from a Windows service and does not tell.
    pub fn on_dns_query(&self, pid: u32, name: &str) {
        if self
            .process(pid)
            .is_none_or(|o| o.verdict != Verdict::Direct)
        {
            return;
        }
        let mut names = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        if names.len() >= MAX_NAMES {
            names.retain(|_, t| t.elapsed() < NAME_MEMORY);
        }
        if names.len() < MAX_NAMES {
            let name = name.trim_end_matches('.').to_lowercase();
            names.insert(name, Instant::now());
        }
    }

    /// Whether a direct program has asked for `name` (lower case) lately.
    pub fn is_direct_name(&self, name: &str) -> bool {
        self.names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .is_some_and(|t| t.elapsed() < NAME_MEMORY)
    }

    fn lock(&self) -> MutexGuard<'_, ProcessTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn tcp(&self, local: SocketAddr, remote: SocketAddr) -> Option<Owner> {
        let pid = owner::tcp(local, remote).ok().flatten();
        self.logged("TCP", pid)
    }

    pub fn udp(&self, local: SocketAddr) -> Option<Owner> {
        let pid = UdpSockets::read().ok().and_then(|s| s.owner(local));
        self.logged("UDP", pid)
    }

    /// Writes down which way the first connection of every process goes.
    fn logged(&self, protocol: &'static str, pid: Option<u32>) -> Option<Owner> {
        let owner = pid.and_then(|pid| self.process(pid));
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() < MAX_SEEN && seen.insert((protocol, owner.map(|o| o.key))) {
            drop(seen);
            match owner {
                Some(o) => {
                    let path = self.lock().path(o.key.pid).map(str::to_owned);
                    let path = path.as_deref().unwrap_or("unknown path");
                    tracing::info!(
                        "first {protocol} traffic: {:?}, pid {} {path}",
                        o.verdict,
                        o.key.pid
                    );
                }
                None => tracing::info!(
                    "first {protocol} traffic of an unknown program: Tunnel (logged once)"
                ),
            }
        }
        owner
    }

    /// `None` for anything uncertain; callers send that into the tunnel.
    pub fn process(&self, pid: u32) -> Option<Owner> {
        // Reading the creation time detects a reused PID.
        let key = process::key(pid).ok()?;
        if let Some((known, verdict)) = self.lock().verdict(pid)
            && known == key
        {
            return Some(Owner { key, verdict });
        }
        self.learn(pid);
        let (known, verdict) = self.lock().verdict(pid)?;
        (known == key).then_some(Owner { key, verdict })
    }

    /// Adds a process and its unknown ancestors, oldest first. Returns whether
    /// the process itself was new.
    pub fn learn(&self, pid: u32) -> bool {
        let mut chain: Vec<ProcessStart> = Vec::new();
        let mut next = pid;
        while chain.len() < MAX_ANCESTORS && next > 4 {
            let Ok(p) = process::query(next) else { break };
            if self.lock().key(next) == Some(p.key) {
                break;
            }
            // A "parent" younger than its child is a reused PID.
            if let Some(child) = chain.last()
                && p.key.created > child.key.created
            {
                break;
            }
            next = p.parent_pid;
            chain.push(p);
        }
        let mut table = self.lock();
        let mut new = false;
        for p in chain.into_iter().rev() {
            new = p.key.pid == pid;
            new &= table.on_start(p);
        }
        new
    }
}
