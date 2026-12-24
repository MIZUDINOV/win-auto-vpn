//! Finds the process behind a new connection and its verdict.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use vpn_core::process::ProcessStart;
use vpn_core::{ProcessKey, ProcessTable, Verdict};
use vpn_platform::owner::{self, UdpSockets};
use vpn_platform::process;

/// Parents to look up when a whole branch of the process tree is unknown.
const MAX_ANCESTORS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub key: ProcessKey,
    pub verdict: Verdict,
}

#[derive(Clone)]
pub struct Classifier {
    table: Arc<Mutex<ProcessTable>>,
}

impl Classifier {
    pub fn new(table: Arc<Mutex<ProcessTable>>) -> Self {
        Self { table }
    }

    fn lock(&self) -> MutexGuard<'_, ProcessTable> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn tcp(&self, local: SocketAddr, remote: SocketAddr) -> Option<Owner> {
        let pid = owner::tcp(local, remote).ok()??;
        self.process(pid)
    }

    pub fn udp(&self, local: SocketAddr) -> Option<Owner> {
        let pid = UdpSockets::read().ok()?.owner(local)?;
        self.process(pid)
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
