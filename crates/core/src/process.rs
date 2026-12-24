//! Process tree with a routing verdict pinned to every process.
//!
//! A verdict is computed once, when a process is first seen. Later policy
//! changes affect new processes only, so a running game never ends up with two
//! public addresses in one session.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use crate::paths;
use crate::rules::{Decision, Policy, Verdict};

/// PIDs are reused, so the creation time is part of the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProcessKey {
    pub pid: u32,
    /// Creation time as a Windows FILETIME.
    pub created: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessStart {
    pub key: ProcessKey,
    pub parent_pid: u32,
    /// Raw executable path, if it could be read.
    pub path: Option<String>,
}

#[derive(Debug, Clone)]
struct Entry {
    key: ProcessKey,
    parent: Option<ProcessKey>,
    path: Option<String>,
    pinned: Decision,
    exited: Option<Instant>,
}

/// How long an exited process stays known, for packets still in flight.
const EXIT_GRACE: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct ProcessTable {
    policy: Policy,
    entries: HashMap<u32, Entry>,
}

impl ProcessTable {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            entries: HashMap::new(),
        }
    }

    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
    }

    /// Records a process. Repeated reports of the same process keep the
    /// original verdict. Returns whether the process is new.
    pub fn on_start(&mut self, start: ProcessStart) -> bool {
        if let Some(known) = self.entries.get(&start.key.pid)
            && known.key == start.key
        {
            return false;
        }
        // A parent created after its child is an unrelated, reused PID.
        let parent = self
            .entries
            .get(&start.parent_pid)
            .filter(|p| start.parent_pid != start.key.pid && p.key.created <= start.key.created);
        let path = start.path.as_deref().map(paths::normalize);
        let pinned = self
            .policy
            .decide(path.as_deref(), parent.map(|p| &p.pinned));
        let parent = parent.map(|p| p.key);
        self.entries.insert(
            start.key.pid,
            Entry {
                key: start.key,
                parent,
                path,
                pinned,
                exited: None,
            },
        );
        true
    }

    /// `created` guards against a late exit event hitting a reused PID.
    pub fn on_exit(&mut self, pid: u32, created: Option<u64>) {
        if let Some(e) = self.entries.get_mut(&pid)
            && created.is_none_or(|c| c == e.key.created)
        {
            e.exited.get_or_insert_with(Instant::now);
        }
    }

    /// Drops processes that exited a while ago.
    pub fn prune(&mut self) {
        self.entries
            .retain(|_, e| e.exited.is_none_or(|t| t.elapsed() < EXIT_GRACE));
    }

    pub fn key(&self, pid: u32) -> Option<ProcessKey> {
        self.entries.get(&pid).map(|e| e.key)
    }

    /// `None` means the process is unknown; callers must treat it as tunnel.
    pub fn verdict(&self, pid: u32) -> Option<(ProcessKey, Verdict)> {
        self.entries.get(&pid).map(|e| (e.key, e.pinned.verdict))
    }

    pub fn path(&self, pid: u32) -> Option<&str> {
        self.entries.get(&pid)?.path.as_deref()
    }

    /// Paths of processes that are still running.
    pub fn running_paths(&self) -> impl Iterator<Item = (ProcessKey, &str)> {
        self.live()
            .filter_map(|e| Some((e.key, e.path.as_deref()?)))
    }

    /// Running direct processes, with the group that excluded them.
    pub fn direct_groups(&self) -> BTreeSet<String> {
        self.live()
            .filter(|e| e.pinned.verdict == Verdict::Direct)
            .filter_map(|e| e.pinned.group.clone())
            .collect()
    }

    /// Groups with a running process whose pinned verdict differs from what
    /// the current policy would give it. These need a restart.
    pub fn groups_pending_restart(&self) -> BTreeSet<String> {
        let mut live: Vec<&Entry> = self.live().collect();
        live.sort_by_key(|e| (e.key.created, e.key.pid));

        let mut current: HashMap<ProcessKey, Decision> = HashMap::with_capacity(live.len());
        let mut pending = BTreeSet::new();
        for e in live {
            let parent = e.parent.and_then(|k| current.get(&k));
            let mut now = self.policy.decide(e.path.as_deref(), parent);
            // Inheritance from a parent that has already exited cannot be
            // recomputed, so an unchanged group keeps its verdict.
            if e.pinned.verdict == Verdict::Direct
                && now.verdict == Verdict::Tunnel
                && e.parent.is_some()
                && parent.is_none()
                && e.pinned
                    .group
                    .as_deref()
                    .is_some_and(|g| self.policy.has_group(g))
            {
                now = e.pinned.clone();
            }
            if now.verdict != e.pinned.verdict {
                pending.extend(now.group.iter().chain(&e.pinned.group).cloned());
            }
            current.insert(e.key, now);
        }
        pending
    }

    /// Running processes of each group, either already or after a restart.
    pub fn group_pids(&self) -> HashMap<String, Vec<ProcessKey>> {
        let mut groups: HashMap<String, Vec<ProcessKey>> = HashMap::new();
        for e in self.live() {
            let now = self.policy.decide(e.path.as_deref(), None).group;
            if let Some(g) = &e.pinned.group
                && now.as_ref() != Some(g)
            {
                groups.entry(g.clone()).or_default().push(e.key);
            }
            if let Some(g) = now {
                groups.entry(g).or_default().push(e.key);
            }
        }
        groups
    }

    fn live(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values().filter(|e| e.exited.is_none())
    }
}
