//! Recognises games as they start and finds programs related to them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use vpn_core::games::{self, InstalledGame};
use vpn_core::rules::{ExclusionGroup, RuleError};
use vpn_core::{ProcessKey, ProcessTable, paths, profile};
use vpn_ipc::Offer;
use vpn_platform::process;

/// Programs started this soon after a game may belong to it.
const RELATED_WINDOW: Duration = Duration::from_secs(60);
const MAX_CANDIDATES: usize = 8;

struct Pending {
    offer: Offer,
    key: ProcessKey,
    /// Executable or install directory; what "do not ask" refers to.
    subject: String,
    game: Option<InstalledGame>,
}

#[derive(Default)]
pub struct Games {
    pub library: Vec<InstalledGame>,
    pending: HashMap<u64, Pending>,
    /// Already offered since the service started.
    asked: HashSet<String>,
    next_offer: u64,
    /// When each running group was first seen, and the company behind it.
    started: HashMap<String, (Instant, Option<String>)>,
    candidates: BTreeMap<String, BTreeSet<String>>,
}

impl Games {
    /// The game that `path` (normalised) belongs to, with its display name.
    fn recognise(&self, path: &str) -> Option<(String, String, Option<InstalledGame>)> {
        if let Some(p) = profile::for_game(path) {
            return Some((p.name.clone(), path.to_owned(), None));
        }
        self.library.iter().find_map(|g| {
            let dir = paths::normalize(&g.dir);
            paths::is_inside(path, &dir).then(|| (g.name.clone(), dir, Some(g.clone())))
        })
    }

    /// Offer for a process that has just started, if it is an unknown game.
    pub fn on_start(
        &mut self,
        key: ProcessKey,
        path: &str,
        groups: &[ExclusionGroup],
        ignored: &[String],
    ) -> Option<Offer> {
        let (name, subject, game) = self.recognise(path)?;
        // A group that is switched off is a decision too.
        let known = groups.iter().any(|g| belongs(g, path));
        if known || ignored.contains(&subject) || !self.asked.insert(subject.clone()) {
            return None;
        }
        self.next_offer += 1;
        let offer = Offer {
            id: self.next_offer,
            name,
            path: path.to_owned(),
            pid: key.pid,
        };
        self.pending.insert(
            offer.id,
            Pending {
                offer: offer.clone(),
                key,
                subject,
                game,
            },
        );
        Some(offer)
    }

    /// Offers whose game has exited.
    pub fn expired(&mut self, table: &ProcessTable) -> Vec<u64> {
        let running: HashSet<_> = table.running_paths().map(|(k, _)| k).collect();
        let gone: Vec<u64> = self
            .pending
            .values()
            .filter(|p| !running.contains(&p.key))
            .map(|p| p.offer.id)
            .collect();
        for id in &gone {
            if let Some(p) = self.pending.remove(id) {
                // The user had no chance to answer, so ask next time.
                self.asked.remove(&p.subject);
            }
        }
        gone
    }

    pub fn open_offers(&self) -> Vec<Offer> {
        self.pending.values().map(|p| p.offer.clone()).collect()
    }

    /// Closes an offer. Returns its subject and the group it would create.
    pub fn take_offer(&mut self, id: u64) -> Option<(String, Result<ExclusionGroup, RuleError>)> {
        let p = self.pending.remove(&id)?;
        let group = match &p.game {
            Some(g) => games::group_for_library(g),
            None => games::group_for_exe(&p.offer.path),
        };
        Some((p.subject, group))
    }

    pub fn allow_asking(&mut self, subject: &str) {
        self.asked.remove(subject);
    }

    /// Notes which groups are running, for matching related programs.
    pub fn track(&mut self, table: &ProcessTable, groups: &[ExclusionGroup]) {
        let running = table.group_pids();
        for g in groups {
            let Some(pids) = running.get(&g.id) else {
                self.started.remove(&g.id);
                continue;
            };
            if !self.started.contains_key(&g.id) {
                let company = pids
                    .iter()
                    .find_map(|k| process::company_name(table.path(k.pid)?))
                    .filter(|c| !c.starts_with("Microsoft"));
                self.started.insert(g.id.clone(), (Instant::now(), company));
            }
        }
        self.started
            .retain(|id, _| groups.iter().any(|g| g.id == *id));
        self.candidates
            .retain(|id, _| groups.iter().any(|g| g.id == *id));
    }

    /// Remembers a new process as a candidate for games started recently.
    pub fn consider(
        &mut self,
        path: &str,
        parent_path: Option<&str>,
        groups: &[ExclusionGroup],
        rejected: &BTreeMap<String, BTreeSet<String>>,
    ) {
        let system = path.split('\\').nth(1) == Some("windows");
        if system || !path.ends_with(".exe") || groups.iter().any(|g| belongs(g, path)) {
            return;
        }
        let recent: Vec<_> = self
            .started
            .iter()
            .filter(|(_, (t, _))| t.elapsed() < RELATED_WINDOW)
            .map(|(id, (_, company))| (id.clone(), company.clone()))
            .collect();
        if recent.is_empty() {
            return;
        }
        let is_service = parent_path.is_some_and(|p| p.ends_with(r"\system32\services.exe"));
        let company = process::company_name(path);
        for (id, game_company) in recent {
            let same_company = game_company.is_some() && game_company == company;
            let refused = rejected.get(&id).is_some_and(|r| r.contains(path));
            let list = self.candidates.entry(id).or_default();
            if (is_service || same_company) && !refused && list.len() < MAX_CANDIDATES {
                list.insert(path.to_owned());
            }
        }
    }

    pub fn candidates(&self, group: &str) -> Vec<String> {
        self.candidates
            .get(group)
            .map(|c| c.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Only paths the service has suggested itself can be answered.
    pub fn take_candidate(&mut self, group: &str, path: &str) -> bool {
        self.candidates
            .get_mut(group)
            .is_some_and(|c| c.remove(path))
    }
}

fn belongs(group: &ExclusionGroup, path: &str) -> bool {
    let enabled = ExclusionGroup {
        enabled: true,
        ..group.clone()
    };
    vpn_core::Policy::new(std::slice::from_ref(&enabled))
        .decide(Some(path), None)
        .group
        .is_some()
}
