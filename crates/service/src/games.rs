//! Recognises games as they start and finds programs related to them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use vpn_core::games::{self, InstalledGame};
use vpn_core::rules::{ExclusionGroup, RuleError};
use vpn_core::{ProcessKey, ProcessTable, Role, paths};
use vpn_ipc::Offer;

/// Programs started this soon after a game may belong to it.
const RELATED_WINDOW: Duration = Duration::from_secs(60);
const MAX_CANDIDATES: usize = 8;
const MAX_COMPANIES: usize = 4096;
/// Makers of systems, engines and stores. Their name stands in the files of
/// many unrelated games, so it does not connect two programs.
const GENERIC_COMPANIES: &[&str] = &["microsoft", "epic games", "unity technologies", "valve"];

/// A group with running processes.
struct Started {
    since: Instant,
    /// Programs of the group seen so far.
    paths: HashSet<String>,
    /// The companies behind them. Often only the game itself names one, and
    /// it may start long after its anti-cheat.
    companies: BTreeSet<String>,
}

struct Pending {
    offer: Offer,
    key: ProcessKey,
    /// Install directory; what "do not ask" refers to.
    subject: String,
    game: InstalledGame,
}

#[derive(Default)]
pub struct Games {
    pub library: Vec<InstalledGame>,
    pending: HashMap<u64, Pending>,
    /// Already offered since the service started.
    asked: HashSet<String>,
    next_offer: u64,
    started: HashMap<String, Started>,
    /// Company names by path; reading them from disk is slow.
    companies: HashMap<String, Option<String>>,
    candidates: BTreeMap<String, BTreeSet<String>>,
}

impl Games {
    /// `found` holds related programs that still wait for an answer.
    pub fn new(library: Vec<InstalledGame>, found: BTreeMap<String, BTreeSet<String>>) -> Self {
        Self {
            library,
            candidates: found,
            ..Self::default()
        }
    }

    /// The installed game that `path` (normalised) belongs to, with its folder.
    fn recognise(&self, path: &str) -> Option<(String, InstalledGame)> {
        self.library.iter().find_map(|g| {
            let dir = paths::normalize(&g.dir);
            paths::is_inside(path, &dir).then(|| (dir, g.clone()))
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
        let (subject, game) = self.recognise(path)?;
        // A group that is switched off is a decision too.
        let known = groups.iter().any(|g| belongs(g, path));
        if known || ignored.contains(&subject) || !self.asked.insert(subject.clone()) {
            return None;
        }
        self.next_offer += 1;
        let offer = Offer {
            id: self.next_offer,
            name: game.name.clone(),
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
        Some((p.subject, games::group_for_library(&p.game)))
    }

    pub fn allow_asking(&mut self, subject: &str) {
        self.asked.remove(subject);
    }

    /// Notes which groups are running, for matching related programs. Returns
    /// whether a program of some group was seen for the first time.
    pub fn track(&mut self, table: &ProcessTable, groups: &[ExclusionGroup]) -> bool {
        let running = table.group_pids();
        let mut new = false;
        for g in groups {
            let Some(pids) = running.get(&g.id) else {
                self.started.remove(&g.id);
                continue;
            };
            let started = self.started.entry(g.id.clone()).or_insert_with(|| Started {
                since: Instant::now(),
                paths: HashSet::new(),
                companies: BTreeSet::new(),
            });
            for path in pids.iter().filter_map(|k| table.path(k.pid)) {
                new |= started.paths.insert(path.to_owned());
            }
        }
        self.started
            .retain(|id, _| groups.iter().any(|g| g.id == *id));
        self.candidates
            .retain(|id, _| groups.iter().any(|g| g.id == *id));
        new
    }

    fn company(&mut self, path: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
        if let Some(known) = self.companies.get(path) {
            return known.clone();
        }
        let company = read(path).map(|c| c.to_lowercase()).filter(|c| {
            !GENERIC_COMPANIES
                .iter()
                .any(|generic| c.starts_with(generic))
        });
        if self.companies.len() >= MAX_COMPANIES {
            self.companies.clear();
        }
        self.companies.insert(path.to_owned(), company.clone());
        company
    }

    /// Looks for candidates among programs that were running already, like a
    /// launcher or an anti-cheat that starts with Windows. Being a service
    /// means nothing here, so only the company counts. Reads files: must not
    /// be called with the process table locked.
    pub fn look_back(
        &mut self,
        running: &BTreeSet<String>,
        groups: &[ExclusionGroup],
        rejected: &BTreeMap<String, BTreeSet<String>>,
        read_company: impl Fn(&str) -> Option<String>,
    ) {
        let own: Vec<(String, Vec<String>)> = self
            .started
            .iter()
            .map(|(id, s)| (id.clone(), s.paths.iter().cloned().collect()))
            .collect();
        for (id, paths) in own {
            for path in paths {
                // A shared anti-cheat belongs to many games.
                if !in_game_folder(groups, &id, &path) {
                    continue;
                }
                let company = self.company(&path, &read_company);
                if let Some(s) = self.started.get_mut(&id) {
                    s.companies.extend(company);
                }
            }
        }
        if self.started.values().all(|s| s.companies.is_empty()) {
            return;
        }
        for path in running {
            if !may_be_related(path) {
                continue;
            }
            let Some(company) = self.company(path, &read_company) else {
                continue;
            };
            let ids: Vec<String> = self
                .started
                .iter()
                .filter(|(_, s)| s.companies.contains(&company))
                .map(|(id, _)| id.clone())
                .collect();
            if !ids.is_empty() && !groups.iter().any(|g| belongs(g, path)) {
                for id in ids {
                    self.suggest(id, path, rejected);
                }
            }
        }
    }

    fn suggest(
        &mut self,
        group: String,
        path: &str,
        rejected: &BTreeMap<String, BTreeSet<String>>,
    ) {
        if rejected.get(&group).is_some_and(|r| r.contains(path)) {
            return;
        }
        let list = self.candidates.entry(group).or_default();
        if list.len() < MAX_CANDIDATES {
            list.insert(path.to_owned());
        }
    }

    /// Remembers a new process as a candidate for games started recently.
    pub fn consider(
        &mut self,
        path: &str,
        parent_path: Option<&str>,
        groups: &[ExclusionGroup],
        rejected: &BTreeMap<String, BTreeSet<String>>,
        read_company: impl Fn(&str) -> Option<String>,
    ) {
        if !may_be_related(path) || groups.iter().any(|g| belongs(g, path)) {
            return;
        }
        let recent: Vec<_> = self
            .started
            .iter()
            .filter(|(_, s)| s.since.elapsed() < RELATED_WINDOW)
            .map(|(id, s)| (id.clone(), s.companies.clone()))
            .collect();
        if recent.is_empty() {
            return;
        }
        let is_service = parent_path.is_some_and(|p| p.ends_with(r"\system32\services.exe"));
        let company = self.company(path, read_company);
        for (id, companies) in recent {
            let same_company = company.as_ref().is_some_and(|c| companies.contains(c));
            if is_service || same_company {
                self.suggest(id, path, rejected);
            }
        }
    }

    pub fn candidates(&self, group: &str) -> Vec<String> {
        self.candidates
            .get(group)
            .map(|c| c.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// All unanswered suggestions, for the settings file.
    pub fn found(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.candidates
    }

    /// Only paths the service has suggested itself can be answered.
    pub fn take_candidate(&mut self, group: &str, path: &str) -> bool {
        self.candidates
            .get_mut(group)
            .is_some_and(|c| c.remove(path))
    }
}

/// Programs of Windows itself are never suggested.
fn may_be_related(path: &str) -> bool {
    path.split('\\').nth(1) != Some("windows") && path.ends_with(".exe")
}

/// Whether the group owns `path` as part of the game and not as a program
/// that was added to it.
fn in_game_folder(groups: &[ExclusionGroup], id: &str, path: &str) -> bool {
    groups
        .iter()
        .filter(|g| g.id == id)
        .flat_map(|g| &g.rules)
        .any(|r| r.role == Role::Game && r.matcher.matches(path))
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

#[cfg(test)]
mod tests {
    use super::*;
    use vpn_core::Policy;
    use vpn_core::games::{Store, group_for_library};
    use vpn_core::process::ProcessStart;

    const GAME: &str = r"d:\steam\common\race\race.exe";
    const STARTER: &str = r"d:\steam\common\race\starter.exe";
    const LAUNCHER: &str = r"c:\program files\studio\launcher.exe";
    const OTHER: &str = r"c:\program files\other\other.exe";

    fn company(path: &str) -> Option<String> {
        match path {
            GAME | LAUNCHER => Some("Race Studio".into()),
            OTHER => Some("Somebody Else".into()),
            _ => None,
        }
    }

    struct World {
        games: Games,
        table: ProcessTable,
        groups: Vec<ExclusionGroup>,
        rejected: BTreeMap<String, BTreeSet<String>>,
        next_pid: u32,
    }

    impl World {
        fn new() -> Self {
            let groups = vec![
                group_for_library(&InstalledGame {
                    store: Store::Steam,
                    name: "Race".into(),
                    dir: r"D:\Steam\common\Race".into(),
                })
                .unwrap(),
            ];
            Self {
                games: Games::default(),
                table: ProcessTable::new(Policy::new(&groups)),
                groups,
                rejected: BTreeMap::new(),
                next_pid: 100,
            }
        }

        fn start(&mut self, path: &str) {
            self.next_pid += 1;
            self.table.on_start(ProcessStart {
                key: ProcessKey {
                    pid: self.next_pid,
                    created: self.next_pid.into(),
                },
                parent_pid: 0,
                path: Some(path.into()),
            });
        }

        /// What the service does once a second.
        fn tick(&mut self, read: impl Fn(&str) -> Option<String>) -> Vec<String> {
            if self.games.track(&self.table, &self.groups) {
                let running = self.table.running_paths().map(|(_, p)| p.into()).collect();
                self.games
                    .look_back(&running, &self.groups, &self.rejected, read);
            }
            self.games.candidates(&self.groups[0].id)
        }
    }

    #[test]
    fn finds_a_launcher_that_was_running_before_the_game() {
        let mut w = World::new();
        w.start(LAUNCHER);
        w.start(OTHER);
        assert!(w.tick(company).is_empty());
        // The first program names no company, the game starts later.
        w.start(STARTER);
        assert!(w.tick(company).is_empty());
        w.start(GAME);
        assert_eq!(w.tick(company), [LAUNCHER]);
    }

    #[test]
    fn a_refused_launcher_is_not_suggested_again() {
        let mut w = World::new();
        let id = w.groups[0].id.clone();
        w.rejected.insert(id, BTreeSet::from([LAUNCHER.into()]));
        w.start(LAUNCHER);
        w.start(GAME);
        assert!(w.tick(company).is_empty());
    }

    #[test]
    fn engine_and_store_names_connect_nothing() {
        for name in [
            "Epic Games, Inc.",
            "Valve Corporation",
            "Microsoft Corporation",
        ] {
            let mut w = World::new();
            w.start(LAUNCHER);
            w.start(GAME);
            assert!(w.tick(|_| Some(name.into())).is_empty(), "{name}");
        }
    }

    #[test]
    fn finds_a_service_that_starts_after_the_game() {
        let mut w = World::new();
        w.start(GAME);
        w.tick(company);
        let services = Some(r"c:\windows\system32\services.exe");
        w.games
            .consider(OTHER, services, &w.groups, &w.rejected, company);
        w.games
            .consider(r"c:\x\y.exe", None, &w.groups, &w.rejected, company);
        assert_eq!(w.games.candidates(&w.groups[0].id), [OTHER]);
    }
}
