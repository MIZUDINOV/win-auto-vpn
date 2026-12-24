//! The service itself: one task that owns all state and handles events one at
//! a time.

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use vpn_core::rules::{ExclusionGroup, GroupSource};
use vpn_core::{ExeRule, Matcher, Policy, ProcessTable, Role, games, paths, profile, wgconf};
use vpn_engine::Classifier;
use vpn_ipc::*;
use vpn_platform::etw::{DnsMonitor, ProcessEvent, ProcessMonitor};
use vpn_platform::netif::RouteWatch;
use vpn_platform::{library, process};

use crate::games::Games;
use crate::server::{self, Events, Request};
use crate::store::{Config, Store};
use crate::vpn::Active;

const MAX_GROUPS: usize = 200;
const MAX_IGNORED: usize = 500;
/// Data goes out but nothing comes back for this long: the link is down.
const STALLED_SECONDS: u32 = 15;
const RETRY: Duration = Duration::from_secs(10);
/// How often to list all processes without and with ETW events.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(5);
const RECONCILE_EVERY: Duration = Duration::from_secs(30);

struct Attempt {
    task: JoinHandle<io::Result<Active>>,
    cancel: oneshot::Sender<()>,
}

enum Vpn {
    Off,
    Failed(String),
    Connecting(Attempt),
    On {
        active: Box<Active>,
        since: u64,
        online: bool,
        stalled: u32,
    },
    /// Only direct connections of running games are kept.
    Games(Box<Active>),
}

pub struct App {
    store: Store,
    config: Config,
    /// What may be shown of the stored VPN profile.
    profile: Option<ProfileView>,
    table: Arc<Mutex<ProcessTable>>,
    classifier: Classifier,
    games: Games,
    vpn: Vpn,
    events: Events,
    last_state: Option<AppState>,
    last_totals: [u64; 4],
    last_datagrams: u64,
    /// Set while connecting at boot or after a failure of the adapter, until
    /// it works or the user steps in.
    retry_at: Option<Instant>,
}

fn lock(table: &Mutex<ProcessTable>) -> MutexGuard<'_, ProcessTable> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs until `shutdown` fires.
pub async fn run(store: Store, mut shutdown: oneshot::Receiver<()>) -> io::Result<()> {
    let config = store.load();
    let mut table = ProcessTable::new(Policy::new(&config.groups));
    for p in process::snapshot()? {
        table.on_start(p);
    }
    let table = Arc::new(Mutex::new(table));

    let (process_tx, mut process_rx) = mpsc::unbounded_channel();
    let monitor = ProcessMonitor::start(move |e| {
        let _ = process_tx.send(e);
    })
    .inspect_err(|e| tracing::error!("process events are unavailable: {e}"))
    .ok();
    let classifier = Classifier::new(table.clone());
    // Lets direct programs resolve names while the VPN is down.
    let _dns = DnsMonitor::start({
        let classifier = classifier.clone();
        move |pid, name| classifier.on_dns_query(pid, name)
    })
    .inspect_err(|e| tracing::error!("DNS events are unavailable: {e}"));
    let (route_tx, mut route_rx) = mpsc::channel(1);
    let _routes = RouteWatch::start(move || {
        // One queued notification is enough.
        let _ = route_tx.try_send(());
    })?;
    let (requests, mut request_rx) = mpsc::channel(64);
    let (events, _) = broadcast::channel(256);
    let mut pipe = tokio::spawn(server::run(requests, events.clone()));

    let profile = config.profile_name.clone().map(|name| {
        let loaded = store
            .load_profile()
            .inspect_err(|e| tracing::error!("cannot read the VPN profile: {e}"));
        view(name, loaded.as_ref().ok())
    });
    let connect_now = config.settings.connect_on_boot && config.profile_name.is_some();
    let mut app = App {
        store,
        config,
        profile,
        classifier,
        table,
        games: Games::default(),
        vpn: Vpn::Off,
        events,
        last_state: None,
        last_totals: [0; 4],
        last_datagrams: 0,
        retry_at: connect_now.then(Instant::now),
    };
    app.rescan().await;

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_snapshot = Instant::now();
    let result = loop {
        tokio::select! {
            _ = &mut shutdown => break Ok(()),
            end = &mut pipe => break end.map_err(io::Error::other).flatten(),
            Some(r) = request_rx.recv() => app.on_request(r).await,
            Some(e) = process_rx.recv() => {
                app.on_process(e);
                // The tick publishes the outcome; starting a game creates
                // dozens of processes and each state costs a full pass.
                continue;
            }
            Some(()) = route_rx.recv() => app.on_routes().await,
            done = app.attempt() => app.on_connected(done).await,
            _ = tick.tick() => {
                // Events can be lost, and a missed exit would keep a game
                // "running" forever.
                let every = if monitor.is_some() { RECONCILE_EVERY } else { SNAPSHOT_EVERY };
                if last_snapshot.elapsed() > every {
                    last_snapshot = Instant::now();
                    app.poll_processes();
                }
                app.on_tick().await;
            }
        }
        app.publish();
    };
    pipe.abort();
    app.disconnect().await;
    result
}

impl App {
    // --- VPN -------------------------------------------------------------

    /// Finishes together with the current connection attempt, if any.
    async fn attempt(&mut self) -> io::Result<Active> {
        match &mut self.vpn {
            Vpn::Connecting(a) => (&mut a.task).await.map_err(io::Error::other)?,
            _ => std::future::pending().await,
        }
    }

    async fn connect(&mut self) -> Result<(), String> {
        if matches!(self.vpn, Vpn::Connecting(_) | Vpn::On { .. }) {
            return Ok(());
        }
        if self.config.profile_name.is_none() {
            return Err("Сначала импортируйте профиль".into());
        }
        let profile = self
            .store
            .load_profile()
            .map_err(|e| format!("Не удалось прочитать профиль: {e}"))?;
        self.disconnect().await;
        let (cancel, cancelled) = oneshot::channel();
        let task = tokio::spawn(Active::connect(
            profile,
            self.config.settings.allow_lan,
            self.classifier.clone(),
            cancelled,
        ));
        self.vpn = Vpn::Connecting(Attempt { task, cancel });
        Ok(())
    }

    async fn on_connected(&mut self, result: io::Result<Active>) {
        self.last_totals = [0; 4];
        self.last_datagrams = 0;
        self.vpn = match result {
            Ok(active) => {
                self.retry_at = None;
                Vpn::On {
                    active: Box::new(active),
                    since: unix_now(),
                    online: true,
                    stalled: 0,
                }
            }
            Err(e) => {
                tracing::error!("connect: {e}");
                if self.retry_at.is_some() {
                    self.retry_at = Some(Instant::now() + RETRY);
                }
                Vpn::Failed(e.to_string())
            }
        };
        // The network may have changed while connecting.
        self.on_routes().await;
    }

    async fn disconnect(&mut self) {
        match std::mem::replace(&mut self.vpn, Vpn::Off) {
            Vpn::Off | Vpn::Failed(_) => {}
            Vpn::Connecting(a) => {
                let _ = a.cancel.send(());
                // It may have succeeded just before that.
                if let Ok(Ok(active)) = a.task.await {
                    active.stop().await;
                }
            }
            Vpn::On { active, .. } | Vpn::Games(active) => active.stop().await,
        }
    }

    async fn disconnect_after_games(&mut self) {
        if !self.any_direct() {
            return self.disconnect().await;
        }
        match std::mem::replace(&mut self.vpn, Vpn::Off) {
            Vpn::On { mut active, .. } => match active.keep_games_only().await {
                Ok(()) => self.vpn = Vpn::Games(active),
                Err(e) => {
                    tracing::error!("keeping games alive: {e}");
                    active.stop().await;
                }
            },
            other => {
                self.vpn = other;
                self.disconnect().await;
            }
        }
    }

    async fn on_routes(&mut self) {
        let result = match &mut self.vpn {
            Vpn::On { active, online, .. } => active.refresh_physical().await.map(|o| *online = o),
            Vpn::Games(active) => active.refresh_physical().await.map(drop),
            _ => Ok(()),
        };
        if let Err(e) = result {
            tracing::warn!("changing the physical interface: {e}");
            if let Vpn::On { online, .. } = &mut self.vpn {
                *online = false;
            }
        }
    }

    fn any_direct(&self) -> bool {
        !lock(&self.table).direct_groups().is_empty()
    }

    async fn on_tick(&mut self) {
        lock(&self.table).prune();
        for offer in self.games.expired(&lock(&self.table)) {
            self.broadcast(ServerMsg::OfferClosed { offer });
        }
        self.games.track(&lock(&self.table), &self.config.groups);

        if let Vpn::On { active, .. } | Vpn::Games(active) = &self.vpn
            && !active.engine.is_alive()
        {
            tracing::error!("the network adapter has failed");
            let reconnect = matches!(self.vpn, Vpn::On { .. });
            self.disconnect().await;
            self.vpn = Vpn::Failed("Сетевой адаптер перестал работать".into());
            self.retry_at = reconnect.then(Instant::now);
        }
        if matches!(self.vpn, Vpn::On { online: false, .. }) {
            self.on_routes().await;
        }
        if matches!(self.vpn, Vpn::Games(_)) && !self.any_direct() {
            self.disconnect().await;
        }
        if let Vpn::On {
            active, stalled, ..
        } = &mut self.vpn
            && *stalled >= STALLED_SECONDS
            && stalled.is_multiple_of(STALLED_SECONDS)
        {
            // Counted already, so this does not repeat while nothing is sent.
            *stalled += 1;
            tracing::warn!("the server is silent, restarting WireGuard");
            if let Err(e) = active.engine.restart_tunnel().await {
                tracing::warn!("restarting WireGuard: {e}");
            }
        }
        if self.retry_at.is_some_and(|t| t <= Instant::now())
            && matches!(self.vpn, Vpn::Off | Vpn::Failed(_))
            && let Err(e) = self.connect().await
        {
            self.retry_at = None;
            self.vpn = Vpn::Failed(e);
        }
        self.measure();
    }

    fn measure(&mut self) {
        let (Vpn::On { active, .. } | Vpn::Games(active)) = &self.vpn else {
            return;
        };
        let s = active.engine.stats();
        let now = [
            s.tunnel_down.get(),
            s.tunnel_up.get(),
            s.direct_down.get(),
            s.direct_up.get(),
        ];
        let datagrams = s.server_datagrams.get();
        let mut rate = [0; 4];
        for (r, (n, l)) in rate.iter_mut().zip(now.iter().zip(&self.last_totals)) {
            *r = n.saturating_sub(*l);
        }
        self.last_totals = now;
        // The server confirms data within 10 seconds even if it has nothing to
        // say, so an upload without any answer means that the link is down.
        let answered = datagrams != self.last_datagrams;
        self.last_datagrams = datagrams;
        if let Vpn::On { stalled, .. } = &mut self.vpn {
            if answered {
                *stalled = 0;
            } else if rate[1] > 0 {
                *stalled = stalled.saturating_add(1);
            }
        }
        self.broadcast(ServerMsg::Traffic(Traffic {
            tunnel_down: rate[0],
            tunnel_up: rate[1],
            direct_down: rate[2],
            direct_up: rate[3],
        }));
    }

    // --- processes -------------------------------------------------------

    fn on_process(&mut self, event: ProcessEvent) {
        match event {
            ProcessEvent::Exited { pid } => {
                // Events are late: the PID may already belong to a new process.
                let current = process::key(pid).ok();
                let mut table = lock(&self.table);
                if table.key(pid) != current {
                    table.on_exit(pid, None);
                }
            }
            ProcessEvent::Started { pid, parent } => {
                self.classifier.learn(pid);
                self.inspect(pid, parent);
            }
        }
    }

    fn inspect(&mut self, pid: u32, parent: u32) {
        let table = lock(&self.table);
        let (Some(key), Some(path)) = (table.key(pid), table.path(pid).map(str::to_owned)) else {
            return;
        };
        let parent = table.path(parent).map(str::to_owned);
        drop(table);
        let c = &self.config;
        self.games
            .consider(&path, parent.as_deref(), &c.groups, &c.rejected);
        // Without a VPN every game is direct anyway.
        if matches!(self.vpn, Vpn::On { .. })
            && let Some(offer) = self.games.on_start(key, &path, &c.groups, &c.ignored)
        {
            self.broadcast(ServerMsg::Offer(offer));
        }
    }

    /// Brings the table in line with the processes that really exist.
    fn poll_processes(&mut self) {
        let Ok(all) = process::snapshot() else { return };
        let alive: BTreeSet<_> = all.iter().map(|p| p.key).collect();
        let mut fresh = Vec::new();
        let mut table = lock(&self.table);
        let gone: Vec<_> = table
            .running_paths()
            .map(|(k, _)| k)
            .filter(|k| !alive.contains(k))
            // It may have started after the list was made.
            .filter(|k| process::key(k.pid).ok() != Some(*k))
            .collect();
        for k in gone {
            table.on_exit(k.pid, Some(k.created));
        }
        for p in all {
            let (pid, parent) = (p.key.pid, p.parent_pid);
            if table.on_start(p) {
                fresh.push((pid, parent));
            }
        }
        drop(table);
        for (pid, parent) in fresh {
            self.inspect(pid, parent);
        }
    }

    async fn rescan(&mut self) {
        if let Ok(found) = tokio::task::spawn_blocking(library::scan).await {
            self.games.library = found;
        }
    }

    // --- requests --------------------------------------------------------

    async fn on_request(&mut self, request: Request) {
        match request {
            Request::Greet(reply) => {
                let mut all = vec![ServerMsg::State(Box::new(self.state()))];
                all.extend(self.games.open_offers().into_iter().map(ServerMsg::Offer));
                let _ = reply.send(all);
            }
            Request::Command(msg, reply) => {
                tracing::info!("command: {msg:?}");
                if let Err(text) = self.command(msg).await {
                    // A client that ignores its errors must not block us.
                    let _ = reply.try_send(ServerMsg::Error { text });
                }
            }
        }
    }

    async fn command(&mut self, msg: ClientMsg) -> Result<(), String> {
        match msg {
            ClientMsg::Hello { .. } => Ok(()),
            ClientMsg::Connect => {
                self.retry_at = None;
                self.connect().await
            }
            ClientMsg::Disconnect { mode } => {
                self.retry_at = None;
                match mode {
                    DisconnectMode::Now => self.disconnect().await,
                    DisconnectMode::AfterGames => self.disconnect_after_games().await,
                }
                Ok(())
            }
            ClientMsg::ImportProfile { name, text } => {
                self.require_off("Сначала отключите VPN, затем замените профиль")?;
                let parsed = wgconf::parse(&text).map_err(|e| e.to_string())?;
                self.store
                    .save_profile(&text)
                    .map_err(|e| format!("Не удалось сохранить профиль: {e}"))?;
                let name = clean_name(&name);
                self.profile = Some(view(name.clone(), Some(&parsed)));
                self.config.profile_name = Some(name);
                self.vpn = Vpn::Off;
                self.save()
            }
            ClientMsg::RemoveProfile => {
                self.retry_at = None;
                self.disconnect().await;
                self.store
                    .remove_profile()
                    .map_err(|e| format!("Не удалось удалить профиль: {e}"))?;
                self.config.profile_name = None;
                self.profile = None;
                self.save()
            }
            ClientMsg::AddExe { path } => self.add(games::group_for_exe(&path)),
            ClientMsg::AddLibraryGame { dir } => {
                let game = self.games.library.iter().find(|g| g.dir == dir);
                let group = game.map(games::group_for_library);
                self.add(group.ok_or("Игра больше не найдена, обновите список")?)
            }
            ClientMsg::SetGroupEnabled { id, enabled } => {
                self.group(&id)?.enabled = enabled;
                self.apply_groups()
            }
            ClientMsg::RemoveGroup { id } => {
                self.config.groups.retain(|g| g.id != id);
                self.config.rejected.remove(&id);
                self.apply_groups()
            }
            ClientMsg::AnswerCandidate {
                group,
                path,
                accept,
            } => {
                if !self.games.take_candidate(&group, &path) {
                    return Err("Предложение устарело".into());
                }
                if accept {
                    let matcher = Matcher::Path(path).validated().map_err(|e| e.to_string())?;
                    let g = self.group(&group)?;
                    if g.rules.len() >= ExclusionGroup::MAX_RULES {
                        return Err("В группе слишком много программ".into());
                    }
                    g.rules.push(ExeRule {
                        matcher,
                        role: Role::Other,
                        inherit: false,
                    });
                } else {
                    self.config.rejected.entry(group).or_default().insert(path);
                }
                self.apply_groups()
            }
            ClientMsg::AnswerOffer { offer, answer } => {
                let (subject, group) =
                    self.games.take_offer(offer).ok_or("Предложение устарело")?;
                self.broadcast(ServerMsg::OfferClosed { offer });
                match answer {
                    OfferAnswer::No => Ok(()),
                    OfferAnswer::Exclude => self.add(group),
                    OfferAnswer::Never => {
                        if self.config.ignored.len() >= MAX_IGNORED {
                            self.config.ignored.remove(0);
                        }
                        self.config.ignored.push(subject);
                        self.save()
                    }
                }
            }
            ClientMsg::Unignore { path } => {
                self.config.ignored.retain(|p| *p != path);
                self.games.allow_asking(&path);
                self.save()
            }
            ClientMsg::RescanLibrary => {
                self.rescan().await;
                Ok(())
            }
            ClientMsg::SetSettings(s) => {
                if s.allow_lan != self.config.settings.allow_lan {
                    self.require_off("Сначала отключите VPN, затем измените доступ к сети")?;
                }
                self.config.settings = s;
                self.save()
            }
        }
    }

    fn require_off(&self, text: &str) -> Result<(), String> {
        match self.vpn {
            Vpn::Off | Vpn::Failed(_) => Ok(()),
            _ => Err(text.into()),
        }
    }

    fn group(&mut self, id: &str) -> Result<&mut ExclusionGroup, String> {
        self.config
            .groups
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or_else(|| "Игра не найдена в списке".into())
    }

    fn add(
        &mut self,
        group: Result<ExclusionGroup, vpn_core::rules::RuleError>,
    ) -> Result<(), String> {
        let group = group.map_err(|e| e.to_string())?;
        if let Some(known) = self.config.groups.iter_mut().find(|g| g.id == group.id) {
            if known.enabled {
                return Err("Эта игра уже в списке".into());
            }
            known.enabled = true;
        } else if self.config.groups.len() >= MAX_GROUPS {
            return Err("Список исключений переполнен".into());
        } else {
            self.config.groups.push(group);
        }
        self.apply_groups()
    }

    /// New rules apply to processes that start from now on.
    fn apply_groups(&mut self) -> Result<(), String> {
        lock(&self.table).set_policy(Policy::new(&self.config.groups));
        self.save()
    }

    fn save(&self) -> Result<(), String> {
        self.store
            .save(&self.config)
            .map_err(|e| format!("Не удалось сохранить настройки: {e}"))
    }

    // --- state -----------------------------------------------------------

    fn broadcast(&self, msg: ServerMsg) {
        // Fails only when no client is connected.
        let _ = self.events.send(Arc::new(msg));
    }

    fn publish(&mut self) {
        let state = self.state();
        if self.last_state.as_ref() != Some(&state) {
            self.broadcast(ServerMsg::State(Box::new(state.clone())));
            self.last_state = Some(state);
        }
    }

    fn state(&self) -> AppState {
        let connection = match &self.vpn {
            Vpn::Off => Connection::Disconnected,
            Vpn::Failed(text) => Connection::Error { text: text.clone() },
            Vpn::Connecting(_) => Connection::Connecting,
            Vpn::Games(_) => Connection::WaitingForGames,
            Vpn::On {
                online, stalled, ..
            } if !online || *stalled >= STALLED_SECONDS => Connection::Reconnecting,
            Vpn::On { since, .. } => Connection::Connected { since_unix: *since },
        };
        // Without the TUN adapter nothing is routed, so nothing is pending.
        let routing = matches!(self.vpn, Vpn::On { .. });
        let adapter = routing || matches!(self.vpn, Vpn::Games(_));

        let table = lock(&self.table);
        let pending = table.groups_pending_restart();
        let direct = table.direct_groups();
        let mut pids = table.group_pids();
        // Map order is random; the state must compare equal when unchanged.
        pids.values_mut().for_each(|p| p.sort());
        let groups: Vec<GroupView> = self
            .config
            .groups
            .iter()
            .map(|g| GroupView {
                pids: pids
                    .get(&g.id)
                    .map(|keys| keys.iter().map(|k| k.pid).collect())
                    .unwrap_or_default(),
                direct: adapter && direct.contains(&g.id),
                pending_restart: routing && pending.contains(&g.id),
                verified: match &g.source {
                    GroupSource::Profile(id) => {
                        profile::all().iter().any(|p| p.id == *id && p.verified)
                    }
                    _ => true,
                },
                candidates: self.games.candidates(&g.id),
                group: g.clone(),
            })
            .collect();
        drop(table);

        let excluded: BTreeSet<&str> = self
            .config
            .groups
            .iter()
            .flat_map(|g| &g.rules)
            .map(|r| r.matcher.value())
            .collect();
        AppState {
            connection,
            profile: self.profile.clone(),
            groups,
            library: self
                .games
                .library
                .iter()
                .filter(|g| !excluded.contains(paths::normalize(&g.dir).as_str()))
                .cloned()
                .collect(),
            ignored: self.config.ignored.clone(),
            settings: self.config.settings,
        }
    }
}

fn clean_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
    match name.trim() {
        "" => "VPN".into(),
        n => n.into(),
    }
}

fn view(name: String, config: Option<&wgconf::TunnelConfig>) -> ProfileView {
    ProfileView {
        name,
        endpoint: config
            .map(|c| format!("{}:{}", c.endpoint.host, c.endpoint.port))
            .unwrap_or_default(),
        ipv6: config.is_some_and(|c| c.ipv6),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
