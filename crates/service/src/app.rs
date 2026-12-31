//! The service itself: one task that owns all state and handles events one at
//! a time.

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use vpn_core::rules::ExclusionGroup;
use vpn_core::{ExeRule, Matcher, Policy, ProcessTable, Role, games, paths, wgconf};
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
/// A background service that nobody uses ends after this time.
const UNUSED_LIMIT: Duration = Duration::from_secs(30);
/// How often traffic totals are written to the log.
const REPORT_EVERY: Duration = Duration::from_secs(60);
/// How often to look for games installed while the service runs.
const SCAN_EVERY: Duration = Duration::from_secs(120);

struct Attempt {
    task: JoinHandle<io::Result<Active>>,
    cancel: oneshot::Sender<()>,
}

enum Vpn {
    Off,
    Failed(String),
    /// Turned on without a profile. Changes nothing in Windows.
    NoTunnel,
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
    last_report: Instant,
    /// Clients have been told a speed that is not zero.
    traffic_shown: bool,
    last_scan: Instant,
    scan: Option<JoinHandle<Vec<games::InstalledGame>>>,
    /// Set while connecting at boot or after a failure of the adapter, until
    /// it works or the user steps in.
    retry_at: Option<Instant>,
}

fn lock(table: &Mutex<ProcessTable>) -> MutexGuard<'_, ProcessTable> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs until `shutdown` fires. With `stop_unused` also ends when there is
/// neither a client nor a VPN for some time.
pub async fn run(
    store: Store,
    mut shutdown: oneshot::Receiver<()>,
    stop_unused: bool,
) -> io::Result<()> {
    // Fails if the service already runs, before anything of it is disturbed.
    let first_pipe = pipe::create_server(true)?;
    let config = store.load()?;
    // Needed for the verdicts of programs that are running already.
    let library = tokio::task::spawn_blocking(library::scan)
        .await
        .unwrap_or_default();
    let mut table = ProcessTable::new(policy(&config.groups, &library));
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
    let mut server = tokio::spawn(server::run(first_pipe, requests, events.clone()));

    let mut app = App::new(store, config, library, table, classifier, events);
    app.log_config();

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_snapshot = Instant::now();
    let mut unused_since = None;
    app.publish();
    tracing::info!("service is ready");
    let result = loop {
        tokio::select! {
            _ = &mut shutdown => break Ok(()),
            end = &mut server => break end.map_err(io::Error::other).flatten(),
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
                let unused = stop_unused && app.is_unused();
                if too_long(&mut unused_since, unused, Instant::now()) {
                    tracing::info!("nobody uses the service, stopping");
                    break Ok(());
                }
            }
        }
        app.publish();
    };
    tracing::info!("stopping");
    server.abort();
    app.disconnect().await;
    result
}

fn policy(groups: &[ExclusionGroup], library: &[games::InstalledGame]) -> Policy {
    Policy::new(groups).with_games(library.iter().map(|g| g.dir.as_str()))
}

/// Tracks how long `unused` has been true without a break.
fn too_long(since: &mut Option<Instant>, unused: bool, now: Instant) -> bool {
    if !unused {
        *since = None;
        return false;
    }
    now.duration_since(*since.get_or_insert(now)) >= UNUSED_LIMIT
}

impl App {
    fn new(
        store: Store,
        config: Config,
        library: Vec<games::InstalledGame>,
        table: Arc<Mutex<ProcessTable>>,
        classifier: Classifier,
        events: Events,
    ) -> Self {
        lock(&table).set_policy(policy(&config.groups, &library));
        let profile = config.profile_name.clone().map(|name| {
            let loaded = store
                .load_profile()
                .inspect_err(|e| tracing::error!("cannot read the VPN profile: {e}"));
            view(name, loaded.as_ref().ok())
        });
        let connect_now = config.settings.connect_on_boot && config.profile_name.is_some();
        let games = Games::new(library, config.found.clone());
        Self {
            store,
            config,
            profile,
            classifier,
            table,
            games,
            vpn: Vpn::Off,
            events,
            last_state: None,
            last_totals: [0; 4],
            last_datagrams: 0,
            last_report: Instant::now(),
            traffic_shown: false,
            last_scan: Instant::now(),
            scan: None,
            retry_at: connect_now.then(Instant::now),
        }
    }

    /// No client is connected and there is no VPN that must be kept up.
    fn is_unused(&self) -> bool {
        self.events.receiver_count() == 0
            && self.retry_at.is_none()
            && matches!(self.vpn, Vpn::Off | Vpn::Failed(_) | Vpn::NoTunnel)
    }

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
            self.disconnect().await;
            self.vpn = Vpn::NoTunnel;
            tracing::info!("turned on without a profile: the network is not touched");
            return Ok(());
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
                tracing::info!("connected");
                self.last_report = Instant::now();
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
        if matches!(self.vpn, Vpn::On { .. }) {
            self.offer_running_games();
        }
    }

    async fn disconnect(&mut self) {
        self.report_traffic();
        match std::mem::replace(&mut self.vpn, Vpn::Off) {
            Vpn::Off | Vpn::Failed(_) | Vpn::NoTunnel => {}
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
        let (changed, closed) = self.games.follow_offers(&lock(&self.table), Instant::now());
        for offer in changed {
            self.broadcast(ServerMsg::Offer(offer));
        }
        self.close_offers(closed);
        self.find_new_games().await;
        let new = self.games.track(&lock(&self.table), &self.config.groups);
        if new {
            let running = lock(&self.table)
                .running_paths()
                .map(|(_, path)| path.to_owned())
                .collect();
            let c = &self.config;
            self.games
                .look_back(&running, &c.groups, &c.rejected, process::company_name);
        }
        if self.config.found != *self.games.found()
            && let Err(e) = self.save()
        {
            tracing::warn!("{e}");
        }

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

    fn report_traffic(&mut self) {
        self.last_report = Instant::now();
        if let Vpn::On { active, .. } | Vpn::Games(active) = &self.vpn {
            let s = active.engine.stats();
            tracing::info!(
                "traffic in bytes since connecting: VPN down {} up {}, direct down {} up {}; \
                 server packets {}, failed direct connections {}",
                s.tunnel_down.get(),
                s.tunnel_up.get(),
                s.direct_down.get(),
                s.direct_up.get(),
                s.server_datagrams.get(),
                s.direct_failures.get()
            );
        }
    }

    fn measure(&mut self) {
        if self.last_report.elapsed() >= REPORT_EVERY {
            self.report_traffic();
        }
        let (Vpn::On { active, .. } | Vpn::Games(active)) = &self.vpn else {
            // Otherwise the last speed would stay on the screen.
            if std::mem::take(&mut self.traffic_shown) {
                self.broadcast(ServerMsg::Traffic(Traffic::default()));
            }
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
        self.traffic_shown = rate != [0; 4];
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
        let Some(path) = table.path(pid).map(str::to_owned) else {
            return;
        };
        let parent = table.path(parent).map(str::to_owned);
        drop(table);
        let c = &self.config;
        self.games.consider(
            &path,
            parent.as_deref(),
            &c.groups,
            &c.rejected,
            process::company_name,
        );
        // Without a VPN every game is direct anyway.
        if matches!(self.vpn, Vpn::On { .. }) {
            self.offer(&path);
        }
    }

    /// Offers to exclude the game that the running program `path` belongs to,
    /// unless the user has decided about it.
    fn offer(&mut self, path: &str) {
        let c = &self.config;
        let offer = self
            .games
            .offer(path, &lock(&self.table), &c.groups, &c.ignored);
        if let Some(offer) = offer {
            tracing::info!("offering to exclude {:?}: {}", offer.name, offer.path);
            self.broadcast(ServerMsg::Offer(offer));
        }
    }

    /// Games that were started before the VPN go through it from now on.
    fn offer_running_games(&mut self) {
        let running: BTreeSet<String> = lock(&self.table)
            .running_paths()
            .map(|(_, path)| path.to_owned())
            .collect();
        for path in running {
            self.offer(&path);
        }
    }

    fn close_offers(&self, ids: Vec<u64>) {
        for offer in ids {
            self.broadcast(ServerMsg::OfferClosed { offer });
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

    /// Reads the libraries anew. Returns how many games were not known before.
    async fn rescan(&mut self) -> Result<usize, String> {
        let found = tokio::task::spawn_blocking(library::scan)
            .await
            .map_err(|e| format!("Не удалось прочитать библиотеки игр: {e}"))?;
        self.last_scan = Instant::now();
        // Started earlier, so it knows less.
        self.scan = None;
        let new = self.games.unknown(&found).len();
        self.set_library(found);
        Ok(new)
    }

    /// Notices games installed while the service runs. The files are read
    /// aside, so nothing waits for a slow disk.
    async fn find_new_games(&mut self) {
        if let Some(scan) = self.scan.take_if(|s| s.is_finished()) {
            let found = scan.await.unwrap_or_default();
            self.add_installed(&found);
        } else if self.scan.is_none() && self.last_scan.elapsed() >= SCAN_EVERY {
            self.last_scan = Instant::now();
            self.scan = Some(tokio::task::spawn_blocking(library::scan));
        }
    }

    /// Only adds games. A manifest may be unreadable for a moment, for example
    /// during an update, and its game must not vanish because of that.
    fn add_installed(&mut self, found: &[games::InstalledGame]) {
        let new = self.games.unknown(found);
        if new.is_empty() {
            return;
        }
        for g in &new {
            tracing::info!("new game {:?} ({:?}): {}", g.name, g.store, g.dir);
        }
        let mut library = self.games.library.clone();
        library.extend(new);
        library.sort_by_key(|g| g.name.to_lowercase());
        self.set_library(library);
    }

    fn set_library(&mut self, library: Vec<games::InstalledGame>) {
        self.games.library = library;
        lock(&self.table).set_policy(policy(&self.config.groups, &self.games.library));
        // A new game may be running already.
        if matches!(self.vpn, Vpn::On { .. }) {
            self.offer_running_games();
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
                let result = if matches!(msg, ClientMsg::RescanLibrary) {
                    self.rescan().await.map(|new| {
                        let new = u32::try_from(new).unwrap_or(u32::MAX);
                        let _ = reply.try_send(ServerMsg::Rescanned { new });
                    })
                } else {
                    self.command(msg).await
                };
                if let Err(text) = result {
                    tracing::warn!("command refused: {text}");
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
                self.remember_confirmed(&id);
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
            ClientMsg::RemoveProgram { group, path } => {
                let g = self.group(&group)?;
                let before = g.rules.len();
                g.rules.retain(|r| confirmed_path(r) != Some(&path));
                if g.rules.len() == before {
                    return Err("Программа не найдена в группе".into());
                }
                // Otherwise it would be suggested at the next start.
                self.config.rejected.entry(group).or_default().insert(path);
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
            ClientMsg::RescanLibrary => self.rescan().await.map(drop),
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
            Vpn::Off | Vpn::Failed(_) | Vpn::NoTunnel => Ok(()),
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
            let mut group = group;
            for path in self.config.confirmed.remove(&group.id).unwrap_or_default() {
                if group.rules.len() < ExclusionGroup::MAX_RULES
                    && let Ok(matcher) = Matcher::Path(path).validated()
                {
                    group.rules.push(ExeRule {
                        matcher,
                        role: Role::Other,
                        inherit: false,
                    });
                }
            }
            self.config.groups.push(group);
        }
        self.apply_groups()
    }

    /// Keeps the user's answers of a group that is about to be removed.
    fn remember_confirmed(&mut self, id: &str) {
        let Some(g) = self.config.groups.iter().find(|g| g.id == id) else {
            return;
        };
        let paths: BTreeSet<String> = g
            .rules
            .iter()
            .filter_map(confirmed_path)
            .map(str::to_owned)
            .collect();
        if paths.is_empty() {
            return;
        }
        let confirmed = &mut self.config.confirmed;
        if confirmed.len() >= MAX_GROUPS {
            confirmed.pop_first();
        }
        confirmed.insert(id.to_owned(), paths);
    }

    /// New rules apply to processes that start from now on.
    fn apply_groups(&mut self) -> Result<(), String> {
        lock(&self.table).set_policy(policy(&self.config.groups, &self.games.library));
        let closed = self.games.close_known(&self.config.groups);
        self.close_offers(closed);
        self.log_groups();
        self.save()
    }

    fn save(&mut self) -> Result<(), String> {
        self.config.found.clone_from(self.games.found());
        self.store
            .save(&self.config)
            .map_err(|e| format!("Не удалось сохранить настройки: {e}"))
    }

    // --- state -----------------------------------------------------------

    fn broadcast(&self, msg: ServerMsg) {
        // Fails only when no client is connected.
        let _ = self.events.send(Arc::new(msg));
    }

    /// What the service starts with.
    fn log_config(&self) {
        let c = &self.config;
        tracing::info!("{:?}", c.settings);
        match &self.profile {
            Some(p) => tracing::info!(
                "VPN profile {:?}, server {:?}, ipv6={}",
                p.name,
                p.endpoint,
                p.ipv6
            ),
            None => tracing::info!("no VPN profile"),
        }
        self.log_groups();
        for path in &c.ignored {
            tracing::info!("never offered: {path}");
        }
        for (group, paths) in &c.rejected {
            tracing::info!("kept in the VPN although related to {group}: {paths:?}");
        }
        for g in &self.games.library {
            tracing::info!("found game {:?} ({:?}): {}", g.name, g.store, g.dir);
        }
    }

    fn log_groups(&self) {
        let groups = &self.config.groups;
        tracing::info!("exclusions: {}", groups.len());
        for g in groups {
            tracing::info!(
                "  {:?} enabled={} source={:?} id={}",
                g.name,
                g.enabled,
                g.source,
                g.id
            );
            for r in &g.rules {
                tracing::info!("    {:?} {:?} inherit={}", r.role, r.matcher, r.inherit);
            }
        }
    }

    fn log_changes(&self, new: &AppState) {
        let old = self.last_state.as_ref();
        if old.map(|o| &o.connection) != Some(&new.connection) {
            tracing::info!("state: {:?}", new.connection);
        }
        for g in &new.groups {
            let before = old.and_then(|o| o.groups.iter().find(|x| x.group.id == g.group.id));
            let view = |g: &GroupView| (g.pids.clone(), g.direct, g.pending_restart);
            let now = view(g);
            if before.map_or((Vec::new(), false, false), view) != now {
                let table = lock(&self.table);
                let programs: Vec<String> = g
                    .pids
                    .iter()
                    .map(|&pid| format!("{pid} {}", table.path(pid).unwrap_or("unknown path")))
                    .collect();
                tracing::info!(
                    "game {:?}: direct={} pending_restart={} running={programs:?}",
                    g.group.name,
                    g.direct,
                    g.pending_restart
                );
            }
            if !g.candidates.is_empty() && before.map(|b| &b.candidates) != Some(&g.candidates) {
                tracing::info!(
                    "programs that may belong to {:?}: {:?}",
                    g.group.name,
                    g.candidates
                );
            }
        }
    }

    fn publish(&mut self) {
        let state = self.state();
        if self.last_state.as_ref() != Some(&state) {
            self.log_changes(&state);
            self.broadcast(ServerMsg::State(Box::new(state.clone())));
            self.last_state = Some(state);
        }
    }

    fn state(&self) -> AppState {
        let connection = match &self.vpn {
            Vpn::Off => Connection::Disconnected,
            Vpn::Failed(text) => Connection::Error { text: text.clone() },
            Vpn::NoTunnel => Connection::NoTunnel,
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

/// The path of a program that the user added to a group as a candidate.
fn confirmed_path(rule: &ExeRule) -> Option<&str> {
    match &rule.matcher {
        Matcher::Path(path) if rule.role == Role::Other => Some(path),
        _ => None,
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

/// None of these tests has a usable profile, so no tunnel can start.
#[cfg(test)]
mod tests {
    use super::*;

    fn app(test: &str, config: Config) -> App {
        // tracing remembers calls that nobody listened to and would then skip
        // them in the log test, which runs at the same time.
        let listener = tracing_subscriber::fmt().with_writer(io::sink).finish();
        let _ = tracing::subscriber::set_global_default(listener);

        let dir = std::env::temp_dir().join(format!("vpn-test-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let table = Arc::new(Mutex::new(ProcessTable::new(Policy::new(&config.groups))));
        let classifier = Classifier::new(table.clone());
        App::new(
            Store::at(dir),
            config,
            Vec::new(),
            table,
            classifier,
            broadcast::channel(16).0,
        )
    }

    fn remove_dir(app: &App) {
        let _ = std::fs::remove_dir_all(app.store.log_dir().parent().unwrap());
    }

    const NOW: ClientMsg = ClientMsg::Disconnect {
        mode: DisconnectMode::Now,
    };

    const PROFILE: &str = "[Interface]
PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
Address = 10.0.0.2/32
DNS = 10.0.0.1
[Peer]
PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.1:51820
";

    #[tokio::test]
    async fn turns_on_and_off_without_a_profile() {
        let mut app = app("toggle", Config::default());
        for _ in 0..3 {
            app.command(ClientMsg::Connect).await.unwrap();
            assert_eq!(app.state().connection, Connection::NoTunnel);
            // Stays on by itself and never starts a real connection.
            app.on_tick().await;
            app.on_routes().await;
            assert!(matches!(app.vpn, Vpn::NoTunnel));
            app.command(ClientMsg::Connect).await.unwrap();
            assert_eq!(app.state().connection, Connection::NoTunnel);

            app.command(NOW).await.unwrap();
            assert_eq!(app.state().connection, Connection::Disconnected);
        }
        remove_dir(&app);
    }

    #[tokio::test]
    async fn log_tells_what_happened_but_not_the_key() {
        let path = std::env::temp_dir().join(format!("vpn-test-{}.log", std::process::id()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(Mutex::new(std::fs::File::create(&path).unwrap()))
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);

        let mut app = app("log", Config::default());
        let (replies, _keep) = mpsc::channel(16);
        app.log_config();
        app.publish();
        let exe = r"D:\Games\Test\game.exe".to_owned();
        for msg in [
            ClientMsg::Connect,
            ClientMsg::ImportProfile {
                name: "Home".into(),
                text: PROFILE.into(),
            },
            ClientMsg::AddExe { path: exe.clone() },
            // Refused: it is in the list already.
            ClientMsg::AddExe { path: exe },
        ] {
            app.on_request(Request::Command(msg, replies.clone())).await;
            app.publish();
        }
        app.log_config();
        drop(guard);

        let log = std::fs::read_to_string(&path).unwrap();
        println!("{log}");
        for expected in [
            "no VPN profile",
            "state: Disconnected",
            "command: Connect",
            "state: NoTunnel",
            "command: ImportProfile \"Home\"",
            "command: AddExe",
            "exclusions: 1",
            r"d:\\games\\test\\game.exe",
            "command refused: Эта игра уже в списке",
            "192.0.2.1:51820",
        ] {
            assert!(log.contains(expected), "no {expected:?} in the log");
        }
        assert!(!log.contains("AQEBAQ") && !log.contains("PrivateKey"));
        let _ = std::fs::remove_file(&path);
        remove_dir(&app);
    }

    fn with_library_game(app: &mut App, dir: &str) -> ClientMsg {
        app.games.library.push(games::InstalledGame {
            store: games::Store::Steam,
            name: "Game".into(),
            dir: dir.into(),
        });
        ClientMsg::AddLibraryGame { dir: dir.into() }
    }

    fn accept(app: &mut App, path: &str) {
        let rule = ExeRule {
            matcher: Matcher::Path(path.into()),
            role: Role::Other,
            inherit: false,
        };
        app.config.groups[0].rules.push(rule);
    }

    #[tokio::test]
    async fn confirmed_programs_return_with_the_game() {
        let mut app = app("confirmed", Config::default());
        let add = with_library_game(&mut app, r"D:\Steam\common\Race");
        app.command(add.clone()).await.unwrap();
        accept(&mut app, r"c:\guard\guard.exe");
        let id = app.config.groups[0].id.clone();
        let full = app.config.groups.clone();

        let remove = ClientMsg::RemoveGroup { id: id.clone() };
        app.command(remove.clone()).await.unwrap();
        assert!(app.config.groups.is_empty());
        // The answer must survive a restart of the service as well.
        app.config = app.store.load().unwrap();
        app.command(add.clone()).await.unwrap();
        assert_eq!(app.config.groups, full);

        // Taken back: it neither returns nor is suggested.
        let path = r"c:\guard\guard.exe".to_owned();
        app.command(ClientMsg::RemoveProgram {
            group: id.clone(),
            path: path.clone(),
        })
        .await
        .unwrap();
        assert!(app.config.rejected[&id].contains(&path));
        app.command(remove).await.unwrap();
        app.command(add).await.unwrap();
        assert_eq!(app.config.groups[0].rules.len(), 1);
        remove_dir(&app);
    }

    #[tokio::test]
    async fn only_confirmed_programs_can_be_taken_back() {
        let mut app = app("take-back", Config::default());
        let add = with_library_game(&mut app, r"D:\Steam\common\Race");
        app.command(add).await.unwrap();
        let group = app.config.groups[0].id.clone();
        let path = r"d:\steam\common\race".to_owned();
        let msg = ClientMsg::RemoveProgram { group, path };
        assert!(app.command(msg).await.is_err());
        assert_eq!(app.config.groups[0].rules.len(), 1);
        remove_dir(&app);
    }

    #[tokio::test]
    async fn found_programs_survive_a_restart_until_answered() {
        let mut first = app("found", Config::default());
        let add = with_library_game(&mut first, r"D:\Steam\common\Race");
        first.command(add).await.unwrap();
        let id = first.config.groups[0].id.clone();
        let guard = r"c:\guard\guard.exe";
        lock(&first.table).on_start(vpn_core::process::ProcessStart {
            key: vpn_core::ProcessKey {
                pid: u32::MAX - 1,
                created: 1,
            },
            parent_pid: 0,
            path: Some(r"d:\steam\common\race\race.exe".into()),
        });
        first.games.track(&lock(&first.table), &first.config.groups);
        first.games.consider(
            guard,
            Some(r"c:\windows\system32\services.exe"),
            &first.config.groups,
            &first.config.rejected,
            |_| None,
        );
        first.on_tick().await;

        let mut second = app("found", first.store.load().unwrap());
        assert_eq!(second.state().groups[0].candidates, [guard]);
        second
            .command(ClientMsg::AnswerCandidate {
                group: id,
                path: guard.into(),
                accept: true,
            })
            .await
            .unwrap();
        let saved = second.store.load().unwrap();
        assert!(saved.found.values().all(BTreeSet::is_empty));
        assert_eq!(saved.groups[0].rules.len(), 2);
        remove_dir(&second);
    }

    #[test]
    fn settings_of_versions_with_built_in_lists_are_still_readable() {
        let text = r#"{"groups":[{"id":"profile:x","name":"X","enabled":true,
            "source":{"profile":"x"},"rules":[{"matcher":{"suffix":"guard\\guard.exe"},
            "role":"anticheat","inherit":false}]}]}"#;
        let config: Config = serde_json::from_str(text).unwrap();
        let decision = policy(&config.groups, &[]).decide(Some(r"c:\guard\guard.exe"), None);
        assert_eq!(decision.verdict, vpn_core::Verdict::Direct);
    }

    #[tokio::test]
    async fn importing_a_profile_does_not_connect_by_itself() {
        let mut app = app("import", Config::default());
        app.command(ClientMsg::Connect).await.unwrap();
        let (name, text) = ("Test".into(), PROFILE.into());
        app.command(ClientMsg::ImportProfile { name, text })
            .await
            .unwrap();
        app.on_tick().await;
        let state = app.state();
        assert_eq!(state.connection, Connection::Disconnected);
        assert_eq!(state.profile.unwrap().endpoint, "192.0.2.1:51820");
        remove_dir(&app);
    }

    #[tokio::test]
    async fn an_unreadable_profile_is_an_error_and_not_a_test_mode() {
        let config = Config {
            profile_name: Some("Lost".into()),
            ..Config::default()
        };
        let mut app = app("unreadable", config);
        assert!(app.command(ClientMsg::Connect).await.is_err());
        assert_eq!(app.state().connection, Connection::Disconnected);
        remove_dir(&app);
    }

    #[tokio::test]
    async fn is_unused_only_without_clients() {
        let mut app = app("unused", Config::default());
        assert!(app.is_unused());
        let client = app.events.subscribe();
        assert!(!app.is_unused());
        drop(client);
        assert!(app.is_unused());
        app.retry_at = Some(Instant::now());
        assert!(!app.is_unused());
        remove_dir(&app);
    }

    #[test]
    fn a_short_absence_of_clients_is_forgiven() {
        let start = Instant::now();
        let after = |s| start + Duration::from_secs(s);
        let mut since = None;
        assert!(!too_long(&mut since, true, start));
        assert!(!too_long(&mut since, true, after(29)));
        assert!(!too_long(&mut since, false, after(30)));
        assert!(!too_long(&mut since, true, after(31)));
        assert!(!too_long(&mut since, true, after(60)));
        assert!(too_long(&mut since, true, after(61)));
    }

    fn run_program(app: &App, pid: u32, path: &str) {
        lock(&app.table).on_start(vpn_core::process::ProcessStart {
            key: vpn_core::ProcessKey { pid, created: 1 },
            parent_pid: 0,
            path: Some(path.into()),
        });
    }

    #[tokio::test]
    async fn a_game_started_before_the_vpn_is_offered_once() {
        let mut app = app("before", Config::default());
        with_library_game(&mut app, r"D:\Steam\common\Race");
        run_program(&app, u32::MAX - 1, r"d:\steam\common\race\race.exe");
        run_program(&app, u32::MAX - 2, r"d:\steam\common\race\crash.exe");
        run_program(&app, u32::MAX - 3, r"d:\tools\tool.exe");
        let mut events = app.events.subscribe();
        // The second time stands for a reconnection.
        app.offer_running_games();
        app.offer_running_games();
        assert!(matches!(
            events.try_recv().as_deref(),
            Ok(ServerMsg::Offer(o)) if o.name == "Game" && o.pids.len() == 2
        ));
        assert!(events.try_recv().is_err());
        remove_dir(&app);
    }

    #[tokio::test]
    async fn adding_a_game_from_the_list_closes_its_offer() {
        let mut app = app("offer", Config::default());
        let add = with_library_game(&mut app, r"D:\Steam\common\Race");
        run_program(&app, u32::MAX - 1, r"d:\steam\common\race\race.exe");
        app.offer_running_games();
        let id = app.games.open_offers()[0].id;
        let mut events = app.events.subscribe();
        app.command(add).await.unwrap();
        assert!(matches!(
            events.try_recv().as_deref(),
            Ok(ServerMsg::OfferClosed { offer }) if *offer == id
        ));
        assert!(app.games.open_offers().is_empty());
        remove_dir(&app);
    }

    #[tokio::test]
    async fn a_scan_in_the_background_only_adds_games() {
        let mut app = app("scan", Config::default());
        with_library_game(&mut app, r"D:\Steam\common\Race");
        let game = |name: &str, dir: &str| games::InstalledGame {
            store: games::Store::Epic,
            name: name.into(),
            dir: dir.into(),
        };
        // The known game is missing, as if its manifest could not be read.
        app.scan = Some(tokio::spawn(std::future::ready(vec![game(
            "Arena",
            r"D:\Epic\Arena",
        )])));
        for _ in 0..100 {
            app.on_tick().await;
            if app.scan.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let names = |app: &App| -> Vec<String> {
            let library = app.state().library;
            library.into_iter().map(|g| g.name).collect()
        };
        assert_eq!(names(&app), ["Arena", "Game"]);
        // The same folder written differently is not a new game.
        app.add_installed(&[game("Race", r"d:\steam\COMMON\race")]);
        assert_eq!(names(&app), ["Arena", "Game"]);
        remove_dir(&app);
    }

    #[tokio::test]
    async fn a_requested_scan_is_answered() {
        let mut app = app("rescan", Config::default());
        let (replies, mut answers) = mpsc::channel(4);
        // The second scan cannot find anything that the first one did not.
        for _ in 0..2 {
            let request = Request::Command(ClientMsg::RescanLibrary, replies.clone());
            app.on_request(request).await;
        }
        assert!(matches!(
            answers.try_recv(),
            Ok(ServerMsg::Rescanned { .. })
        ));
        assert!(matches!(
            answers.try_recv(),
            Ok(ServerMsg::Rescanned { new: 0 })
        ));
        remove_dir(&app);
    }

    #[tokio::test]
    async fn the_speed_returns_to_zero_once() {
        let mut app = app("speed", Config::default());
        let mut events = app.events.subscribe();
        app.traffic_shown = true;
        app.on_tick().await;
        app.on_tick().await;
        assert!(matches!(
            events.try_recv().as_deref(),
            Ok(ServerMsg::Traffic(t)) if *t == Traffic::default()
        ));
        assert!(events.try_recv().is_err());
        remove_dir(&app);
    }
}
