//! Made-up data for looking at the interface. Contains no networking and never
//! touches real processes.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use slint::{Timer, TimerMode};
use vpn_core::games::{self, InstalledGame, Store};
use vpn_core::rules::GroupSource;
use vpn_core::{profile, wgconf};
use vpn_ipc::*;

use crate::backend::{Backend, BackendEvent, Sink};

pub const SCENES: &[&str] = &[
    "Подключено, игра напрямую",
    "Не подключено",
    "Первый запуск",
    "Служба не запущена",
    "Ошибка подключения",
    "Восстановление связи",
    "Ожидание выхода из игры",
];

const SAMPLE_PATH: &str = r"D:\Games\Sample Racer\racer.exe";

struct Inner {
    state: AppState,
    up: bool,
    tick: u64,
    next_offer: u64,
}

pub struct Demo {
    inner: Rc<RefCell<Inner>>,
    sink: Sink,
    _traffic: Timer,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn library() -> Vec<InstalledGame> {
    [
        (
            Store::Steam,
            "Deep Rock Galactic",
            r"D:\Steam\steamapps\common\Deep Rock Galactic",
        ),
        (
            Store::Steam,
            "Counter-Strike 2",
            r"D:\Steam\steamapps\common\Counter-Strike Global Offensive",
        ),
        (
            Store::Epic,
            "Rocket League",
            r"C:\Program Files\Epic Games\rocketleague",
        ),
    ]
    .map(|(store, name, dir)| InstalledGame {
        store,
        name: name.into(),
        dir: dir.into(),
    })
    .into()
}

fn sample_groups() -> Vec<GroupView> {
    profile::all()
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut group = p.to_group();
            group.enabled = i != 3;
            GroupView {
                group,
                pids: if i < 2 { vec![1] } else { vec![] },
                direct: i == 0,
                pending_restart: i == 1,
                verified: p.verified,
                candidates: if i == 1 {
                    vec![r"C:\Program Files\Electronic Arts\EA Desktop\EA Desktop\EABackgroundService.exe".into()]
                } else {
                    vec![]
                },
            }
        })
        .collect()
}

fn scene_state(index: usize) -> AppState {
    let full = AppState {
        connection: Connection::Connected {
            since_unix: now().saturating_sub(4_354),
        },
        profile: Some(ProfileView {
            name: "Амстердам".into(),
            endpoint: "vpn.example.com:51820".into(),
            ipv6: false,
        }),
        groups: sample_groups(),
        library: library(),
        ignored: vec![r"C:\Program Files\Epic Games\Solitaire\solitaire.exe".into()],
        settings: Settings::default(),
    };
    let idle = |connection| {
        let mut s = full.clone();
        s.connection = connection;
        for g in &mut s.groups {
            g.direct = false;
            g.pending_restart = false;
            g.pids.clear();
        }
        s
    };
    match index {
        1 => idle(Connection::Disconnected),
        2 => AppState {
            library: library(),
            ..AppState::default()
        },
        4 => idle(Connection::Error {
            text: "Сервер vpn.example.com не отвечает. Проверьте интернет или импортируйте новый профиль.".into(),
        }),
        5 => AppState {
            connection: Connection::Reconnecting,
            ..full
        },
        6 => AppState {
            connection: Connection::WaitingForGames,
            ..full
        },
        _ => full,
    }
}

impl Demo {
    pub fn new(sink: Sink) -> Self {
        let inner = Rc::new(RefCell::new(Inner {
            state: scene_state(0),
            up: true,
            tick: 0,
            next_offer: 1,
        }));
        let traffic = Timer::default();
        let (weak, out) = (Rc::downgrade(&inner), sink.clone());
        traffic.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            let Some(inner) = weak.upgrade() else { return };
            let mut i = inner.borrow_mut();
            i.tick += 1;
            let wave = |base: u64, step: u64| base + (i.tick * step) % (base / 2 + 1);
            let on = i.up && matches!(i.state.connection, Connection::Connected { .. });
            let direct = on || (i.up && i.state.connection == Connection::WaitingForGames);
            let direct = direct && i.state.groups.iter().any(|g| g.direct);
            out(BackendEvent::Msg(ServerMsg::Traffic(Traffic {
                tunnel_down: if on { wave(6_400_000, 734_211) } else { 0 },
                tunnel_up: if on { wave(410_000, 51_377) } else { 0 },
                direct_down: if direct { wave(96_000, 7_919) } else { 0 },
                direct_up: if direct { wave(31_000, 3_571) } else { 0 },
            })));
        });
        let demo = Self {
            inner,
            sink,
            _traffic: traffic,
        };
        demo.publish();
        demo
    }

    fn publish(&self) {
        publish(&self.inner.borrow(), &self.sink);
    }

    fn error(&self, text: impl Into<String>) {
        (self.sink)(BackendEvent::Msg(ServerMsg::Error { text: text.into() }));
    }

    /// Moves to `next` after a short pause, unless something changed meanwhile.
    fn later(&self, next: impl FnOnce() -> Connection + 'static) {
        let (weak, sink) = (Rc::downgrade(&self.inner), self.sink.clone());
        let expected = self.inner.borrow().state.connection.clone();
        Timer::single_shot(Duration::from_millis(1200), move || {
            let Some(inner) = weak.upgrade() else { return };
            let mut i = inner.borrow_mut();
            if i.state.connection == expected {
                i.state.connection = next();
                publish(&i, &sink);
            }
        });
    }

    fn add(&self, group: Result<vpn_core::ExclusionGroup, vpn_core::rules::RuleError>) {
        match group {
            Err(e) => self.error(e.to_string()),
            Ok(group) => {
                let mut i = self.inner.borrow_mut();
                if i.state.groups.iter().any(|g| g.group.id == group.id) {
                    drop(i);
                    self.error("Эта игра уже в списке");
                    return;
                }
                let verified = !matches!(group.source, GroupSource::Profile(_));
                i.state.groups.push(GroupView {
                    group,
                    pids: vec![],
                    direct: false,
                    pending_restart: false,
                    verified,
                    candidates: vec![],
                });
            }
        }
    }
}

fn publish(inner: &Inner, sink: &Sink) {
    sink(if inner.up {
        BackendEvent::Msg(ServerMsg::State(Box::new(inner.state.clone())))
    } else {
        BackendEvent::Down
    });
}

impl Backend for Demo {
    fn send(&self, msg: ClientMsg) {
        match msg {
            ClientMsg::Hello { .. } | ClientMsg::RescanLibrary => {}
            ClientMsg::Connect => {
                self.inner.borrow_mut().state.connection = Connection::Connecting;
                self.later(|| Connection::Connected { since_unix: now() });
            }
            ClientMsg::Disconnect { mode } => {
                let after = mode == DisconnectMode::AfterGames;
                self.inner.borrow_mut().state.connection = if after {
                    Connection::WaitingForGames
                } else {
                    Connection::Disconnecting
                };
                if !after {
                    self.later(|| Connection::Disconnected);
                }
            }
            ClientMsg::ImportProfile { name, text } => match wgconf::parse(&text) {
                Err(e) => self.error(e.to_string()),
                Ok(c) => {
                    self.inner.borrow_mut().state.profile = Some(ProfileView {
                        name,
                        endpoint: format!("{}:{}", c.endpoint.host, c.endpoint.port),
                        ipv6: c.ipv6,
                    });
                }
            },
            ClientMsg::RemoveProfile => {
                let mut i = self.inner.borrow_mut();
                i.state.profile = None;
                i.state.connection = Connection::Disconnected;
            }
            ClientMsg::AddExe { path } => self.add(games::group_for_exe(&path)),
            ClientMsg::AddLibraryGame { dir } => {
                let mut i = self.inner.borrow_mut();
                let at = i.state.library.iter().position(|g| g.dir == dir);
                let game = at.map(|at| i.state.library.remove(at));
                drop(i);
                if let Some(game) = game {
                    self.add(games::group_for_library(&game));
                }
            }
            ClientMsg::SetGroupEnabled { id, enabled } => {
                let mut i = self.inner.borrow_mut();
                if let Some(g) = i.state.groups.iter_mut().find(|g| g.group.id == id) {
                    g.group.enabled = enabled;
                    g.pending_restart = !g.pids.is_empty() && enabled != g.direct;
                }
            }
            ClientMsg::RemoveGroup { id } => {
                self.inner
                    .borrow_mut()
                    .state
                    .groups
                    .retain(|g| g.group.id != id);
            }
            ClientMsg::AnswerCandidate {
                group,
                path,
                accept,
            } => {
                let mut i = self.inner.borrow_mut();
                if let Some(g) = i.state.groups.iter_mut().find(|g| g.group.id == group) {
                    g.candidates.retain(|c| *c != path);
                    if accept {
                        g.group.rules.push(vpn_core::ExeRule {
                            matcher: vpn_core::Matcher::Path(path),
                            role: vpn_core::Role::Other,
                            inherit: false,
                        });
                    }
                }
            }
            ClientMsg::AnswerOffer { answer, .. } => match answer {
                OfferAnswer::Exclude => {
                    self.add(games::group_for_exe(SAMPLE_PATH));
                    let mut i = self.inner.borrow_mut();
                    if let Some(g) = i.state.groups.last_mut() {
                        g.pids = vec![1];
                        g.pending_restart = true;
                    }
                }
                OfferAnswer::Never => {
                    let mut i = self.inner.borrow_mut();
                    if !i.state.ignored.iter().any(|p| p == SAMPLE_PATH) {
                        i.state.ignored.push(SAMPLE_PATH.into());
                    }
                }
                OfferAnswer::No => {}
            },
            ClientMsg::Unignore { path } => {
                self.inner.borrow_mut().state.ignored.retain(|p| *p != path);
            }
            ClientMsg::SetSettings(s) => self.inner.borrow_mut().state.settings = s,
        }
        self.publish();
    }

    /// Only edits the demo state: the PIDs here are made up.
    fn close_game(&self, _pids: &[u32]) {
        let mut i = self.inner.borrow_mut();
        for g in i.state.groups.iter_mut().filter(|g| g.pending_restart) {
            g.pids.clear();
            g.pending_restart = false;
            g.direct = false;
        }
        drop(i);
        self.publish();
    }

    fn scene(&self, index: usize) {
        let mut i = self.inner.borrow_mut();
        i.up = index != 3;
        i.state = scene_state(index);
        drop(i);
        self.publish();
    }

    fn demo_offer(&self) {
        let mut i = self.inner.borrow_mut();
        let id = i.next_offer;
        i.next_offer += 1;
        drop(i);
        (self.sink)(BackendEvent::Msg(ServerMsg::Offer(Offer {
            id,
            name: "Sample Racer".into(),
            path: SAMPLE_PATH.into(),
            pid: 1,
        })));
    }
}
