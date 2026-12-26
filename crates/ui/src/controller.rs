//! Turns service state into view models and user actions into messages.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::platform::windows::{Color as WinColor, WindowExtWindows};
use slint::winit_030::winit::window::Theme as WinTheme;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{
    ComponentHandle, Model, ModelRc, PhysicalPosition, SharedString, Timer, TimerMode, VecModel,
};
use vpn_core::games::Store;
use vpn_core::{ExeRule, Matcher, Role, wgconf};
use vpn_ipc::*;

use crate::backend::{Backend, BackendEvent};
use crate::icons::{self, Icons};
use crate::tray::{Tint, Tray, TrayAction};
use crate::{
    App, FoundItem, GameItem, MainWindow, MemberItem, OfferWindow, Phase, ThemeMode, prefs, win,
};

/// Gap between the popup and the screen edge, in logical pixels.
const OFFER_MARGIN: f32 = 16.0;
/// Icons shown on the first page.
const HOME_GAMES: usize = 4;

/// How the last attempt to start the service went.
#[derive(Default)]
enum Launch {
    #[default]
    None,
    Running,
    Failed(String),
}

/// What the big button does in a given situation.
#[derive(Debug, PartialEq, Eq)]
enum Toggle {
    Nothing,
    StartService,
    /// `ask`: a running game would lose its connection.
    Connect {
        ask: bool,
    },
    Disconnect {
        ask: bool,
    },
}

pub struct Controller {
    window: MainWindow,
    /// Created anew for every offer: only the first show of a window can be
    /// made without taking the focus.
    offer_window: RefCell<Option<OfferWindow>>,
    backend: Box<dyn Backend>,
    tray: RefCell<Option<Tray>>,
    /// `None` while the service is unreachable.
    state: RefCell<Option<AppState>>,
    launch: RefCell<Launch>,
    icons: Icons,
    /// The button was pressed while the service was not running.
    connect_after_start: Cell<bool>,
    offers: RefCell<VecDeque<Offer>>,
    showing: RefCell<Option<Offer>>,
    toast_timer: Timer,
    tick: Timer,
}

thread_local! {
    static CURRENT: RefCell<Option<Rc<Controller>>> = const { RefCell::new(None) };
}

/// Runs `f` with the controller on the UI thread, from any thread.
pub fn post(f: impl FnOnce(&Rc<Controller>) + Send + 'static) {
    let _ = slint::invoke_from_event_loop(move || {
        let current = CURRENT.with(|c| c.borrow().clone());
        if let Some(c) = current {
            f(&c);
        }
    });
}

impl Controller {
    pub fn start(window: MainWindow, backend: Box<dyn Backend>, tray: Option<Tray>) -> Rc<Self> {
        let c = Rc::new(Self {
            window,
            offer_window: RefCell::default(),
            backend,
            tray: RefCell::new(tray),
            state: RefCell::new(None),
            launch: RefCell::default(),
            icons: Icons::new(|found| {
                post(move |c| {
                    c.icons.add(found);
                    c.render();
                    c.render_offer();
                });
            }),
            connect_after_start: Cell::default(),
            offers: RefCell::default(),
            showing: RefCell::default(),
            toast_timer: Timer::default(),
            tick: Timer::default(),
        });
        CURRENT.with(|slot| *slot.borrow_mut() = Some(c.clone()));
        c.bind();
        // The demo always starts with the theme of Windows and saves nothing.
        if !c.app().get_demo()
            && let Some(dir) = prefs::dir()
        {
            c.apply_theme(prefs::load_theme(&dir));
        }
        c.render();
        // The native window appears only once the event loop runs.
        Timer::single_shot(Duration::ZERO, || post(|c| c.paint_title_bar()));
        let weak = Rc::downgrade(&c);
        c.tick
            .start(TimerMode::Repeated, Duration::from_secs(1), move || {
                if let Some(c) = weak.upgrade() {
                    c.render_uptime();
                    c.pump_offers();
                }
            });
        c
    }

    /// Breaks the reference cycle kept alive by the thread-local.
    pub fn stop() {
        CURRENT.with(|c| c.borrow_mut().take());
    }

    pub fn on_event(self: &Rc<Self>, event: BackendEvent) {
        match event {
            BackendEvent::Down => {
                *self.state.borrow_mut() = None;
                self.offers.borrow_mut().clear();
                self.hide_offer();
                self.render_traffic(Traffic::default());
                self.render();
            }
            BackendEvent::Starting => {
                *self.launch.borrow_mut() = Launch::Running;
                self.render();
            }
            BackendEvent::StartFailed(text) => {
                // Another copy of the service may be the one that answers.
                if self.state.borrow().is_none() {
                    self.connect_after_start.set(false);
                    *self.launch.borrow_mut() = Launch::Failed(text);
                    self.render();
                }
            }
            BackendEvent::Msg(ServerMsg::Hello { .. }) => {}
            BackendEvent::Msg(ServerMsg::State(s)) => {
                *self.state.borrow_mut() = Some(*s);
                *self.launch.borrow_mut() = Launch::None;
                self.render();
                if self.connect_after_start.take()
                    && matches!(toggle(self.state.borrow().as_ref()), Toggle::Connect { .. })
                {
                    self.toggle_connection();
                }
            }
            BackendEvent::Msg(ServerMsg::Traffic(t)) => self.render_traffic(t),
            BackendEvent::Msg(ServerMsg::Offer(o)) => {
                // The service repeats open offers when it resends its state.
                let same = |x: &Offer| x.id == o.id;
                if self.offers.borrow().iter().any(same)
                    || self.showing.borrow().as_ref().is_some_and(same)
                {
                    return;
                }
                self.offers.borrow_mut().push_back(o);
                self.pump_offers();
            }
            BackendEvent::Msg(ServerMsg::OfferClosed { offer }) => {
                self.offers.borrow_mut().retain(|o| o.id != offer);
                if self
                    .showing
                    .borrow()
                    .as_ref()
                    .is_some_and(|o| o.id == offer)
                {
                    self.hide_offer();
                }
            }
            BackendEvent::Msg(ServerMsg::Error { text }) => self.toast(&text),
        }
    }

    pub fn on_tray(&self, action: TrayAction) {
        match action {
            TrayAction::Open => self.open_window(),
            TrayAction::Toggle => self.toggle_connection(),
            TrayAction::Quit => {
                let _ = slint::quit_event_loop();
            }
        }
    }

    fn open_window(&self) {
        let _ = self.window.show();
        self.window.window().set_minimized(false);
        self.paint_title_bar();
    }

    fn apply_theme(&self, theme: ThemeMode) {
        self.app().set_theme(theme);
        let system = self.window.window().with_winit_window(|w| {
            w.set_theme(window_theme(theme));
            w.theme()
        });
        if theme == ThemeMode::System
            && let Some(Some(system)) = system
        {
            self.set_system_theme(system);
        }
        // Until the user chooses, the interface follows Windows by itself.
        if theme != ThemeMode::System || system.is_some() {
            self.window.invoke_apply_theme(theme);
        }
    }

    fn set_system_theme(&self, theme: WinTheme) {
        self.window
            .global::<crate::Theme>()
            .set_system_dark(theme == WinTheme::Dark);
    }

    /// Continues the colour of the side bar. Windows 10 ignores this.
    fn paint_title_bar(&self) {
        let theme = self.window.global::<crate::Theme>();
        let color = |c: slint::Color| Some(WinColor::from_rgb(c.red(), c.green(), c.blue()));
        let (back, text) = (color(theme.get_rail()), color(theme.get_text()));
        let theme = window_theme(self.app().get_theme());
        self.window.window().with_winit_window(|w| {
            // The buttons of the title bar take their colour from it.
            w.set_theme(theme);
            w.set_title_background_color(back);
            if let Some(text) = text {
                w.set_title_text_color(text);
            }
        });
    }

    fn app(&self) -> App<'_> {
        self.window.global::<App>()
    }

    fn bind(self: &Rc<Self>) {
        /// Registers a callback that holds the controller weakly.
        macro_rules! on {
            ($target:expr, $method:ident, |$c:ident $(, $arg:ident)*| $body:expr) => {{
                let weak = Rc::downgrade(self);
                $target.$method(move |$($arg),*| {
                    if let Some($c) = weak.upgrade() { $body; }
                });
            }};
        }
        let app = self.app();
        on!(app, on_toggle_connection, |c| c.toggle_connection());
        on!(app, on_disconnect, |c, after| c.send(
            ClientMsg::Disconnect {
                mode: if after {
                    DisconnectMode::AfterGames
                } else {
                    DisconnectMode::Now
                },
            }
        ));
        on!(app, on_connect_anyway, |c| c.send(ClientMsg::Connect));
        on!(app, on_import_profile, |c| c.import_profile());
        on!(app, on_remove_profile, |c| c.send(ClientMsg::RemoveProfile));
        on!(app, on_add_exe, |c| c.add_exe());
        on!(app, on_add_found, |c, dir| c
            .send(ClientMsg::AddLibraryGame { dir: dir.into() }));
        on!(app, on_rescan, |c| c.send(ClientMsg::RescanLibrary));
        on!(app, on_set_enabled, |c, id, enabled| {
            c.send(ClientMsg::SetGroupEnabled {
                id: id.into(),
                enabled,
            })
        });
        on!(app, on_remove_game, |c, id| {
            c.app().set_open_id("".into());
            c.send(ClientMsg::RemoveGroup { id: id.into() })
        });
        on!(app, on_open, |c, id| {
            c.app().set_open_id(id);
            c.render()
        });
        on!(app, on_answer_candidate, |c, group, path, accept| {
            c.send(ClientMsg::AnswerCandidate {
                group: group.into(),
                path: path.into(),
                accept,
            })
        });
        on!(app, on_remove_program, |c, group, path| {
            c.send(ClientMsg::RemoveProgram {
                group: group.into(),
                path: path.into(),
            })
        });
        on!(app, on_restart, |c, id| c.close_group(&id));
        on!(app, on_unignore, |c, path| c
            .send(ClientMsg::Unignore { path: path.into() }));
        on!(app, on_set_settings, |c, allow_lan, connect_on_boot| {
            c.send(ClientMsg::SetSettings(Settings {
                allow_lan,
                connect_on_boot,
            }))
        });
        on!(app, on_open_logs, |c| {
            let opened = vpn_log::dir_beside_exe().and_then(|dir| win::open_dir(&dir));
            if opened.is_err() {
                c.toast("Не удалось открыть папку журнала");
            }
        });
        on!(app, on_search_changed, |c| c.render());
        on!(app, on_demo_scene, |c, i| {
            c.app().set_demo_current(i);
            c.backend.scene(usize::try_from(i).unwrap_or(0))
        });
        on!(app, on_demo_offer, |c| c.backend.demo_offer());
        on!(app, on_theme_changed, |c| c.paint_title_bar());
        on!(app, on_set_theme, |c, theme| {
            c.apply_theme(theme);
            if !c.app().get_demo() {
                let saved = prefs::dir().map(|dir| prefs::save_theme(&dir, theme));
                if !matches!(saved, Some(Ok(()))) {
                    c.toast("Не удалось запомнить тему");
                }
            }
        });
        let weak = Rc::downgrade(self);
        self.window.window().on_winit_window_event(move |_, event| {
            if let WindowEvent::ThemeChanged(theme) = event
                && let Some(c) = weak.upgrade()
            {
                c.set_system_theme(*theme);
            }
            EventResult::Propagate
        });
    }

    fn send(&self, msg: ClientMsg) {
        tracing::info!("to the service: {msg:?}");
        self.backend.send(msg);
    }

    // --- actions ---------------------------------------------------------

    fn toggle_connection(&self) {
        let action = toggle(self.state.borrow().as_ref());
        tracing::info!("button: {action:?}");
        match action {
            Toggle::Nothing => {}
            Toggle::StartService => {
                if !matches!(*self.launch.borrow(), Launch::Running) {
                    self.connect_after_start.set(true);
                    self.backend.start_service();
                }
            }
            Toggle::Connect { ask: true } => {
                self.app().set_ask_connect(true);
                self.open_window();
            }
            Toggle::Disconnect { ask: true } => {
                self.app().set_ask_disconnect(true);
                self.open_window();
            }
            Toggle::Connect { ask: false } => self.send(ClientMsg::Connect),
            Toggle::Disconnect { ask: false } => self.send(ClientMsg::Disconnect {
                mode: DisconnectMode::Now,
            }),
        }
    }

    fn import_profile(&self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Профиль WireGuard")
            .add_filter("WireGuard", &["conf"])
            .set_parent(&self.window.window().window_handle())
            .pick_file()
        else {
            return;
        };
        let too_large =
            std::fs::metadata(&path).is_ok_and(|m| m.len() > wgconf::MAX_CONF_BYTES as u64);
        if too_large {
            return self.toast(&wgconf::ConfError::TooLarge.to_string());
        }
        match std::fs::read_to_string(&path) {
            Err(_) => self.toast("Не удалось прочитать файл"),
            // The service validates it again; this gives a faster answer.
            Ok(text) => match wgconf::parse(&text) {
                Err(e) => self.toast(&e.to_string()),
                Ok(_) => {
                    let name = path.file_stem().map(|s| s.to_string_lossy().into_owned());
                    self.send(ClientMsg::ImportProfile {
                        name: name.unwrap_or_else(|| "VPN".into()),
                        text,
                    });
                }
            },
        }
    }

    fn add_exe(&self) {
        let picked = rfd::FileDialog::new()
            .set_title("Программа, которую пускать напрямую")
            .add_filter("Программы", &["exe"])
            .set_parent(&self.window.window().window_handle())
            .pick_file();
        if let Some(path) = picked {
            self.send(ClientMsg::AddExe {
                path: vpn_core::paths::real(&path),
            });
        }
    }

    fn close_group(&self, id: &str) {
        let pids = self.state.borrow().as_ref().and_then(|s| {
            let g = s.groups.iter().find(|g| g.group.id == id)?;
            Some(g.pids.clone())
        });
        if let Some(pids) = pids {
            self.backend.close_game(&pids);
        }
    }

    // --- offers ----------------------------------------------------------

    /// Shows the next offer, unless a full-screen program is running.
    fn pump_offers(self: &Rc<Self>) {
        if self.showing.borrow().is_some()
            || self.offers.borrow().is_empty()
            || win::is_full_screen()
        {
            return;
        }
        let Some(offer) = self.offers.borrow_mut().pop_front() else {
            return;
        };
        if let Ok(w) = crate::as_popup(|| self.open_offer(&offer)) {
            *self.offer_window.borrow_mut() = Some(w);
            *self.showing.borrow_mut() = Some(offer);
        }
    }

    fn open_offer(self: &Rc<Self>, offer: &Offer) -> Result<OfferWindow, slint::PlatformError> {
        let w = OfferWindow::new()?;
        w.invoke_set_dark(self.window.global::<crate::Theme>().get_dark());
        w.set_game(offer.name.as_str().into());
        let (letter, tone) = icons::placeholder(&offer.name);
        w.set_letter(letter);
        w.set_tone(tone);
        w.set_game_icon(self.offer_icon(offer));

        let reply = |answer, close| {
            let weak = Rc::downgrade(self);
            move || {
                if let Some(c) = weak.upgrade() {
                    c.answer(answer, close);
                }
            }
        };
        w.on_exclude(reply(OfferAnswer::Exclude, false));
        w.on_restart(reply(OfferAnswer::Exclude, true));
        w.on_no(reply(OfferAnswer::No, false));
        w.on_never(reply(OfferAnswer::Never, false));

        w.show()?;
        win::never_activate(w.window());
        // Until the first event-loop turn the window reports a scale of 1.
        place_offer(&w, win::primary_scale() / w.window().scale_factor());
        let weak = w.as_weak();
        Timer::single_shot(Duration::from_millis(50), move || {
            if let Some(w) = weak.upgrade() {
                place_offer(&w, 1.0);
            }
        });
        Ok(w)
    }

    fn offer_icon(&self, offer: &Offer) -> slint::Image {
        let path = vpn_core::paths::normalize(&offer.path);
        self.icons.get(&path, &offer.name)
    }

    fn render_offer(&self) {
        if let (Some(w), Some(o)) = (&*self.offer_window.borrow(), &*self.showing.borrow()) {
            w.set_game_icon(self.offer_icon(o));
        }
    }

    fn hide_offer(&self) {
        *self.showing.borrow_mut() = None;
        if let Some(w) = self.offer_window.borrow_mut().take() {
            let _ = w.hide();
            // This may run inside a callback of that very window.
            Timer::single_shot(Duration::ZERO, move || drop(w));
        }
    }

    fn answer(&self, answer: OfferAnswer, close: bool) {
        let offer = self.showing.borrow_mut().take();
        self.hide_offer();
        if let Some(o) = offer {
            self.send(ClientMsg::AnswerOffer {
                offer: o.id,
                answer,
            });
            if close {
                self.backend.close_game(&[o.pid]);
            }
        }
    }

    // --- rendering -------------------------------------------------------

    fn toast(&self, text: &str) {
        tracing::warn!("message shown: {text}");
        self.app().set_toast(text.into());
        let weak = self.window.as_weak();
        self.toast_timer
            .start(TimerMode::SingleShot, Duration::from_secs(6), move || {
                if let Some(w) = weak.upgrade() {
                    w.global::<App>().set_toast("".into());
                }
            });
    }

    fn render(&self) {
        let app = self.app();
        let state = self.state.borrow();
        let phase = phase(state.as_ref(), &self.launch.borrow());
        if app.get_phase() != phase {
            tracing::info!("screen: {phase:?}");
        }
        app.set_phase(phase);
        app.set_service_note(match &*self.launch.borrow() {
            Launch::Failed(text) => text.into(),
            _ => SharedString::default(),
        });
        self.render_tray(phase);

        let empty = AppState::default();
        let s = state.as_ref().unwrap_or(&empty);
        if let Connection::Error { text } = &s.connection {
            app.set_error_text(text.into());
        }
        // A dialog about a situation that is already over must not linger.
        if !s.groups.iter().any(|g| g.direct) {
            app.set_ask_disconnect(false);
        }
        if !s.groups.iter().any(|g| !g.pids.is_empty()) {
            app.set_ask_connect(false);
        }
        let ask = app.get_ask_restart_id();
        if !ask.is_empty()
            && !s
                .groups
                .iter()
                .any(|g| ask == g.group.id.as_str() && !g.pids.is_empty())
        {
            app.set_ask_restart_id("".into());
        }

        app.set_has_profile(s.profile.is_some());
        let (name, endpoint) = s
            .profile
            .as_ref()
            .map_or(("", ""), |p| (&p.name, &p.endpoint));
        app.set_profile_name(name.into());
        app.set_profile_endpoint(endpoint.into());
        app.set_allow_lan(s.settings.allow_lan);
        app.set_connect_on_boot(s.settings.connect_on_boot);

        let query = app.get_search().trim().to_lowercase();
        let hit = |name: &str| query.is_empty() || name.to_lowercase().contains(&query);
        let item = |g: &GroupView| game_item(g, &self.icons);
        app.set_games(updated(
            app.get_games(),
            s.groups.iter().filter(|g| hit(&g.group.name)).map(item),
        ));
        app.set_home_games(updated(
            app.get_home_games(),
            s.groups
                .iter()
                .filter(|g| g.group.enabled)
                .take(HOME_GAMES)
                .map(item),
        ));
        app.set_game_count(count(s.groups.iter().filter(|g| g.group.enabled).count()));
        app.set_pending_count(count(s.groups.iter().filter(|g| g.pending_restart).count()));
        let found = s.library.iter().filter(|g| hit(&g.name)).map(|g| {
            let (letter, tone) = icons::placeholder(&g.name);
            FoundItem {
                name: g.name.as_str().into(),
                store: match g.store {
                    Store::Steam => "Steam",
                    Store::Epic => "Epic Games",
                }
                .into(),
                dir: g.dir.as_str().into(),
                icon: self.icons.get(&vpn_core::paths::normalize(&g.dir), &g.name),
                letter,
                tone,
            }
        });
        app.set_found(updated(app.get_found(), found));
        app.set_ignored(model(s.ignored.iter().map(SharedString::from)));

        let open = app.get_open_id();
        match s.groups.iter().find(|g| open == g.group.id.as_str()) {
            Some(g) => {
                app.set_open_game(item(g));
                app.set_members(model(g.group.rules.iter().map(member_item)));
                app.set_candidates(model(g.candidates.iter().map(SharedString::from)));
            }
            None => app.set_open_id("".into()),
        }
        drop(state);
        self.render_uptime();
    }

    fn render_uptime(&self) {
        if let Some(AppState {
            connection: Connection::Connected { since_unix },
            ..
        }) = &*self.state.borrow()
        {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let t = now.saturating_sub(*since_unix);
            let text = format!("{}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60);
            self.app().set_uptime(text.into());
        }
    }

    fn render_traffic(&self, t: Traffic) {
        let app = self.app();
        app.set_tunnel_down(rate(t.tunnel_down));
        app.set_tunnel_up(rate(t.tunnel_up));
        app.set_direct_down(rate(t.direct_down));
        app.set_direct_up(rate(t.direct_up));
    }

    fn render_tray(&self, phase: Phase) {
        if let Some(tray) = &mut *self.tray.borrow_mut() {
            let (tint, status, toggle) = match phase {
                Phase::On => (Tint::On, "подключено", Some("Отключить")),
                Phase::Connecting => (Tint::Busy, "подключение", Some("Отменить")),
                Phase::Reconnecting => (Tint::Busy, "восстановление связи", Some("Отключить")),
                Phase::Disconnecting => (Tint::Busy, "отключение", None),
                Phase::Waiting => (Tint::Off, "выключен, игра напрямую", Some("Подключить")),
                Phase::Error => (Tint::Error, "ошибка", Some("Подключить")),
                Phase::NoService => (Tint::Error, "служба не запущена", Some("Подключить")),
                Phase::Starting => (Tint::Busy, "запуск", None),
                Phase::NoProfile => (Tint::Off, "выключен, нет профиля", Some("Подключить")),
                Phase::NoTunnel => (Tint::Busy, "включён без туннеля", Some("Отключить")),
                Phase::Off => (Tint::Off, "не подключено", Some("Подключить")),
            };
            tray.update(tint, status, toggle);
        }
    }
}

/// `None` follows Windows.
fn window_theme(theme: ThemeMode) -> Option<WinTheme> {
    match theme {
        ThemeMode::System => None,
        ThemeMode::Light => Some(WinTheme::Light),
        ThemeMode::Dark => Some(WinTheme::Dark),
    }
}

/// Moves the popup to the bottom right corner. `correction` scales the size
/// the window currently reports.
fn place_offer(w: &OfferWindow, correction: f32) {
    if let Some((right, bottom)) = win::work_area_corner() {
        let size = w.window().size();
        let margin = OFFER_MARGIN * w.window().scale_factor();
        let offset = |length: u32| ((length as f32 + margin) * correction) as i32;
        w.window().set_position(PhysicalPosition::new(
            right - offset(size.width),
            bottom - offset(size.height),
        ));
    }
}

fn toggle(state: Option<&AppState>) -> Toggle {
    let Some(s) = state else {
        return Toggle::StartService;
    };
    match s.connection {
        // Without a profile the network does not change, so games are safe.
        Connection::Disconnected | Connection::Error { .. } | Connection::WaitingForGames => {
            Toggle::Connect {
                ask: s.profile.is_some() && s.groups.iter().any(|g| !g.pids.is_empty()),
            }
        }
        Connection::Disconnecting => Toggle::Nothing,
        Connection::Connecting
        | Connection::Connected { .. }
        | Connection::Reconnecting
        | Connection::NoTunnel => Toggle::Disconnect {
            ask: s.groups.iter().any(|g| g.direct),
        },
    }
}

fn phase(state: Option<&AppState>, launch: &Launch) -> Phase {
    let Some(s) = state else {
        return match launch {
            Launch::Running => Phase::Starting,
            _ => Phase::NoService,
        };
    };
    match &s.connection {
        Connection::NoTunnel => Phase::NoTunnel,
        Connection::Connected { .. } => Phase::On,
        Connection::Connecting => Phase::Connecting,
        Connection::Reconnecting => Phase::Reconnecting,
        Connection::Disconnecting => Phase::Disconnecting,
        Connection::WaitingForGames => Phase::Waiting,
        _ if s.profile.is_none() => Phase::NoProfile,
        Connection::Error { .. } => Phase::Error,
        Connection::Disconnected => Phase::Off,
    }
}

fn game_item(g: &GroupView, icons: &Icons) -> GameItem {
    let status = if g.pending_restart && g.group.enabled {
        "Пойдёт напрямую после перезапуска"
    } else if g.pending_restart {
        "Вернётся в VPN после перезапуска"
    } else if g.direct {
        "Идёт напрямую"
    } else if !g.group.enabled {
        "Идёт через VPN"
    } else if !g.pids.is_empty() {
        "Запущена"
    } else {
        "Не запущена"
    };
    let (letter, tone) = icons::placeholder(&g.group.name);
    GameItem {
        id: g.group.id.as_str().into(),
        name: g.group.name.as_str().into(),
        status: status.into(),
        enabled: g.group.enabled,
        pending: g.pending_restart,
        direct: g.direct,
        running: !g.pids.is_empty(),
        icon: icons.get(icons::source(&g.group), &g.group.name),
        letter,
        tone,
    }
}

fn member_item(r: &ExeRule) -> MemberItem {
    let role = match r.role {
        Role::Game => "Игра",
        Role::Launcher => "Лаунчер",
        Role::Anticheat => "Античит",
        Role::Voice => "Голосовой чат",
        Role::Other => "Связанная программа",
    };
    let path = match &r.matcher {
        Matcher::Dir(d) => format!("Все программы в папке {d}"),
        Matcher::Suffix(s) => format!(r"…\{s}"),
        Matcher::Path(p) => p.clone(),
    };
    MemberItem {
        path: path.into(),
        role: role.into(),
        removable: r.role == Role::Other && matches!(r.matcher, Matcher::Path(_)),
    }
}

fn model<T: Clone + 'static>(items: impl Iterator<Item = T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(items.collect::<Vec<_>>()))
}

/// Changes the rows of `current` in place where possible: rebuilt rows would
/// lose their animations and the keyboard focus.
fn updated<T: Clone + PartialEq + 'static>(
    current: ModelRc<T>,
    items: impl Iterator<Item = T>,
) -> ModelRc<T> {
    let items: Vec<T> = items.collect();
    match current.as_any().downcast_ref::<VecModel<T>>() {
        Some(rows) if rows.row_count() == items.len() => {
            for (i, item) in items.into_iter().enumerate() {
                if rows.row_data(i).as_ref() != Some(&item) {
                    rows.set_row_data(i, item);
                }
            }
            current
        }
        _ => ModelRc::new(VecModel::from(items)),
    }
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

fn rate(bytes: u64) -> SharedString {
    let b = bytes as f64;
    let text = if bytes < 1_000 {
        format!("{bytes} Б/с")
    } else if bytes < 1_000_000 {
        format!("{:.0} КБ/с", b / 1e3)
    } else {
        format!("{:.1} МБ/с", b / 1e6).replace('.', ",")
    };
    text.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(connection: Connection, profile: bool) -> AppState {
        AppState {
            connection,
            profile: profile.then(|| ProfileView {
                name: "Test".into(),
                endpoint: "192.0.2.1:51820".into(),
                ipv6: false,
            }),
            ..AppState::default()
        }
    }

    fn with_game(mut s: AppState, direct: bool) -> AppState {
        s.groups.push(GroupView {
            group: vpn_core::games::group_for_exe(r"D:\Games\Test\game.exe").unwrap(),
            pids: vec![1],
            direct,
            pending_restart: false,
            candidates: vec![],
        });
        s
    }

    #[test]
    fn button_works_without_a_profile() {
        let off = state(Connection::Disconnected, false);
        assert_eq!(toggle(Some(&off)), Toggle::Connect { ask: false });
        // The network stays as it is, so there is nothing to warn about.
        let game = with_game(off, false);
        assert_eq!(toggle(Some(&game)), Toggle::Connect { ask: false });
        let on = state(Connection::NoTunnel, false);
        assert_eq!(toggle(Some(&on)), Toggle::Disconnect { ask: false });
    }

    #[test]
    fn button_starts_a_missing_service() {
        assert_eq!(toggle(None), Toggle::StartService);
    }

    #[test]
    fn button_warns_about_running_games() {
        let off = with_game(state(Connection::Disconnected, true), false);
        assert_eq!(toggle(Some(&off)), Toggle::Connect { ask: true });
        let on = with_game(state(Connection::Connected { since_unix: 0 }, true), true);
        assert_eq!(toggle(Some(&on)), Toggle::Disconnect { ask: true });
    }

    #[test]
    fn button_can_always_leave_an_unfinished_state() {
        let error = Connection::Error { text: "x".into() };
        assert_eq!(
            toggle(Some(&state(error, true))),
            Toggle::Connect { ask: false }
        );
        for c in [Connection::Connecting, Connection::Reconnecting] {
            assert_eq!(
                toggle(Some(&state(c, true))),
                Toggle::Disconnect { ask: false }
            );
        }
        let leaving = state(Connection::Disconnecting, true);
        assert_eq!(toggle(Some(&leaving)), Toggle::Nothing);
    }

    #[test]
    fn a_missing_tunnel_is_never_shown_as_protected() {
        let p = |s: &AppState| phase(Some(s), &Launch::None);
        assert_eq!(p(&state(Connection::NoTunnel, false)), Phase::NoTunnel);
        assert_eq!(p(&state(Connection::Disconnected, false)), Phase::NoProfile);
        assert_eq!(p(&state(Connection::Disconnected, true)), Phase::Off);
    }

    #[test]
    fn start_of_the_service_is_shown_until_it_answers() {
        assert_eq!(phase(None, &Launch::None), Phase::NoService);
        assert_eq!(phase(None, &Launch::Running), Phase::Starting);
        let failed = Launch::Failed("x".into());
        assert_eq!(phase(None, &failed), Phase::NoService);
        let off = state(Connection::Disconnected, true);
        assert_eq!(phase(Some(&off), &Launch::Running), Phase::Off);
    }
}
