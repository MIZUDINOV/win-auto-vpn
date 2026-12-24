//! Notification-area icon and its menu.

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    Toggle,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tint {
    Off,
    On,
    Busy,
    Error,
}

pub struct Tray {
    icon: TrayIcon,
    status: MenuItem,
    toggle: MenuItem,
    shown: Option<(Tint, String)>,
}

impl Tray {
    /// Must be created on the UI thread. `act` is called on that thread too.
    pub fn new(
        act: impl Fn(TrayAction) + Send + Sync + Clone + 'static,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let status = MenuItem::new("VPN", false, None);
        let toggle = MenuItem::new("Подключить", false, None);
        let open = MenuItem::new("Открыть", true, None);
        let quit = MenuItem::new("Закрыть окно и значок", true, None);
        let menu = Menu::with_items(&[
            &status,
            &PredefinedMenuItem::separator(),
            &toggle,
            &open,
            &PredefinedMenuItem::separator(),
            &quit,
        ])?;
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("VPN")
            .with_icon(draw(Tint::Off)?)
            .build()?;

        let ids = [
            (toggle.id().clone(), TrayAction::Toggle),
            (open.id().clone(), TrayAction::Open),
            (quit.id().clone(), TrayAction::Quit),
        ];
        let on_menu = act.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
            if let Some((_, a)) = ids.iter().find(|(id, _)| *id == e.id) {
                on_menu(*a);
            }
        })));
        TrayIconEvent::set_event_handler(Some(move |e| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = e
            {
                act(TrayAction::Open);
            }
        }));
        Ok(Self {
            icon,
            status,
            toggle,
            shown: None,
        })
    }

    /// `toggle` is the menu text, or `None` when the action is unavailable.
    pub fn update(&mut self, tint: Tint, status: &str, toggle: Option<&str>) {
        self.toggle.set_enabled(toggle.is_some());
        self.toggle.set_text(toggle.unwrap_or("Подключить"));
        let next = (tint, status.to_owned());
        if self.shown.as_ref() == Some(&next) {
            return;
        }
        self.status.set_text(status);
        let _ = self.icon.set_tooltip(Some(format!("VPN: {status}")));
        if let Ok(icon) = draw(tint) {
            let _ = self.icon.set_icon(Some(icon));
        }
        self.shown = Some(next);
    }
}

/// A ring with a dot, so states differ by shape as well as by colour.
fn draw(tint: Tint) -> Result<Icon, tray_icon::BadIcon> {
    const SIZE: u32 = 32;
    let (rgb, dot) = match tint {
        Tint::Off => ([150, 160, 168], 0.0),
        Tint::On => ([46, 184, 156], 7.5),
        Tint::Busy => ([240, 176, 78], 4.0),
        Tint::Error => ([240, 100, 90], 4.0),
    };
    let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
            let r = (dx * dx + dy * dy).sqrt();
            let ring = 2.5 - (r - 12.0).abs();
            let alpha = ring.max(dot - r).clamp(0.0, 1.0);
            rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], (alpha * 255.0) as u8]);
        }
    }
    Icon::from_rgba(rgba, SIZE, SIZE)
}
