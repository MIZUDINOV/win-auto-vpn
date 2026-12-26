//! Choices that concern only the look of the window, so the service does not
//! need to know them. Kept per user in `%LOCALAPPDATA%\VpnUi`.

use std::path::{Path, PathBuf};

use crate::ThemeMode;

const THEME_FILE: &str = "theme.txt";

pub fn dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| PathBuf::from(base).join("VpnUi"))
}

/// Anything missing or unreadable means the theme of Windows.
pub fn load_theme(dir: &Path) -> ThemeMode {
    let text = std::fs::read_to_string(dir.join(THEME_FILE)).unwrap_or_default();
    match text.trim() {
        "light" => ThemeMode::Light,
        "dark" => ThemeMode::Dark,
        _ => ThemeMode::System,
    }
}

pub fn save_theme(dir: &Path, theme: ThemeMode) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let text = match theme {
        ThemeMode::System => "system",
        ThemeMode::Light => "light",
        ThemeMode::Dark => "dark",
    };
    std::fs::write(dir.join(THEME_FILE), text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("vpn-ui-prefs-{}", std::process::id()));
        assert_eq!(load_theme(&dir), ThemeMode::System);
        for theme in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::System] {
            save_theme(&dir, theme).unwrap();
            assert_eq!(load_theme(&dir), theme);
        }
        std::fs::write(dir.join(THEME_FILE), "purple").unwrap();
        assert_eq!(load_theme(&dir), ThemeMode::System);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
