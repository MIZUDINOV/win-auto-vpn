//! Installed games from the manifests of Steam and Epic Games.
//!
//! These files are writable by ordinary users, so their contents are only
//! suggestions; rules made from them are validated like any other input. Only
//! local paths are opened: a network path would leak the computer's credentials.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use vpn_core::games::{InstalledGame, Store};
use vpn_core::paths::{is_local_absolute, real};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::w;

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GAMES: usize = 2_000;

pub fn scan() -> Vec<InstalledGame> {
    let mut games = steam();
    games.extend(epic());
    games.sort_by_key(|g| g.name.to_lowercase());
    games.dedup_by(|a, b| a.dir.eq_ignore_ascii_case(&b.dir));
    games.truncate(MAX_GAMES);
    games
}

fn read(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn files(dir: &Path, prefix: &str, suffix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_lowercase();
            name.starts_with(prefix) && name.ends_with(suffix)
        })
        .map(|e| e.path())
        .collect()
}

fn steam_dir() -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let mut size = size_of_val(&buf) as u32;
    // SAFETY: `size` is the buffer size in bytes; the result is null-terminated.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\WOW6432Node\\Valve\\Steam"),
            w!("InstallPath"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if code != ERROR_SUCCESS {
        return None;
    }
    let len = buf.iter().position(|c| *c == 0)?;
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

fn steam() -> Vec<InstalledGame> {
    let Some(root) = steam_dir() else {
        return Vec::new();
    };
    let mut apps = vec![root.join("steamapps")];
    if let Some(text) = read(&root.join(r"steamapps\libraryfolders.vdf")) {
        apps.extend(
            vdf_values(&text, "path")
                .into_iter()
                .filter(|p| is_local_absolute(p))
                .map(|p| PathBuf::from(p).join("steamapps")),
        );
    }
    let mut games = Vec::new();
    for dir in apps {
        for file in files(&dir, "appmanifest_", ".acf") {
            let Some(text) = read(&file) else { continue };
            let first = |key| vdf_values(&text, key).into_iter().next();
            let (Some(name), Some(sub)) = (first("name"), first("installdir")) else {
                continue;
            };
            if name.starts_with("Steamworks Common") || sub.contains(['\\', '/', ':']) {
                continue;
            }
            let path = dir.join("common").join(sub);
            if path.is_dir() {
                games.push(InstalledGame {
                    store: Store::Steam,
                    name,
                    dir: real(&path),
                });
            }
        }
    }
    games
}

/// Values of `"key" "value"` lines in Valve's text format.
fn vdf_values(text: &str, key: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix('"')?;
            let (name, rest) = rest.split_once('"')?;
            if !name.eq_ignore_ascii_case(key) {
                return None;
            }
            let value = rest.trim().strip_prefix('"')?.strip_suffix('"')?;
            Some(value.replace(r"\\", r"\"))
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EpicManifest {
    display_name: String,
    install_location: String,
    #[serde(default)]
    app_categories: Vec<String>,
}

fn epic() -> Vec<InstalledGame> {
    let Some(base) = std::env::var_os("ProgramData") else {
        return Vec::new();
    };
    let dir = PathBuf::from(base).join(r"Epic\EpicGamesLauncher\Data\Manifests");
    files(&dir, "", ".item")
        .iter()
        .filter_map(|f| serde_json::from_str::<EpicManifest>(&read(f)?).ok())
        .filter(|m| m.app_categories.is_empty() || m.app_categories.iter().any(|c| c == "games"))
        .filter(|m| {
            is_local_absolute(&m.install_location) && Path::new(&m.install_location).is_dir()
        })
        .map(|m| InstalledGame {
            store: Store::Epic,
            name: m.display_name,
            dir: real(Path::new(&m.install_location)),
        })
        .collect()
}
