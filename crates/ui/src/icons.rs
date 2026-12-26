//! Icons of the listed programs, read from their files on a background thread.
//!
//! Paths come from settings and launcher manifests, so only local ones are
//! opened: a network path would leak the user's credentials.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use slint::{Color, Image, Rgba8Pixel, SharedPixelBuffer, SharedString};
use vpn_core::{ExclusionGroup, Matcher, Role, paths};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, HBITMAP, ReleaseDC,
};
use windows::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
};
use windows::Win32::UI::Shell::SHDefExtractIconW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};
use windows::core::{HSTRING, PCWSTR};

type Pixels = SharedPixelBuffer<Rgba8Pixel>;

const ICON_SIZE: u32 = 64;
/// Limits of the search for a game's main program.
const MAX_DEPTH: usize = 4;
const MAX_ENTRIES: usize = 4_000;
/// How many programs to try until one has an icon.
const MAX_TRIES: usize = 4;

/// Where to look: an executable or a game's folder.
struct Request {
    source: String,
    name: String,
}

pub struct Icons {
    /// Requested sources; empty images are still being read or do not exist.
    known: RefCell<HashMap<String, Image>>,
    queue: mpsc::Sender<Request>,
}

/// Icons that were found, by source.
pub type Found = Vec<(String, Pixels)>;

impl Icons {
    /// `ready` is called on the background thread.
    pub fn new(ready: impl Fn(Found) + Send + 'static) -> Self {
        let (queue, requests) = mpsc::channel::<Request>();
        // Without the thread the letters simply stay.
        let _ = std::thread::Builder::new()
            .name("icons".into())
            .spawn(move || {
                // SAFETY: changes only the priority of this very thread. Games
                // must not notice the disk being read.
                let _ =
                    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
                while let Ok(first) = requests.recv() {
                    let batch = std::iter::once(first).chain(requests.try_iter().take(15));
                    let found: Found = batch
                        .filter_map(|r| Some((load(&r.source, &r.name)?, r.source)))
                        .map(|(pixels, source)| (source, pixels))
                        .collect();
                    if !found.is_empty() {
                        ready(found);
                    }
                }
            });
        Self {
            known: RefCell::default(),
            queue,
        }
    }

    /// The icon, or an empty image and a request to read it.
    pub fn get(&self, source: &str, name: &str) -> Image {
        if let Some(icon) = self.known.borrow().get(source) {
            return icon.clone();
        }
        self.known
            .borrow_mut()
            .insert(source.to_owned(), Image::default());
        let _ = self.queue.send(Request {
            source: source.to_owned(),
            name: name.to_owned(),
        });
        Image::default()
    }

    pub fn add(&self, found: Found) {
        self.known.borrow_mut().extend(
            found
                .into_iter()
                .map(|(source, pixels)| (source, Image::from_rgba8(pixels))),
        );
    }
}

/// The program or folder that stands for the group.
pub fn source(group: &ExclusionGroup) -> &str {
    group
        .rules
        .iter()
        .filter(|r| r.role == Role::Game)
        .find_map(|r| match &r.matcher {
            Matcher::Path(p) | Matcher::Dir(p) => Some(p.as_str()),
            Matcher::Suffix(_) => None,
        })
        .unwrap_or("")
}

/// What to show instead of an icon: a letter on a colour made from the name.
/// None of the colours resembles teal or amber, which stand for traffic.
pub fn placeholder(name: &str) -> (SharedString, Color) {
    const TONES: [u32; 6] = [0x5865f2, 0x8b4fc7, 0xb8407a, 0x3a6fb0, 0xa8483c, 0x5b6a86];
    let letter = name.chars().find(|c| c.is_alphanumeric());
    let letter: String = letter.map_or("?".into(), |c| c.to_uppercase().collect());
    let sum = name
        .chars()
        .fold(0u32, |h, c| h.wrapping_mul(31).wrapping_add(c.into()));
    let tone = TONES[sum as usize % TONES.len()];
    (letter.into(), Color::from_argb_encoded(0xff00_0000 | tone))
}

fn load(source: &str, name: &str) -> Option<Pixels> {
    if !paths::is_local_absolute(source) {
        return None;
    }
    let path = Path::new(source);
    if path.is_dir() {
        programs(path, name)
            .iter()
            .take(MAX_TRIES)
            .find_map(|p| extract(p))
    } else {
        extract(path)
    }
}

/// Programs in a game's folder, the most likely main one first.
fn programs(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut level = vec![dir.to_path_buf()];
    let mut seen = 0;
    for depth in 0..MAX_DEPTH {
        let mut next = Vec::new();
        for entry in level.iter().filter_map(|d| d.read_dir().ok()).flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                break;
            }
            let Ok(entry) = entry else { continue };
            // Links and junctions are neither files nor directories here.
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                next.push(entry.path());
            } else if kind.is_file() {
                let file = entry.file_name().to_string_lossy().to_lowercase();
                if let Some(stem) = file.strip_suffix(".exe") {
                    let size = entry.metadata().map_or(0, |m| m.len());
                    found.push((rank(stem, name, depth), size, entry.path()));
                }
            }
        }
        level = next;
    }
    // Among equals the largest file is usually the game itself.
    found.sort_by(|a, b| (a.0, b.1).cmp(&(b.0, a.1)));
    found.into_iter().map(|(_, _, path)| path).collect()
}

/// Lower is better. `stem` is a lowercase file name without `.exe`.
fn rank(stem: &str, name: &str, depth: usize) -> usize {
    const TOOLS: &[&str] = &[
        "unins",
        "crash",
        "setup",
        "install",
        "redist",
        "dxwebsetup",
        "anticheat",
        "battleye",
        "beservice",
        "report",
        "helper",
        "update",
        "cef",
        "webview",
        "console",
        "server",
    ];
    let plain = |s: &str| -> String {
        s.to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect()
    };
    let (file, game) = (plain(stem), plain(name));
    let tool = TOOLS.iter().any(|t| stem.contains(t));
    let related =
        !file.is_empty() && !game.is_empty() && (game.contains(&file) || file.contains(&game));
    usize::from(tool) * 100 + usize::from(!related) * 10 + depth
}

fn extract(path: &Path) -> Option<Pixels> {
    let file = HSTRING::from(path);
    let mut icon = HICON::default();
    // SAFETY: the path outlives the call and `icon` receives a handle we own.
    let result = unsafe {
        SHDefExtractIconW(
            PCWSTR(file.as_ptr()),
            0,
            0,
            Some(&mut icon),
            None,
            ICON_SIZE,
        )
    };
    if result.is_err() || icon.is_invalid() {
        return None;
    }
    let mut info = ICONINFO::default();
    // SAFETY: `icon` is valid until destroyed here; the two bitmaps made by
    // GetIconInfo belong to us and are deleted once.
    unsafe {
        let pixels = GetIconInfo(icon, &mut info).ok().and_then(|()| {
            let color = bitmap(info.hbmColor);
            let mask = bitmap(info.hbmMask);
            let _ = DeleteObject(info.hbmColor.into());
            let _ = DeleteObject(info.hbmMask.into());
            compose(color?, mask)
        });
        let _ = DestroyIcon(icon);
        pixels
    }
}

/// Pixels of a bitmap as top-down BGRA.
struct Bitmap {
    width: u32,
    height: u32,
    bgra: Vec<u8>,
}

fn bitmap(handle: HBITMAP) -> Option<Bitmap> {
    let mut shape = BITMAP::default();
    // SAFETY: GetObjectW writes at most the given size into `shape`.
    let written = unsafe {
        GetObjectW(
            handle.into(),
            size_of::<BITMAP>() as i32,
            Some((&raw mut shape).cast()),
        )
    };
    let side = 1..=1024;
    if written == 0 || !side.contains(&shape.bmWidth) || !side.contains(&shape.bmHeight) {
        return None;
    }
    let (width, height) = (shape.bmWidth as u32, shape.bmHeight as u32);
    let mut bgra = vec![0; (width * height * 4) as usize];
    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: shape.bmWidth,
            biHeight: -shape.bmHeight,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: the buffer holds `height` rows of 32-bit pixels as described by
    // `info`, and the screen DC is released right after.
    let rows = unsafe {
        let dc = GetDC(None);
        let rows = GetDIBits(
            dc,
            handle,
            0,
            height,
            Some(bgra.as_mut_ptr().cast()),
            &mut info,
            DIB_RGB_COLORS,
        );
        ReleaseDC(None, dc);
        rows
    };
    (rows as u32 == height).then_some(Bitmap {
        width,
        height,
        bgra,
    })
}

/// Old icons have no alpha channel; their mask is black where they are opaque.
fn compose(mut color: Bitmap, mask: Option<Bitmap>) -> Option<Pixels> {
    let (pixels, _) = color.bgra.as_chunks_mut::<4>();
    if pixels.iter().all(|p| p[3] == 0) {
        let mask = mask.filter(|m| m.width == color.width && m.height == color.height)?;
        for (p, m) in pixels.iter_mut().zip(mask.bgra.as_chunks::<4>().0) {
            p[3] = if m[0] == 0 { 255 } else { 0 };
        }
    }
    for p in pixels {
        p.swap(0, 2);
    }
    Some(Pixels::clone_from_slice(
        &color.bgra,
        color.width,
        color.height,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_icon_of_a_system_program() {
        let windows = std::env::var("SystemRoot").unwrap();
        let icon = extract(&Path::new(&windows).join("explorer.exe")).unwrap();
        assert_eq!((icon.width(), icon.height()), (ICON_SIZE, ICON_SIZE));
        assert!(icon.as_slice().iter().any(|p| p.a == 255));
        assert!(icon.as_slice().iter().any(|p| p.a == 0));
    }

    #[test]
    fn missing_and_network_files_have_no_icon() {
        assert!(load(r"c:\no such folder\game.exe", "Game").is_none());
        assert!(load(r"\\server\share\game.exe", "Game").is_none());
        assert!(load("", "Game").is_none());
    }

    #[test]
    fn the_game_comes_before_its_tools() {
        let game = "Sample Quest";
        let deep = rank("samplequest-win64-shipping", game, 3);
        assert!(deep < rank("engine", game, 0));
        assert!(rank("engine", game, 3) < rank("unitycrashhandler64", game, 0));
        assert!(rank("engine", game, 3) < rank("sample quest setup", game, 0));
    }

    #[test]
    fn placeholder_is_stable_and_never_empty() {
        assert_eq!(placeholder("«игра»").0, "И");
        assert_eq!(placeholder("").0, "?");
        assert_eq!(placeholder("Quest"), placeholder("Quest"));
    }
}
