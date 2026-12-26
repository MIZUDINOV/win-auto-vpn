//! Log files: one per start of a program, with local time.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::prelude::*;
use windows::Wdk::System::SystemServices::RtlGetVersion;
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::SystemInformation::{GetLocalTime, OSVERSIONINFOW};

/// Older files of the same program are deleted.
const KEEP_FILES: usize = 20;

/// `logs` in the folder of the running program.
pub fn dir_beside_exe() -> io::Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name("logs"))
}

/// Sends all messages of this process to a new file. Call once.
pub fn to_file(dir: &Path, name: &str) -> io::Result<PathBuf> {
    let (path, file) = create(dir, name)?;
    prune(dir, name);
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_timer(LocalTime)
        .with_writer(Mutex::new(file));
    tracing_subscriber::registry()
        .with(layer)
        .with(filter())
        .try_init()
        .map_err(io::Error::other)?;
    header();
    Ok(path)
}

pub fn to_console() {
    let layer = tracing_subscriber::fmt::layer().with_timer(LocalTime);
    let _ = tracing_subscriber::registry()
        .with(layer)
        .with(filter())
        .try_init();
    header();
}

/// Libraries of the interface are chatty and say nothing about the VPN.
fn filter() -> Targets {
    Targets::new()
        .with_default(LevelFilter::WARN)
        .with_target("gotatun", LevelFilter::INFO)
        .with_target("vpn_engine", LevelFilter::INFO)
        .with_target("vpn_log", LevelFilter::INFO)
        .with_target("vpn_platform", LevelFilter::DEBUG)
        .with_target("vpn_service", LevelFilter::DEBUG)
        .with_target("vpn_ui", LevelFilter::DEBUG)
}

fn header() {
    // Neither program has a visible console, so a crash would leave no trace.
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        tracing::error!("crash: {p}");
        default(p);
    }));
    let mut v = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure is valid and states its own size.
    let _ = unsafe { RtlGetVersion(&mut v) };
    let exe = std::env::current_exe().unwrap_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    tracing::info!(
        "started: version {}, {} {args:?}, pid {}, Windows {}.{}.{}",
        env!("CARGO_PKG_VERSION"),
        exe.display(),
        std::process::id(),
        v.dwMajorVersion,
        v.dwMinorVersion,
        v.dwBuildNumber
    );
}

/// Never opens an existing file, which might be a link to another place.
fn create(dir: &Path, name: &str) -> io::Result<(PathBuf, File)> {
    std::fs::create_dir_all(dir)?;
    let t = now();
    let path = dir.join(format!(
        "{name}_{:04}-{:02}-{:02}_{:02}-{:02}-{:02}-{:03}.log",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    ));
    let file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(&path)?;
    Ok((path, file))
}

fn prune(dir: &Path, name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{name}_");
    let mut names: Vec<_> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with(&prefix) && n.ends_with(".log"))
        .collect();
    // The date in the name makes this the order of creation.
    names.sort();
    for old in names.iter().rev().skip(KEEP_FILES) {
        let _ = std::fs::remove_file(dir.join(old));
    }
}

fn now() -> SYSTEMTIME {
    // SAFETY: takes no input.
    unsafe { GetLocalTime() }
}

struct LocalTime;

impl FormatTime for LocalTime {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        let t = now();
        write!(
            w,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_messages_and_keeps_only_recent_files() {
        let dir = std::env::temp_dir().join(format!("vpn-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..KEEP_FILES + 5 {
            std::fs::write(dir.join(format!("service_2020-01-01_{i:02}.log")), "old").unwrap();
        }
        std::fs::write(dir.join("ui_2020.log"), "other program").unwrap();
        std::fs::write(dir.join("service_notes.txt"), "not a log").unwrap();

        let path = to_file(&dir, "service").unwrap();
        tracing::info!(target: "vpn_service", "hello");
        tracing::info!(target: "winit", "noise");

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("started: version"), "{text}");
        assert!(text.contains("hello") && !text.contains("noise"), "{text}");
        assert!(!dir.join("service_2020-01-01_00.log").exists());
        assert!(dir.join("ui_2020.log").exists());
        assert!(dir.join("service_notes.txt").exists());
        // The new log, the notes, the other program and the rest.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), KEEP_FILES + 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
