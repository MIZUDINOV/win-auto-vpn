//! Windows path normalisation used by every rule comparison.

/// Longest path accepted from configuration or from the UI.
pub const MAX_PATH_CHARS: usize = 1024;

/// Lowercases, unifies separators and strips the `\\?\` prefix.
pub fn normalize(path: &str) -> String {
    let path = path.trim().replace('/', "\\");
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    path.trim_end_matches('\\').to_lowercase()
}

/// Resolves junctions, substituted drives and short names. Windows reports the
/// real path of a running process, so a rule for any other spelling would never
/// match. Falls back to the given path.
pub fn real(path: &std::path::Path) -> String {
    let path = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    match path.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned(),
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Install directory of the Steam game that `path` (normalised) belongs to.
pub fn steam_game_dir(path: &str) -> Option<&str> {
    const COMMON: &str = r"\steamapps\common\";
    let start = path.find(COMMON)? + COMMON.len();
    let len = path[start..].find('\\')?;
    Some(&path[..start + len])
}

/// Whether `path` (normalised) is inside `dir` (normalised).
pub fn is_inside(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// A local absolute path such as `c:\games\x.exe`, without `.` or `..` parts.
/// Network and device paths are rejected.
pub fn is_local_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.chars().count() <= MAX_PATH_CHARS
        && bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !path[3..].contains(|c: char| c == ':' || c.is_control())
        && !path[3..]
            .split('\\')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

/// Directories too broad to exclude as a whole: a rule for them would send
/// unrelated programs outside the tunnel.
pub fn is_too_broad(dir: &str) -> bool {
    const BROAD: &[&str] = &[
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "users",
        "steam",
        "steamapps",
        "common",
        "epic games",
        "games",
        "downloads",
        "desktop",
        "documents",
        "appdata",
        "local",
        "roaming",
        "temp",
    ];
    let mut parts = dir.split('\\').skip(1);
    let first = parts.next().unwrap_or("");
    let last = file_name(dir);
    let depth = dir.split('\\').count();
    first.is_empty()
        || first == "windows"
        || BROAD.contains(&last)
        || (first == "users" && depth <= 3)
}
