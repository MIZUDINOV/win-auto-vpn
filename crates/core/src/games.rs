//! Games found in launcher libraries, and how to turn them into groups.

use serde::{Deserialize, Serialize};

use crate::paths;
use crate::profile;
use crate::rules::{ExclusionGroup, ExeRule, GroupSource, Matcher, Role, RuleError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Store {
    Steam,
    Epic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledGame {
    pub store: Store,
    pub name: String,
    pub dir: String,
}

/// Group for an executable the user picked. Uses a built-in profile when one
/// matches; otherwise the executable and its children, but not its folder,
/// which may hold unrelated programs.
pub fn group_for_exe(path: &str) -> Result<ExclusionGroup, RuleError> {
    if let Some(p) = profile::for_game(path) {
        return Ok(p.to_group());
    }
    let shown = path.trim();
    let name = paths::file_name(shown);
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let normal = paths::normalize(path);
    ExclusionGroup {
        id: format!("exe:{:016x}", fnv1a(&normal)),
        name: stem.chars().take(ExclusionGroup::MAX_NAME_CHARS).collect(),
        enabled: true,
        source: GroupSource::Manual,
        rules: vec![ExeRule {
            matcher: Matcher::Path(normal),
            role: Role::Game,
            inherit: true,
        }],
    }
    .validated()
}

/// Group for a library game: everything inside its install directory.
pub fn group_for_library(game: &InstalledGame) -> Result<ExclusionGroup, RuleError> {
    let dir = paths::normalize(&game.dir);
    ExclusionGroup {
        id: format!("lib:{:016x}", fnv1a(&dir)),
        name: game
            .name
            .chars()
            .take(ExclusionGroup::MAX_NAME_CHARS)
            .collect(),
        enabled: true,
        source: GroupSource::Library,
        rules: vec![ExeRule {
            matcher: Matcher::Dir(dir),
            role: Role::Game,
            inherit: true,
        }],
    }
    .validated()
}

/// Stable id derived from a path; not used for security.
fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}
