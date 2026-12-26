//! Games found in launcher libraries, and how to turn them into groups.

use serde::{Deserialize, Serialize};

use crate::paths;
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

/// Group for an executable the user picked: the executable and its children,
/// but not its folder, which may hold unrelated programs.
pub fn group_for_exe(path: &str) -> Result<ExclusionGroup, RuleError> {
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

/// Group for a library game: everything inside its install directory. Programs
/// outside of it are found while the game runs and need the user's consent.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Policy, Verdict};

    fn installed(dir: &str) -> ExclusionGroup {
        group_for_library(&InstalledGame {
            store: Store::Steam,
            name: "Game".into(),
            dir: dir.into(),
        })
        .unwrap()
    }

    fn is_direct(group: &ExclusionGroup, path: &str) -> bool {
        let policy = Policy::new(std::slice::from_ref(group));
        policy.decide(Some(path), None).verdict == Verdict::Direct
    }

    #[test]
    fn library_game_covers_its_folder_and_nothing_else() {
        let g = installed(r"D:\Steam\steamapps\common\Race");
        assert_eq!(g.rules.len(), 1);
        assert!(is_direct(
            &g,
            r"d:\steam\steamapps\common\race\bin\race.exe"
        ));
        assert!(!is_direct(&g, r"d:\steam\steamapps\common\other\other.exe"));
        assert!(!is_direct(&g, r"c:\program files\guard\guard.exe"));
    }
}
