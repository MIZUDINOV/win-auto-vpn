//! Built-in game profiles, compiled into the binary.

use std::sync::LazyLock;

use serde::Deserialize;

use crate::paths;
use crate::rules::{ExclusionGroup, ExeRule, GroupSource, Matcher, Role};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameProfile {
    pub id: String,
    pub name: String,
    /// Set once the process list has been confirmed on a real machine.
    pub verified: bool,
    #[serde(rename = "process")]
    pub processes: Vec<ProfileProcess>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileProcess {
    /// Trailing path components, at least two.
    pub path: String,
    pub role: Role,
    #[serde(default)]
    pub inherit: bool,
}

const SOURCES: &[&str] = &[
    include_str!("../../../profiles/valorant.toml"),
    include_str!("../../../profiles/apex.toml"),
    include_str!("../../../profiles/helldivers2.toml"),
    include_str!("../../../profiles/minecraft-java.toml"),
];

/// A profile that fails to parse is skipped: its game stays in the tunnel.
static PROFILES: LazyLock<Vec<GameProfile>> = LazyLock::new(|| {
    SOURCES
        .iter()
        .filter_map(|s| toml::from_str(s).ok())
        .collect()
});

pub fn all() -> &'static [GameProfile] {
    &PROFILES
}

impl GameProfile {
    pub fn to_group(&self) -> ExclusionGroup {
        ExclusionGroup {
            id: format!("profile:{}", self.id),
            name: self.name.clone(),
            enabled: true,
            source: GroupSource::Profile(self.id.clone()),
            rules: self
                .processes
                .iter()
                .map(|p| ExeRule {
                    matcher: Matcher::Suffix(paths::normalize(&p.path)),
                    role: p.role,
                    inherit: p.inherit,
                })
                .collect(),
        }
    }

    /// Whether `path` is the game itself, not a launcher or a service.
    pub fn is_game(&self, path: &str) -> bool {
        let path = paths::normalize(path);
        self.processes.iter().any(|p| {
            p.role == Role::Game
                && path
                    .strip_suffix(&paths::normalize(&p.path))
                    .is_some_and(|rest| rest.ends_with('\\'))
        })
    }
}

pub fn for_game(path: &str) -> Option<&'static GameProfile> {
    all().iter().find(|p| p.is_game(path))
}
