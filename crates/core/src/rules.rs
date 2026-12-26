//! Exclusion groups and the policy that turns a process into a verdict.

use serde::{Deserialize, Serialize};

use crate::paths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    Tunnel,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Game,
    Launcher,
    Anticheat,
    Voice,
    Other,
}

/// All values are compared after [`paths::normalize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Matcher {
    /// Exact path of an executable.
    Path(String),
    /// Every executable below a game's install directory.
    Dir(String),
    /// Trailing path components, e.g. `some guard\service.exe`.
    /// Always at least two components, so a bare file name never matches.
    Suffix(String),
}

impl Matcher {
    /// Normalises the value and rejects rules that are malformed or too broad.
    pub fn validated(&self) -> Result<Self, RuleError> {
        match self {
            Self::Path(p) => {
                let p = paths::normalize(p);
                if !paths::is_local_absolute(&p) || !p.ends_with(".exe") {
                    return Err(RuleError::BadPath);
                }
                if is_shared_process(&p) {
                    return Err(RuleError::Shared);
                }
                Ok(Self::Path(p))
            }
            Self::Dir(d) => {
                let d = paths::normalize(d);
                if !paths::is_local_absolute(&d) {
                    return Err(RuleError::BadPath);
                }
                if paths::is_too_broad(&d) {
                    return Err(RuleError::TooBroad);
                }
                Ok(Self::Dir(d))
            }
            Self::Suffix(s) => {
                let s = paths::normalize(s);
                let parts: Vec<_> = s.split('\\').collect();
                if parts.len() < 2 || parts.iter().any(|p| p.is_empty() || *p == "..") {
                    return Err(RuleError::BadPath);
                }
                Ok(Self::Suffix(s))
            }
        }
    }

    /// `path` must be normalised.
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Path(p) => path == p,
            Self::Dir(d) => paths::is_inside(path, d),
            Self::Suffix(s) => path
                .strip_suffix(s.as_str())
                .is_some_and(|rest| rest.ends_with('\\')),
        }
    }

    pub fn value(&self) -> &str {
        match self {
            Self::Path(v) | Self::Dir(v) | Self::Suffix(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("Нужен полный путь к программе на локальном диске")]
    BadPath,
    #[error("Папка слишком общая: в исключения попали бы посторонние программы")]
    TooBroad,
    #[error("Это общий компонент системы, его нельзя исключить")]
    Shared,
    #[error("Некорректное название или состав группы")]
    BadGroup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeRule {
    pub matcher: Matcher,
    pub role: Role,
    /// Whether child processes become direct too. Off for launchers that
    /// start unrelated games.
    pub inherit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupSource {
    Manual,
    /// Only in settings saved by versions that had built-in game lists.
    Profile(String),
    Library,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionGroup {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub source: GroupSource,
    pub rules: Vec<ExeRule>,
}

impl ExclusionGroup {
    pub const MAX_RULES: usize = 64;
    pub const MAX_NAME_CHARS: usize = 100;

    /// Returns a copy with normalised rules, or the first problem found.
    pub fn validated(&self) -> Result<Self, RuleError> {
        let name = self.name.trim();
        let id_ok = !self.id.is_empty()
            && self.id.len() <= 160
            && !self.id.contains(|c: char| c.is_control());
        if !id_ok
            || name.is_empty()
            || name.chars().count() > Self::MAX_NAME_CHARS
            || name.contains(|c: char| c.is_control())
            || self.rules.is_empty()
            || self.rules.len() > Self::MAX_RULES
        {
            return Err(RuleError::BadGroup);
        }
        let rules = self
            .rules
            .iter()
            .map(|r| {
                Ok(ExeRule {
                    matcher: r.matcher.validated()?,
                    ..r.clone()
                })
            })
            .collect::<Result<_, RuleError>>()?;
        Ok(Self {
            name: name.to_owned(),
            rules,
            ..self.clone()
        })
    }
}

/// Processes that serve many unrelated programs. They never match a directory
/// rule and never inherit an exclusion, because that would leak other traffic.
fn is_shared_process(path: &str) -> bool {
    const SHARED: &[&str] = &[
        "svchost.exe",
        "services.exe",
        "explorer.exe",
        "dllhost.exe",
        "rundll32.exe",
        "conhost.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "runtimebroker.exe",
        "backgroundtaskhost.exe",
        "taskhostw.exe",
        "msedgewebview2.exe",
        "msiexec.exe",
    ];
    SHARED.contains(&paths::file_name(path))
}

fn is_browser(path: &str) -> bool {
    const BROWSERS: &[&str] = &[
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "opera.exe",
        "brave.exe",
        "vivaldi.exe",
        "browser.exe",
        "iexplore.exe",
        "chromium.exe",
        "librewolf.exe",
        "arc.exe",
    ];
    BROWSERS.contains(&paths::file_name(path))
}

/// Result of evaluating one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    /// Group that caused a direct verdict.
    pub group: Option<String>,
    /// Whether children of this process become direct as well.
    pub propagates: bool,
    /// Install directory of the game that this process is a part of.
    pub game_dir: Option<String>,
}

impl Decision {
    pub const TUNNEL: Self = Self {
        verdict: Verdict::Tunnel,
        group: None,
        propagates: false,
        game_dir: None,
    };
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    groups: Vec<ExclusionGroup>,
    /// Groups that are switched off. Their programs stay in the tunnel even if
    /// an excluded launcher starts them.
    disabled: Vec<ExclusionGroup>,
    /// Normalised install directories of known games.
    game_dirs: Vec<String>,
}

impl Policy {
    /// Invalid groups are dropped: their traffic stays in the tunnel.
    pub fn new(groups: &[ExclusionGroup]) -> Self {
        let (groups, disabled) = groups
            .iter()
            .filter_map(|g| g.validated().ok())
            .partition(|g| g.enabled);
        Self {
            groups,
            disabled,
            game_dirs: Vec::new(),
        }
    }

    /// Makes every installed game a matter of its own: excluding the launcher
    /// does not exclude the games it starts.
    pub fn with_games<'a>(mut self, dirs: impl IntoIterator<Item = &'a str>) -> Self {
        self.game_dirs = dirs.into_iter().map(paths::normalize).collect();
        self
    }

    fn game_dir(&self, path: &str) -> Option<String> {
        // Covers Steam games that were installed after the last scan.
        paths::steam_game_dir(path)
            .or_else(|| {
                self.game_dirs
                    .iter()
                    .find(|d| paths::is_inside(path, d))
                    .map(String::as_str)
            })
            .map(str::to_owned)
    }

    /// `path` must be normalised. An unknown path always means the tunnel.
    pub fn decide(&self, path: Option<&str>, parent: Option<&Decision>) -> Decision {
        let Some(path) = path else {
            return Decision::TUNNEL;
        };
        if is_shared_process(path) {
            return Decision::TUNNEL;
        }

        // Specific rules win over directory rules, whichever group owns them.
        let hit = self
            .find(path, |m| !matches!(m, Matcher::Dir(_)))
            .or_else(|| {
                (!is_browser(path))
                    .then(|| self.find(path, |m| matches!(m, Matcher::Dir(_))))
                    .flatten()
            });
        if let Some((group, rule)) = hit {
            return Decision {
                verdict: Verdict::Direct,
                group: Some(group.id.clone()),
                propagates: rule.inherit,
                game_dir: self.game_dir(path),
            };
        }
        if self
            .disabled
            .iter()
            .any(|g| g.rules.iter().any(|r| r.matcher.matches(path)))
        {
            return Decision::TUNNEL;
        }
        let game_dir = self.game_dir(path);

        match parent {
            // A launcher that outlives its group must not keep spreading it.
            Some(p)
                if p.verdict == Verdict::Direct
                    && p.propagates
                    && !is_browser(path)
                    && (game_dir.is_none() || game_dir == p.game_dir)
                    && p.group.as_deref().is_some_and(|g| self.has_group(g)) =>
            {
                p.clone()
            }
            _ => Decision::TUNNEL,
        }
    }

    pub fn has_group(&self, id: &str) -> bool {
        self.groups.iter().any(|g| g.id == id)
    }

    fn find(
        &self,
        path: &str,
        kind: impl Fn(&Matcher) -> bool,
    ) -> Option<(&ExclusionGroup, &ExeRule)> {
        self.groups.iter().find_map(|g| {
            g.rules
                .iter()
                .find(|r| kind(&r.matcher) && r.matcher.matches(path))
                .map(|r| (g, r))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::games::{InstalledGame, Store, group_for_exe, group_for_library};

    const STEAM: &str = r"d:\steam\steam.exe";
    const HELPER: &str = r"d:\steam\bin\cef\steamwebhelper.exe";
    const RACE: &str = r"d:\steam\steamapps\common\race\race.exe";
    const RACE_CHILD: &str = r"d:\steam\steamapps\common\race\bin\child.exe";
    const EPIC_GAME: &str = r"d:\epic\ball\ball.exe";

    fn race_group() -> ExclusionGroup {
        group_for_library(&InstalledGame {
            store: Store::Steam,
            name: "Race".into(),
            dir: r"D:\Steam\steamapps\common\Race".into(),
        })
        .unwrap()
    }

    /// Verdict of the last program when each one is started by the previous.
    fn chain(policy: &Policy, paths: &[&str]) -> Verdict {
        let mut last = Decision::TUNNEL;
        for path in paths {
            last = policy.decide(Some(path), Some(&last));
        }
        last.verdict
    }

    #[test]
    fn excluded_steam_does_not_take_its_games_along() {
        let policy = Policy::new(&[group_for_exe(STEAM).unwrap()]).with_games([r"D:\Epic\Ball"]);
        assert_eq!(chain(&policy, &[STEAM]), Verdict::Direct);
        assert_eq!(chain(&policy, &[STEAM, HELPER]), Verdict::Direct);
        assert_eq!(chain(&policy, &[STEAM, RACE]), Verdict::Tunnel);
        assert_eq!(chain(&policy, &[STEAM, RACE, RACE_CHILD]), Verdict::Tunnel);
        assert_eq!(chain(&policy, &[STEAM, EPIC_GAME]), Verdict::Tunnel);
    }

    #[test]
    fn a_game_follows_its_own_switch() {
        let steam = group_for_exe(STEAM).unwrap();
        let mut race = race_group();
        let on = Policy::new(&[steam.clone(), race.clone()]);
        assert_eq!(chain(&on, &[STEAM, RACE]), Verdict::Direct);
        race.enabled = false;
        let off = Policy::new(&[steam, race]);
        assert_eq!(chain(&off, &[STEAM, RACE]), Verdict::Tunnel);
        assert_eq!(chain(&off, &[STEAM, HELPER]), Verdict::Direct);
    }

    #[test]
    fn a_switched_off_program_outside_of_a_library_stays_in_the_tunnel() {
        let tool = r"c:\tools\tool.exe";
        let steam = group_for_exe(STEAM).unwrap();
        let mut group = group_for_exe(tool).unwrap();
        group.enabled = false;
        let policy = Policy::new(&[steam, group]);
        assert_eq!(chain(&policy, &[STEAM, tool]), Verdict::Tunnel);
    }

    #[test]
    fn a_game_added_by_its_exe_still_covers_its_own_children() {
        let policy = Policy::new(&[group_for_exe(RACE).unwrap()]);
        let outside = r"c:\program files\voice\voice.exe";
        assert_eq!(chain(&policy, &[STEAM, RACE, RACE_CHILD]), Verdict::Direct);
        assert_eq!(chain(&policy, &[RACE, outside]), Verdict::Direct);
        let other = r"d:\steam\steamapps\common\other\other.exe";
        assert_eq!(chain(&policy, &[RACE, other]), Verdict::Tunnel);
    }
}
