use serde::{Deserialize, Serialize};
use vpn_core::games::InstalledGame;
use vpn_core::rules::ExclusionGroup;

/// Bumped on every incompatible change; both sides must match.
pub const PROTOCOL_VERSION: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisconnectMode {
    Now,
    /// Stop the VPN but keep direct connections until excluded games exit.
    AfterGames,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfferAnswer {
    /// Exclude the game; takes effect the next time it starts.
    Exclude,
    No,
    Never,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum ClientMsg {
    Hello {
        version: u32,
    },
    Connect,
    Disconnect {
        mode: DisconnectMode,
    },
    ImportProfile {
        name: String,
        text: String,
    },
    RemoveProfile,
    AddExe {
        path: String,
    },
    /// Must refer to a game the service itself has found.
    AddLibraryGame {
        dir: String,
    },
    SetGroupEnabled {
        id: String,
        enabled: bool,
    },
    RemoveGroup {
        id: String,
    },
    AnswerCandidate {
        group: String,
        path: String,
        accept: bool,
    },
    /// Takes back an accepted candidate.
    RemoveProgram {
        group: String,
        path: String,
    },
    AnswerOffer {
        offer: u64,
        answer: OfferAnswer,
    },
    /// Allow offers for this game again.
    Unignore {
        path: String,
    },
    RescanLibrary,
    SetSettings(Settings),
}

/// The imported profile contains a private key, so its text is never printed.
impl std::fmt::Debug for ClientMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hello { version } => write!(f, "Hello, version {version}"),
            Self::Connect => f.write_str("Connect"),
            Self::Disconnect { mode } => write!(f, "Disconnect {mode:?}"),
            Self::ImportProfile { name, .. } => write!(f, "ImportProfile {name:?}"),
            Self::RemoveProfile => f.write_str("RemoveProfile"),
            Self::AddExe { path } => write!(f, "AddExe {path}"),
            Self::AddLibraryGame { dir } => write!(f, "AddLibraryGame {dir}"),
            Self::SetGroupEnabled { id, enabled } => {
                write!(f, "SetGroupEnabled {id} enabled={enabled}")
            }
            Self::RemoveGroup { id } => write!(f, "RemoveGroup {id}"),
            Self::AnswerCandidate {
                group,
                path,
                accept,
            } => write!(f, "AnswerCandidate {group} accept={accept} {path}"),
            Self::RemoveProgram { group, path } => write!(f, "RemoveProgram {group} {path}"),
            Self::AnswerOffer { offer, answer } => write!(f, "AnswerOffer {offer} {answer:?}"),
            Self::Unignore { path } => write!(f, "Unignore {path}"),
            Self::RescanLibrary => f.write_str("RescanLibrary"),
            Self::SetSettings(s) => write!(f, "{s:?}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerMsg {
    Hello {
        version: u32,
    },
    State(Box<AppState>),
    Traffic(Traffic),
    /// A new offer, or a known one (same `id`) that has changed.
    Offer(Offer),
    /// The offer was answered, handled elsewhere or is out of date.
    OfferClosed {
        offer: u64,
    },
    /// Answer to `RescanLibrary`: how many games were not known before.
    Rescanned {
        new: u32,
    },
    /// Result of a user action that failed.
    Error {
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Connection {
    #[default]
    Disconnected,
    Connecting,
    Connected {
        since_unix: u64,
    },
    /// The tunnel is down but traffic stays blocked.
    Reconnecting,
    Disconnecting,
    /// The VPN is off; direct connections of running games are kept alive.
    WaitingForGames,
    Error {
        text: String,
    },
    /// Turned on without a VPN profile: there is no tunnel and the network of
    /// the computer is left alone, so nothing is protected.
    NoTunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Settings {
    pub allow_lan: bool,
    pub connect_on_boot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileView {
    pub name: String,
    pub endpoint: String,
    pub ipv6: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupView {
    pub group: ExclusionGroup,
    /// Running processes of the group.
    pub pids: Vec<u32>,
    /// At least one running process is really going direct.
    pub direct: bool,
    pub pending_restart: bool,
    /// Related programs that need the user's confirmation.
    pub candidates: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AppState {
    pub connection: Connection,
    pub profile: Option<ProfileView>,
    pub groups: Vec<GroupView>,
    /// Found games that are not excluded yet.
    pub library: Vec<InstalledGame>,
    pub ignored: Vec<String>,
    pub settings: Settings,
}

/// Bytes per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Traffic {
    pub tunnel_down: u64,
    pub tunnel_up: u64,
    pub direct_down: u64,
    pub direct_up: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub id: u64,
    pub name: String,
    /// The program that was noticed first. It may have exited already.
    pub path: String,
    /// Running programs of the game. Empty once the game has exited.
    pub pids: Vec<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_text_is_never_printed() {
        let msg = ClientMsg::ImportProfile {
            name: "Home".into(),
            text: "PrivateKey = secret".into(),
        };
        let printed = format!("{msg:?}");
        assert!(printed.contains("Home") && !printed.contains("secret"));
    }
}
