use serde::{Deserialize, Serialize};
use vpn_core::games::InstalledGame;
use vpn_core::rules::ExclusionGroup;

/// Bumped on every incompatible change; both sides must match.
pub const PROTOCOL_VERSION: u32 = 1;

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
        let name = match self {
            Self::Hello { .. } => "Hello",
            Self::Connect => "Connect",
            Self::Disconnect { .. } => "Disconnect",
            Self::ImportProfile { .. } => "ImportProfile",
            Self::RemoveProfile => "RemoveProfile",
            Self::AddExe { .. } => "AddExe",
            Self::AddLibraryGame { .. } => "AddLibraryGame",
            Self::SetGroupEnabled { .. } => "SetGroupEnabled",
            Self::RemoveGroup { .. } => "RemoveGroup",
            Self::AnswerCandidate { .. } => "AnswerCandidate",
            Self::AnswerOffer { .. } => "AnswerOffer",
            Self::Unignore { .. } => "Unignore",
            Self::RescanLibrary => "RescanLibrary",
            Self::SetSettings(_) => "SetSettings",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerMsg {
    Hello {
        version: u32,
    },
    State(Box<AppState>),
    Traffic(Traffic),
    Offer(Offer),
    /// The offered game has exited or was handled elsewhere.
    OfferClosed {
        offer: u64,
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
    /// False when the built-in process list has not been confirmed yet.
    pub verified: bool,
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
    pub path: String,
    pub pid: u32,
}
