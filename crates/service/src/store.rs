//! Settings on disk. The VPN profile, which holds the private key, is kept
//! separately and encrypted.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vpn_core::rules::ExclusionGroup;
use vpn_core::wgconf::{self, TunnelConfig};
use vpn_ipc::Settings;
use vpn_platform::storage;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub settings: Settings,
    pub profile_name: Option<String>,
    pub groups: Vec<ExclusionGroup>,
    /// Games that must not be offered: an executable or an install directory.
    pub ignored: Vec<String>,
    /// Related programs the user decided to keep in the VPN, by group.
    pub rejected: BTreeMap<String, BTreeSet<String>>,
    /// Related programs the user accepted for groups that were removed since.
    /// They come back together with the group.
    pub confirmed: BTreeMap<String, BTreeSet<String>>,
    /// Related programs found on this computer that wait for an answer.
    pub found: BTreeMap<String, BTreeSet<String>>,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open() -> io::Result<Self> {
        Ok(Self {
            dir: storage::data_dir()?,
        })
    }

    #[cfg(test)]
    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn log_dir(&self) -> PathBuf {
        self.dir.join("logs")
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    fn profile_path(&self) -> PathBuf {
        self.dir.join("profile.bin")
    }

    /// A damaged file is set aside, not overwritten.
    pub fn load(&self) -> Config {
        let path = self.config_path();
        let text = match std::fs::read(&path) {
            Ok(t) => t,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    tracing::error!("cannot read the configuration: {e}");
                }
                return Config::default();
            }
        };
        serde_json::from_slice(&text).unwrap_or_else(|e| {
            tracing::error!("damaged configuration: {e}");
            let _ = std::fs::rename(&path, path.with_extension("damaged"));
            Config::default()
        })
    }

    pub fn save(&self, config: &Config) -> io::Result<()> {
        storage::write_atomic(&self.config_path(), &serde_json::to_vec_pretty(config)?)
    }

    pub fn load_profile(&self) -> io::Result<TunnelConfig> {
        let text = storage::unprotect(&std::fs::read(self.profile_path())?)?;
        let text = std::str::from_utf8(&text).map_err(io::Error::other)?;
        wgconf::parse(text).map_err(io::Error::other)
    }

    pub fn save_profile(&self, text: &str) -> io::Result<()> {
        storage::write_atomic(&self.profile_path(), &storage::protect(text.as_bytes())?)
    }

    pub fn remove_profile(&self) -> io::Result<()> {
        match std::fs::remove_file(self.profile_path()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}
