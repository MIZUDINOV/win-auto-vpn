//! Settings on disk. The VPN profile, which holds the private key, is kept
//! separately and encrypted.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpn_core::rules::ExclusionGroup;
use vpn_core::wgconf::{self, TunnelConfig};
use vpn_ipc::Settings;
use vpn_platform::storage;

/// Another program, such as an antivirus, may hold a file for a moment.
const READ_TRIES: u32 = 5;
const READ_PAUSE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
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

    /// A second copy of the settings, used when the first one is unusable.
    fn backup_path(&self) -> PathBuf {
        self.dir.join("config.bak")
    }

    fn profile_path(&self) -> PathBuf {
        self.dir.join("profile.bin")
    }

    /// A damaged file is set aside, not overwritten. Fails if settings exist but
    /// cannot be read: starting with empty ones would destroy them at the next
    /// save.
    pub fn load(&self) -> io::Result<Config> {
        let path = self.config_path();
        let problem = match read(&path) {
            Ok(text) => match serde_json::from_slice(&text) {
                Ok(config) => return Ok(config),
                Err(e) => {
                    tracing::error!("damaged configuration: {e}");
                    let _ = std::fs::rename(&path, path.with_extension("damaged"));
                    None
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::error!("cannot read the configuration: {e}");
                Some(e)
            }
        };
        let backup = read(&self.backup_path())
            .and_then(|text| serde_json::from_slice(&text).map_err(io::Error::from));
        match (backup, problem) {
            (Ok(config), _) => {
                tracing::warn!("using the second copy of the configuration");
                Ok(config)
            }
            (Err(_), Some(e)) => Err(io::Error::new(
                e.kind(),
                format!("Не удалось прочитать настройки: {e}"),
            )),
            (Err(e), None) => {
                if e.kind() != io::ErrorKind::NotFound {
                    tracing::error!("the second copy of the configuration is unusable: {e}");
                }
                Ok(Config::default())
            }
        }
    }

    pub fn save(&self, config: &Config) -> io::Result<()> {
        let text = serde_json::to_vec_pretty(config)?;
        storage::write_atomic(&self.config_path(), &text)?;
        // The settings themselves are safe already.
        if let Err(e) = storage::write_atomic(&self.backup_path(), &text) {
            tracing::warn!("cannot write the second copy of the configuration: {e}");
        }
        Ok(())
    }

    pub fn load_profile(&self) -> io::Result<TunnelConfig> {
        let text = storage::unprotect(&read(&self.profile_path())?)?;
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

/// Waits a little if the file is in use. A missing file is reported at once.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut tries = 1;
    loop {
        match std::fs::read(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound && tries < READ_TRIES => {
                tries += 1;
                std::thread::sleep(READ_PAUSE);
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::windows::fs::OpenOptionsExt;

    struct Dir(Store);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0.dir);
        }
    }

    fn store(test: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("vpn-store-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(Store::at(dir))
    }

    fn sample() -> Config {
        Config {
            profile_name: Some("Home".into()),
            ignored: vec![r"d:\games\quiz".into()],
            ..Config::default()
        }
    }

    /// Opens a file the way that keeps every other program out.
    fn hold(path: PathBuf) -> File {
        let mut options = File::options();
        options.read(true).share_mode(0).open(path).unwrap()
    }

    #[test]
    fn the_first_start_has_default_settings() {
        assert_eq!(store("first").0.load().unwrap(), Config::default());
    }

    #[test]
    fn a_file_in_use_is_waited_for() {
        let s = store("busy");
        s.0.save(&sample()).unwrap();
        // Only the settings themselves can give the answer here.
        std::fs::remove_file(s.0.backup_path()).unwrap();
        let held = hold(s.0.config_path());
        let release = std::thread::spawn(move || {
            std::thread::sleep(READ_PAUSE);
            drop(held);
        });
        assert_eq!(s.0.load().unwrap(), sample());
        release.join().unwrap();
    }

    #[test]
    fn unreadable_settings_are_never_replaced_by_empty_ones() {
        let s = store("locked");
        s.0.save(&sample()).unwrap();
        let held = hold(s.0.config_path());
        assert_eq!(s.0.load().unwrap(), sample(), "the second copy");
        std::fs::remove_file(s.0.backup_path()).unwrap();
        assert!(s.0.load().is_err());
        drop(held);
        assert_eq!(s.0.load().unwrap(), sample());
    }

    #[test]
    fn damaged_settings_come_from_the_second_copy() {
        let s = store("damaged");
        s.0.save(&sample()).unwrap();
        std::fs::write(s.0.config_path(), "{\"groups\": [").unwrap();
        assert_eq!(s.0.load().unwrap(), sample());
        assert!(s.0.dir.join("config.damaged").exists());

        std::fs::write(s.0.config_path(), "").unwrap();
        std::fs::write(s.0.backup_path(), "").unwrap();
        assert_eq!(s.0.load().unwrap(), Config::default());
    }
}
