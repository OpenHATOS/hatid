//! The command-line client's configuration: the server each profile signs in to. The file holds no
//! secrets. Tokens live in the token store, under the same profile name.
//!
//! A save replaces the whole file at once: the new contents are written to a temporary file in the
//! same directory and renamed over the configuration. A crash leaves the old file or the new one,
//! never a truncated file. Callers hold the state lock across the read and the save.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

/// The whole configuration file: `[profiles.<name>]` tables, each with a `server`.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub profiles: BTreeMap<String, Entry>,
}

/// One profile's settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub server: Url,
}

/// Why the configuration could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {}: {source}", path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("cannot parse {}: {source}", path.display())]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("cannot write {}: {source}", path.display())]
    Write { path: PathBuf, source: io::Error },
    #[error("cannot encode the configuration: {0}")]
    Encode(#[from] toml::ser::Error),
}

/// The configuration file in the `hatid` directory: `config.toml`.
#[must_use]
pub fn config_file(hatid_dir: &Path) -> PathBuf {
    hatid_dir.join("config.toml")
}

/// Reads the configuration. A missing file is an empty configuration; a file that cannot be read
/// or parsed is an error, never silently replaced.
///
/// # Errors
/// Returns [`ConfigError::Read`] when the file exists but cannot be read, and
/// [`ConfigError::Parse`] when its contents are not a valid configuration.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        }),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
        Err(source) => Err(ConfigError::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Saves `server` for `profile`, keeping every other profile in the file. The caller holds the
/// state lock.
///
/// # Errors
/// Returns the read error when the existing file is unreadable or malformed (so it is not
/// overwritten), and [`ConfigError::Write`] when the new file cannot be written in place.
pub fn save_server(path: &Path, profile: &str, server: &Url) -> Result<(), ConfigError> {
    let mut config = load(path)?;
    config.profiles.insert(
        profile.to_owned(),
        Entry {
            server: server.clone(),
        },
    );
    let text = toml::to_string(&config)?;
    let write_error = |source| ConfigError::Write {
        path: path.to_owned(),
        source,
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(write_error)?;
    }
    write_atomically(path, text.as_bytes())
}

/// Writes `bytes` to a new temporary file beside `path`, then renames it over `path`. The
/// temporary file is removed if anything fails.
fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = dir.join(format!(".config-{}.tmp", Uuid::new_v4()));
    let result = write_then_rename(&temp, path, bytes);
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|source| ConfigError::Write {
        path: path.to_owned(),
        source,
    })
}

fn write_then_rename(temp: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_private_new(temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)
}

/// Creates a file that must not exist yet, readable and writable only by the owner on Unix.
fn create_private_new(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// The server a profile signs in to, if the configuration names one.
#[must_use]
pub fn server_for<'a>(config: &'a Config, profile: &str) -> Option<&'a Url> {
    config.profiles.get(profile).map(|entry| &entry.server)
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::lock::StateLock;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    fn scratch_file(name: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("hatid").join(name);
        (dir, path)
    }

    #[test]
    fn a_missing_file_is_an_empty_configuration() {
        let (_dir, path) = scratch_file("config.toml");
        assert_eq!(
            load(&path).expect("an empty configuration"),
            Config::default()
        );
    }

    #[test]
    fn saving_a_server_keeps_the_other_profiles() {
        let (_dir, path) = scratch_file("config.toml");
        save_server(&path, "default", &url("http://localhost:8080")).expect("save default");
        save_server(&path, "work", &url("https://id.example.test")).expect("save work");

        let config = load(&path).expect("read the configuration");
        assert_eq!(
            server_for(&config, "default").map(Url::as_str),
            Some("http://localhost:8080/")
        );
        assert_eq!(
            server_for(&config, "work").map(Url::as_str),
            Some("https://id.example.test/")
        );
        assert!(server_for(&config, "missing").is_none());
    }

    #[test]
    fn the_file_uses_the_profile_table_layout() {
        let (_dir, path) = scratch_file("config.toml");
        save_server(&path, "default", &url("http://localhost:8080")).expect("save");

        let text = fs::read_to_string(&path).expect("read the file");
        assert!(text.contains("[profiles.default]"), "{text}");
        assert!(
            text.contains("server = \"http://localhost:8080/\""),
            "{text}"
        );
    }

    #[test]
    fn a_malformed_file_is_an_error_and_is_not_overwritten() {
        let (_dir, path) = scratch_file("config.toml");
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the directory");
        fs::write(&path, "[profiles.default\n").expect("write a broken file");

        assert!(matches!(load(&path), Err(ConfigError::Parse { .. })));
        assert!(matches!(
            save_server(&path, "default", &url("http://localhost:8080")),
            Err(ConfigError::Parse { .. })
        ));
        assert_eq!(
            fs::read_to_string(&path).expect("read the file"),
            "[profiles.default\n"
        );
    }

    #[test]
    fn an_unknown_key_or_an_invalid_url_is_an_error() {
        let (_dir, path) = scratch_file("config.toml");
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the directory");

        fs::write(
            &path,
            "[profiles.default]\nservr = \"http://localhost:8080\"\n",
        )
        .expect("write a misspelt key");
        assert!(matches!(load(&path), Err(ConfigError::Parse { .. })));

        fs::write(&path, "[profiles.default]\nserver = \"not a url\"\n").expect("write a bad URL");
        assert!(matches!(load(&path), Err(ConfigError::Parse { .. })));
    }

    #[test]
    fn writers_under_the_lock_keep_every_profile_and_leave_no_temporary_file() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = dir.path().join("hatid");
        let path = config_file(&hatid_dir);
        thread::scope(|scope| {
            for writer in 0..2 {
                let hatid_dir = &hatid_dir;
                let path = &path;
                scope.spawn(move || {
                    for n in 0..20 {
                        let _lock = StateLock::acquire(hatid_dir).expect("take the state lock");
                        save_server(
                            path,
                            &format!("p{writer}-{n}"),
                            &url("http://localhost:8080"),
                        )
                        .expect("save a profile");
                    }
                });
            }
        });

        let config = load(&path).expect("read the configuration");
        assert_eq!(
            config.profiles.len(),
            40,
            "every writer's profiles are kept"
        );
        let leftovers: Vec<_> = fs::read_dir(&hatid_dir)
            .expect("list the directory")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".config-"))
            .collect();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }
}
