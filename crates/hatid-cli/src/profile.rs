//! The command-line client's configuration: the server each profile signs in to, and which token
//! store holds its tokens. The file holds no secrets. Tokens live in that token store, under the
//! same profile name.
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

/// Which token store holds a profile's tokens. A login records the choice, so a later command uses
/// the same store whatever the keyring's availability is by then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    /// The OS credential store.
    Keyring,
    /// Files under the `hatid` directory.
    File,
}

impl StoreKind {
    /// The name shown in messages.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Keyring => "keyring",
            Self::File => "file",
        }
    }
}

/// The `layout` of an entry whose sign-in lives in a slot named by [`Entry::slot`]. Entries without
/// a layout are legacy: their sign-in, if any, is the plain key `profile` in the file store.
pub const SLOT_LAYOUT: u8 = 2;

/// One profile's settings.
///
/// For a [`SLOT_LAYOUT`] entry, the sign-in is the credential `profile@slot` in `store`, and no
/// slot means signed out (the server and store are kept). Each sign-in change writes a new slot, so
/// the previous one stays intact until the configuration names the new one. See `transaction.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub server: Url,
    /// The store the profile's tokens live in. A profile written before this was recorded has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<StoreKind>,
    /// The entry's layout: [`SLOT_LAYOUT`] for slot-addressed sign-ins, absent for legacy entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<u8>,
    /// The current sign-in's slot: 32 lower-case hex digits. Absent when signed out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
}

/// Why the configuration could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {}: {source}", path.display())]
    Read { path: PathBuf, source: io::Error },
    /// The file is not a valid configuration. Only the position is kept, never the file's text,
    /// because a hand-edited file may hold something secret. `line` and `column` are 1-based, and
    /// both are 0 when the parser gave no position.
    #[error("cannot parse {}: invalid configuration at line {line}, column {column}", path.display())]
    Parse {
        path: PathBuf,
        line: usize,
        column: usize,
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
        Ok(text) => toml::from_str(&text).map_err(|err| parse_error(path, &text, &err)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
        Err(source) => Err(ConfigError::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Turns a TOML parse failure into a position-only error. The document text and the parser's
/// message, which can quote it, are dropped.
fn parse_error(path: &Path, text: &str, err: &toml::de::Error) -> ConfigError {
    let (line, column) = err.span().map_or((0, 0), |span| {
        let before = text.get(..span.start).unwrap_or(text);
        (
            before.matches('\n').count() + 1,
            before.rsplit('\n').next().unwrap_or("").chars().count() + 1,
        )
    });
    ConfigError::Parse {
        path: path.to_owned(),
        line,
        column,
    }
}

/// Saves `profile` as an entry with `server` and `store`, signed out, keeping every other profile.
/// Test helper: production code publishes entries through [`write_entry`].
///
/// # Errors
/// As [`write_entry`].
#[cfg(test)]
pub fn save_profile(
    path: &Path,
    profile: &str,
    server: &Url,
    store: StoreKind,
) -> Result<(), ConfigError> {
    write_entry(
        path,
        profile,
        &Entry {
            server: server.clone(),
            store: Some(store),
            layout: Some(SLOT_LAYOUT),
            slot: None,
        },
    )
}

/// Replaces the entry of `profile` with `entry`, keeping every other profile in the file. The caller
/// holds the state lock.
///
/// The new file is made durable before the rename, and the directory is synced after it. So when
/// this returns an error, the file may already name the new entry: the caller must re-read the
/// configuration to learn which one is in force (see `transaction::apply`).
///
/// # Errors
/// Returns the read error when the existing file is unreadable or malformed (so it is not
/// overwritten), and [`ConfigError::Write`] when the new file cannot be written or synced.
pub fn write_entry(path: &Path, profile: &str, entry: &Entry) -> Result<(), ConfigError> {
    let mut config = load(path)?;
    config.profiles.insert(profile.to_owned(), entry.clone());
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

/// Writes `bytes` to a new temporary file beside `path`, syncs it, renames it over `path`, and syncs
/// the directory so the rename itself is durable. The temporary file is removed if the write or
/// the rename fails. A failure of the directory sync comes after the rename, so the new contents
/// may already be in place.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().map_or_else(
        || "file".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    let temp = dir.join(format!(".{name}.{}.tmp", Uuid::new_v4().simple()));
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
    fs::rename(temp, path)?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    sync_dir(dir)
}

/// Makes the directory's entries durable (a rename or a removal in it). Unix only: other platforms
/// cannot open a directory to sync it, so this does nothing there.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::from(open_directory(dir)?).sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Opens `dir` for reading as a directory. A link to a directory is followed, as before. `O_DIRECTORY`
/// refuses anything that is not a directory, and `O_NONBLOCK` means the open never waits for a writer
/// when the entry is a named pipe, so a pipe is refused rather than blocking the caller.
#[cfg(unix)]
pub(crate) fn open_directory(dir: &Path) -> rustix::io::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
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

/// The token store the configuration records for a profile, if it records one.
#[must_use]
pub fn store_for(config: &Config, profile: &str) -> Option<StoreKind> {
    config.profiles.get(profile).and_then(|entry| entry.store)
}

/// The server a profile signs in to, if the configuration names one. Test helper: production code reads
/// the entry itself.
#[cfg(test)]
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
        save_profile(
            &path,
            "default",
            &url("http://localhost:8080"),
            StoreKind::File,
        )
        .expect("save default");
        save_profile(
            &path,
            "work",
            &url("https://id.example.test"),
            StoreKind::Keyring,
        )
        .expect("save work");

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
        assert_eq!(store_for(&config, "default"), Some(StoreKind::File));
        assert_eq!(store_for(&config, "work"), Some(StoreKind::Keyring));
        assert_eq!(store_for(&config, "missing"), None);
    }

    #[test]
    fn a_profile_without_a_store_is_legacy_and_still_loads() {
        let (_dir, path) = scratch_file("config.toml");
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the directory");
        fs::write(
            &path,
            "[profiles.default]\nserver = \"http://localhost:8080\"\n",
        )
        .expect("write a legacy file");

        let config = load(&path).expect("a legacy profile loads");
        assert_eq!(store_for(&config, "default"), None);
    }

    #[test]
    fn a_parse_error_names_the_position_and_never_the_text() {
        let (_dir, path) = scratch_file("config.toml");
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the directory");
        fs::write(
            &path,
            "[profiles.default]\nserver = \"https://user:s3cret@id.example.test\"\nstore = = \"s3cret\"\n",
        )
        .expect("write a malformed file");

        let err = load(&path).expect_err("the file is malformed");
        assert!(
            matches!(&err, ConfigError::Parse { line: 3, .. }),
            "{err:?}"
        );
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(
                !text.contains("s3cret"),
                "the error quotes the file: {text}"
            );
            assert!(!text.contains("id.example.test"), "{text}");
        }
        let shown = err.to_string();
        assert!(shown.contains(&path.display().to_string()), "{shown}");
        assert!(shown.contains("line 3, column"), "{shown}");

        // An unknown key and a bad value are positioned the same way, without their text.
        fs::write(&path, "[profiles.default]\nsecret_key_s3cret = 1\n").expect("write");
        let shown = load(&path).expect_err("unknown key").to_string();
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(shown.contains("line 2"), "{shown}");
    }

    #[test]
    fn the_file_uses_the_profile_table_layout() {
        let (_dir, path) = scratch_file("config.toml");
        save_profile(
            &path,
            "default",
            &url("http://localhost:8080"),
            StoreKind::File,
        )
        .expect("save");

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
            save_profile(
                &path,
                "default",
                &url("http://localhost:8080"),
                StoreKind::File
            ),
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
                        save_profile(
                            path,
                            &format!("p{writer}-{n}"),
                            &url("http://localhost:8080"),
                            StoreKind::File,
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
            .filter(|name| {
                std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "tmp")
            })
            .collect();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }
}
