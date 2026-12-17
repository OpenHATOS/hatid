//! Token storage: the OS credential store, or a file for hosts without one.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use super::{ClientError, TokenSet};

/// The service name every token set is stored under.
const SERVICE: &str = "hatid";

/// An account that is only ever read, to find out whether the OS credential store works here.
const PROBE_ACCOUNT: &str = "hatid-probe";

/// Rejects profile names that cannot name one token set: empty names, path separators, NUL, and
/// `..`, so a name can never reach outside the store.
fn validate_profile(profile: &str) -> Result<(), ClientError> {
    let unsafe_name =
        profile.is_empty() || profile.contains(['/', '\\', '\0']) || profile.contains("..");
    if unsafe_name {
        Err(ClientError::InvalidProfile(profile.to_owned()))
    } else {
        Ok(())
    }
}

/// The keyring entry for a profile.
fn keyring_entry(profile: &str) -> Result<keyring::Entry, ClientError> {
    validate_profile(profile)?;
    Ok(keyring::Entry::new(SERVICE, profile)?)
}

/// Stores one token set per profile name.
pub trait TokenStore {
    /// The stored token set for `profile`, or `None` if there is none.
    ///
    /// # Errors
    /// Returns an error if the profile name is invalid, or the store cannot be read.
    fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError>;

    /// Stores `ts` under `profile`, replacing any earlier token set.
    ///
    /// # Errors
    /// Returns an error if the profile name is invalid, or the store cannot be written.
    fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError>;

    /// Removes the token set for `profile`. Removing a profile that has none succeeds.
    ///
    /// # Errors
    /// Returns an error if the profile name is invalid, or the store cannot be changed.
    fn delete(&self, profile: &str) -> Result<(), ClientError>;
}

/// The OS credential store: service `hatid`, account = profile.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyringStore;

impl TokenStore for KeyringStore {
    fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
        match keyring_entry(profile)?.get_password() {
            Ok(json) => Ok(Some(serde_json::from_str(&json)?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError> {
        let json = serde_json::to_string(ts)?;
        keyring_entry(profile)?.set_password(&json)?;
        Ok(())
    }

    fn delete(&self, profile: &str) -> Result<(), ClientError> {
        match keyring_entry(profile)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// One JSON file per profile, `<dir>/<profile>.json`, readable only by the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    /// A store that keeps its files in `dir`. The directory is created on the first save.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

impl FileStore {
    /// The file for `profile`, after the name is checked.
    fn path(&self, profile: &str) -> Result<PathBuf, ClientError> {
        validate_profile(profile)?;
        Ok(self.dir.join(format!("{profile}.json")))
    }
}

impl TokenStore for FileStore {
    fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
        match fs::read(self.path(profile)?) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError> {
        let path = self.path(profile)?;
        let json = serde_json::to_vec(ts)?;
        create_private_dir(&self.dir)?;
        // Write beside the target and rename over it, so a reader never sees a half-written file.
        let temp = path.with_extension("json.tmp");
        write_private(&temp, &json)?;
        fs::rename(&temp, &path)?;
        Ok(())
    }

    fn delete(&self, profile: &str) -> Result<(), ClientError> {
        match fs::remove_file(self.path(profile)?) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Creates `dir` and its missing parents, readable only by the owner on Unix.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Writes `bytes` to `path`, replacing any file there, readable only by the owner on Unix. The mode
/// is set on the open file as well, so a file left behind with wider permissions is narrowed too.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()
}

/// Whether the OS credential store answers here: reading a probe account either finds it missing
/// or finds it, and a platform failure (no session bus, no keyring daemon) means it does not.
fn keyring_available() -> bool {
    let Ok(entry) = keyring::Entry::new(SERVICE, PROBE_ACCOUNT) else {
        return false;
    };
    matches!(entry.get_password(), Ok(_) | Err(keyring::Error::NoEntry))
}

/// The directory of the file fallback: `hatid/tokens` under the user's configuration directory.
fn default_token_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("hatid")
        .join("tokens")
}

/// The store a command-line client should use: the OS credential store when it works here,
/// otherwise a [`FileStore`] in the user's configuration directory.
#[must_use]
pub fn default_store() -> Box<dyn TokenStore> {
    if keyring_available() {
        Box::new(KeyringStore)
    } else {
        Box::new(FileStore::new(default_token_dir()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn sample() -> TokenSet {
        TokenSet {
            access_token: "at-value".to_owned(),
            refresh_token: Some("rt-value".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time"),
            scope: "openid offline_access".to_owned(),
        }
    }

    #[test]
    fn file_store_roundtrip_and_mode_0600() {
        let root = tempfile::tempdir().expect("a temporary directory");
        // The directory does not exist yet: the first save creates it.
        let store = FileStore::new(root.path().join("tokens"));
        let path = root.path().join("tokens").join("work.json");

        assert_eq!(store.load("work").expect("load"), None);

        let ts = sample();
        store.save("work", &ts).expect("save");
        assert_eq!(store.load("work").expect("load"), Some(ts.clone()));
        assert!(
            path.is_file(),
            "the profile is stored at {}",
            path.display()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "mode is {:o}", mode & 0o777);
        }

        // A second save replaces the first and keeps the mode.
        let mut rotated = ts.clone();
        rotated.access_token = "at-rotated".to_owned();
        store.save("work", &rotated).expect("second save");
        assert_eq!(store.load("work").expect("load"), Some(rotated));

        store.delete("work").expect("delete");
        assert_eq!(store.load("work").expect("load"), None);
        store
            .delete("work")
            .expect("deleting a missing profile succeeds");
    }

    #[test]
    fn file_store_rejects_profiles_that_name_paths() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let store = FileStore::new(root.path());
        for bad in [
            "",
            "..",
            "../escape",
            "nested/profile",
            "back\\slash",
            "a..b",
        ] {
            let err = store.save(bad, &sample()).expect_err(bad);
            assert!(
                matches!(err, ClientError::InvalidProfile(_)),
                "{bad:?} gave {err:?}"
            );
        }
        assert!(
            std::fs::read_dir(root.path())
                .expect("list")
                .next()
                .is_none(),
            "nothing was written"
        );
    }
}
