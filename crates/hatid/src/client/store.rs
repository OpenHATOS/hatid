//! Token storage: the OS credential store, or a file for hosts without one.
//!
//! # Which store is used
//!
//! [`default_store`] chooses one store and keeps it for the caller's use. It chooses the OS
//! credential store when a write, read-back and delete round-trip succeeds there, under a random
//! probe account that is removed afterwards. Otherwise it chooses [`FileStore`] in
//! `dirs::config_dir()/hatid/tokens`, or, when no configuration directory is known, a store whose
//! operations return [`ClientError::NoConfigDirectory`]. A platform call that does not return
//! within a few seconds counts as unavailable.
//!
//! There is no per-operation fallback. [`KeyringStore`] reads and writes only the keyring, and
//! [`FileStore`] only files. A token set too large for the platform store is an error, not a split.
//!
//! # Profile names
//!
//! A profile name is one ordinary file-name component: 1 to 64 ASCII letters, digits, `.`, `_` or
//! `-`. It may not be `.` or `..`, end in `.`, or use a Windows device name (`CON`, `PRN`, `AUX`,
//! `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, in any case, before the first `.`).
//!
//! # Platforms
//!
//! On Unix, files are written `0600`, and a missing token directory is created `0700`. An existing
//! token directory must be a real directory (not a symbolic link) owned by the current user and not
//! writable by group or others; [`FileStore::save`] refuses anything else before writing. Parents
//! of the token directory are not checked. Other platforms have no equivalent that this crate can
//! set, so [`FileStore::save`] returns [`ClientError::PermissionsUnavailable`] there, rather than
//! writing a file that inherits the directory's access list. Loading and deleting still work.
//!
//! The keyring is used only where the `keyring` crate has a native store (Linux, the BSDs, macOS,
//! iOS and Windows). Elsewhere it would fall back to an in-memory mock, so every keyring operation
//! returns [`ClientError::KeyringUnsupported`] instead.
//!
//! The keyring calls block until the platform answers. Call them from a thread that can wait, not
//! from an async task that other work depends on.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use super::{ClientError, TokenSet, random_token};

/// The service name every token set is stored under.
const SERVICE: &str = "hatid";

/// The longest profile name, in bytes.
const MAX_PROFILE_LEN: usize = 64;

/// How long the keyring probe may take before the keyring counts as unavailable.
const PROBE_LIMIT: Duration = Duration::from_secs(5);

/// The most UTF-16 code units a Windows credential may hold: 2,560 bytes.
#[cfg(any(windows, test))]
const WINDOWS_CREDENTIAL_LIMIT_UNITS: usize = 1280;

/// Whether `profile` may name a token set. See the module documentation for the rules.
fn validate_profile(profile: &str) -> Result<(), ClientError> {
    if profile_is_valid(profile) {
        Ok(())
    } else {
        Err(ClientError::InvalidProfile(profile.to_owned()))
    }
}

fn profile_is_valid(profile: &str) -> bool {
    let length_ok = (1..=MAX_PROFILE_LEN).contains(&profile.len());
    let characters_ok = profile
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    let dots_ok = profile != "." && profile != ".." && !profile.ends_with('.');
    let base = profile
        .split('.')
        .next()
        .unwrap_or(profile)
        .to_ascii_uppercase();
    length_ok && characters_ok && dots_ok && !is_reserved_device(&base)
}

/// Whether `base` (upper case, without extension) is a Windows device name.
fn is_reserved_device(base: &str) -> bool {
    let numbered = base.len() == 4
        && (base.starts_with("COM") || base.starts_with("LPT"))
        && matches!(base.as_bytes()[3], b'1'..=b'9');
    matches!(base, "CON" | "PRN" | "AUX" | "NUL") || numbered
}

/// Whether the keyring crate has a native credential store for `target_os`. Elsewhere it compiles in
/// an in-memory mock that keeps nothing, so a token written there would silently be lost. The
/// features in `Cargo.toml` select a native store on every platform listed here: Secret Service on
/// Linux, the BSDs and the other Unix-like targets, Keychain on macOS and iOS, and Credential
/// Manager on Windows.
fn keyring_backend_supported_on(target_os: &str) -> bool {
    matches!(
        target_os,
        "linux" | "freebsd" | "openbsd" | "macos" | "ios" | "windows"
    )
}

/// Refuses keyring use on a platform that has only the mock.
fn check_keyring_supported(target_os: &str) -> Result<(), ClientError> {
    if keyring_backend_supported_on(target_os) {
        Ok(())
    } else {
        Err(ClientError::KeyringUnsupported)
    }
}

/// The keyring entry for a profile.
fn keyring_entry(profile: &str) -> Result<keyring::Entry, ClientError> {
    validate_profile(profile)?;
    check_keyring_supported(std::env::consts::OS)?;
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
    /// Returns an error if the profile name is invalid, the store cannot be written, or the
    /// platform cannot keep the file owner-only.
    fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError>;

    /// Removes the token set for `profile`. Removing a profile that has none succeeds.
    ///
    /// # Errors
    /// Returns an error if the profile name is invalid, or the store cannot be changed.
    fn delete(&self, profile: &str) -> Result<(), ClientError>;
}

/// The OS credential store: service `hatid`, account = profile.
///
/// Its calls block until the platform answers, so call them from a thread that can wait (not from
/// an async task that other work depends on).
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
        let entry = keyring_entry(profile)?;
        let json = serde_json::to_string(ts)?;
        #[cfg(windows)]
        {
            check_windows_payload(&json)?;
        }
        entry.set_password(&json)?;
        Ok(())
    }

    fn delete(&self, profile: &str) -> Result<(), ClientError> {
        match keyring_entry(profile)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Refuses a payload the Windows credential store would reject, with a clear error.
#[cfg(any(windows, test))]
fn check_windows_payload(json: &str) -> Result<(), ClientError> {
    if json.encode_utf16().count() > WINDOWS_CREDENTIAL_LIMIT_UNITS {
        Err(ClientError::TokenSetTooLarge {
            limit_units: WINDOWS_CREDENTIAL_LIMIT_UNITS,
        })
    } else {
        Ok(())
    }
}

/// One JSON file per profile, `<dir>/<profile>.json`, readable only by the owner on Unix.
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

    /// The file for `profile`. The name is one normal path component, checked after joining.
    fn path(&self, profile: &str) -> Result<PathBuf, ClientError> {
        validate_profile(profile)?;
        let name = format!("{profile}.json");
        let mut parts = Path::new(&name).components();
        match (parts.next(), parts.next()) {
            (Some(Component::Normal(_)), None) => Ok(self.dir.join(name)),
            _ => Err(ClientError::InvalidProfile(profile.to_owned())),
        }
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
        let target = self.path(profile)?;
        let json = serde_json::to_vec(ts)?;
        save_private(&self.dir, &target, &json)
    }

    fn delete(&self, profile: &str) -> Result<(), ClientError> {
        match fs::remove_file(self.path(profile)?) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Replaces `target` with `json`, owner-only, through a temporary file in the same directory.
///
/// The directory must pass [`prepare_token_dir`]. The temporary name is random, so no predictable
/// name is ever followed or truncated.
#[cfg(unix)]
fn save_private(dir: &Path, target: &Path, json: &[u8]) -> Result<(), ClientError> {
    prepare_token_dir(dir)?;
    let temp = dir.join(format!(".save-{}.tmp", random_token()));
    save_via(&temp, target, json)
}

/// Writes `json` to `temp`, then renames `temp` over `target`.
///
/// `temp` is created with `create_new`. If that fails, nothing is removed, because the path was
/// not created by this call and belongs to someone else. Once this call has created it, every
/// later failure removes it again.
#[cfg(unix)]
fn save_via(temp: &Path, target: &Path, json: &[u8]) -> Result<(), ClientError> {
    let mut file = create_new_private(temp)?;
    let written = write_and_sync(&mut file, json).and_then(|()| fs::rename(temp, target));
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(temp);
    }
    written.map_err(ClientError::from)
}

/// Creates a file that did not exist, and sets its mode to `0600` on the open handle.
///
/// The umask can only remove bits from the creation mode, so a restrictive umask could leave the
/// owner without read or write. Setting the mode explicitly prevents that.
#[cfg(unix)]
fn create_new_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        // This call created the file, so it may remove it.
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(file)
}

#[cfg(unix)]
fn write_and_sync(file: &mut fs::File, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Makes sure `dir` can hold token files. A missing directory is created owner-only (`0700`); an
/// existing one must pass [`trusted_dir`]. Missing parents are created with the ordinary mode and
/// are not checked: only the token directory itself is held to the owner-only rule.
#[cfg(unix)]
fn prepare_token_dir(dir: &Path) -> Result<(), ClientError> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    match fs::symlink_metadata(dir) {
        Ok(meta) => trusted_dir(dir, &meta),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            match fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                // Another writer created it first, so judge what is there now.
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
            trusted_dir(dir, &fs::symlink_metadata(dir)?)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Refuses a directory that is not a real directory owned by the effective user, or that group or
/// others can write to. A symbolic link is refused even when it points at a good directory.
#[cfg(unix)]
fn trusted_dir(dir: &Path, meta: &fs::Metadata) -> Result<(), ClientError> {
    use std::os::unix::fs::MetadataExt as _;
    let problem = if meta.file_type().is_symlink() {
        "it is a symbolic link"
    } else if !meta.is_dir() {
        "it is not a directory"
    } else if meta.uid() != rustix::process::geteuid().as_raw() {
        "it is not owned by the current user"
    } else if meta.mode() & 0o022 != 0 {
        "group or others can write to it"
    } else {
        return Ok(());
    };
    Err(ClientError::UntrustedTokenDirectory {
        path: dir.display().to_string(),
        reason: problem,
    })
}

/// Without owner-only permissions this platform cannot keep a token file private, so saving
/// refuses before anything is written.
#[cfg(not(unix))]
fn save_private(_dir: &Path, _target: &Path, _json: &[u8]) -> Result<(), ClientError> {
    Err(ClientError::PermissionsUnavailable)
}

/// The store the chosen policy returns when a file store has no directory to live in.
struct NoConfigDirStore;

impl TokenStore for NoConfigDirStore {
    fn load(&self, _profile: &str) -> Result<Option<TokenSet>, ClientError> {
        Err(ClientError::NoConfigDirectory)
    }

    fn save(&self, _profile: &str, _ts: &TokenSet) -> Result<(), ClientError> {
        Err(ClientError::NoConfigDirectory)
    }

    fn delete(&self, _profile: &str) -> Result<(), ClientError> {
        Err(ClientError::NoConfigDirectory)
    }
}

/// Which store the policy picks. Kept apart from the platform calls so the policy can be tested.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Selection {
    Keyring,
    File(PathBuf),
    NoDirectory,
}

/// The policy: the keyring when it works, otherwise a file store under `config_dir`, otherwise
/// nothing usable.
fn select(keyring_works: bool, config_dir: Option<PathBuf>) -> Selection {
    if keyring_works {
        Selection::Keyring
    } else {
        match config_dir {
            Some(dir) => Selection::File(dir.join("hatid").join("tokens")),
            None => Selection::NoDirectory,
        }
    }
}

/// Runs `probe` on its own thread and reports its answer, or `false` if it has not answered within
/// `limit`. An abandoned probe keeps running on its thread; its answer is dropped.
fn probe_within(limit: Duration, probe: impl FnOnce() -> bool + Send + 'static) -> bool {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(probe());
    });
    receiver.recv_timeout(limit).unwrap_or(false)
}

/// Writes, reads back and deletes a probe entry under a random account, using a fresh entry for
/// each step. A backend that keeps nothing between entries (a mock) fails the read-back, so it
/// never counts as a store.
fn keyring_round_trip() -> bool {
    if !keyring_backend_supported_on(std::env::consts::OS) {
        return false;
    }
    let account = format!("probe-{}", random_token());
    let value = random_token();
    let stored =
        keyring::Entry::new(SERVICE, &account).and_then(|entry| entry.set_password(&value));
    let read = keyring::Entry::new(SERVICE, &account).and_then(|entry| entry.get_password());
    let echoed = matches!(read, Ok(ref text) if *text == value);
    let deleted =
        keyring::Entry::new(SERVICE, &account).and_then(|entry| entry.delete_credential());
    let gone = matches!(
        keyring::Entry::new(SERVICE, &account).and_then(|entry| entry.get_password()),
        Err(keyring::Error::NoEntry)
    );
    stored.is_ok() && echoed && deleted.is_ok() && gone
}

/// The store a command-line client should use. See the module documentation for the policy.
///
/// Calling this creates and removes one probe entry in the OS credential store, if there is one.
#[must_use]
pub fn default_store() -> Box<dyn TokenStore> {
    let keyring_works = probe_within(PROBE_LIMIT, keyring_round_trip);
    match select(keyring_works, dirs::config_dir()) {
        Selection::Keyring => Box::new(KeyringStore),
        Selection::File(dir) => Box::new(FileStore::new(dir)),
        Selection::NoDirectory => Box::new(NoConfigDirStore),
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
    fn missing_profiles_load_as_none_and_delete_quietly_everywhere() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let store = FileStore::new(root.path().join("never-created"));
        assert_eq!(store.load("work").expect("load"), None);
        store
            .delete("work")
            .expect("deleting a missing profile succeeds");
    }

    /// Creates `path` as a directory that only its owner may enter (`0700`), whatever the umask.
    #[cfg(unix)]
    fn owner_only_dir(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::create_dir(path).expect("create the directory");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod");
    }

    #[cfg(unix)]
    #[test]
    fn file_store_roundtrip_and_mode_0600() {
        let root = tempfile::tempdir().expect("a temporary directory");
        // The directory does not exist yet: the first save creates it.
        let dir = root.path().join("tokens");
        let store = FileStore::new(&dir);
        let path = dir.join("work.json");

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
            let mode = fs::metadata(&path).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "file mode is {:o}", mode & 0o777);
            let dir_mode = fs::metadata(&dir).expect("metadata").permissions().mode();
            assert_eq!(
                dir_mode & 0o777,
                0o700,
                "directory mode is {:o}",
                dir_mode & 0o777
            );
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
    fn profile_names_must_be_one_plain_component() {
        for valid in ["default", "alice", "work-1.a_b"] {
            assert!(profile_is_valid(valid), "{valid:?} should be accepted");
        }
        let long = "a".repeat(MAX_PROFILE_LEN + 1);
        for invalid in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "a\\b",
            "C:foo",
            "foo:bar",
            "CON",
            "con.json",
            "NUL.txt",
            "COM1",
            "lpt9.x",
            "trailing.",
            "a b",
            "tab\tname",
            "new\nline",
            long.as_str(),
        ] {
            assert!(!profile_is_valid(invalid), "{invalid:?} should be refused");
        }
    }

    #[test]
    fn file_store_refuses_invalid_profiles_and_writes_nothing() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let store = FileStore::new(root.path());
        for bad in [
            "",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "C:foo",
            "CON",
            "con.json",
        ] {
            let err = store.save(bad, &sample()).expect_err(bad);
            assert!(
                matches!(err, ClientError::InvalidProfile(_)),
                "{bad:?} gave {err:?}"
            );
        }
        assert!(
            fs::read_dir(root.path()).expect("list").next().is_none(),
            "nothing was written"
        );
    }

    #[cfg(unix)]
    #[test]
    fn overlapping_saves_leave_a_valid_token_set_and_no_temporary_files() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let store = FileStore::new(root.path().join("tokens"));
        std::thread::scope(|scope| {
            for writer in 0..8 {
                let store = &store;
                scope.spawn(move || {
                    for round in 0..25 {
                        let mut ts = sample();
                        ts.access_token = format!("at-{writer}-{round}");
                        store
                            .save("shared", &ts)
                            .expect("a concurrent save succeeds");
                    }
                });
            }
        });
        let loaded = store.load("shared").expect("load").expect("a token set");
        assert!(loaded.access_token.starts_with("at-"), "{loaded:?}");
        let leftovers: Vec<_> = fs::read_dir(root.path().join("tokens"))
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name.to_string_lossy() != "shared.json")
            .collect();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn predictable_temporary_names_are_neither_followed_nor_truncated() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        let victim = root.path().join("victim.txt");
        fs::write(&victim, "keep me").expect("victim");
        // The names an earlier writer, or an attacker, might guess.
        for name in ["work.json.tmp", ".work.json.tmp", "work.tmp"] {
            std::os::unix::fs::symlink(&victim, dir.join(name)).expect("symlink");
        }
        fs::write(dir.join(".work.json.tmp.old"), "stale").expect("stale file");

        let store = FileStore::new(&dir);
        store.save("work", &sample()).expect("save succeeds");

        assert_eq!(store.load("work").expect("load"), Some(sample()));
        assert_eq!(fs::read_to_string(&victim).expect("victim"), "keep me");
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_save_removes_its_temporary_file() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        // A directory where the token file should be makes the final rename fail.
        fs::create_dir(dir.join("work.json")).expect("blocking directory");
        let store = FileStore::new(&dir);

        let err = store.save("work", &sample()).expect_err("the rename fails");
        assert!(matches!(err, ClientError::Io(_)), "{err:?}");
        let names: Vec<_> = fs::read_dir(&dir)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["work.json"], "no temporary file is left behind");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_token_directory_is_refused_before_writing() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().expect("a temporary directory");
        let real = root.path().join("real");
        owner_only_dir(&real);
        let link = root.path().join("link");
        symlink(&real, &link).expect("symlink");

        let err = FileStore::new(&link)
            .save("work", &sample())
            .expect_err("a symbolic link is refused");
        assert!(
            matches!(
                err,
                ClientError::UntrustedTokenDirectory {
                    reason: "it is a symbolic link",
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(
            fs::read_dir(&real).expect("list").next().is_none(),
            "nothing was written through the link"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_token_directory_that_others_can_write_to_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        let store = FileStore::new(&dir);
        for mode in [0o770, 0o707, 0o777] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
            let err = store
                .save("work", &sample())
                .expect_err("a shared directory is refused");
            assert!(
                matches!(
                    err,
                    ClientError::UntrustedTokenDirectory {
                        reason: "group or others can write to it",
                        ..
                    }
                ),
                "mode {mode:o}: {err:?}"
            );
        }
        assert!(
            fs::read_dir(&dir).expect("list").next().is_none(),
            "nothing was written"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_token_directory_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("config").join("hatid").join("tokens");
        FileStore::new(&dir)
            .save("work", &sample())
            .expect("save creates the directory");
        let mode = fs::metadata(&dir).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "directory mode is {:o}", mode & 0o777);
    }

    #[cfg(unix)]
    #[test]
    fn a_taken_temporary_name_is_neither_removed_nor_used() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        let taken = dir.join(".save-taken.tmp");
        fs::write(&taken, "someone else's file").expect("a foreign file");
        let target = dir.join("work.json");

        let err = save_via(&taken, &target, b"{}").expect_err("the name is taken");
        assert!(
            matches!(err, ClientError::Io(ref io) if io.kind() == ErrorKind::AlreadyExists),
            "{err:?}"
        );
        assert_eq!(
            fs::read_to_string(&taken).expect("the foreign file is still there"),
            "someone else's file"
        );
        assert!(!target.exists(), "nothing was saved");
    }

    #[test]
    fn the_keyring_is_refused_where_only_the_mock_exists() {
        for supported in ["linux", "freebsd", "openbsd", "macos", "ios", "windows"] {
            assert!(check_keyring_supported(supported).is_ok(), "{supported}");
        }
        for unsupported in ["plan9", "android", "unknown"] {
            assert!(
                matches!(
                    check_keyring_supported(unsupported),
                    Err(ClientError::KeyringUnsupported)
                ),
                "{unsupported}"
            );
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn saving_refuses_where_owner_only_files_cannot_be_made() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let store = FileStore::new(root.path());
        let err = store
            .save("work", &sample())
            .expect_err("no owner-only files here");
        assert!(
            matches!(err, ClientError::PermissionsUnavailable),
            "{err:?}"
        );
        assert!(fs::read_dir(root.path()).expect("list").next().is_none());
    }

    #[test]
    fn the_policy_prefers_the_keyring_and_falls_back_to_the_config_directory() {
        let config = PathBuf::from("/config-root");
        assert_eq!(select(true, Some(config.clone())), Selection::Keyring);
        assert_eq!(select(true, None), Selection::Keyring);
        assert_eq!(
            select(false, Some(config.clone())),
            Selection::File(config.join("hatid").join("tokens"))
        );
        assert_eq!(select(false, None), Selection::NoDirectory);
    }

    #[test]
    fn a_probe_that_never_answers_counts_as_unavailable() {
        let started = std::time::Instant::now();
        let answered = probe_within(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(5));
            true
        });
        assert!(!answered);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(probe_within(Duration::from_secs(5), || true));
        assert!(!probe_within(Duration::from_secs(5), || false));
    }

    #[test]
    fn without_a_config_directory_every_operation_reports_it() {
        let store = NoConfigDirStore;
        assert!(matches!(
            store.load("work"),
            Err(ClientError::NoConfigDirectory)
        ));
        assert!(matches!(
            store.save("work", &sample()),
            Err(ClientError::NoConfigDirectory)
        ));
        assert!(matches!(
            store.delete("work"),
            Err(ClientError::NoConfigDirectory)
        ));
    }

    #[test]
    fn the_windows_limit_counts_utf16_units() {
        assert!(check_windows_payload(&"a".repeat(1280)).is_ok());
        assert!(matches!(
            check_windows_payload(&"a".repeat(1281)),
            Err(ClientError::TokenSetTooLarge { limit_units: 1280 })
        ));
        // Each emoji is two UTF-16 units, so 640 of them fill the limit exactly.
        assert!(check_windows_payload(&"😀".repeat(640)).is_ok());
        assert!(check_windows_payload(&"😀".repeat(641)).is_err());
    }
}
