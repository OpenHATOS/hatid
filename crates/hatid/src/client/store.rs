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
//! A profile name is one ordinary file-name component: 1 to 64 ASCII lower-case letters, digits,
//! `.`, `_` or `-`. Upper-case letters are refused, so no two names can differ only by case, which
//! matters on case-insensitive file systems (APFS, NTFS) and in the Windows credential store. It may
//! not be `.` or `..`, end in `.`, or use a Windows device name (`CON`, `PRN`, `AUX`, `NUL`,
//! `COM1`–`COM9`, `LPT1`–`LPT9`, in any case, before the first `.`).
//!
//! A stored credential is addressed by a *key*: either a profile name, or `profile@slot` where the
//! slot is 32 lower-case hexadecimal digits (see [`validate_key`]). `@` is not a legal profile
//! character, so a slot key can never equal a profile name.
//!
//! # Platforms
//!
//! On Unix, each file store operation opens the token directory once and checks that handle: it
//! must be a real directory (not a symbolic link), owned by the current user, and not writable by
//! group or others. Every later step (reading, the temporary file, the rename, removal) works
//! through that handle and never through the path again, so a directory replaced after the check
//! is not followed. A missing directory is created `0700` (whatever the umask) inside a parent that
//! is owned by the current user and closed to group and others, and is refused otherwise. Files are
//! written `0600`. Owner-only modes are read back from the open handle, not trusted from the chmod
//! call: a directory that does not read back `0700`, or a file that does not read back `0600`
//! before its secret is written, is refused with [`ClientError::OwnerOnlyNotEnforced`]. That is how
//! FAT and exFAT mounts, which report fixed modes and ignore chmod, are caught. An existing parent
//! is opened by path and not checked unless something must be created in it. Other platforms have
//! no equivalent
//! that this crate can set, so [`FileStore::save`] returns [`ClientError::PermissionsUnavailable`]
//! there, rather than writing a file that inherits the directory's access list. Loading and
//! deleting still work.
//!
//! The keyring is used only where the `keyring` crate has a native store (Linux, the BSDs, macOS,
//! iOS and Windows). Elsewhere it would fall back to an in-memory mock, so every keyring operation
//! returns [`ClientError::KeyringUnsupported`] instead.
//!
//! The keyring calls block until the platform answers. Call them from a thread that can wait, not
//! from an async task that other work depends on.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use super::{ClientError, TokenSet, random_token};

/// The service name every token set is stored under.
const SERVICE: &str = "hatid";

/// The longest profile name, in bytes.
const MAX_PROFILE_LEN: usize = 64;

/// The length of a slot: 32 lower-case hexadecimal digits (a UUID without dashes).
const SLOT_LEN: usize = 32;

/// How long the keyring probe may take before the keyring counts as unavailable.
const PROBE_LIMIT: Duration = Duration::from_secs(5);

/// The most UTF-16 code units a Windows credential may hold: 2,560 bytes.
#[cfg(any(windows, test))]
const WINDOWS_CREDENTIAL_LIMIT_UNITS: usize = 1280;

/// Whether `profile` may name a token set. See the module documentation for the rules. The check
/// is lexical: it opens no store and does no I/O.
///
/// # Errors
///
/// Returns [`ClientError::InvalidProfile`] for a name that breaks the rules.
pub fn validate_profile(profile: &str) -> Result<(), ClientError> {
    if profile_is_valid(profile) {
        Ok(())
    } else {
        Err(ClientError::InvalidProfile(profile.to_owned()))
    }
}

/// Whether `key` may address a stored credential: a valid profile name, or `profile@slot` with a
/// valid profile name and a slot of 32 lower-case hexadecimal digits.
///
/// # Errors
///
/// Returns [`ClientError::InvalidProfile`] for a key that breaks these rules.
pub fn validate_key(key: &str) -> Result<(), ClientError> {
    let valid = match key.split_once('@') {
        None => profile_is_valid(key),
        Some((profile, slot)) => {
            profile_is_valid(profile)
                && slot.len() == SLOT_LEN
                && slot
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
    };
    if valid {
        Ok(())
    } else {
        Err(ClientError::InvalidProfile(key.to_owned()))
    }
}

fn profile_is_valid(profile: &str) -> bool {
    let length_ok = (1..=MAX_PROFILE_LEN).contains(&profile.len());
    let characters_ok = profile.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    });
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

/// The keyring entry for an account name, on a platform with a native store.
fn keyring_account_entry(account: &str) -> Result<keyring::Entry, ClientError> {
    check_keyring_supported(std::env::consts::OS)?;
    Ok(keyring::Entry::new(SERVICE, account)?)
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

/// The OS credential store with every account name prefixed by `scope`, so two configuration
/// directories that share one OS account never read or delete each other's entries. The account
/// for a key is `<scope>:<key>`. Keys are validated by [`validate_key`].
///
/// The public [`KeyringStore`] keeps its unscoped accounts, so existing callers are unaffected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedKeyringStore {
    scope: String,
}

impl ScopedKeyringStore {
    /// A keyring store whose accounts are prefixed with `scope`. A scope is 1 to 64 ASCII letters,
    /// digits, `-` or `_`, so it never contains the `:` that separates it from the key: the first
    /// `:` of an account always ends the scope, and two scopes never produce the same account.
    ///
    /// # Errors
    ///
    /// Returns an [`std::io::ErrorKind::InvalidInput`] error for a scope outside those rules.
    pub fn new(scope: impl Into<String>) -> Result<Self, ClientError> {
        let scope = scope.into();
        let valid = (1..=64).contains(&scope.len())
            && scope
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        if valid {
            Ok(Self { scope })
        } else {
            Err(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a keyring scope is 1 to 64 ASCII letters, digits, '-' or '_'",
            )))
        }
    }

    /// The keyring account name for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidProfile`] when `key` is not a valid key.
    pub fn account(&self, key: &str) -> Result<String, ClientError> {
        validate_key(key)?;
        Ok(format!("{}:{key}", self.scope))
    }
}

impl TokenStore for ScopedKeyringStore {
    fn load(&self, key: &str) -> Result<Option<TokenSet>, ClientError> {
        match keyring_account_entry(&self.account(key)?)?.get_password() {
            Ok(json) => Ok(Some(serde_json::from_str(&json)?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn save(&self, key: &str, ts: &TokenSet) -> Result<(), ClientError> {
        let entry = keyring_account_entry(&self.account(key)?)?;
        let json = serde_json::to_string(ts)?;
        #[cfg(windows)]
        {
            check_windows_payload(&json)?;
        }
        entry.set_password(&json)?;
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), ClientError> {
        match keyring_account_entry(&self.account(key)?)?.delete_credential() {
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

    /// The file name for `key`, checked to be one normal path component.
    fn file_name(key: &str) -> Result<String, ClientError> {
        validate_key(key)?;
        let name = format!("{key}.json");
        let mut parts = Path::new(&name).components();
        match (parts.next(), parts.next()) {
            (Some(Component::Normal(_)), None) => Ok(name),
            _ => Err(ClientError::InvalidProfile(key.to_owned())),
        }
    }
}

impl TokenStore for FileStore {
    #[cfg(unix)]
    fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
        let name = Self::file_name(profile)?;
        let Some(dir) = TokenDir::open(&self.dir, false)? else {
            return Ok(None);
        };
        match dir.read(std::ffi::OsStr::new(&name))? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    #[cfg(not(unix))]
    fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
        match fs::read(self.dir.join(Self::file_name(profile)?)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    #[cfg(unix)]
    fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError> {
        let name = Self::file_name(profile)?;
        let json = serde_json::to_vec(ts)?;
        let dir = TokenDir::open(&self.dir, true)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        // The temporary name is random, and `write_atomic` never reuses a name that exists.
        let temp = format!(".save-{}.tmp", random_token());
        dir.write_atomic(
            std::ffi::OsStr::new(&temp),
            std::ffi::OsStr::new(&name),
            &json,
        )
    }

    #[cfg(not(unix))]
    fn save(&self, profile: &str, _ts: &TokenSet) -> Result<(), ClientError> {
        // Validate first, so an invalid name is reported as such on every platform.
        Self::file_name(profile)?;
        Err(ClientError::PermissionsUnavailable)
    }

    #[cfg(unix)]
    fn delete(&self, profile: &str) -> Result<(), ClientError> {
        let name = Self::file_name(profile)?;
        let Some(dir) = TokenDir::open(&self.dir, false)? else {
            return Ok(());
        };
        dir.remove(std::ffi::OsStr::new(&name))
    }

    #[cfg(not(unix))]
    fn delete(&self, profile: &str) -> Result<(), ClientError> {
        match fs::remove_file(self.dir.join(Self::file_name(profile)?)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Asks the file system to give the open entry `mode`. The request is not proof that it was
/// granted: a file system that synthesizes modes may accept it and change nothing, so callers read
/// the mode back with [`reported_mode`] before relying on it.
#[cfg(unix)]
fn request_mode(entry: &impl std::os::fd::AsFd, mode: rustix::fs::Mode) -> std::io::Result<()> {
    #[cfg(test)]
    if test_faults::synthetic_mode(entry)?.is_some() {
        return Ok(());
    }
    rustix::fs::fchmod(entry, mode).map_err(std::io::Error::from)
}

/// The permission bits the file system reports for the open entry.
#[cfg(unix)]
fn reported_mode(entry: &impl std::os::fd::AsFd) -> std::io::Result<rustix::fs::RawMode> {
    #[cfg(test)]
    if let Some(mode) = test_faults::synthetic_mode(entry)? {
        return Ok(mode);
    }
    let stat = rustix::fs::fstat(entry).map_err(std::io::Error::from)?;
    Ok(stat.st_mode & 0o7777)
}

/// Test fault injection: a file system whose reported modes are fixed, as FAT and exFAT mounts
/// report them. While a [`test_faults::synthesize`] guard lives, entries of that kind report the
/// given mode and ignore chmod requests.
#[cfg(all(test, unix))]
mod test_faults {
    use rustix::fs::{FileType, RawMode, fstat};
    use std::cell::Cell;
    use std::os::fd::AsFd;
    use std::thread::LocalKey;

    thread_local! {
        static SYNTHETIC_DIR: Cell<Option<RawMode>> = const { Cell::new(None) };
        static SYNTHETIC_FILE: Cell<Option<RawMode>> = const { Cell::new(None) };
        static SECRET_WRITES: Cell<usize> = const { Cell::new(0) };
    }

    /// Clears the synthetic modes when dropped.
    pub struct Synthetic;

    /// Makes directories report `dir` and files report `file` (`None` leaves that kind alone). Also
    /// starts the secret-write count from zero.
    pub fn synthesize(dir: Option<RawMode>, file: Option<RawMode>) -> Synthetic {
        SYNTHETIC_DIR.with(|cell| cell.set(dir));
        SYNTHETIC_FILE.with(|cell| cell.set(file));
        SECRET_WRITES.with(|cell| cell.set(0));
        Synthetic
    }

    /// Records one attempt to write secret bytes into a token file.
    pub fn note_secret_write() {
        SECRET_WRITES.with(|cell| cell.set(cell.get() + 1));
    }

    /// How many secret writes were attempted since the last [`synthesize`].
    pub fn secret_writes() -> usize {
        SECRET_WRITES.with(Cell::get)
    }

    impl Drop for Synthetic {
        fn drop(&mut self) {
            SYNTHETIC_DIR.with(|cell| cell.set(None));
            SYNTHETIC_FILE.with(|cell| cell.set(None));
        }
    }

    /// The synthetic mode for `entry`'s kind, if one is set.
    pub fn synthetic_mode(entry: &impl AsFd) -> std::io::Result<Option<RawMode>> {
        let stat = fstat(entry).map_err(std::io::Error::from)?;
        let cell: &LocalKey<Cell<Option<RawMode>>> =
            if FileType::from_raw_mode(stat.st_mode).is_dir() {
                &SYNTHETIC_DIR
            } else {
                &SYNTHETIC_FILE
            };
        Ok(cell.with(Cell::get))
    }
}

/// A token directory, opened and checked through a handle.
///
/// Each operation opens the directory afresh with [`TokenDir::open`], and then does everything
/// through that handle. The leaf is opened with `O_NOFOLLOW`, and temporary files, renames and
/// removals are relative to the handle. A directory replaced by a link after an earlier call is
/// refused by the next call, and a replacement between the check and the use cannot redirect the
/// use, because the use never resolves the path again.
#[cfg(unix)]
struct TokenDir {
    fd: rustix::fd::OwnedFd,
    /// The path as the caller gave it, for error messages.
    path: String,
}

#[cfg(unix)]
impl TokenDir {
    /// Opens and checks the token directory at `path`. With `create`, a missing directory is made
    /// owner-only. Without it, a missing directory gives `None`.
    ///
    /// Only the final component is held to the owner-only rule. Its parent is opened by path, so
    /// the parent may be a link or a directory another user owns.
    fn open(path: &Path, create: bool) -> Result<Option<Self>, ClientError> {
        let (parent, leaf) = split_leaf(path)?;
        let Some(parent) = open_parent(parent, create)? else {
            return Ok(None);
        };
        let Some(fd) = open_leaf(&parent, leaf, path, create)? else {
            return Ok(None);
        };
        let dir = Self {
            fd,
            path: path.display().to_string(),
        };
        dir.check()?;
        if create {
            dir.make_owner_only()?;
        }
        Ok(Some(dir))
    }

    /// Sets the open, already checked directory to `0700` if it is any other mode, then reads the
    /// mode back. A privileged process can open a directory whatever its mode, so the mode is never
    /// assumed from the open. A file system that ignores the request (FAT, exFAT) is refused.
    fn make_owner_only(&self) -> Result<(), ClientError> {
        use rustix::fs::Mode;
        if reported_mode(&self.fd)? != 0o700 {
            request_mode(&self.fd, Mode::RWXU)?;
        }
        if reported_mode(&self.fd)? != 0o700 {
            return Err(ClientError::OwnerOnlyNotEnforced {
                path: self.path.clone(),
            });
        }
        Ok(())
    }

    /// Checks the open directory: a directory, owned by the effective user, and not writable by
    /// group or others.
    fn check(&self) -> Result<(), ClientError> {
        check_trusted(&self.fd, Path::new(&self.path))
    }

    /// The contents of the file `name`, or `None` when there is none. A symbolic link is an error.
    fn read(&self, name: &std::ffi::OsStr) -> Result<Option<Vec<u8>>, ClientError> {
        use rustix::fs::{Mode, OFlags, openat};
        use std::io::Read as _;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(err) if err == rustix::io::Errno::NOENT => return Ok(None),
            Err(err) => return Err(std::io::Error::from(err).into()),
        };
        let mut bytes = Vec::new();
        fs::File::from(fd).read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    /// Removes the file `name`. A missing file is not an error. The directory is synced through
    /// the open handle whether or not this call removed anything: an earlier call may have removed
    /// the file without its directory reaching the disk, and the caller drops its record of the file
    /// only after this returns.
    fn remove(&self, name: &std::ffi::OsStr) -> Result<(), ClientError> {
        use rustix::fs::{AtFlags, unlinkat};
        match unlinkat(&self.fd, name, AtFlags::empty()) {
            Ok(()) => {}
            Err(err) if err == rustix::io::Errno::NOENT => {}
            Err(err) => return Err(std::io::Error::from(err).into()),
        }
        rustix::fs::fsync(&self.fd).map_err(std::io::Error::from)?;
        Ok(())
    }

    /// Writes `bytes` as the file `target`, owner-only and atomically. The bytes go first to
    /// `temp`, which must not exist: it is created exclusively and never follows a link. The file
    /// is then renamed over `target`. If `temp` already exists, nothing is removed or changed.
    /// Once this call has created `temp`, any later failure removes it.
    fn write_atomic(
        &self,
        temp: &std::ffi::OsStr,
        target: &std::ffi::OsStr,
        bytes: &[u8],
    ) -> Result<(), ClientError> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
        use std::io::Write as _;
        let owner_only = Mode::RUSR | Mode::WUSR;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&self.fd, temp, flags, owner_only).map_err(std::io::Error::from)?;

        // This call created `temp`, so it is the only one that may remove it.
        let mut file = fs::File::from(fd);
        let written: Result<(), ClientError> = (|| -> Result<(), ClientError> {
            request_mode(&file, owner_only)?;
            // Read the mode back before any secret is written: a file system that ignores chmod
            // (FAT, exFAT) reports its fixed mode here and the file is never filled.
            if reported_mode(&file)? != 0o600 {
                return Err(ClientError::OwnerOnlyNotEnforced {
                    path: self.path.clone(),
                });
            }
            #[cfg(test)]
            test_faults::note_secret_write();
            file.write_all(bytes)?;
            file.sync_all()?;
            renameat(&self.fd, temp, &self.fd, target).map_err(std::io::Error::from)?;
            // The rename is durable only once the directory is synced: sync it through the handle
            // the rename was made in, so the new token is on disk before the caller relies on it.
            rustix::fs::fsync(&self.fd).map_err(std::io::Error::from)?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = written {
            let _ = unlinkat(&self.fd, temp, AtFlags::empty());
            return Err(err);
        }
        Ok(())
    }
}

/// Splits a token directory path into the directory to open by path and the final name to open
/// relative to it. Trailing separators and `.` components are normalized away, so `link`, `link/`
/// and `link/.` all name `link`. A final `..`, or no final name at all, is refused.
#[cfg(unix)]
fn split_leaf(path: &Path) -> Result<(&Path, &std::ffi::OsStr), ClientError> {
    let untrusted = |reason: &'static str| ClientError::UntrustedTokenDirectory {
        path: path.display().to_string(),
        reason,
    };
    let leaf = match path.components().next_back() {
        Some(Component::Normal(leaf)) => leaf,
        Some(Component::ParentDir) => return Err(untrusted("its last component is '..'")),
        _ => return Err(untrusted("it has no final name")),
    };
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((parent, leaf))
}

/// Checks an open directory: a directory, owned by the effective user, and not writable by group or
/// others. `shown` names it in the error.
#[cfg(unix)]
fn check_trusted(fd: &rustix::fd::OwnedFd, shown: &Path) -> Result<(), ClientError> {
    use rustix::fs::{FileType, fstat};
    let stat = fstat(fd).map_err(std::io::Error::from)?;
    let reason = if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        "it is not a directory"
    } else if stat.st_uid != rustix::process::geteuid().as_raw() {
        "it is not owned by the current user"
    } else if stat.st_mode & 0o022 != 0 {
        "group or others can write to it"
    } else {
        return Ok(());
    };
    Err(ClientError::UntrustedTokenDirectory {
        path: shown.display().to_string(),
        reason,
    })
}

/// Opens an existing directory by path, following links in the path. A missing one gives `None`.
#[cfg(unix)]
fn open_dir_by_path(path: &Path) -> Result<Option<rustix::fd::OwnedFd>, ClientError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(err) if err == rustix::io::Errno::NOENT => Ok(None),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}

/// Opens the directory that holds the token directory. Without `create`, a missing parent gives
/// `None`. With `create`, missing directories are made one at a time, each inside a directory that
/// has been checked as trusted (see [`make_child`]), never by path.
#[cfg(unix)]
fn open_parent(parent: &Path, create: bool) -> Result<Option<rustix::fd::OwnedFd>, ClientError> {
    if create {
        open_dir_creating(parent).map(Some)
    } else {
        open_dir_by_path(parent)
    }
}

/// Opens `path`, making it and any missing ancestors. An existing directory is opened by path, and
/// is not judged here. A missing one is made inside its parent, which must be trusted.
#[cfg(unix)]
fn open_dir_creating(path: &Path) -> Result<rustix::fd::OwnedFd, ClientError> {
    match open_dir_by_path(path) {
        Ok(Some(fd)) => return Ok(fd),
        Ok(None) => {}
        // A directory another call is still making can be unreadable for a moment.
        Err(ClientError::Io(err)) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            if let (Some(above), Some(Component::Normal(name))) =
                (path.parent(), path.components().next_back())
            {
                let above = if above.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    above
                };
                let above_fd = open_dir_creating(above)?;
                check_trusted(&above_fd, above)?;
                return repair_unreadable(&above_fd, name, path);
            }
            return Err(ClientError::Io(err));
        }
        Err(err) => return Err(err),
    }
    let untrusted = |reason: &'static str| ClientError::UntrustedTokenDirectory {
        path: path.display().to_string(),
        reason,
    };
    let Some(Component::Normal(name)) = path.components().next_back() else {
        return Err(untrusted("it cannot be created"));
    };
    let above = match path.parent() {
        Some(above) if !above.as_os_str().is_empty() => above,
        _ => Path::new("."),
    };
    let above_fd = open_dir_creating(above)?;
    check_trusted(&above_fd, above)?;
    Ok(make_child(&above_fd, name, path)?.0)
}

/// Makes the directory `name` inside `parent`, which the caller has checked as trusted: owned by the
/// current user and closed to group and others, so nobody else can replace the new entry. The new
/// directory is set to `0700` by name at once, because a restrictive umask may have left it
/// unreadable even to its owner, and the umask can never widen it. It is then opened without
/// following a link, and the open handle must be the entry that is there. Returns the handle and
/// `true` when this call made it. If the name already exists, it is opened as it stands and `false`
/// is returned, for the caller to judge.
#[cfg(unix)]
fn make_child(
    parent: &rustix::fd::OwnedFd,
    name: &std::ffi::OsStr,
    shown: &Path,
) -> Result<(rustix::fd::OwnedFd, bool), ClientError> {
    use rustix::fs::{AtFlags, Mode, OFlags, chmodat, mkdirat, openat};
    let created = match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) => true,
        Err(err) if err == rustix::io::Errno::EXIST => false,
        Err(err) => return Err(std::io::Error::from(err).into()),
    };
    if created {
        chmodat(parent, name, Mode::RWXU, AtFlags::empty()).map_err(std::io::Error::from)?;
    }
    if !created {
        // Someone else made it, perhaps a moment ago and still unreadable: use the same path as
        // for any existing directory, including the repair.
        return repair_or_open(parent, name, shown).map(|fd| (fd, false));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(parent, name, flags, Mode::empty())
        .map_err(|err| leaf_error(parent, name, shown, err))?;
    check_same_entry(parent, name, &fd, shown)?;
    Ok((fd, true))
}

/// Opens the existing directory `name` in the trusted `parent` without following a link. If the
/// owner cannot enter it, it is repaired first (see [`repair_unreadable`]).
#[cfg(unix)]
fn repair_or_open(
    parent: &rustix::fd::OwnedFd,
    name: &std::ffi::OsStr,
    shown: &Path,
) -> Result<rustix::fd::OwnedFd, ClientError> {
    use rustix::fs::{Mode, OFlags, openat};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => {
            check_same_entry(parent, name, &fd, shown)?;
            Ok(fd)
        }
        Err(err) if err == rustix::io::Errno::ACCESS => repair_unreadable(parent, name, shown),
        Err(err) => Err(leaf_error(parent, name, shown, err)),
    }
}

/// Checks that the open handle `fd` is the entry `name` in `parent` now: the same device and inode.
#[cfg(unix)]
fn check_same_entry(
    parent: &rustix::fd::OwnedFd,
    name: &std::ffi::OsStr,
    fd: &rustix::fd::OwnedFd,
    shown: &Path,
) -> Result<(), ClientError> {
    use rustix::fs::{AtFlags, fstat, statat};
    let opened = fstat(fd).map_err(std::io::Error::from)?;
    let named = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(std::io::Error::from)?;
    if (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino) {
        Ok(())
    } else {
        Err(ClientError::UntrustedTokenDirectory {
            path: shown.display().to_string(),
            reason: "it was replaced while it was being opened",
        })
    }
}

/// Opens the token directory's final component relative to its parent, without following a link.
/// With `create`, a missing one is made in a trusted parent, and an existing one that its owner
/// cannot enter (left so by a restrictive umask) is set to `0700` first. A missing directory
/// without `create` gives `None`.
#[cfg(unix)]
fn open_leaf(
    parent: &rustix::fd::OwnedFd,
    leaf: &std::ffi::OsStr,
    shown: &Path,
    create: bool,
) -> Result<Option<rustix::fd::OwnedFd>, ClientError> {
    use rustix::fs::{Mode, OFlags, openat};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent, leaf, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(err) if err == rustix::io::Errno::NOENT && !create => Ok(None),
        Err(err) if err == rustix::io::Errno::NOENT => {
            let above = shown.parent().unwrap_or_else(|| Path::new("."));
            check_trusted(parent, above)?;
            make_child(parent, leaf, shown).map(|(fd, _)| Some(fd))
        }
        Err(err) if err == rustix::io::Errno::ACCESS && create => {
            repair_unreadable(parent, leaf, shown).map(Some)
        }
        Err(err) => Err(leaf_error(parent, leaf, shown, err)),
    }
}

/// Opens an existing token directory that its owner cannot enter, which a restrictive umask can
/// leave behind. The parent must be trusted. The entry must be a real directory owned by the
/// current user and closed to group and others. It is set to `0700` by name, then opened without
/// following a link, and the handle must be that entry.
#[cfg(unix)]
fn repair_unreadable(
    parent: &rustix::fd::OwnedFd,
    leaf: &std::ffi::OsStr,
    shown: &Path,
) -> Result<rustix::fd::OwnedFd, ClientError> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, chmodat, openat, statat};
    let above = shown.parent().unwrap_or_else(|| Path::new("."));
    check_trusted(parent, above)?;
    let stat = statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(std::io::Error::from)?;
    let reason = if !FileType::from_raw_mode(stat.st_mode).is_dir() {
        "it is not a directory"
    } else if stat.st_uid != rustix::process::geteuid().as_raw() {
        "it is not owned by the current user"
    } else if stat.st_mode & 0o022 != 0 {
        "group or others can write to it"
    } else {
        chmodat(parent, leaf, Mode::RWXU, AtFlags::empty()).map_err(std::io::Error::from)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(parent, leaf, flags, Mode::empty())
            .map_err(|err| leaf_error(parent, leaf, shown, err))?;
        check_same_entry(parent, leaf, &fd, shown)?;
        let opened = rustix::fs::fstat(&fd).map_err(std::io::Error::from)?;
        if (opened.st_dev, opened.st_ino) != (stat.st_dev, stat.st_ino) {
            return Err(ClientError::UntrustedTokenDirectory {
                path: shown.display().to_string(),
                reason: "it was replaced while it was being opened",
            });
        }
        return Ok(fd);
    };
    Err(ClientError::UntrustedTokenDirectory {
        path: shown.display().to_string(),
        reason,
    })
}

/// The error for a token directory that could not be opened as a directory without following a
/// link. Linux reports a symbolic link as `ELOOP` for `O_NOFOLLOW` and as `ENOTDIR` when
/// `O_DIRECTORY` is also set, so `ENOTDIR` is checked against the entry itself. Other failures are
/// I/O errors.
#[cfg(unix)]
fn leaf_error(
    parent: &rustix::fd::OwnedFd,
    leaf: &std::ffi::OsStr,
    shown: &Path,
    err: rustix::io::Errno,
) -> ClientError {
    use rustix::fs::{AtFlags, FileType, statat};
    let is_link = err == rustix::io::Errno::LOOP
        || (err == rustix::io::Errno::NOTDIR
            && statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode).is_symlink()));
    let reason = if is_link {
        "it is a symbolic link"
    } else if err == rustix::io::Errno::NOTDIR {
        "it is not a directory"
    } else {
        return std::io::Error::from(err).into();
    };
    ClientError::UntrustedTokenDirectory {
        path: shown.display().to_string(),
        reason,
    }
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

/// Whether the OS credential store works right now, by the same probe [`default_store`] uses. A
/// client that records which store a profile uses calls this once, when it first chooses.
#[must_use]
pub fn keyring_available() -> bool {
    probe_within(PROBE_LIMIT, keyring_round_trip)
}

/// The store a command-line client should use. See the module documentation for the policy.
///
/// Calling this creates and removes one probe entry in the OS credential store, if there is one.
#[must_use]
pub fn default_store() -> Box<dyn TokenStore> {
    let keyring_works = keyring_available();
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
    fn a_symlink_leaf_is_refused_in_every_path_form_and_by_every_operation() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().expect("a temporary directory");
        let real = root.path().join("real");
        owner_only_dir(&real);
        let link = root.path().join("link");
        symlink(&real, &link).expect("symlink");

        let forms = [
            link.clone(),
            PathBuf::from(format!("{}/", link.display())),
            PathBuf::from(format!("{}/.", link.display())),
        ];
        for form in forms {
            let store = FileStore::new(&form);
            let refusals = [
                store.save("work", &sample()),
                store.load("work").map(|_| ()),
                store.delete("work"),
            ];
            for result in refusals {
                let err = result.expect_err(&form.display().to_string());
                assert!(
                    matches!(
                        err,
                        ClientError::UntrustedTokenDirectory {
                            reason: "it is a symbolic link",
                            ..
                        }
                    ),
                    "{}: {err:?}",
                    form.display()
                );
            }
        }
        assert!(
            fs::read_dir(&real).expect("list").next().is_none(),
            "nothing was written through any form of the link"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_swapped_for_a_link_after_construction_is_refused_and_its_target_untouched() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        let store = FileStore::new(&dir);
        store.save("work", &sample()).expect("the first save works");

        // Another owner-only directory, which the swap will point at.
        let victim = root.path().join("victim");
        owner_only_dir(&victim);
        fs::rename(&dir, root.path().join("tokens.moved")).expect("move the real directory");
        symlink(&victim, &dir).expect("swap in a link");

        let refusals = [
            store.save("work", &sample()),
            store.load("work").map(|_| ()),
            store.delete("work"),
        ];
        for result in refusals {
            let err = result.expect_err("the swapped directory is refused");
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
        }
        assert!(
            fs::read_dir(&victim).expect("list").next().is_none(),
            "the link's target was not written"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_token_directory_path_must_end_in_a_name() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let parent = root.path().join("real");
        owner_only_dir(&parent);
        for (form, reason) in [
            (
                format!("{}/..", parent.display()),
                "its last component is '..'",
            ),
            ("/".to_owned(), "it has no final name"),
            (".".to_owned(), "it has no final name"),
        ] {
            let err = FileStore::new(&form)
                .save("work", &sample())
                .expect_err(&form);
            assert!(
                matches!(&err, ClientError::UntrustedTokenDirectory { reason: got, .. } if *got == reason),
                "{form}: {err:?}"
            );
        }
        assert!(
            fs::read_dir(&parent).expect("list").next().is_none(),
            "nothing was written"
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

        let handle = TokenDir::open(&dir, false)
            .expect("the directory opens")
            .expect("it exists");
        let err = handle
            .write_atomic(
                std::ffi::OsStr::new(".save-taken.tmp"),
                std::ffi::OsStr::new("work.json"),
                b"{}",
            )
            .expect_err("the name is taken");
        assert!(
            matches!(err, ClientError::Io(ref io) if io.kind() == std::io::ErrorKind::AlreadyExists),
            "{err:?}"
        );
        assert_eq!(
            fs::read_to_string(&taken).expect("the foreign file is still there"),
            "someone else's file"
        );
        assert!(!dir.join("work.json").exists(), "nothing was saved");
    }

    /// A FAT or exFAT mount reports `0755` for every directory and `0644` for every file and ignores
    /// chmod. Its directory must be refused before anything is written there.
    #[cfg(unix)]
    #[test]
    fn a_directory_that_keeps_no_owner_only_mode_is_refused_before_writing() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        let _mount = test_faults::synthesize(Some(0o755), None);

        let err = FileStore::new(&dir)
            .save("work", &sample())
            .expect_err("a directory that is not owner-only is refused");
        assert!(
            matches!(err, ClientError::OwnerOnlyNotEnforced { .. }),
            "{err:?}"
        );
        assert!(
            fs::read_dir(&dir).expect("list").next().is_none(),
            "nothing was written"
        );
        assert_eq!(
            test_faults::secret_writes(),
            0,
            "no secret bytes were written"
        );
    }

    /// On the same mount, a token file must not be written: its mode reads back `0644`, so the save
    /// fails, leaves no temporary file, and keeps the token set saved earlier on a real file system.
    #[cfg(unix)]
    #[test]
    fn a_file_that_keeps_no_owner_only_mode_is_refused_and_the_old_token_is_kept() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        let store = FileStore::new(&dir);
        store
            .save("work", &sample())
            .expect("the first save works on a real file system");

        let mut rotated = sample();
        rotated.access_token = "at-rotated".to_owned();
        {
            let _mount = test_faults::synthesize(None, Some(0o644));
            let err = store
                .save("work", &rotated)
                .expect_err("a file that is not owner-only is refused");
            assert!(
                matches!(err, ClientError::OwnerOnlyNotEnforced { .. }),
                "{err:?}"
            );
            assert_eq!(
                test_faults::secret_writes(),
                0,
                "no secret bytes were written"
            );
        }

        assert_eq!(
            store.load("work").expect("load"),
            Some(sample()),
            "the earlier token set is kept"
        );
        let names: Vec<_> = fs::read_dir(&dir)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["work.json"], "no temporary file is left behind");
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

    #[cfg(unix)]
    #[test]
    fn a_leaf_is_not_created_in_a_parent_others_can_write_to() {
        use std::os::unix::fs::PermissionsExt as _;
        for mode in [0o770, 0o707, 0o777] {
            let root = tempfile::tempdir().expect("a temporary directory");
            let parent = root.path().join("parent");
            owner_only_dir(&parent);
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).expect("chmod");
            let store = FileStore::new(parent.join("tokens"));
            let err = store.save("work", &sample()).expect_err("untrusted parent");
            assert!(
                matches!(err, ClientError::UntrustedTokenDirectory { .. }),
                "{mode:o}: {err}"
            );
            assert!(!parent.join("tokens").exists(), "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_ancestors_are_not_created_below_an_untrusted_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().expect("a temporary directory");
        let parent = root.path().join("parent");
        owner_only_dir(&parent);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).expect("chmod");
        let store = FileStore::new(parent.join("a").join("tokens"));
        let err = store.save("work", &sample()).expect_err("untrusted parent");
        assert!(matches!(err, ClientError::UntrustedTokenDirectory { .. }));
        assert!(!parent.join("a").exists());
    }

    #[cfg(unix)]
    #[test]
    fn special_mode_bits_on_a_trusted_leaf_are_cleared_to_0700() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = root.path().join("tokens");
        owner_only_dir(&dir);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o1700)).expect("chmod");
        let store = FileStore::new(dir.clone());
        store.save("work", &sample()).expect("save");
        let meta = fs::metadata(&dir).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
        assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
    }

    #[cfg(unix)]
    #[test]
    fn a_leaf_in_a_trusted_parent_is_owned_by_us_with_mode_0700() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = tempfile::tempdir().expect("a temporary directory");
        let parent = root.path().join("parent");
        owner_only_dir(&parent);
        let store = FileStore::new(parent.join("tokens"));
        store.save("work", &sample()).expect("save");
        let meta = fs::metadata(parent.join("tokens")).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(meta.uid(), rustix::process::geteuid().as_raw());
    }

    /// Scoped accounts are `<scope>:<key>`: the scope is the part before the first `:`, so two scopes
    /// never share an account, and a key that breaks the key rules is refused before any keyring call.
    #[test]
    fn scoped_keyring_accounts_are_prefixed_and_their_scopes_are_validated() {
        let store = ScopedKeyringStore::new("0123abcd").expect("a valid scope");
        assert_eq!(
            store.account("default").expect("account"),
            "0123abcd:default"
        );
        let slot = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            store.account(&format!("default@{slot}")).expect("account"),
            format!("0123abcd:default@{slot}")
        );
        assert!(
            store.account("../escape").is_err(),
            "an invalid key is refused"
        );
        assert!(
            store.account("Work").is_err(),
            "an upper-case profile is refused"
        );

        let longest = "a".repeat(64);
        assert!(
            ScopedKeyringStore::new(longest).is_ok(),
            "64 characters is the limit"
        );
        for bad in [
            String::new(),
            "a:b".to_owned(),
            "a b".to_owned(),
            "a/b".to_owned(),
            "a".repeat(65),
        ] {
            assert!(
                ScopedKeyringStore::new(bad.clone()).is_err(),
                "scope {bad:?} is refused"
            );
        }
    }
}
