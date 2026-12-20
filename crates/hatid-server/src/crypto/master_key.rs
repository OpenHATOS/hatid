//! The master key: seals secrets at rest with AES-256-GCM.
//!
//! The key is 32 random bytes, stored base64-encoded in `<data_dir>/master.key` (mode `0600`) or
//! supplied as `HATID_MASTER_KEY`, which wins when set. A sealed value is a fresh 12-byte nonce
//! followed by the ciphertext and its tag.

use std::fmt;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use thiserror::Error;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const KEY_FILE: &str = "master.key";
/// The owner-only mode of a directory this module makes, and of the key file.
const DIR_MODE: u32 = 0o700;
const KEY_MODE: u32 = 0o600;

/// The 256-bit key that seals secrets at rest. `Debug` never shows the key bytes.
pub struct MasterKey {
    key: [u8; KEY_LEN],
}

// Manual `Debug` so the key bytes never reach logs or panic messages.
impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([redacted])")
    }
}

/// Why the master key could not be loaded or used. No variant carries key material.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "MasterKeyError is the name fixed by the server design"
)]
pub enum MasterKeyError {
    /// The key is not the base64 encoding of exactly 32 bytes.
    #[error("master key must be the base64 encoding of exactly 32 bytes")]
    InvalidKey,
    /// The key file could not be read or created.
    #[error("cannot read or create the master key file: {0}")]
    Io(#[from] io::Error),
    /// The sealed value is too short, or was not sealed with this key.
    #[error("sealed data cannot be opened with this master key")]
    Open,
}

impl MasterKey {
    /// Returns the key from `env_key` if given, otherwise the key in `<data_dir>/master.key`. A
    /// missing key file is created with a new random key and mode `0600`.
    ///
    /// # Errors
    ///
    /// Returns [`MasterKeyError::InvalidKey`] if `env_key` or an existing file does not hold a
    /// base64-encoded 32-byte key, and [`MasterKeyError::Io`] if the file cannot be read or
    /// created.
    pub fn load_or_create(data_dir: &Path, env_key: Option<&str>) -> Result<Self, MasterKeyError> {
        match env_key {
            Some(encoded) => Self::decode(encoded),
            None => Self::load_or_create_file(&data_dir.join(KEY_FILE)),
        }
    }

    /// Seals `plaintext` with a fresh random nonce. The result is the nonce, then the ciphertext
    /// and its 16-byte tag.
    ///
    /// # Panics
    ///
    /// Panics only if `plaintext` is longer than AES-GCM's 64 GiB limit.
    #[must_use]
    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce[..]);
        let ciphertext = self
            .cipher()
            .encrypt(&Nonce::from(nonce), plaintext)
            .expect("AES-GCM encryption fails only past 64 GiB of input");
        let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        sealed
    }

    /// Opens a value produced by [`MasterKey::seal`].
    ///
    /// # Errors
    ///
    /// Returns [`MasterKeyError::Open`] if the value is truncated, altered, or sealed with a
    /// different key.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, MasterKeyError> {
        if sealed.len() < NONCE_LEN {
            return Err(MasterKeyError::Open);
        }
        let (nonce, ciphertext) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce).map_err(|_| MasterKeyError::Open)?;
        self.cipher()
            .decrypt(&nonce, ciphertext)
            .map_err(|_| MasterKeyError::Open)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(&self.key.into())
    }

    fn decode(encoded: &str) -> Result<Self, MasterKeyError> {
        let bytes = STANDARD
            .decode(encoded.trim())
            .map_err(|_| MasterKeyError::InvalidKey)?;
        let key: [u8; KEY_LEN] = bytes.try_into().map_err(|_| MasterKeyError::InvalidKey)?;
        Ok(Self { key })
    }

    fn load_or_create_file(path: &Path) -> Result<Self, MasterKeyError> {
        let (key, made) = match read_key_text(path) {
            Ok(text) => (Self::decode(&text)?, Vec::new()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Self::publish_new_file(path)?,
            Err(err) => return Err(err.into()),
        };
        // Every caller returns only after the directories on the way to the key are durable. A
        // racing caller can see the key's link before its creator has synced anything, so each
        // caller syncs the whole chain, including directories that this call did not create.
        sync_dir_chain(parent_dir(path), &made)?;
        Ok(key)
    }

    /// Creates the key file and returns the key it holds, with the directories this call made. If
    /// a racing creator published first, returns that key instead.
    fn publish_new_file(path: &Path) -> Result<(Self, Vec<PathBuf>), MasterKeyError> {
        let made = make_dirs(parent_dir(path))?;

        // The key goes to a private temporary file first, is synced, and is then published with
        // a hard link. The link fails if the final path already exists, so a reader never sees a
        // partial key, and a racing creator loads the key that won.
        let mut key = [0u8; KEY_LEN];
        rand::fill(&mut key[..]);
        let mut suffix = [0u8; 9];
        rand::fill(&mut suffix[..]);
        let temp =
            path.with_file_name(format!("{KEY_FILE}.tmp-{}", URL_SAFE_NO_PAD.encode(suffix)));
        write_private_file(&temp, &format!("{}\n", STANDARD.encode(key)))?;

        let published = std::fs::hard_link(&temp, path);
        std::fs::remove_file(&temp)?;
        match published {
            Ok(()) => Ok((Self { key }, made)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Ok((Self::decode(&read_key_text(path)?)?, made))
            }
            Err(err) => Err(err.into()),
        }
    }
}

/// The directory that holds `path`. A bare file name means the current directory.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Syncs `dir`, then each of its ancestors up to the filesystem root, so every directory entry on
/// the way to `dir` is durable. `dir` itself must sync: any error there is returned. So is an error
/// syncing the parent of a directory in `made`, which this call created: that parent holds the new
/// entry, so it must be durable. Any other ancestor that cannot be opened for lack of permission is
/// skipped, since a deployment may confine the process below a directory it cannot read. Any other
/// ancestor error is returned.
fn sync_dir_chain(dir: &Path, made: &[PathBuf]) -> io::Result<()> {
    let dir = std::path::absolute(dir)?;
    sync_dir(&dir)?;
    for created in made {
        if let Some(parent) = created.parent() {
            sync_dir(parent)?;
        }
    }
    for ancestor in dir.ancestors().skip(1) {
        match sync_dir(ancestor) {
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {}
            other => other?,
        }
    }
    Ok(())
}

/// Syncs a directory, so the entries created or linked in it survive a crash. Only Unix lets a
/// directory be synced, so elsewhere this does nothing.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Makes `dir` and any missing ancestors, each owner-only (`0700`) whatever the umask. Returns the
/// directories this call made, outermost first.
fn make_dirs(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let dir = std::path::absolute(dir)?;
    let mut made = Vec::new();
    make_dir_and_parents(&dir, &mut made)?;
    Ok(made)
}

fn make_dir_and_parents(dir: &Path, made: &mut Vec<PathBuf>) -> io::Result<()> {
    match make_one(dir, made) {
        Ok(()) => return Ok(()),
        // The parent is missing, so make it first, then this directory.
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            make_dir_and_parents(parent_dir(dir), made)?;
        }
        // A racing creator may still hold an ancestor closed, before it sets that to `0700`.
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => restore_path_access(dir),
        Err(err) => return Err(err),
    }
    make_one(dir, made)
}

/// Makes the single directory `dir`, owner-only. A directory this call makes is recorded in
/// `made`. One that already exists is repaired if its owner has no access to it at all.
fn make_one(dir: &Path, made: &mut Vec<PathBuf>) -> io::Result<()> {
    match std::fs::create_dir(dir) {
        Ok(()) => {
            made.push(dir.to_path_buf());
            set_mode(dir, DIR_MODE)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            restore_owner_access(dir, DIR_MODE, true)
        }
        Err(err) => Err(err),
    }
}

/// Reads the key file. A restrictive umask can leave the key, or a directory above it, unreadable
/// even to its owner, so an access error restores the owner's access, then reads again.
fn read_key_text(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            restore_path_access(path);
            restore_owner_access(path, KEY_MODE, false)?;
            std::fs::read_to_string(path)
        }
        other => other,
    }
}

/// Restores owner access to the directories above `path`, from the top down, so that `path` can
/// be reached. A directory this process cannot change is left as it is, and the access error that
/// follows says so.
fn restore_path_access(path: &Path) {
    let Ok(path) = std::path::absolute(path) else {
        return;
    };
    let mut ancestors: Vec<&Path> = path.ancestors().skip(1).collect();
    ancestors.reverse();
    for ancestor in ancestors {
        // Best effort: a failure here leaves the original access error to be reported.
        let _ = restore_owner_access(ancestor, DIR_MODE, true);
    }
}

/// Gives the owner `mode` on `path` when it has none of those bits, which a restrictive umask
/// leaves behind. Only a directory (`is_dir`) or a regular file is changed, and nothing else: a
/// directory a deployment made read-only or search-only on purpose keeps its mode. A missing entry
/// is left alone.
#[cfg(unix)]
fn restore_owner_access(path: &Path, mode: u32, is_dir: bool) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let kind_matches = if is_dir {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if kind_matches && meta.permissions().mode() & mode == 0 {
        set_mode(path, mode)
    } else {
        Ok(())
    }
}

#[cfg(not(unix))]
fn restore_owner_access(_path: &Path, _mode: u32, _is_dir: bool) -> io::Result<()> {
    Ok(())
}

/// Sets the mode of `path`. Only Unix has modes, so elsewhere this does nothing.
#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Creates `path` exclusively with mode `0600`, writes `contents`, and syncs it. A failed write
/// removes the partial file.
fn write_private_file(path: &Path, contents: &str) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(KEY_MODE);
    }
    let mut file = options.open(path)?;
    // The umask filters the mode passed to `open`, so the mode is set on the open file as well.
    let result = restrict_handle(&file)
        .and_then(|()| file.write_all(contents.as_bytes()))
        .and_then(|()| file.sync_all());
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

/// Sets the open file to the owner-only key mode, whatever the umask left it with.
#[cfg(unix)]
fn restrict_handle(file: &std::fs::File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(std::fs::Permissions::from_mode(KEY_MODE))
}

#[cfg(not(unix))]
fn restrict_handle(_file: &std::fs::File) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use tempfile::tempdir;

    use std::path::{Path, PathBuf};

    use super::{KEY_FILE, MasterKey, MasterKeyError, sync_dir_chain};

    /// The case a child test process should run, and the directory it should use. Both are set only
    /// by the parent test that spawns the child.
    const CHILD_CASE: &str = "HATID_MASTER_KEY_TEST_CHILD_CASE";
    const CHILD_DIR: &str = "HATID_MASTER_KEY_TEST_CHILD_DIR";

    /// The directory for `case`, when this process is the child that the parent test spawned for
    /// `case`. In an ordinary test run it is `None`, and the child test does nothing.
    fn child_dir(case: &str) -> Option<PathBuf> {
        let requested = std::env::var_os(CHILD_CASE)?;
        if requested != case {
            return None;
        }
        std::env::var_os(CHILD_DIR).map(PathBuf::from)
    }

    /// Runs the test `test` in a child test process whose shell has umask `0777`, then waits for it.
    /// The umask is set only in the child's shell. This process's umask is never changed, because
    /// the tests share one process and run in parallel.
    fn run_under_umask_0777(test: &str, case: &str, dir: &Path) {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("umask 777 && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().expect("the test binary"))
            .args(["--exact", test, "--test-threads=1"])
            .env(CHILD_CASE, case)
            .env(CHILD_DIR, dir)
            .status()
            .expect("start the child test process");
        assert!(status.success(), "{case} under umask 0777 failed: {status}");
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    }

    fn leftovers(dir: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .expect("list the key directory")
            .map(|entry| entry.expect("dir entry").file_name())
            .filter(|name| name != KEY_FILE)
            .collect()
    }

    #[test]
    fn sync_dir_chain_accepts_a_nested_path() {
        let root = tempdir().expect("temp dir");
        let nested = root.path().join("a").join("b").join("c");
        std::fs::create_dir_all(&nested).expect("nested dirs");
        sync_dir_chain(&nested, &[]).expect("sync the directory and its ancestors");
    }

    #[test]
    fn key_file_is_owner_only_under_umask_0777() {
        let root = tempdir().expect("temp dir");
        run_under_umask_0777(
            "crypto::master_key::tests::child_startup_under_umask_0777",
            "startup",
            root.path(),
        );
        // A later start, under the ordinary umask, reads the key the child made.
        let key = MasterKey::load_or_create(&root.path().join("data"), None)
            .expect("the next start reads the key");
        let sealed = key.seal(b"after restart");
        assert_eq!(key.open(&sealed).expect("open"), b"after restart");
    }

    /// The server creates its data directory itself, under the same umask, before it loads the key.
    #[test]
    fn child_startup_under_umask_0777() {
        let Some(root) = child_dir("startup") else {
            return;
        };
        let data = root.join("data");
        std::fs::create_dir_all(&data).expect("the data directory");
        let first =
            MasterKey::load_or_create(&data, None).expect("create the key under umask 0777");
        let sealed = first.seal(b"payload");
        assert_eq!(mode_of(&data.join(KEY_FILE)), 0o600, "the key file mode");
        let second =
            MasterKey::load_or_create(&data, None).expect("the same process reads the key back");
        assert_eq!(second.open(&sealed).expect("open"), b"payload");
    }

    #[test]
    fn new_directories_are_owner_only_under_umask_0777() {
        let root = tempdir().expect("temp dir");
        run_under_umask_0777(
            "crypto::master_key::tests::child_new_directories_under_umask_0777",
            "nested",
            root.path(),
        );
        MasterKey::load_or_create(&root.path().join("a").join("b").join("data"), None)
            .expect("the next start reads the key");
    }

    #[test]
    fn child_new_directories_under_umask_0777() {
        let Some(root) = child_dir("nested") else {
            return;
        };
        let data = root.join("a").join("b").join("data");
        let first = MasterKey::load_or_create(&data, None)
            .expect("create the key and its directories under umask 0777");
        for dir in [root.join("a"), root.join("a").join("b"), data.clone()] {
            assert_eq!(mode_of(&dir), 0o700, "{}", dir.display());
        }
        assert_eq!(mode_of(&data.join(KEY_FILE)), 0o600, "the key file mode");
        let sealed = first.seal(b"x");
        let again = MasterKey::load_or_create(&data, None).expect("reload");
        assert_eq!(again.open(&sealed).expect("open"), b"x");
    }

    #[test]
    fn racing_creators_under_umask_0777_agree_on_one_key() {
        let root = tempdir().expect("temp dir");
        run_under_umask_0777(
            "crypto::master_key::tests::child_racing_creators_under_umask_0777",
            "race",
            root.path(),
        );
    }

    #[test]
    fn child_racing_creators_under_umask_0777() {
        let Some(root) = child_dir("race") else {
            return;
        };
        for round in 0..40 {
            let data = root.join(format!("round-{round}")).join("data");
            let racers = 8;
            let start = std::sync::Barrier::new(racers);
            let keys: Vec<MasterKey> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..racers)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            MasterKey::load_or_create(&data, None)
                                .unwrap_or_else(|err| panic!("round {round}: {err}"))
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("racer thread"))
                    .collect()
            });
            let sealed = keys[0].seal(b"shared");
            for key in &keys {
                assert_eq!(key.open(&sealed).expect("the published key"), b"shared");
            }
            assert_eq!(mode_of(&data.join(KEY_FILE)), 0o600, "round {round}");
            assert_eq!(mode_of(&data), 0o700, "round {round}");
            assert!(leftovers(&data).is_empty(), "round {round}");
        }
    }

    /// A new directory's parent that allows search and writing, but not reading, cannot be synced
    /// for the new entry. That must be an error, not a durable success, and a retry must succeed.
    #[test]
    fn a_new_directory_whose_parent_cannot_be_synced_is_an_error() {
        let root = tempdir().expect("temp dir");
        let parent = root.path().join("parent");
        std::fs::create_dir(&parent).expect("parent");
        set_mode(&parent, 0o300);
        let opens = std::fs::File::open(&parent).is_ok();
        let data = parent.join("data");
        let result = MasterKey::load_or_create(&data, None);
        if opens {
            set_mode(&parent, 0o700);
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let err = result.expect_err("an unsyncable parent must not yield a durable key");
        assert!(
            matches!(&err, MasterKeyError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
        assert!(leftovers(&data).is_empty(), "no temporary key file is left");

        set_mode(&parent, 0o700);
        let key = MasterKey::load_or_create(&data, None).expect("the retry succeeds");
        let sealed = key.seal(b"retried");
        let again = MasterKey::load_or_create(&data, None).expect("reload after the retry");
        assert_eq!(again.open(&sealed).expect("open"), b"retried");
        assert_eq!(mode_of(&data.join(KEY_FILE)), 0o600);
    }

    /// A key file left unreadable by an earlier run under a restrictive umask is repaired on load,
    /// and keeps its key.
    #[test]
    fn a_key_file_left_unreadable_by_an_old_umask_is_repaired() {
        let dir = tempdir().expect("temp dir");
        let key = MasterKey::load_or_create(dir.path(), None).expect("create the key");
        let sealed = key.seal(b"kept");
        let file = dir.path().join(KEY_FILE);
        set_mode(&file, 0o000);
        if std::fs::read(&file).is_ok() {
            eprintln!("skipped: the file permission is not enforced (running as root)");
            return;
        }
        let again = MasterKey::load_or_create(dir.path(), None)
            .expect("the unreadable key is repaired and read");
        assert_eq!(again.open(&sealed).expect("the same key"), b"kept");
        assert_eq!(mode_of(&file), 0o600);
    }

    #[test]
    fn unopenable_data_dir_is_an_error() {
        let root = tempdir().expect("temp dir");
        let data_dir = root.path().join("data");
        std::fs::create_dir(&data_dir).expect("data dir");
        // Write and search, but no read: the key can be published by name, the directory cannot
        // be opened to sync it.
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o300))
            .expect("restrict data dir");
        let opens = std::fs::File::open(&data_dir).is_ok();
        let result = MasterKey::load_or_create(&data_dir, None);
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore data dir");
        if opens {
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let err = result.expect_err("an unsyncable data dir must not yield a key");
        assert!(
            matches!(&err, MasterKeyError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
    }

    #[test]
    fn load_or_create_makes_missing_data_dirs() {
        let root = tempdir().expect("temp dir");
        let data_dir = root.path().join("nested").join("data");
        let created = MasterKey::load_or_create(&data_dir, None).expect("create under new dirs");
        assert!(data_dir.join(KEY_FILE).is_file());

        let loaded = MasterKey::load_or_create(&data_dir, None).expect("load the new key");
        let sealed = created.seal(b"x");
        assert_eq!(loaded.open(&sealed).expect("open"), b"x".to_vec());
    }

    #[test]
    fn concurrent_creators_agree_on_one_key() {
        let dir = tempdir().expect("temp dir");
        let racers = 8;
        let start = std::sync::Barrier::new(racers);
        let keys: Vec<MasterKey> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..racers)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        MasterKey::load_or_create(dir.path(), None).expect("load or create")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("racer thread"))
                .collect()
        });

        let sealed = keys[0].seal(b"shared");
        for key in &keys {
            assert_eq!(
                key.open(&sealed)
                    .expect("every racer holds the published key"),
                b"shared"
            );
        }
        let leftovers = std::fs::read_dir(dir.path())
            .expect("list temp dir")
            .map(|entry| entry.expect("dir entry").file_name())
            .filter(|name| name != KEY_FILE)
            .count();
        assert_eq!(leftovers, 0, "temporary key files are removed");
    }

    #[test]
    fn master_key_persists() {
        let dir = tempdir().expect("temp dir");
        let first = MasterKey::load_or_create(dir.path(), None).expect("create key file");
        let sealed = first.seal(b"secret payload");

        let second = MasterKey::load_or_create(dir.path(), None).expect("reload key file");
        assert_eq!(
            second
                .open(&sealed)
                .expect("second key opens first key's output"),
            b"secret payload"
        );

        let mode = std::fs::metadata(dir.path().join("master.key"))
            .expect("key file exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn master_key_env_wins() {
        let dir = tempdir().expect("temp dir");
        let encoded = STANDARD.encode([9u8; 32]);

        // With no key file yet, the env key is used and no file is written.
        let env_key =
            MasterKey::load_or_create(dir.path(), Some(encoded.as_str())).expect("env key");
        assert!(!dir.path().join("master.key").exists());
        let sealed = env_key.seal(b"payload");
        let again =
            MasterKey::load_or_create(dir.path(), Some(encoded.as_str())).expect("env key again");
        assert_eq!(again.open(&sealed).expect("same env key opens"), b"payload");

        // With a key file present, the env key still wins and the file is untouched.
        let file_key = MasterKey::load_or_create(dir.path(), None).expect("file key");
        let before = std::fs::read(dir.path().join("master.key")).expect("read key file");
        let env_again = MasterKey::load_or_create(dir.path(), Some(encoded.as_str()))
            .expect("env key with file present");
        assert_eq!(env_again.open(&sealed).expect("env key opens"), b"payload");
        assert!(
            file_key.open(&sealed).is_err(),
            "file key must differ from env key"
        );
        assert_eq!(
            std::fs::read(dir.path().join("master.key")).expect("read key file"),
            before
        );
    }

    #[test]
    fn master_key_env_wrong_length_errors() {
        let dir = tempdir().expect("temp dir");
        let short = STANDARD.encode([0u8; 16]);
        let long = STANDARD.encode([0u8; 33]);
        for bad in [short.as_str(), long.as_str(), "", "not base64!"] {
            let err = MasterKey::load_or_create(dir.path(), Some(bad)).unwrap_err();
            assert!(matches!(err, MasterKeyError::InvalidKey), "{err:?}");
        }
        assert!(
            !dir.path().join("master.key").exists(),
            "a bad env key must not create a key file"
        );
    }

    #[test]
    fn master_key_debug_redacts() {
        let dir = tempdir().expect("temp dir");
        let encoded = STANDARD.encode([90u8; 32]);
        let key = MasterKey::load_or_create(dir.path(), Some(encoded.as_str())).expect("env key");
        let debug = format!("{key:?}");
        assert!(debug.contains("redacted"), "{debug}");
        assert!(!debug.contains(&encoded), "{debug}");
        assert!(!debug.contains("90, 90"), "{debug}");
    }

    #[test]
    fn seal_uses_fresh_nonce_and_open_rejects_tampering() {
        let dir = tempdir().expect("temp dir");
        let key = MasterKey::load_or_create(dir.path(), None).expect("key");

        let first = key.seal(b"same");
        let second = key.seal(b"same");
        assert_ne!(first, second, "each seal draws a fresh nonce");
        assert_eq!(key.open(&first).expect("open"), b"same");

        let mut tampered = first.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(matches!(key.open(&tampered), Err(MasterKeyError::Open)));
        assert!(matches!(key.open(&[0u8; 5]), Err(MasterKeyError::Open)));
    }
}
