//! The master key: seals secrets at rest with AES-256-GCM.
//!
//! The key is 32 random bytes, stored base64-encoded in `<data_dir>/master.key` (mode `0600`) or
//! supplied as `HATID_MASTER_KEY`, which wins when set. A sealed value is a fresh 12-byte nonce
//! followed by the ciphertext and its tag. The data directory is prepared as described in
//! [`crate::data_dir`].

use std::fmt;
use std::io::{self, Write as _};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use thiserror::Error;

use crate::data_dir;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const KEY_FILE: &str = "master.key";
/// The owner-only mode of the key file.
#[cfg(unix)]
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
    /// The key file or the data directory could not be read, created or synced.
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
    /// An `env_key` is checked before anything is created, so a bad key leaves no directory
    /// behind. A missing data directory is made owner-only (see [`crate::data_dir`]), with or
    /// without `env_key`. With `env_key`, no key file is written. The directory chain is then
    /// synced bottom-up, so the key is returned only once it is durable, and a retry checks the
    /// same chain again.
    ///
    /// # Errors
    ///
    /// Returns [`MasterKeyError::InvalidKey`] if `env_key` or an existing file does not hold a
    /// base64-encoded 32-byte key, and [`MasterKeyError::Io`] if the data directory or the key
    /// file cannot be read, created or synced. Every ancestor of the data directory must be
    /// readable and syncable; see [`crate::data_dir`].
    pub fn load_or_create(data_dir: &Path, env_key: Option<&str>) -> Result<Self, MasterKeyError> {
        let from_env = env_key.map(Self::decode).transpose()?;
        data_dir::create(data_dir)?;
        let key = match from_env {
            Some(key) => key,
            None => Self::load_or_create_file(&data_dir.join(KEY_FILE))?,
        };
        data_dir::sync_chain(data_dir)?;
        Ok(key)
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

    /// Derives a 32-byte subkey for `info` with HKDF-SHA256 (RFC 5869): the master key is the input keying
    /// material, the salt is empty, and `info` names the purpose. The master key bytes never leave this module.
    pub(crate) fn derive_subkey(&self, info: &[u8]) -> [u8; KEY_LEN] {
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(None, &self.key);
        let mut subkey = [0u8; KEY_LEN];
        // HKDF-SHA256 expands to at most 255 * 32 bytes, so a 32-byte output cannot fail.
        if hkdf.expand(info, &mut subkey).is_err() {
            unreachable!("a 32-byte HKDF-SHA256 output is always in range");
        }
        subkey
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

    /// Reads the key file, or creates it when it is missing. An existing file is never changed,
    /// so a file that cannot be read is an error.
    fn load_or_create_file(path: &Path) -> Result<Self, MasterKeyError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::decode(&text),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Self::publish_new_file(path),
            Err(err) => Err(err.into()),
        }
    }

    /// Creates the key file and returns the key it holds. If a racing creator published first,
    /// returns that key instead.
    fn publish_new_file(path: &Path) -> Result<Self, MasterKeyError> {
        // The key goes to a private temporary file first, is synced, and is then published with
        // a hard link. The link fails if the final path already exists, so a reader never sees a
        // partial key, and a racing creator loads the key that won.
        // Drawn from the same thread-local CSPRNG as `rand::fill`, as `KEY_LEN` random bytes. No
        // zero-filled intermediate exists to be mistaken for key material.
        let key: [u8; KEY_LEN] = rand::random();
        let mut suffix = [0u8; 9];
        rand::fill(&mut suffix[..]);
        let temp =
            path.with_file_name(format!("master.key.tmp-{}", URL_SAFE_NO_PAD.encode(suffix)));
        write_private_file(&temp, &format!("{}\n", STANDARD.encode(key)))?;

        let published = std::fs::hard_link(&temp, path);
        std::fs::remove_file(&temp)?;
        match published {
            Ok(()) => Ok(Self { key }),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Self::decode(&std::fs::read_to_string(path)?)
            }
            Err(err) => Err(err.into()),
        }
    }
}

/// Creates `path` exclusively, writes `contents`, and syncs it. The mode is `0600` whatever the
/// umask: it is set on the open file before anything is written or published. A failed write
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
    // The umask filters the mode passed to `open`, so the mode is also set on the open file.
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
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    #[cfg(unix)]
    use std::path::PathBuf;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use tempfile::tempdir;

    use super::{KEY_FILE, MasterKey, MasterKeyError};

    /// The case a child test process should run, and the directory it should use. Both are set
    /// only by the parent test that spawns the child.
    #[cfg(unix)]
    const CHILD_CASE: &str = "HATID_MASTER_KEY_TEST_CHILD_CASE";
    #[cfg(unix)]
    const CHILD_DIR: &str = "HATID_MASTER_KEY_TEST_CHILD_DIR";

    /// The directory for `case`, when this process is the child that the parent test spawned for
    /// `case`. In an ordinary test run it is `None`, and the child test does nothing.
    #[cfg(unix)]
    fn child_dir(case: &str) -> Option<PathBuf> {
        let requested = std::env::var_os(CHILD_CASE)?;
        if requested != case {
            return None;
        }
        std::env::var_os(CHILD_DIR).map(PathBuf::from)
    }

    /// Runs the test `test` in a child test process whose shell has umask `umask`, then waits for
    /// it. The umask is set only in the child's shell. This process's umask is never changed,
    /// because the tests share one process and run in parallel.
    #[cfg(unix)]
    fn run_under_umask(umask: &str, test: &str, case: &str, dir: &Path) {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg("umask \"$1\" && shift && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().expect("the test binary"))
            .arg(umask)
            .args(["--exact", test, "--test-threads=1"])
            .env(CHILD_CASE, case)
            .env(CHILD_DIR, dir)
            .status()
            .expect("start the child test process");
        assert!(
            status.success(),
            "{case} under umask {umask} failed: {status}"
        );
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    }

    /// Entries in `dir` other than the key file.
    fn leftovers(dir: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .expect("list the key directory")
            .map(|entry| entry.expect("dir entry").file_name())
            .filter(|name| name != KEY_FILE)
            .collect()
    }

    /// Whether this process can read a directory its owner has closed. A root process can, so
    /// the tests that rely on the permission check are skipped there.
    #[cfg(unix)]
    fn can_read_anyway(dir: &Path) -> bool {
        std::fs::File::open(dir).is_ok()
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

    #[cfg(unix)]
    #[test]
    fn existing_data_dir_keeps_its_mode() {
        let root = tempdir().expect("temp dir");
        let data_dir = root.path().join("data");
        std::fs::create_dir(&data_dir).expect("data dir");
        set_mode(&data_dir, 0o750);
        MasterKey::load_or_create(&data_dir, None).expect("create the key");
        assert_eq!(mode_of(&data_dir), 0o750);
        assert_eq!(mode_of(&data_dir.join(KEY_FILE)), 0o600);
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
        assert!(
            leftovers(dir.path()).is_empty(),
            "temporary key files are removed"
        );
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
        #[cfg(unix)]
        assert_eq!(mode_of(&dir.path().join(KEY_FILE)), 0o600);
    }

    #[test]
    fn master_key_env_wins() {
        let dir = tempdir().expect("temp dir");
        let encoded = STANDARD.encode([9u8; 32]);

        // With no key file yet, the env key is used and no file is written.
        let env_key =
            MasterKey::load_or_create(dir.path(), Some(encoded.as_str())).expect("env key");
        assert!(!dir.path().join(KEY_FILE).exists());
        let sealed = env_key.seal(b"payload");
        let again =
            MasterKey::load_or_create(dir.path(), Some(encoded.as_str())).expect("env key again");
        assert_eq!(again.open(&sealed).expect("same env key opens"), b"payload");

        // With a key file present, the env key still wins and the file is untouched.
        let file_key = MasterKey::load_or_create(dir.path(), None).expect("file key");
        let before = std::fs::read(dir.path().join(KEY_FILE)).expect("read key file");
        let env_again = MasterKey::load_or_create(dir.path(), Some(encoded.as_str()))
            .expect("env key with file present");
        assert_eq!(env_again.open(&sealed).expect("env key opens"), b"payload");
        assert!(
            file_key.open(&sealed).is_err(),
            "file key must differ from env key"
        );
        assert_eq!(
            std::fs::read(dir.path().join(KEY_FILE)).expect("read key file"),
            before
        );
    }

    #[test]
    fn env_key_prepares_the_directory_and_writes_no_key_file() {
        let root = tempdir().expect("temp dir");
        let data_dir = root.path().join("a").join("data");
        let encoded = STANDARD.encode([3u8; 32]);
        MasterKey::load_or_create(&data_dir, Some(encoded.as_str())).expect("env key");
        #[cfg(unix)]
        assert_eq!(mode_of(&data_dir), 0o700);
        assert!(!data_dir.join(KEY_FILE).exists());
    }

    #[test]
    fn master_key_env_wrong_length_errors() {
        let root = tempdir().expect("temp dir");
        let data_dir = root.path().join("a");
        let short = STANDARD.encode([0u8; 16]);
        let long = STANDARD.encode([0u8; 33]);
        for bad in [short.as_str(), long.as_str(), "", "not base64!"] {
            let err = MasterKey::load_or_create(&data_dir, Some(bad)).unwrap_err();
            assert!(matches!(err, MasterKeyError::InvalidKey), "{err:?}");
        }
        assert!(
            !data_dir.exists(),
            "a bad env key must not create the data directory"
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

    #[cfg(unix)]
    #[test]
    fn unopenable_data_dir_is_an_error() {
        let root = tempdir().expect("temp dir");
        let data_dir = root.path().join("data");
        std::fs::create_dir(&data_dir).expect("data dir");
        // Write and search, but no read: the key can be published by name, the directory cannot
        // be opened to sync it.
        set_mode(&data_dir, 0o300);
        if can_read_anyway(&data_dir) {
            set_mode(&data_dir, 0o700);
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let result = MasterKey::load_or_create(&data_dir, None);
        set_mode(&data_dir, 0o700);
        let err = result.expect_err("an unsyncable data dir must not yield a key");
        assert!(
            matches!(&err, MasterKeyError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
    }

    /// A new directory whose parent allows search and writing, but not reading, cannot be made: the
    /// parent must be opened for reading, because the sync of the chain needs it too. Both the first
    /// call and a retry fail, and neither makes anything or reports a durable key. Once the parent is
    /// openable, a retry succeeds.
    #[cfg(unix)]
    #[test]
    fn retry_while_the_parent_is_unopenable_is_still_an_error() {
        let root = tempdir().expect("temp dir");
        let parent = root.path().join("parent");
        std::fs::create_dir(&parent).expect("parent");
        set_mode(&parent, 0o300);
        if can_read_anyway(&parent) {
            set_mode(&parent, 0o700);
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let data_dir = parent.join("data");

        let first = MasterKey::load_or_create(&data_dir, None);
        let retry = MasterKey::load_or_create(&data_dir, None);
        assert!(first.is_err(), "the first call must fail");
        assert!(
            matches!(&retry, Err(MasterKeyError::Io(io)) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "a retry while the parent is unopenable must fail"
        );
        assert!(
            !data_dir.exists(),
            "nothing is made under a parent that cannot be opened"
        );

        set_mode(&parent, 0o700);
        let key = MasterKey::load_or_create(&data_dir, None).expect("the retry succeeds");
        let sealed = key.seal(b"retried");
        let again = MasterKey::load_or_create(&data_dir, None).expect("reload after the retry");
        assert_eq!(again.open(&sealed).expect("open"), b"retried");
        assert_eq!(mode_of(&data_dir.join(KEY_FILE)), 0o600);
    }

    /// Racing creators under an unopenable parent must all fail, rather than some of them
    /// reporting a durable key that the failed sync never covered.
    #[cfg(unix)]
    #[test]
    fn racing_creators_with_an_unopenable_parent_all_fail() {
        let root = tempdir().expect("temp dir");
        let parent = root.path().join("parent");
        std::fs::create_dir(&parent).expect("parent");
        set_mode(&parent, 0o300);
        if can_read_anyway(&parent) {
            set_mode(&parent, 0o700);
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let data_dir = parent.join("data");
        let racers = 8;
        let start = std::sync::Barrier::new(racers);
        let results: Vec<bool> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..racers)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        MasterKey::load_or_create(&data_dir, None).is_ok()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("racer thread"))
                .collect()
        });
        assert!(
            results.iter().all(|ok| !ok),
            "every racer must fail: {results:?}"
        );
        set_mode(&parent, 0o700);
    }

    /// A directory an owner has closed on purpose, and the directory above it, are left exactly as
    /// they are. The call fails, because the directory cannot be entered.
    #[cfg(unix)]
    #[test]
    fn an_intentionally_closed_ancestor_is_left_alone() {
        let root = tempdir().expect("temp dir");
        let closed = root.path().join("closed");
        std::fs::create_dir(&closed).expect("closed dir");
        set_mode(&closed, 0o005);
        if can_read_anyway(&closed) {
            set_mode(&closed, 0o700);
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let result = MasterKey::load_or_create(&closed.join("data"), None);
        assert!(result.is_err(), "a closed ancestor must not yield a key");
        assert_eq!(mode_of(&closed), 0o005);
        assert!(!closed.join("data").exists());
        set_mode(&closed, 0o700);
    }

    /// A symbolic link in the path is followed, and its target keeps its mode. The directories made
    /// below it are owner-only.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_ancestor_keeps_its_target_mode() {
        let root = tempdir().expect("temp dir");
        let real = root.path().join("real");
        std::fs::create_dir(&real).expect("real dir");
        set_mode(&real, 0o755);
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        MasterKey::load_or_create(&link.join("data"), None).expect("create through the link");
        assert_eq!(mode_of(&real), 0o755, "the link target is not changed");
        assert_eq!(mode_of(&real.join("data")), 0o700);
        assert_eq!(mode_of(&real.join("data").join(KEY_FILE)), 0o600);
    }

    /// A dangling symbolic link where the data directory should be is refused, and nothing is
    /// created at the link's target.
    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_at_the_data_dir_is_refused() {
        let root = tempdir().expect("temp dir");
        let target = root.path().join("missing");
        let data_dir = root.path().join("data");
        std::os::unix::fs::symlink(&target, &data_dir).expect("symlink");

        let result = MasterKey::load_or_create(&data_dir, None);
        assert!(result.is_err(), "a dangling link must not be followed");
        assert!(!target.exists(), "nothing is created at the link's target");
    }

    /// A key file that its owner cannot read is reported and left alone. It is not repaired.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_key_file_is_reported_and_left_alone() {
        let dir = tempdir().expect("temp dir");
        MasterKey::load_or_create(dir.path(), None).expect("create the key");
        let file = dir.path().join(KEY_FILE);
        set_mode(&file, 0o000);
        if std::fs::read(&file).is_ok() {
            eprintln!("skipped: the file permission is not enforced (running as root)");
            return;
        }
        let result = MasterKey::load_or_create(dir.path(), None);
        assert!(
            matches!(&result, Err(MasterKeyError::Io(io)) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "{result:?}"
        );
        assert_eq!(mode_of(&file), 0o000);
    }

    /// Creators under each umask produce owner-only directories and key file, and agree on a key.
    /// The umasks include ones that strip owner bits from directories and files.
    #[cfg(unix)]
    #[test]
    fn racing_creators_under_restrictive_umasks_agree() {
        let root = tempdir().expect("temp dir");
        for umask in ["0777", "0477", "0277", "0000"] {
            run_under_umask(
                umask,
                "crypto::master_key::tests::child_racing_creators",
                "race",
                &root.path().join(umask),
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn new_directories_are_owner_only_under_restrictive_umasks() {
        let root = tempdir().expect("temp dir");
        for umask in ["0777", "0477", "0277", "0000"] {
            run_under_umask(
                umask,
                "crypto::master_key::tests::child_new_directories",
                "nested",
                &root.path().join(umask),
            );
        }
    }

    /// A parent another user could change is refused before any directory is made in it, and a
    /// symbolic link to one is refused the same way. A sticky shared directory is trusted, and a
    /// symbolic link to an owner-only or trusted directory is followed. Each case runs under a
    /// restrictive umask, where a new directory needs a mode change by name, so the trust check is
    /// what keeps that change away from a directory another user can write.
    #[cfg(unix)]
    #[test]
    fn parents_are_trusted_before_a_mode_is_changed_by_name() {
        let root = tempdir().expect("temp dir");
        for umask in ["0777", "0000"] {
            let base = root.path().join(umask);
            std::fs::create_dir(&base).expect("base dir");
            set_mode(&base, 0o700);
            run_under_umask(
                umask,
                "crypto::master_key::tests::child_trusted_parents",
                "trusted",
                &base,
            );
        }
    }

    /// The body of the child test for `trusted`. The parent test has made `base` owner-only.
    #[cfg(unix)]
    #[test]
    fn child_trusted_parents() {
        let Some(base) = child_dir("trusted") else {
            return;
        };

        // Writable by everyone and not sticky: another user can swap the entries, so nothing is
        // made here and the parent keeps its mode.
        let open = base.join("open");
        std::fs::create_dir(&open).expect("open parent");
        set_mode(&open, 0o777);
        let refused = MasterKey::load_or_create(&open.join("data"), None);
        assert!(
            matches!(&refused, Err(MasterKeyError::Io(_))),
            "an untrusted parent is refused: {refused:?}"
        );
        assert!(!open.join("data").exists(), "nothing is made in it");
        assert_eq!(mode_of(&open), 0o777, "the untrusted parent is not changed");

        // Writable by everyone, but sticky: only an entry's owner, the directory's owner or root can
        // rename or remove an entry, so the entry this user makes cannot be swapped. It is trusted.
        let sticky = base.join("sticky");
        std::fs::create_dir(&sticky).expect("sticky parent");
        set_mode(&sticky, 0o1777);
        MasterKey::load_or_create(&sticky.join("data"), None).expect("a sticky parent is trusted");
        assert_eq!(mode_of(&sticky.join("data")), 0o700);
        assert_eq!(mode_of(&sticky.join("data").join(KEY_FILE)), 0o600);
        assert_eq!(mode_of(&sticky), 0o1777, "the sticky parent is not changed");

        // A symbolic link to an owner-only directory is followed. Its target keeps its mode, and the
        // new directory below it is owner-only.
        let real = base.join("real");
        std::fs::create_dir(&real).expect("real dir");
        set_mode(&real, 0o755);
        std::os::unix::fs::symlink(&real, base.join("link")).expect("symlink");
        MasterKey::load_or_create(&base.join("link").join("data"), None)
            .expect("create through a trusted link");
        assert_eq!(mode_of(&real), 0o755, "the link target keeps its mode");
        assert_eq!(mode_of(&real.join("data")), 0o700);

        // A symbolic link to a directory another user can write is refused before anything is made
        // in its target, and the target keeps its mode.
        let wide = base.join("wide");
        std::fs::create_dir(&wide).expect("wide dir");
        set_mode(&wide, 0o777);
        std::os::unix::fs::symlink(&wide, base.join("wide-link")).expect("symlink");
        let refused = MasterKey::load_or_create(&base.join("wide-link").join("data"), None);
        assert!(
            matches!(&refused, Err(MasterKeyError::Io(_))),
            "a link to an untrusted directory is refused: {refused:?}"
        );
        assert!(!wide.join("data").exists(), "nothing is made in the target");
        assert_eq!(mode_of(&wide), 0o777, "the link target is not changed");
    }

    /// The body of the child test for `nested`: creates nested directories under the child's umask.
    #[cfg(unix)]
    #[test]
    fn child_new_directories() {
        let Some(root) = child_dir("nested") else {
            return;
        };
        let data = root.join("a").join("b").join("data");
        let first = MasterKey::load_or_create(&data, None)
            .expect("create the key and its directories under the child's umask");
        for dir in [root.join("a"), root.join("a").join("b"), data.clone()] {
            assert_eq!(mode_of(&dir), 0o700, "{}", dir.display());
        }
        assert_eq!(mode_of(&data.join(KEY_FILE)), 0o600, "the key file mode");
        let sealed = first.seal(b"x");
        let again = MasterKey::load_or_create(&data, None).expect("reload");
        assert_eq!(again.open(&sealed).expect("open"), b"x");
    }

    /// The body of the child test for `race`: eight creators race on fresh nested directories, many
    /// times over, under the child's umask.
    #[cfg(unix)]
    #[test]
    fn child_racing_creators() {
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
}
