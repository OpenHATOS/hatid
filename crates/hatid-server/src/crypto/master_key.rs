//! The master key: seals secrets at rest with AES-256-GCM.
//!
//! The key is 32 random bytes, stored base64-encoded in `<data_dir>/master.key` (mode `0600`) or
//! supplied as `HATID_MASTER_KEY`, which wins when set. A sealed value is a fresh 12-byte nonce
//! followed by the ciphertext and its tag.

use std::fmt;
use std::io::{self, Write as _};
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use thiserror::Error;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const KEY_FILE: &str = "master.key";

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
        let key = match std::fs::read_to_string(path) {
            Ok(text) => Self::decode(&text)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Self::publish_new_file(path)?,
            Err(err) => return Err(err.into()),
        };
        // Every caller returns only after the directories on the way to the key are durable. A
        // racing caller can see the key's link before its creator has synced anything, so each
        // caller syncs the whole chain, including directories that this call did not create.
        sync_dir_chain(parent_dir(path))?;
        Ok(key)
    }

    /// Creates the key file and returns the key it holds. If a racing creator published first,
    /// returns that key instead.
    fn publish_new_file(path: &Path) -> Result<Self, MasterKeyError> {
        std::fs::create_dir_all(parent_dir(path))?;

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
            Ok(()) => Ok(Self { key }),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Self::decode(&std::fs::read_to_string(path)?)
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
/// the way to `dir` is durable. `dir` itself must sync: any error there is returned. An ancestor
/// that cannot be opened for lack of permission is skipped, since a deployment may confine the
/// process below a directory it cannot read. Any other ancestor error is returned.
fn sync_dir_chain(dir: &Path) -> io::Result<()> {
    let dir = std::path::absolute(dir)?;
    sync_dir(&dir)?;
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

/// Creates `path` exclusively with mode `0600`, writes `contents`, and syncs it. A failed write
/// removes the partial file.
fn write_private_file(path: &Path, contents: &str) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let result = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.sync_all());
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use tempfile::tempdir;

    use super::{KEY_FILE, MasterKey, MasterKeyError, sync_dir_chain};

    #[test]
    fn sync_dir_chain_accepts_a_nested_path() {
        let root = tempdir().expect("temp dir");
        let nested = root.path().join("a").join("b").join("c");
        std::fs::create_dir_all(&nested).expect("nested dirs");
        sync_dir_chain(&nested).expect("sync the directory and its ancestors");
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
