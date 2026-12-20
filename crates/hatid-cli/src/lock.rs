//! The state lock: one advisory lock over the `hatid` configuration directory, taken by every
//! process while it reads or writes the stored sign-in or the configuration.
//!
//! Hold it for local file and keyring operations only. The one exception is the sign-in refresh in
//! `commands::current_sign_in`, which holds it across the token request, so two processes can never
//! present the same refresh token. That request is bounded by the HTTP timeout (30 s). Any new caller
//! that holds the lock across a network call must be justified the same way.
//!
//! It is a lock on an open file, so the operating system releases it when the process exits, even
//! after a crash.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use crate::Failure;

/// An exclusive lock over the configuration directory, released when the guard is dropped.
#[derive(Debug)]
pub struct StateLock {
    _file: File,
}

impl StateLock {
    /// Waits until no other process holds the lock. Creates the directory (owner-only on Unix) and
    /// the lock file (owner read and write only) when they are missing.
    ///
    /// # Errors
    /// Returns a failure when the directory or the lock file cannot be created or locked.
    pub fn acquire(hatid_dir: &Path) -> Result<Self, Failure> {
        make_dir(hatid_dir).map_err(|err| failure("create", hatid_dir, &err))?;
        let path = hatid_dir.join("lock");
        let file = open_lock_file(&path).map_err(|err| failure("open", &path, &err))?;
        file.lock().map_err(|err| failure("lock", &path, &err))?;
        Ok(Self { _file: file })
    }
}

/// Test fixture: creates `dir` and its missing parents, then sets `dir` itself to owner-only. A plain
/// `create_dir_all` takes the process umask, so a `002` umask leaves a group-writable directory that
/// the trust check refuses. The explicit `chmod` is not affected by the umask.
#[cfg(test)]
pub fn make_private_dir(dir: &Path) {
    fs::create_dir_all(dir).expect("create the directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod the directory");
    }
}

fn failure(action: &str, path: &Path, err: &io::Error) -> Failure {
    Failure::Error(format!("cannot {action} {}: {err}", path.display()))
}

/// Creates the directory with owner-only access on Unix. An existing directory is kept as it is.
fn make_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match create_private_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir(dir)
}

#[cfg(unix)]
fn open_lock_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}
