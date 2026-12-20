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
//!
//! # Durability of the directory
//!
//! Acquiring the lock also makes the configuration directory durable. A missing directory and its
//! missing ancestors are created here, and every later write (the journal, the configuration, the
//! token files) assumes they exist after a crash. So each acquire syncs the canonical directory and
//! each of its ancestors, bottom up, before it returns. This runs on every acquire, not only after
//! a creation, because a first attempt that crashed after creating the directories leaves nothing a
//! retry can recognise as unsynced. A failed sync fails the acquire, so no caller writes any sign-in
//! state. On Windows there is no directory sync, so the sync does nothing and a power loss can
//! still lose a newly created directory entry; this is a known limitation of that platform.
//!
//! The directory is checked as trusted (see [`transaction::ensure_trusted_dir`]) before the lock
//! file is opened, so the lock file is never created or opened through a directory another user can
//! write to. Existing links in the path are followed, as they always were; the directory that is
//! synced is the one the link names.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::{Failure, profile, transaction};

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
        Self::acquire_with(hatid_dir, profile::sync_dir)
    }

    /// `acquire`, with the directory sync passed in so a test can make it fail.
    fn acquire_with(
        hatid_dir: &Path,
        sync: impl Fn(&Path) -> io::Result<()>,
    ) -> Result<Self, Failure> {
        make_dir(hatid_dir).map_err(|err| failure("create", hatid_dir, &err))?;
        transaction::ensure_trusted_dir(hatid_dir)?;
        sync_chain(hatid_dir, &sync)?;
        let path = hatid_dir.join("lock");
        let file = open_lock_file(&path).map_err(|err| failure("open", &path, &err))?;
        file.lock().map_err(|err| failure("lock", &path, &err))?;
        Ok(Self { _file: file })
    }
}

/// Syncs the canonical form of `hatid_dir` and each of its ancestors, from the bottom up, and stops
/// at the first failure. Canonical means links are resolved first, so the directories synced are the
/// ones that hold the entries. Syncing a directory makes the entries inside it durable, so each
/// directory on the way is synced once, and every entry created on the way is covered.
fn sync_chain(hatid_dir: &Path, sync: &impl Fn(&Path) -> io::Result<()>) -> Result<(), Failure> {
    let canonical: PathBuf =
        fs::canonicalize(hatid_dir).map_err(|err| failure("resolve", hatid_dir, &err))?;
    for dir in canonical.ancestors() {
        sync(dir).map_err(|err| failure("sync", dir, &err))?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Runs `acquire_with` with a sync that records each directory it syncs, in order.
    fn acquire_recording(
        hatid: &Path,
        fail_on: Option<&Path>,
    ) -> (Result<StateLock, Failure>, Vec<PathBuf>) {
        let synced = RefCell::new(Vec::new());
        let result = StateLock::acquire_with(hatid, |dir| {
            synced.borrow_mut().push(dir.to_owned());
            if fail_on == Some(dir) {
                Err(io::Error::other("power cut"))
            } else {
                Ok(())
            }
        });
        (result, synced.into_inner())
    }

    fn canonical_base() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let base = fs::canonicalize(root.path()).expect("a canonical path");
        (root, base)
    }

    /// Every directory from `hatid` up to the root, bottom up: the order the chain is synced in.
    fn chain(hatid: &Path) -> Vec<PathBuf> {
        hatid.ancestors().map(Path::to_path_buf).collect()
    }

    #[test]
    fn acquire_syncs_the_new_chain_bottom_up_up_to_the_root() {
        let (_root, base) = canonical_base();
        let hatid = base.join("a").join("b").join("hatid");

        let (result, synced) = acquire_recording(&hatid, None);

        result.expect("acquire");
        assert_eq!(
            synced,
            chain(&hatid),
            "each directory on the way is synced, bottom up"
        );
    }

    /// A first attempt that fails its sync leaves the directories it created. The retry cannot tell
    /// them from synced ones, so it syncs the whole chain again and succeeds.
    #[test]
    fn a_failed_sync_fails_the_acquire_and_the_retry_syncs_the_chain_again() {
        let (_root, base) = canonical_base();
        let hatid = base.join("a").join("hatid");

        let (first, _) = acquire_recording(&hatid, Some(&base.join("a")));
        let err = first.expect_err("the failed sync fails the acquire");
        assert!(
            format!("{err:?}").contains("power cut"),
            "the failure names the sync: {err:?}"
        );
        assert!(
            hatid.is_dir(),
            "the first attempt left the directory behind"
        );

        let (retry, synced) = acquire_recording(&hatid, None);
        retry.expect("the retry acquires");
        assert_eq!(
            synced,
            chain(&hatid),
            "the retry syncs the whole chain again"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_untrusted_directory_is_refused_before_the_lock_file_is_opened() {
        use std::os::unix::fs::PermissionsExt;
        let (_root, base) = canonical_base();
        let hatid = base.join("hatid");
        fs::create_dir(&hatid).expect("create the directory");
        fs::set_permissions(&hatid, fs::Permissions::from_mode(0o775)).expect("chmod");

        let err = StateLock::acquire(&hatid).expect_err("a group-writable directory is refused");

        assert!(
            format!("{err:?}").contains("not trusted"),
            "the refusal names the trust rule: {err:?}"
        );
        assert!(
            !hatid.join("lock").exists(),
            "no lock file is created in it"
        );
    }

    /// An existing link in the path is followed, and the directory it names is the one synced.
    #[cfg(unix)]
    #[test]
    fn an_alias_is_followed_and_the_directory_it_names_is_synced() {
        let (_root, base) = canonical_base();
        let real = base.join("real");
        make_private_dir(&real.join("hatid"));
        std::os::unix::fs::symlink(&real, base.join("link")).expect("link");

        let (result, synced) = acquire_recording(&base.join("link").join("hatid"), None);

        result.expect("acquire through the alias");
        assert_eq!(synced, chain(&real.join("hatid")));
        assert!(
            synced.iter().all(|dir| !dir.starts_with(base.join("link"))),
            "the alias itself is never synced: {synced:?}"
        );
    }

    /// A real failure, not an injected one: an ancestor that cannot be read cannot be synced, so the
    /// acquire fails and nothing is locked. Root can read any directory, so the case cannot fail for
    /// it and is skipped.
    #[cfg(unix)]
    #[test]
    fn an_ancestor_that_cannot_be_read_fails_the_acquire() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root can read a directory without read permission");
            return;
        }
        let (_root, base) = canonical_base();
        let unreadable = base.join("unreadable");
        fs::create_dir(&unreadable).expect("create the directory");
        let hatid = unreadable.join("hatid");
        make_private_dir(&hatid);
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o300)).expect("chmod");

        let result = StateLock::acquire(&hatid);
        // Restore the mode before any assertion, so the temporary directory can be removed.
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700)).expect("chmod");

        let err = result.expect_err("an unreadable ancestor cannot be synced");
        assert!(format!("{err:?}").contains("cannot sync"), "{err:?}");
    }
}
