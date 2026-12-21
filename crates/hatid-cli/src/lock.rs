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
//!
//! Compatibility policy (Unix). A directory this code makes is made only inside its nearest existing
//! ancestor, and that ancestor must be a readable directory. It is opened before anything is made, so
//! a command stops with nothing created when that ancestor is not a directory or cannot be read. A
//! link to a directory is followed, as it always was. The sync needs to read each directory it syncs,
//! so an ancestor the user can search but not read cannot be synced. Such an ancestor is skipped, but
//! only when opening it for reading is refused, and only above the configuration directory: that
//! directory itself must always sync. A sync error after a successful open is never skipped. A
//! configuration directory that already exists under a search-only ancestor therefore works as
//! before, and that ancestor is never changed.
//!
//! Retry scope (Unix). Every acquire syncs every ancestor it can read, bottom up, so a retry re-syncs
//! the readable ancestors that an earlier attempt may have left unsynced. It does not cover an entry
//! that an earlier interrupted attempt created in an ancestor that is unreadable when the retry runs.
//! That ancestor is skipped, so the entry is not confirmed durable. This module keeps no durable
//! marker of such an entry. Its durability is therefore established only after the operator restores
//! read permission on that ancestor and another acquire runs. The tests do not simulate a power loss,
//! and no durable completion is claimed for that combined case.
//!
//! The lock file itself is opened without following a final link, and it must be a regular file. Only
//! that final component is not followed: an existing link in the directory path is followed, as above.
//! Because the directory is trusted, no other user can plant an entry in it, so the lock file's owner
//! and mode are not checked. Its contents are never read or written, so it holds no secret. A process
//! running as the same user can still replace entries in the directory; that is outside this
//! protection. On Windows the lock file is checked before it is opened, not with a no-follow open, so
//! a link created between the check and the open is not refused; see [`open_lock_file`].

use std::fs::{self, File};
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
    /// the lock file (owner read and write only) when they are missing. On Unix a lock file that is a
    /// link, or any other entry that is not a regular file, is refused and is never followed.
    ///
    /// # Errors
    /// Returns a failure when the directory or the lock file cannot be created or locked, or when the
    /// lock file is not a regular file.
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
///
/// An existing ancestor above the configuration directory that cannot be opened for reading (a
/// permission refusal at open) is skipped. This run never makes an entry in such an ancestor, because
/// nothing is made under an ancestor that cannot be read (see `make_dir`). An entry an earlier
/// interrupted attempt made there, while it was readable, is not synced by this run; the module docs
/// state that scope. Only that open is skipped. A sync error after a successful open, and any error
/// for the configuration directory itself, always fails.
fn sync_chain(hatid_dir: &Path, sync: &impl Fn(&Path) -> io::Result<()>) -> Result<(), Failure> {
    let canonical: PathBuf =
        fs::canonicalize(hatid_dir).map_err(|err| failure("resolve", hatid_dir, &err))?;
    for (depth, dir) in canonical.ancestors().enumerate() {
        if depth > 0 {
            match open_for_read(dir) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => continue,
                Err(err) => return Err(failure("open", dir, &err)),
            }
        }
        sync(dir).map_err(|err| failure("sync", dir, &err))?;
    }
    Ok(())
}

/// Checks that an existing directory can be opened for reading, which the sync needs. Only this open
/// is what an ancestor's permission refusal is skipped for; a sync error after a successful open is
/// never skipped. Elsewhere (no directory sync) there is nothing to open.
fn open_for_read(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        profile::open_directory(dir)
            .map(drop)
            .map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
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

/// Creates `dir` and its missing parents, owner-only on Unix. An existing directory is kept as it is.
///
/// On Unix the nearest existing ancestor is opened for reading before anything is made, since the new
/// entries are created in it and the sync that makes them durable must be able to read it. If it
/// cannot be read, nothing is made.
fn make_dir(dir: &Path) -> io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    let dir = std::path::absolute(dir)?;
    #[cfg(unix)]
    let ancestor = hold_nearest_existing_ancestor(&dir)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    // The entry made in the held ancestor is synced through the handle, so it is durable even if the
    // ancestor's permissions change before the chain sync. Any error here fails the creation.
    #[cfg(unix)]
    ancestor.sync_all().map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "cannot sync the directory that holds {}: {err}",
                dir.display()
            ),
        )
    })?;
    Ok(())
}

/// Opens, for reading, the nearest ancestor of `dir` that exists, and returns the handle so it stays
/// open while `dir` is made. The open is as a directory only, so an ancestor that is a file, or a named
/// pipe that would make the open wait for a writer, is refused. A link to a directory is followed. An
/// ancestor that is not a directory or cannot be read is an error: no directory is made under it, so
/// nothing the sync needs is left unreadable.
#[cfg(unix)]
fn hold_nearest_existing_ancestor(dir: &Path) -> io::Result<File> {
    use rustix::io::Errno;
    for ancestor in dir.ancestors().skip(1) {
        match profile::open_directory(ancestor) {
            Ok(fd) => return Ok(File::from(fd)),
            // Not there yet: the next ancestor up is the nearest one that exists.
            Err(Errno::NOENT) => {}
            Err(Errno::NOTDIR) => {
                return Err(io::Error::other(format!(
                    "{} is not a directory, so nothing is made under it",
                    ancestor.display()
                )));
            }
            Err(err) => {
                let err = io::Error::from(err);
                return Err(io::Error::new(
                    err.kind(),
                    format!(
                        "{} cannot be read, so nothing is made under it: {err}",
                        ancestor.display()
                    ),
                ));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no existing ancestor to make the directory in",
    ))
}

/// Opens the lock file, creating it owner read and write only when it is missing. The final component
/// is not followed (`O_NOFOLLOW`), so a link is refused and nothing is created or locked through it.
/// The open is non-blocking, so a named pipe is opened and then refused by the type check rather than
/// waited on. Nothing is truncated: the file is only locked.
#[cfg(unix)]
fn open_lock_file(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let oflags =
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(path, oflags, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP) => {
            return Err(io::Error::other(
                "the lock file is a link, which is never followed",
            ));
        }
        Err(err) => return Err(err.into()),
    };
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("the lock file is not a regular file"));
    }
    Ok(file)
}

/// Windows has no no-follow open in `std`, and no new dependency is added for one. So an existing link or
/// other non-regular entry is refused before the open, and the opened handle is checked as well. A link
/// that is created between the check and the open is not caught here.
#[cfg(not(unix))]
fn open_lock_file(path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err(io::Error::other("the lock file is not a regular file"));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("the lock file is not a regular file"));
    }
    Ok(file)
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
        assert!(
            !hatid.join("lock").exists(),
            "a failed sync opens no lock file"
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

    /// An existing configuration directory under an ancestor the user can search but not read still
    /// acquires, and the ancestor is not changed. The ancestor's entry was not made by this code, so
    /// the sync skips it. Root reads any directory, so this holds for root too.
    #[cfg(unix)]
    #[test]
    fn an_existing_directory_under_a_search_only_ancestor_still_acquires() {
        use std::os::unix::fs::PermissionsExt;
        let (_root, base) = canonical_base();
        let search_only = base.join("search-only");
        let hatid = search_only.join("hatid");
        make_private_dir(&hatid);
        fs::set_permissions(&search_only, fs::Permissions::from_mode(0o300)).expect("chmod");

        let result = StateLock::acquire(&hatid);
        let mode = fs::metadata(&search_only)
            .expect("stat")
            .permissions()
            .mode();
        // Restore the mode before any assertion, so the temporary directory can be removed.
        fs::set_permissions(&search_only, fs::Permissions::from_mode(0o700)).expect("chmod");

        result.expect("an existing directory acquires under a search-only ancestor");
        assert_eq!(mode & 0o777, 0o300, "the ancestor is not changed");
        assert!(hatid.join("lock").exists(), "the lock file is created");
    }

    /// The first creation under an ancestor the user can search and write but not read is refused
    /// before anything is made, and the retry after access is restored succeeds. Root reads any
    /// directory, so the refusal cannot happen for root and the test is skipped.
    #[cfg(unix)]
    #[test]
    fn a_first_creation_under_an_unreadable_parent_makes_nothing_and_the_retry_succeeds() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root can read a directory without read permission");
            return;
        }
        let (_root, base) = canonical_base();
        let parent = base.join("parent");
        fs::create_dir(&parent).expect("create the directory");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).expect("chmod");
        let hatid = parent.join("a").join("b").join("hatid");

        let first = StateLock::acquire(&hatid);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod");

        let err = first.expect_err("a parent that cannot be read is refused");
        assert!(format!("{err:?}").contains("cannot be read"), "{err:?}");
        assert!(
            fs::read_dir(&parent).expect("read").next().is_none(),
            "nothing was made in the parent, not even the intermediate directories"
        );

        StateLock::acquire(&hatid).expect("the retry acquires once the parent is readable");
        assert!(hatid.join("lock").exists());
    }

    /// An injected sync error is a real sync error, even when it is a permission error: the directory
    /// is readable, so the sync was attempted and failed. Only an unreadable existing ancestor, refused
    /// at open, is skipped (see the search-only test above). The configuration directory always syncs.
    #[test]
    fn an_injected_sync_permission_error_is_an_error_not_a_skip() {
        let (_root, base) = canonical_base();
        let hatid = base.join("a").join("hatid");
        make_private_dir(&hatid);

        let on_ancestor = StateLock::acquire_with(&hatid, |dir| {
            if dir == base {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(())
            }
        });
        let err =
            on_ancestor.expect_err("an EACCES from a sync of a readable ancestor is an error");
        assert!(format!("{err:?}").contains("cannot sync"), "{err:?}");
        assert!(
            !hatid.join("lock").exists(),
            "no lock file after a failed sync"
        );

        let own = StateLock::acquire_with(&hatid, |dir| {
            if dir == hatid {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok(())
            }
        });
        let err = own.expect_err("the configuration directory must sync");
        assert!(format!("{err:?}").contains("cannot sync"), "{err:?}");

        let other = StateLock::acquire_with(&hatid, |dir| {
            if dir == base {
                Err(io::Error::other("I/O error"))
            } else {
                Ok(())
            }
        });
        assert!(
            other.is_err(),
            "a sync error that is not a permission error fails"
        );
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            path,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .expect("make the FIFO");
    }

    /// Runs `StateLock::acquire` on a worker thread and waits at most ten seconds, so a call that
    /// would block on a named pipe fails the test instead of hanging it. If the worker is still
    /// blocked, a writer is opened on `fifo` to release it when a reader is waiting, and the test fails.
    #[cfg(unix)]
    fn acquire_within_timeout(hatid: &Path, fifo: &Path) -> Result<(), Failure> {
        let (sent, received) = std::sync::mpsc::channel();
        let hatid = hatid.to_owned();
        std::thread::spawn(move || {
            let _ = sent.send(StateLock::acquire(&hatid).map(drop));
        });
        let Ok(result) = received.recv_timeout(std::time::Duration::from_secs(10)) else {
            let _ = rustix::fs::open(
                fifo,
                rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            );
            panic!("acquire blocked on the named pipe {}", fifo.display());
        };
        result
    }

    /// A lock file that is a link is refused, and the link is not followed: its target is not
    /// changed and nothing is locked through it. A refused acquire leaves the target free to lock.
    #[cfg(unix)]
    #[test]
    fn a_lock_file_that_is_a_link_is_refused_and_its_target_is_untouched() {
        let (_root, base) = canonical_base();
        let hatid = base.join("hatid");
        make_private_dir(&hatid);
        let target = base.join("target");
        fs::write(&target, "untouched").expect("write the target");
        std::os::unix::fs::symlink(&target, hatid.join("lock")).expect("link the lock file");

        let err = StateLock::acquire(&hatid).expect_err("a lock file that is a link is refused");

        assert!(format!("{err:?}").contains("link"), "{err:?}");
        assert_eq!(
            fs::read_to_string(&target).expect("read the target"),
            "untouched"
        );
        File::open(&target)
            .expect("open the target")
            .try_lock()
            .expect("the refused acquire took no lock on the target");
    }

    /// A dangling lock link creates nothing at the path it names. An open that followed the link with
    /// create would make the target file.
    #[cfg(unix)]
    #[test]
    fn a_dangling_lock_link_creates_nothing_at_its_target() {
        let (_root, base) = canonical_base();
        let hatid = base.join("hatid");
        make_private_dir(&hatid);
        let missing = base.join("missing");
        std::os::unix::fs::symlink(&missing, hatid.join("lock")).expect("link the lock file");

        StateLock::acquire(&hatid).expect_err("a dangling lock link is refused");

        assert!(!missing.exists(), "nothing was created through the link");
    }

    /// A lock file that is a named pipe is refused without blocking.
    #[cfg(unix)]
    #[test]
    fn a_lock_file_that_is_a_fifo_is_refused_without_blocking() {
        let (_root, base) = canonical_base();
        let hatid = base.join("hatid");
        make_private_dir(&hatid);
        let lock = hatid.join("lock");
        make_fifo(&lock);

        let err =
            acquire_within_timeout(&hatid, &lock).expect_err("a named pipe is not a lock file");

        assert!(format!("{err:?}").contains("regular file"), "{err:?}");
    }

    /// An ancestor that is a named pipe is refused without blocking. Opening it for reading would wait
    /// for a writer, so the ancestor must be opened as a directory only. Nothing is made.
    #[cfg(unix)]
    #[test]
    fn an_ancestor_that_is_a_fifo_is_refused_without_blocking_and_nothing_is_made() {
        use std::os::unix::fs::FileTypeExt;
        let (_root, base) = canonical_base();
        let fifo = base.join("fifo");
        make_fifo(&fifo);
        let hatid = fifo.join("hatid");

        let err = acquire_within_timeout(&hatid, &fifo)
            .expect_err("a named pipe is not a directory to make entries in");

        assert!(format!("{err:?}").contains("is not a directory"), "{err:?}");
        assert!(
            fs::symlink_metadata(&fifo)
                .expect("stat the FIFO")
                .file_type()
                .is_fifo(),
            "the named pipe is left as it was"
        );
    }

    /// An ancestor that is a regular file is refused before anything is made.
    #[cfg(unix)]
    #[test]
    fn an_ancestor_that_is_a_regular_file_is_refused_and_nothing_is_made() {
        let (_root, base) = canonical_base();
        let file = base.join("file");
        fs::write(&file, "not a directory").expect("write the file");

        let err = StateLock::acquire(&file.join("hatid"))
            .expect_err("a regular file is not a directory to make entries in");

        assert!(format!("{err:?}").contains("is not a directory"), "{err:?}");
        assert_eq!(
            fs::read_to_string(&file).expect("read the file"),
            "not a directory"
        );
    }

    /// A directory made under a link that is the nearest existing ancestor is made in the directory the
    /// link names, and the link itself is kept.
    #[cfg(unix)]
    #[test]
    fn a_directory_made_under_an_alias_is_created_in_the_directory_it_names() {
        let (_root, base) = canonical_base();
        let real = base.join("real");
        make_private_dir(&real);
        std::os::unix::fs::symlink(&real, base.join("link")).expect("link");

        StateLock::acquire(&base.join("link").join("new").join("hatid"))
            .expect("acquire through an alias that is the nearest ancestor");

        assert!(real.join("new").join("hatid").join("lock").is_file());
        assert!(
            fs::symlink_metadata(base.join("link"))
                .expect("stat the alias")
                .file_type()
                .is_symlink(),
            "the alias is kept"
        );
    }

    /// Pins the retry boundary documented in the module. A first attempt creates `a` in a readable
    /// parent, and its sync of `a` fails. The parent then loses read permission before the retry. The
    /// retry succeeds and syncs `a` and `hatid`, but it cannot sync the parent, so the entry for `a` in
    /// the parent is not confirmed durable. Nothing records it for a later attempt. Root reads any
    /// directory, so the case is skipped for root.
    #[cfg(unix)]
    #[test]
    fn a_retry_after_an_ancestor_became_unreadable_skips_it_and_does_not_confirm_it() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root can read a directory without read permission");
            return;
        }
        let (_root, base) = canonical_base();
        let parent = base.join("parent");
        make_private_dir(&parent);
        let a = parent.join("a");
        let hatid = a.join("hatid");

        let (first, _) = acquire_recording(&hatid, Some(&a));
        first.expect_err("the failed sync fails the first attempt");

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).expect("chmod");
        let (retry, synced) = acquire_recording(&hatid, None);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod");

        retry.expect("the retry acquires: an unreadable ancestor is skipped");
        assert!(
            synced.contains(&hatid) && synced.contains(&a),
            "the retry syncs the directories it can read: {synced:?}"
        );
        assert!(
            !synced.contains(&parent),
            "the unreadable ancestor is not synced: {synced:?}"
        );
    }
}
