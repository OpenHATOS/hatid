//! The data directory: where the master key and the default database live.
//!
//! Startup and `setup-link` both prepare the data directory through [`prepare`] or [`create`],
//! before they touch anything in it.
//!
//! # What is created, and what is never changed
//!
//! A missing data directory and its missing ancestors are made `0700`, whatever the umask. Only
//! the directories this module creates get a mode. A directory or file that already exists keeps
//! its mode. A directory that cannot be entered, or a key file that cannot be read, is an error,
//! not something the server repairs. Symbolic links that already exist in the path are followed,
//! and their targets are not changed.
//!
//! On Unix, a new directory is made with `mkdirat` relative to a handle on its parent. The umask
//! can only remove bits from that mode, so a restrictive umask can leave the new directory
//! without owner access. The directory is then set to `0700`, after its identity is checked: it
//! must be a real directory, owned by the effective user, and the same entry as before the change.
//! Only a directory this module made is ever set. A directory another process is still making can
//! be closed for a moment, so a probe, a wait for its owner to be able to write it, or an open is
//! retried for a short, bounded time (about one second), never more.
//!
//! The mode change is made by name. Linux has no `chmod` that refuses a symbolic link (rustix
//! returns `OPNOTSUPP` for a no-follow change), and a directory the umask left without owner access
//! cannot be opened to change it through a handle. So the parent is checked first, and must be
//! trusted: a directory owned by the effective user or by root, and not writable by group or
//! others unless it is sticky. Only a trusted parent can have its entries changed by its owner or
//! by root, so no other user can swap the new entry between the check and the change. A sticky
//! shared directory, such as a root-owned `/tmp`, is trusted because another user cannot rename or
//! remove an entry this user owns in it. An untrusted parent is refused before anything is made in
//! it, and nothing in it or above it is changed.
//!
//! # Durability requirement
//!
//! On Unix, [`sync_chain`] syncs the data directory and every ancestor up to the root, each
//! once, from the bottom up. Every sync error is returned, on every start and on every retry. This
//! needs every ancestor to be readable and syncable by the server. A deployment that confines the
//! server below a directory it cannot read cannot be verified: a retry cannot tell a directory
//! whose sync failed from one that was never made, so startup fails rather than reporting a
//! durable key that might not survive a crash. Other platforms have no directory sync, so there
//! `sync_chain` does nothing.

use std::io;
use std::path::Path;

/// Makes the data directory (see [`create`]) and syncs the whole directory chain (see
/// [`sync_chain`]). `setup-link` uses this, since it writes to the database in the same directory.
///
/// # Errors
///
/// Returns an error if a directory cannot be made or synced.
pub fn prepare(dir: &Path) -> io::Result<()> {
    create(dir)?;
    sync_chain(dir)
}

/// Makes `dir` and its missing ancestors, each `0700` on Unix. An existing directory is not
/// changed. Nothing is synced. A `..` component is resolved by the OS, as in any path, so a missing
/// component before it is made, and the path then leads wherever the OS says.
///
/// # Errors
///
/// Returns an error if `dir` exists but is not a directory (a symbolic link to one is a directory),
/// or if a directory cannot be made, or if an existing ancestor cannot be opened for reading, or if
/// an entry on the way is not a real directory owned by the current user, or if the directory a new
/// entry would go in is not trusted (see the module documentation). Nothing is made in a directory
/// that is not trusted.
pub fn create(dir: &Path) -> io::Result<()> {
    platform::create(dir)
}

/// Syncs `dir` and each of its ancestors, from the bottom up, and returns the first error. On
/// platforms without directory sync this does nothing.
///
/// # Errors
///
/// Returns an error if any directory on the chain cannot be opened or synced.
pub fn sync_chain(dir: &Path) -> io::Result<()> {
    let dir = std::path::absolute(dir)?;
    for ancestor in dir.ancestors() {
        platform::sync_dir(ancestor)?;
    }
    Ok(())
}

#[cfg(unix)]
mod platform {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::path::{Component, Path, PathBuf};
    use std::time::Duration;

    use rustix::fs::{
        AtFlags, FileType, Mode, OFlags, RawMode, Stat, chmodat, fstat, mkdirat, openat, statat,
    };
    use rustix::io::Errno;

    /// How often, and how long, a directory another process is still making is retried.
    const RACE_ATTEMPTS: u32 = 200;
    const RACE_PAUSE: Duration = Duration::from_millis(5);
    /// The mode of every directory this module creates.
    const DIR_MODE: RawMode = 0o700;

    pub(super) fn create(dir: &Path) -> io::Result<()> {
        let dir = std::path::absolute(dir)?;
        let components: Vec<Component<'_>> = dir.components().collect();
        // Find the first prefix of `dir` that does not exist. Each prefix is tested as a path, so the
        // OS resolves `..` and symbolic links; the text of the path is never collapsed.
        let mut prefix = PathBuf::new();
        let mut split = components.len();
        for (index, component) in components.iter().enumerate() {
            prefix.push(component);
            if !exists(&prefix)? {
                split = index;
                break;
            }
        }
        if split == components.len() {
            if !std::fs::metadata(&dir)?.is_dir() {
                return Err(io::Error::other(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            settle(&dir);
            return Ok(());
        }
        // The components before `split` exist. The rest are made in order from a handle on the
        // deepest of them. Read permission is needed on it: the sync of the chain needs it as well,
        // and `O_PATH` is not available on every Unix.
        let existing: PathBuf = components[..split].iter().collect();
        settle(&existing);
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut parent =
            rustix::fs::open(&existing, flags, Mode::empty()).map_err(io::Error::from)?;
        for component in &components[split..] {
            match component {
                // An entry that already exists is followed as the OS follows it, and is not changed.
                // Only a missing entry is made, with the secure path. This matters after `..`, which
                // can lead back into the existing tree.
                Component::Normal(name) => {
                    parent = match open_existing_entry(&parent, name)? {
                        Some(existing) => existing,
                        None => make_child(&parent, name, &dir)?,
                    };
                }
                // `..` is looked up from the handle, as the OS would from the path. The parent of a
                // directory made here is the directory it was made in.
                Component::ParentDir => {
                    parent =
                        openat(&parent, "..", flags, Mode::empty()).map_err(io::Error::from)?;
                }
                // An absolute path has no other kind of component after its root.
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether `path` exists. Another process may be making one of its parents at this moment, and
    /// then the parent can be closed for a moment, so an access failure is retried for a bounded
    /// time before it is an error.
    fn exists(path: &Path) -> io::Result<bool> {
        let mut attempt = 1;
        loop {
            match std::fs::metadata(path) {
                Ok(_) => return Ok(true),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(err)
                    if err.kind() == io::ErrorKind::PermissionDenied && attempt < RACE_ATTEMPTS =>
                {
                    attempt += 1;
                    std::thread::sleep(RACE_PAUSE);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Waits, for a bounded time, for the owner to be able to search and write `dir`, which another
    /// process may still be setting up. A directory that stays closed is not changed, and is not an
    /// error here: the operation that needs it reports the error.
    fn settle(dir: &Path) {
        for _ in 0..RACE_ATTEMPTS {
            if std::fs::metadata(dir).is_ok_and(|meta| {
                use std::os::unix::fs::PermissionsExt as _;
                meta.permissions().mode() & 0o700 == 0o700
            }) {
                return;
            }
            std::thread::sleep(RACE_PAUSE);
        }
    }

    /// Makes `name` inside `parent` and returns a handle to it. Its mode is then `0700`.
    fn make_child(parent: &OwnedFd, name: &OsStr, shown: &Path) -> io::Result<OwnedFd> {
        // Checked before anything is made or changed by name in `parent`.
        check_trusted_parent(parent, shown)?;
        let owner_only = Mode::from_raw_mode(DIR_MODE);
        match mkdirat(parent, name, owner_only) {
            Ok(()) => {
                // This call made the entry, so its identity is recorded before its mode is set.
                let made =
                    statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
                check_owned_dir(&made, shown)?;
                if made.st_mode & 0o7777 != DIR_MODE {
                    // A restrictive umask removed owner bits. The change is made by name, because
                    // the Linux backend cannot change a mode without following a symbolic link, and
                    // the parent is trusted, so no other user can swap the entry before the change.
                    // The identity is checked again once the mode is set.
                    chmodat(parent, name, owner_only, AtFlags::empty()).map_err(io::Error::from)?;
                }
                let fd = open_child(parent, name)?;
                let opened = fstat(&fd).map_err(io::Error::from)?;
                check_owned_dir(&opened, shown)?;
                if (opened.st_dev, opened.st_ino) != (made.st_dev, made.st_ino)
                    || opened.st_mode & 0o7777 != DIR_MODE
                {
                    return Err(io::Error::other(format!(
                        "{} was replaced while its mode was set",
                        shown.display()
                    )));
                }
                Ok(fd)
            }
            // Another process made it first. Its mode may still be being set, so opening is
            // retried for a short, bounded time. Its mode is never changed here.
            Err(Errno::EXIST) => open_existing(parent, name, shown),
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Opens a directory another process made, once its owner can search and write it. The creator
    /// sets `0700` right after making it, so a partial mode is waited out briefly and never changed
    /// here. A directory that stays unusable is an error.
    fn open_existing(parent: &OwnedFd, name: &OsStr, shown: &Path) -> io::Result<OwnedFd> {
        let mut attempt = 1;
        loop {
            let err = match open_child(parent, name) {
                Ok(fd) => {
                    let stat = fstat(&fd).map_err(io::Error::from)?;
                    check_owned_dir(&stat, shown)?;
                    if stat.st_mode & DIR_MODE == DIR_MODE {
                        return Ok(fd);
                    }
                    io::Error::other(format!("{} is not owner-writable yet", shown.display()))
                }
                // Only an access failure can be a creator that has not finished. Anything else,
                // such as a symbolic link, is reported at once.
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => err,
                Err(err) => return Err(err),
            };
            if attempt >= RACE_ATTEMPTS {
                return Err(err);
            }
            attempt += 1;
            std::thread::sleep(RACE_PAUSE);
        }
    }

    /// Opens `name` in `parent` if it exists, following symbolic links as the OS does, and returns
    /// `None` if it does not. An existing directory is not changed. A directory another process is
    /// still making may lack owner access or be unreadable for a moment, so that is waited for,
    /// briefly, as in `open_existing`. After the wait, a directory that is readable but not writable
    /// is accepted as it is: its owner made it that way.
    fn open_existing_entry(parent: &OwnedFd, name: &OsStr) -> io::Result<Option<OwnedFd>> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut attempt = 1;
        loop {
            match openat(parent, name, flags, Mode::empty()) {
                Ok(fd) => {
                    let stat = fstat(&fd).map_err(io::Error::from)?;
                    if stat.st_mode & DIR_MODE == DIR_MODE || attempt >= RACE_ATTEMPTS {
                        return Ok(Some(fd));
                    }
                }
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::ACCESS) if attempt < RACE_ATTEMPTS => {}
                Err(err) => return Err(io::Error::from(err)),
            }
            attempt += 1;
            std::thread::sleep(RACE_PAUSE);
        }
    }

    /// Opens `name` in `parent` as a directory, without following a symbolic link.
    fn open_child(parent: &OwnedFd, name: &OsStr) -> io::Result<OwnedFd> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        openat(parent, name, flags, Mode::empty()).map_err(io::Error::from)
    }

    /// Refuses to make `shown` in a parent that another user could change. The held handle must be a
    /// directory owned by the effective user or by root. It must not be writable by group or others,
    /// unless it is sticky. In a sticky directory only an entry's owner, the directory's owner or root
    /// can rename or remove an entry, so an entry this process makes cannot be swapped by another
    /// user. A root-owned `/tmp` is the usual sticky case.
    fn check_trusted_parent(parent: &OwnedFd, shown: &Path) -> io::Result<()> {
        const STICKY: RawMode = 0o1000;
        const GROUP_OR_OTHER_WRITE: RawMode = 0o022;
        let stat = fstat(parent).map_err(io::Error::from)?;
        let owner_trusted = stat.st_uid == rustix::process::geteuid().as_raw() || stat.st_uid == 0;
        let shared_writable = stat.st_mode & GROUP_OR_OTHER_WRITE != 0;
        let sticky = stat.st_mode & STICKY != 0;
        if FileType::from_raw_mode(stat.st_mode).is_dir()
            && owner_trusted
            && (!shared_writable || sticky)
        {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "cannot make {}: its parent directory is not trusted (it must be owned by this user or \
             root, and not writable by others unless sticky)",
            shown.display()
        )))
    }

    /// Refuses an entry that is not a real directory owned by the effective user.
    fn check_owned_dir(stat: &Stat, shown: &Path) -> io::Result<()> {
        if !FileType::from_raw_mode(stat.st_mode).is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a directory",
                shown.display()
            )));
        }
        if stat.st_uid != rustix::process::geteuid().as_raw() {
            return Err(io::Error::other(format!(
                "{} is not owned by the current user",
                shown.display()
            )));
        }
        Ok(())
    }

    pub(super) fn sync_dir(dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }
}

#[cfg(not(unix))]
mod platform {
    use std::io;
    use std::path::Path;

    pub(super) fn create(dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)
    }

    pub(super) fn sync_dir(_dir: &Path) -> io::Result<()> {
        Ok(())
    }
}
