//! Creates a new SQLite database file with owner-only access, before `SQLx` opens it. Unix only:
//! on other platforms the file is created as before, and its access comes from the parent
//! directory's ACL.
//!
//! `SQLx` and SQLite create a missing file with the process umask. Under a restrictive umask the new
//! file can be unreadable, so a second pool connection, or the next start, cannot open it. Under an
//! ordinary umask a file outside the data directory can be readable by other local users. So the
//! server creates the file itself, and its mode does not depend on the umask:
//!
//! - The file is first made as a temporary file in the same directory, named `hatid-new-` and 12
//!   random characters, whatever the database is called. It is created exclusively, so a name that
//!   already exists is never touched, with mode `0600`. Its open handle is set to `0600` too,
//!   because the umask has already filtered the mode given to `open`. The handle is synced.
//! - It is then published under its real name with a hard link, which fails if that name exists.
//!   Only the temporary name this call created is removed afterwards, and only that name. A crash
//!   leaves at most a temporary file, never a database with the wrong mode. A racing creator that
//!   loses the link finds the file that won, and uses it as it is.
//! - A name that already exists, as a file or as another entry, is left alone: its mode and contents
//!   are never changed. A symbolic link that points at an existing file is followed as before. A
//!   dangling symbolic link is refused: SQLite would create its target under the umask.
//! - The directory of the file is durable before an open reports success. The policy depends on
//!   whether the name already exists:
//!   - A new name: the directory is opened, and the handle is held, before anything is created. If it
//!     cannot be opened for reading (for example, mode `0300`, search only), the open fails and no
//!     temporary file or entry is made, on every attempt and for every racing creator. After the new
//!     name is published, the held handle is synced, and the open fails if that fails. A racing
//!     creator that loses the link syncs the same way before it reports success, so it never reports
//!     a name that is not yet durable.
//!   - An existing name: this call publishes nothing. Its directory is synced when it can be opened for
//!     reading, so the entry a racing or crashed creator left is made durable as well. A directory
//!     that cannot be read is not an error for an existing file: the file is opened as before, and
//!     nothing is claimed about how it was published. Any other error from the open or the sync is
//!     returned. No mode is changed, neither the directory's nor the file's.
//!
//! Which names are handled follows SQLite's own rules for the name it is given:
//!
//! - A plain path, and a `file:` URI whose path, after SQLite's percent-decoding, is a file. A raw
//!   `#` ends the URI, and `%23` does not: SQLite opens the part before a raw `#`, as it does.
//! - Not handled, and created by nothing here: `:memory:` (also written `%3Amemory%3A` or
//!   `file::memory:`), the empty name (a temporary database), read-only and `mode=ro`, `mode=rw`,
//!   and `immutable`, which SQLite opens read-only. In each case `SQLx` and SQLite behave as before.
//! - The inner options of a `file:` URI are read as SQLite reads them (percent-decoded, each `mode`
//!   in turn). An inner `mode=memory`, `ro`, `rw` or a true `immutable` creates nothing. An inner
//!   `mode=rwc` that would create the file is written as `mode=rw` in the name `SQLx` opens, after
//!   the file is made, so SQLite cannot create a replacement.
//! - An inner `mode=rwc` is planned whatever the outer mode is: SQLite checks it against the incoming
//!   flags by number, and an outer `mode=memory` passes that check. Only the proven case is planned,
//!   an outer `mode=rwc` with exactly one `mode` option. Any other inner `mode=rwc`, under a memory or
//!   read-only outer mode or with a repeated `mode`, is refused with an explicit error, and nothing is
//!   created, even when the file exists.
//! - Refused with an explicit error when SQLite would create a missing file and cannot place it: a
//!   `vfs` option, or a `file:` URI option other than `mode`. An existing file is opened as before,
//!   with the same rewrite. A plain path, or a `file:` URI whose only option is `mode`, is never
//!   refused.
//!
//! The journal and WAL files SQLite makes next to the database take the database file's mode when
//! they are created, so they are owner-only too. The directory of the file must already exist, as
//! before. A file system without hard links cannot publish a new file, and the open fails with that
//! file system's error, rather than falling back to an unprotected create.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::ConnectOptions as _;
use sqlx::sqlite::SqliteConnectOptions;

/// The owner-only mode of a database file this module creates.
const FILE_MODE: u32 = 0o600;
/// The fixed start of a temporary name. The name is short whatever the database is called.
const TEMP_PREFIX: &str = "hatid-new-";
/// How many random temporary names are tried before the create is given up.
const TEMP_ATTEMPTS: u32 = 16;
/// The name given to the options whose URL is read. Only the flags matter there, and the URL writer
/// cannot take every path: it panics on a name whose first segment has a colon.
const FLAGS_ONLY_NAME: &str = "hatid.db";

const DANGLING: &str =
    "database path is a dangling symbolic link; create its target first, or remove the link";
const QUERY_REFUSED: &str = "a file: URI with query options cannot create a new database privately; use a plain path, or create the file first";
const VFS_REFUSED: &str = "a vfs option cannot create a new database privately; use the default VFS, or create the file first";
const URI_REFUSED: &str = "this file: URI cannot be checked for a private create; use a plain path";
const MODE_REFUSED: &str = "this file: URI's mode options cannot be checked for a private create (an unknown value, mode=rwc with a memory or read-only outer mode, or a repeated mode); use a plain path with mode=rwc";

/// What the open does about the file, before `SQLx` opens it.
enum Plan {
    /// SQLite creates no file for this name, so `SQLx` opens it as before.
    Leave,
    /// SQLite would create this file, so it is made owner-only here. `filename`, when set, is the
    /// name to open instead: its inner `mode=rwc` is written as `mode=rw`, because the file now exists.
    Create {
        path: PathBuf,
        filename: Option<String>,
    },
    /// SQLite would create a file this module cannot place. An existing file at `path` is opened as
    /// before, under `filename`; a missing one is refused with `reason`.
    Refuse {
        path: Option<PathBuf>,
        reason: &'static str,
        filename: Option<String>,
    },
}

/// Makes sure that the database `options` names is created owner-only, if SQLite would create it,
/// and returns the options to open it with.
///
/// Once this module has decided what happens to the name, the returned options no longer create a
/// file: `create_if_missing` is turned off. So `SQLx` cannot create a replacement at the path after
/// the check, for example if the file is removed or a link dangles in the meantime. A missing file
/// then fails to open rather than being created under the umask. The options are unchanged only
/// when SQLite creates nothing for the name anyway (see [`Plan::Leave`]).
///
/// # Errors
///
/// Returns [`sqlx::Error::Io`] if the file cannot be created, synced or published, or if its
/// directory cannot be opened (for a new file) or synced, and [`sqlx::Error::Configuration`] for a
/// refused form. No error
/// names the path or the URL.
pub(super) fn create_private(
    options: SqliteConnectOptions,
) -> Result<SqliteConnectOptions, sqlx::Error> {
    match plan(&options) {
        Plan::Leave => Ok(options),
        Plan::Refuse {
            path,
            reason,
            filename,
        } => {
            let exists = match &path {
                Some(path) => entry_resolves(path).map_err(sqlx::Error::Io)?,
                None => false,
            };
            if exists {
                // Opened as before, but without creation: a file that vanishes is not made again.
                Ok(reopen(options, filename))
            } else {
                Err(sqlx::Error::Configuration(reason.into()))
            }
        }
        Plan::Create { path, filename } => {
            ensure(&path).map_err(sqlx::Error::Io)?;
            Ok(reopen(options, filename))
        }
    }
}

/// The options that open `filename` (or the name already in `options`), without creating a file.
fn reopen(options: SqliteConnectOptions, filename: Option<String>) -> SqliteConnectOptions {
    let options = match filename {
        Some(filename) => options.filename(filename),
        None => options,
    };
    options.create_if_missing(false)
}

/// Decides what SQLite will do with the name in `options`, from `SQLx`'s own reading of its flags and
/// from SQLite's reading of the name.
fn plan(options: &SqliteConnectOptions) -> Plan {
    let Some(text) = options.get_filename().to_str() else {
        // `SQLx` refuses a name that is not UTF-8 before SQLite sees it.
        return Plan::Leave;
    };
    if text.is_empty() {
        return Plan::Leave;
    }
    // `SQLx` writes its flags back out as a URL. The `mode` it writes is `rwc` for a read-only URL
    // that also asks for creation, so read-only is asked again without creation.
    let flags = options.clone().filename(FLAGS_ONLY_NAME);
    let url = flags.to_url_lossy();
    if query(&url, "immutable").is_some() {
        // SQLx wraps the whole name as a literal path, and SQLite opens it read-only: nothing is created.
        return Plan::Leave;
    }
    // The create flag SQLx passes: `mode=rwc` in its URL, and not read-only, which takes it away. An
    // outer `mode=memory` passes no create flag that can make a file, so it is not create-eligible here.
    // Any inner `mode=rwc` is still checked below, whatever the outer mode is.
    let without_creation = flags.create_if_missing(false).to_url_lossy();
    let outer_create = query(&url, "mode").as_deref() == Some("rwc")
        && query(&without_creation, "mode").as_deref() != Some("ro");
    if query_has_key(&url, "vfs") {
        // SQLx writes the whole name into the path of a URI with `?vfs=`, so SQLite opens it literally
        // and reads no inner option: only SQLx's create flag decides, and the literal name is the file.
        // The one literal name that is memory is `:memory:`, which SQLite never opens as a file.
        if !outer_create || text == ":memory:" {
            return Plan::Leave;
        }
        // A create-eligible custom VFS: a missing file is refused, and an existing file is opened
        // under the literal name, with the create flag taken away.
        return Plan::Refuse {
            path: Some(PathBuf::from(text)),
            reason: VFS_REFUSED,
            filename: None,
        };
    }
    // The URI options SQLite reads after `?`, for a `file:` name only; a plain name is not a URI.
    let options = if text.starts_with("file:") {
        uri_options(text)
    } else {
        Vec::new()
    };
    // SQLite takes an inner `mode=rwc` as a create whatever the outer flags are. Its check of the mode
    // against the incoming flags is by number, and an incoming memory flag passes it, so the mode is
    // never left to SQLite: it is planned here, or refused.
    let inner_rwc = options
        .iter()
        .any(|opt| opt.name.as_deref() == Some("mode") && opt.value.as_deref() == Some("rwc"));
    match sqlite_target(text) {
        // SQLite opens no file for this name: memory, the temporary database, or a host it refuses.
        Target::Leave => Plan::Leave,
        Target::Refuse(reason) => {
            if outer_create || inner_rwc {
                Plan::Refuse {
                    path: None,
                    reason,
                    filename: None,
                }
            } else {
                Plan::Leave
            }
        }
        Target::Path { path, query } => {
            if immutable_is_set(&options) {
                // An immutable file is opened read-only, and SQLite never creates it.
                return Plan::Leave;
            }
            if inner_rwc {
                // A single inner `rwc` under an outer create is rewritten to `rw` below, which is only
                // proven for one mode. Repeated modes, or a memory or read-only outer mode, are refused.
                let modes = options
                    .iter()
                    .filter(|opt| opt.name.as_deref() == Some("mode"))
                    .count();
                if !outer_create || modes != 1 {
                    return Plan::Refuse {
                        path: None,
                        reason: MODE_REFUSED,
                        filename: None,
                    };
                }
            } else {
                // Without an inner `rwc`, only the outer create flag can create, and an inner mode can
                // take it away. SQLite's own flags for the name decide what is made.
                if !outer_create {
                    return Plan::Leave;
                }
                let Some(flags) = sqlite_flags(&options) else {
                    // SQLite refuses an unknown mode or cache before it opens a file; refused anyway.
                    return Plan::Refuse {
                        path: None,
                        reason: MODE_REFUSED,
                        filename: None,
                    };
                };
                if flags & OPEN_CREATE == 0 || flags & OPEN_MEMORY != 0 {
                    return Plan::Leave;
                }
            }
            let filename = query.then(|| rewrite_rwc(text));
            if options.iter().any(|opt| opt.name.as_deref() == Some("vfs")) {
                Plan::Refuse {
                    path: Some(path),
                    reason: VFS_REFUSED,
                    filename,
                }
            } else if options
                .iter()
                .any(|opt| opt.name.as_deref() != Some("mode"))
            {
                // Another option could change the file SQLite opens, so only the mode is trusted.
                Plan::Refuse {
                    path: Some(path),
                    reason: QUERY_REFUSED,
                    filename,
                }
            } else {
                Plan::Create { path, filename }
            }
        }
    }
}

/// An option of a `file:` URI as SQLite reads it, after percent-decoding. `None` is a name or value
/// that is not UTF-8; it matches none of the options that matter here.
struct Opt {
    name: Option<String>,
    value: Option<String>,
}

const OPEN_READONLY: u32 = 0x01;
const OPEN_READWRITE: u32 = 0x02;
const OPEN_CREATE: u32 = 0x04;
const OPEN_MEMORY: u32 = 0x80;
/// The flags that a `mode` option sets.
const OPEN_ACCESS: u32 = OPEN_READONLY | OPEN_READWRITE | OPEN_CREATE | OPEN_MEMORY;

/// The options after the `?` of the URI text, in order. An option with an empty name is ignored, as
/// SQLite ignores it. The text is split at a raw `#`, which ends a URI.
fn uri_options(text: &str) -> Vec<Opt> {
    let head = text.split('#').next().unwrap_or_default();
    let Some((_, query)) = head.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter_map(|segment| {
            let (raw_name, raw_value) = segment.split_once('=').unwrap_or((segment, ""));
            let name = percent_decode(raw_name);
            if name.as_deref() == Some("") {
                return None;
            }
            Some(Opt {
                name,
                value: percent_decode(raw_value),
            })
        })
        .collect()
}

/// SQLite's open flags after the `mode` and `cache` options, starting from the read-write create
/// that `SQLx` passes. Each `mode` takes effect in turn, and is checked against the flags so far by
/// number, as SQLite checks it. `None` when SQLite refuses a mode or cache value before any open.
fn sqlite_flags(options: &[Opt]) -> Option<u32> {
    let mut flags = OPEN_READWRITE | OPEN_CREATE;
    for opt in options {
        match opt.name.as_deref() {
            Some("mode") => {
                let mode = match opt.value.as_deref() {
                    Some("ro") => OPEN_READONLY,
                    Some("rw") => OPEN_READWRITE,
                    Some("rwc") => OPEN_READWRITE | OPEN_CREATE,
                    Some("memory") => OPEN_MEMORY,
                    _ => return None,
                };
                if (mode & !OPEN_MEMORY) > (OPEN_ACCESS & flags) {
                    return None;
                }
                flags = (flags & !OPEN_ACCESS) | mode;
            }
            // An unknown cache value is an error for SQLite, so nothing is opened.
            Some("cache") if !matches!(opt.value.as_deref(), Some("shared" | "private")) => {
                return None;
            }
            _ => {}
        }
    }
    Some(flags)
}

/// Whether the first `immutable` option is certainly true to SQLite: one of the words `on`, `yes` or
/// `true` (without regard to case), or a decimal number of at most ten digits that fits in 32 bits and
/// is not zero. Any other value is not treated as immutable, so `Plan::Leave` is never taken on an
/// uncertain true: a value that SQLite reads as true is then refused or precreated, never created.
fn immutable_is_set(options: &[Opt]) -> bool {
    let Some(value) = options
        .iter()
        .find(|opt| opt.name.as_deref() == Some("immutable"))
        .and_then(|opt| opt.value.as_deref())
    else {
        return false;
    };
    if !value.is_empty() && value.len() <= 10 && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<i32>().is_ok_and(|number| number != 0);
    }
    ["on", "yes", "true"]
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word))
}

/// The URI text with each inner `mode=rwc` written as `mode=rw`. Every other option, and the rest of
/// the text after a raw `#`, is kept as it is, so the name opens the same file without creating it.
fn rewrite_rwc(text: &str) -> String {
    let (head, tail) = match text.find('#') {
        Some(index) => text.split_at(index),
        None => (text, ""),
    };
    let Some((path, query)) = head.split_once('?') else {
        return text.to_owned();
    };
    let segments: Vec<String> = query
        .split('&')
        .map(|segment| match segment.split_once('=') {
            Some((name, value))
                if percent_decode(name).as_deref() == Some("mode")
                    && percent_decode(value).as_deref() == Some("rwc") =>
            {
                "mode=rw".to_owned()
            }
            _ => segment.to_owned(),
        })
        .collect();
    format!("{path}?{}{tail}", segments.join("&"))
}

/// Where SQLite opens a name.
enum Target {
    /// Memory, or SQLite's temporary database, or a host SQLite will refuse: nothing is created here.
    Leave,
    /// A file path. `query` is set when the URI has options after a `?`.
    Path { path: PathBuf, query: bool },
    /// A name this module cannot read the same way SQLite does.
    Refuse(&'static str),
}

/// The file SQLite opens for `text`, read by SQLite's rules. A plain name is used as it is, except
/// `:memory:`. A `file:` name is a URI: a raw `#` ends it, a raw `?` starts its options, `//` starts
/// an authority that must be empty or `localhost`, and `%HH` is decoded in the path.
fn sqlite_target(text: &str) -> Target {
    let Some(uri) = text.strip_prefix("file:") else {
        return if text == ":memory:" {
            Target::Leave
        } else {
            Target::Path {
                path: PathBuf::from(text),
                query: false,
            }
        };
    };
    let uri = uri.split('#').next().unwrap_or_default();
    let (raw_path, query) = match uri.split_once('?') {
        Some((path, _)) => (path, true),
        None => (uri, false),
    };
    let raw_path = match raw_path.strip_prefix("//") {
        // `///` is an empty authority, and the path starts at the third slash.
        Some(after) if after.starts_with('/') => after,
        Some(after) => {
            let (authority, path) = after.split_at(after.find('/').unwrap_or(after.len()));
            if !authority.is_empty() && authority != "localhost" {
                // SQLite refuses another host before it opens anything.
                return Target::Leave;
            }
            path
        }
        None => raw_path,
    };
    let Some(path) = percent_decode(raw_path) else {
        return Target::Refuse(URI_REFUSED);
    };
    match path.as_str() {
        // SQLite's temporary database, and its memory database, which is also named `:memory:`.
        "" | ":memory:" => Target::Leave,
        _ => Target::Path {
            path: PathBuf::from(path),
            query,
        },
    }
}

/// SQLite's percent-decoding of a URI path: `%HH` with two hex digits is that byte, and any other
/// `%` is kept. A `%00` ends the path. Returns `None` if the bytes are not UTF-8.
fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match escape_at(bytes, index) {
            Some(0) => break,
            Some(octet) => {
                out.push(octet);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// The byte that a `%HH` escape at `index` stands for, if there is one.
fn escape_at(bytes: &[u8], index: usize) -> Option<u8> {
    fn hex(byte: u8) -> Option<u8> {
        char::from(byte)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
    }
    if bytes.get(index) != Some(&b'%') {
        return None;
    }
    let high = hex(*bytes.get(index + 1)?)?;
    let low = hex(*bytes.get(index + 2)?)?;
    Some((high << 4) | low)
}

/// The value of the first query parameter named `key`, if there is one.
fn query(url: &url::Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn query_has_key(url: &url::Url, key: &str) -> bool {
    url.query_pairs().any(|(name, _)| name == key)
}

/// Makes `path` exist as a file this module can vouch for, and makes its directory durable, as the
/// module documentation describes. An existing entry is not changed, and a dangling symbolic link is
/// refused.
fn ensure(path: &Path) -> io::Result<()> {
    let parent = parent_of(path);
    match fs::symlink_metadata(path) {
        Ok(_) => {
            // The open must reach a real file. A dangling link would make SQLite create its target
            // under the umask.
            if !entry_resolves(path)? {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, DANGLING));
            }
            sync_existing_dir(parent)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // The directory is opened before anything is published, so a directory that cannot be
            // opened fails here, with no temporary name or entry made. The handle is held until the
            // new name has been synced. A racing creator that loses the link does the same below.
            let dir = File::open(parent)?;
            publish_new(path)?;
            if !entry_resolves(path)? {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, DANGLING));
            }
            dir.sync_all()
        }
        Err(err) => Err(err),
    }
}

/// Whether `path` names an existing file, following symbolic links. A dangling link does not.
fn entry_resolves(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// Publishes a new owner-only file at `path`, through a temporary name this call creates. A racing
/// creator that publishes first is not an error here: the caller checks the entry afterwards.
fn publish_new(path: &Path) -> io::Result<()> {
    for _ in 0..TEMP_ATTEMPTS {
        let mut suffix = [0u8; 9];
        rand::fill(&mut suffix[..]);
        let temp = path.with_file_name(format!("{TEMP_PREFIX}{}", URL_SAFE_NO_PAD.encode(suffix)));
        match create_empty_private(&temp) {
            Ok(()) => return publish_owned(path, &temp),
            // A name that exists belongs to someone else, so it is not touched; another name is tried.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name for a new database file",
    ))
}

/// Links the temporary file this call created to `path`, then removes the temporary name. The name
/// is removed whether the link worked or not, because this call created it.
fn publish_owned(path: &Path, temp: &Path) -> io::Result<()> {
    let linked = fs::hard_link(temp, path);
    let removed = fs::remove_file(temp);
    match linked {
        Ok(()) => removed,
        // A racing creator published first, and its file is the one to use.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => removed,
        Err(err) => Err(err),
    }
}

/// Creates `path` exclusively, owner-only, and syncs it. If this call created it and a later step
/// fails, the file it created is removed. A name that already exists is an error, and is left as
/// it is. The mode is also set on the open file, because the umask filters the mode given to `open`.
fn create_empty_private(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(FILE_MODE);
    let file = options.open(path)?;
    let result = restrict_handle(&file).and_then(|()| file.sync_all());
    if let Err(err) = result {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

fn restrict_handle(file: &File) -> io::Result<()> {
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
}

/// The directory a file is in. A bare file name is in the current directory.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Syncs the directory of an entry that already exists, when the directory can be opened for reading.
/// A search-only directory is not an error here: the existing file is opened as before, and nothing
/// is claimed about how it came to exist. Any other error from the open or the sync is returned.
fn sync_existing_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir) {
        Ok(handle) => handle.sync_all(),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::str::FromStr as _;

    use sqlx::ConnectOptions as _;
    use sqlx::sqlite::SqliteConnectOptions;

    use super::{Plan, create_empty_private, create_private, ensure, plan, publish_new};

    const CHILD_TEST: &str = "HATID_SQLITE_FILE_UNIT_CHILD";
    const CHILD_DIR: &str = "HATID_SQLITE_FILE_UNIT_DIR";

    fn child_dir(test: &str) -> Option<PathBuf> {
        let requested = std::env::var_os(CHILD_TEST)?;
        if requested != test {
            return None;
        }
        std::env::var_os(CHILD_DIR).map(PathBuf::from)
    }

    /// Runs `test` in a child test process with umask `umask`, in `dir`, which is also its working
    /// directory. The umask is set only in the child. The child must run exactly one test and pass it:
    /// a selector that matches nothing exits 0, so the output is checked as well.
    fn under_umask(test: &str, dir: &Path, umask: &str) {
        let selector = format!("store::sqlite_file::tests::{test}");
        let output = Command::new("sh")
            .arg("-c")
            .arg("umask \"$1\" && shift && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().expect("the test binary"))
            .arg(umask)
            .args([
                "--exact",
                selector.as_str(),
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD_TEST, test)
            .env(CHILD_DIR, dir)
            .current_dir(dir)
            .output()
            .expect("start the child test process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{test} under umask {umask} failed: {}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("running 1 test\n")
                && stdout.contains("test result: ok. 1 passed; 0 failed"),
            "{test} under umask {umask} did not run exactly one passed test:\n{stdout}"
        );
    }

    /// Makes a directory for one case. Its mode is set explicitly, because the child runs under a
    /// restrictive umask that would otherwise leave it unusable.
    fn make_dir(path: &Path) {
        fs::create_dir(path).expect("a case directory");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("its mode");
    }

    /// The entries in `dir`, sorted by name.
    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Opens `options` the way the store does, and returns the error if it cannot open.
    fn open(options: &SqliteConnectOptions) -> Result<(), sqlx::Error> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(options.connect()).map(drop)
    }

    fn options(url: &str) -> SqliteConnectOptions {
        SqliteConnectOptions::from_str(url).expect("a URL that sqlx accepts")
    }

    fn creates(url: &str) -> bool {
        matches!(plan(&options(url)), Plan::Create { .. })
    }

    /// The table of URL forms, read by `SQLx`'s flags and by SQLite's rules. Each row is pinned to the
    /// behaviour the locked `SQLx` and SQLite give.
    #[test]
    fn plain_and_uri_names_are_planned_the_way_sqlite_opens_them() {
        // A plain path that SQLite would create.
        assert!(creates("sqlite:///srv/hatid.db?mode=rwc"));
        assert!(creates("sqlite://rel.db?mode=rwc&cache=private"));
        assert!(creates("sqlite:///a%20b%3Fc%23d%25.db?mode=rwc"));
        // `mode=rwc` then `mode=rw` keeps the creation flag, and `immutable=false` is not immutable.
        assert!(creates("sqlite:///srv/hatid.db?mode=rwc&mode=rw"));
        assert!(creates("sqlite:///srv/hatid.db?mode=rwc&immutable=false"));
        // A `file:` URI with a supported path.
        assert!(creates("sqlite://file:/srv/hatid.db?mode=rwc"));
        assert!(creates("sqlite:///file:/srv/hatid.db?mode=rwc"));
        assert!(creates("sqlite://file:///srv/hatid.db?mode=rwc"));
        assert!(creates("sqlite://file%3A%2Fsrv%2Fhatid.db?mode=rwc"));
        assert!(creates("sqlite://file:/srv/a%2520b.db?mode=rwc"));

        // Without `rwc`, `SQLx` does not ask SQLite to create the file.
        assert!(!creates("sqlite:///srv/hatid.db"));
        assert!(!creates("sqlite:///srv/hatid.db?mode=rw"));
        assert!(!creates("sqlite:///srv/hatid.db?mode=ro"));
        // Read-only wins over creation, in either order, and `mode=ro&mode=rw` is read-only.
        assert!(!creates("sqlite:///srv/hatid.db?mode=rwc&mode=ro"));
        assert!(!creates("sqlite:///srv/hatid.db?mode=ro&mode=rwc"));
        assert!(!creates("sqlite:///srv/hatid.db?mode=ro&mode=rw"));
        // `immutable=true` makes SQLite read-only, so nothing is created.
        assert!(!creates("sqlite:///srv/hatid.db?mode=rwc&immutable=true"));

        // Memory databases, under every spelling, and the empty name: nothing is created here.
        assert!(!creates("sqlite::memory:"));
        assert!(!creates("sqlite://?mode=memory"));
        assert!(!creates("sqlite:///srv/hatid.db?mode=rwc&mode=memory"));
        assert!(!creates("sqlite://?mode=rwc"));
        assert!(!creates("sqlite://%3Amemory%3A?mode=rwc"));
        assert!(!creates("sqlite://file::memory:?mode=rwc"));
        assert!(!creates("sqlite://file:%3Amemory%3A?mode=rwc"));
    }

    #[test]
    fn a_raw_hash_ends_a_file_uri_and_an_encoded_hash_does_not() {
        // SQLite ends the URI at a raw `#`, so `/srv/a#b.db` is opened as `/srv/a`.
        let Plan::Create { path, .. } = plan(&options("sqlite://file:/srv/a%23b.db?mode=rwc"))
        else {
            panic!("a supported file: URI is planned");
        };
        assert_eq!(path, PathBuf::from("/srv/a"));
        // `%23` is not a raw `#`, so it is only what the name is called once it is decoded.
        let Plan::Create { path, .. } = plan(&options("sqlite:///srv/a%23b.db?mode=rwc")) else {
            panic!("a plain path is planned");
        };
        assert_eq!(path, PathBuf::from("/srv/a#b.db"));
    }

    /// Only a value that SQLite certainly reads as true leaves a creating open to SQLite. An overflowing
    /// or otherwise unclear number is not immutable, so a missing file is refused, not created.
    #[test]
    fn only_certain_immutable_values_are_immutable() {
        let immutable = |value: &str| {
            super::immutable_is_set(&[super::Opt {
                name: Some("immutable".into()),
                value: Some(value.into()),
            }])
        };
        for value in ["1", "true", "YES", "on", "2147483647"] {
            assert!(immutable(value), "{value} is certainly true");
        }
        for value in [
            "0",
            "false",
            "2147483648",
            "99999999999999999999",
            "0x1",
            "1x",
            "",
        ] {
            assert!(!immutable(value), "{value} is not certainly true");
        }
        // Through the planner: an overflowing value is refused, not left to SQLite.
        assert!(matches!(
            plan(&options(
                "sqlite://file:/srv/x.db%3Fimmutable=2147483648?mode=rwc"
            )),
            Plan::Refuse { .. }
        ));
        // An outer vfs is refused for a create-eligible literal name, whatever the inner options say.
        assert!(matches!(
            plan(&options(
                "sqlite://file:x.db%3Fmode=memory?mode=rwc&vfs=unix"
            )),
            Plan::Refuse { path: Some(_), .. }
        ));
        // A literal `:memory:` is memory under any VFS, so nothing is created.
        assert!(matches!(
            plan(&options("sqlite://%3Amemory%3A?mode=rwc&vfs=unix")),
            Plan::Leave
        ));
    }

    /// Inner options are read the way SQLite reads them: an encoded memory mode creates nothing, an
    /// encoded `rwc` creates, and every non-creating inner mode is left to SQLite.
    #[test]
    fn inner_mode_options_decide_whether_sqlite_creates() {
        // An inner `mode=rwc` creates the file, and the name is opened with `mode=rw` afterwards.
        let Plan::Create { filename, .. } =
            plan(&options("sqlite://file:/srv/x.db%3Fmode=rwc?mode=rwc"))
        else {
            panic!("an inner rwc is planned for creation");
        };
        assert_eq!(filename.as_deref(), Some("file:/srv/x.db?mode=rw"));
        // An inner memory, read-only, read-write or immutable name creates nothing.
        assert!(!creates("sqlite://file:/srv/x.db%3Fmode=memory?mode=rwc"));
        assert!(!creates("sqlite://file:/srv/x.db%3F%6Dode=memory?mode=rwc"));
        assert!(!creates("sqlite://file:/srv/x.db%3Fmode=ro?mode=rwc"));
        assert!(!creates("sqlite://file:/srv/x.db%3Fmode=rw?mode=rwc"));
        assert!(!creates("sqlite://file:/srv/x.db%3Fimmutable=1?mode=rwc"));
        // A later inner mode takes effect: `rwc` then `ro` opens read-only.
        assert!(!creates(
            "sqlite://file:/srv/x.db%3Fmode=rwc%26mode=ro?mode=rwc"
        ));
        // A mode the flags so far do not allow is an error, so nothing is created.
        assert!(!creates(
            "sqlite://file:/srv/x.db%3Fmode=ro%26mode=rwc?mode=rwc"
        ));
        // Without the outer `rwc`, SQLite refuses an inner `rwc`.
        assert!(!creates("sqlite://file:/srv/x.db%3Fmode=rwc"));
    }

    /// An inner `rwc` on a name with another option keeps that option, in order, and opens the
    /// existing file with `mode=rw`.
    #[test]
    fn a_refused_inner_name_keeps_its_other_options() {
        let Plan::Refuse { filename, .. } = plan(&options(
            "sqlite://file:/srv/x.db%3Fcache=shared%26mode=rwc?mode=rwc",
        )) else {
            panic!("a name with another option is refused for a missing file");
        };
        assert_eq!(
            filename.as_deref(),
            Some("file:/srv/x.db?cache=shared&mode=rw")
        );
    }

    #[test]
    fn options_and_foreign_hosts_are_refused_or_left_to_sqlite() {
        // A file: URI with options is refused, so SQLite cannot create it under the umask.
        assert!(matches!(
            plan(&options("sqlite://file:/srv/x.db%3Fcache=shared?mode=rwc")),
            Plan::Refuse { path: Some(_), .. }
        ));
        // A custom or named VFS is refused for the same reason.
        assert!(matches!(
            plan(&options("sqlite:///srv/x.db?mode=rwc&vfs=unix")),
            Plan::Refuse { path: Some(_), .. }
        ));
        // Another host: SQLite refuses to open it, so nothing is created and nothing is planned.
        assert!(matches!(
            plan(&options(
                "sqlite://file://example.invalid/srv/x.db?mode=rwc"
            )),
            Plan::Leave
        ));
    }

    /// After the check, the options returned by `create_private` do not create a file. A file that
    /// is removed afterwards is not made again at its path: the open fails and nothing appears.
    #[test]
    fn the_checked_options_never_create_a_replacement() {
        let dir = tempfile::tempdir().expect("temp dir");
        let db = dir.path().join("hatid.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        let checked = create_private(options(&url)).expect("the file is created and checked");
        assert!(db.exists(), "the file is created");
        fs::remove_file(&db).expect("the file goes away after the check");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let opened = runtime.block_on(checked.connect());
        assert!(opened.is_err(), "a missing file is not opened");
        assert!(!db.exists(), "nothing is created at the path");
    }

    /// A temporary name that already exists is not touched, and a fresh name is used instead.
    #[test]
    fn a_colliding_temporary_name_is_left_alone() {
        let dir = tempfile::tempdir().expect("temp dir");
        let other = dir.path().join("someone-else");
        fs::write(&other, b"not ours").expect("another process's file");
        let err = create_empty_private(&other).expect_err("an existing name is not created");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&other).expect("still there"), b"not ours");
    }

    /// Publishing into a dangling link is refused: the link is kept, and its target is not created.
    /// This is also the path a racing creator takes when the link appears after the first check.
    #[test]
    fn a_dangling_link_is_refused_and_its_target_is_not_created() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = dir.path().join("target.db");
        let link = dir.path().join("link.db");
        symlink(&target, &link).expect("symlink");
        publish_new(&link).expect("the race loser publishes nothing new");
        let err = ensure(&link).expect_err("a dangling link is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!target.exists(), "the target is not created");
        assert_eq!(fs::read_link(&link).expect("link kept"), target);
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .expect("read dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(
            leftovers.len(),
            1,
            "no temporary name is left: {leftovers:?}"
        );
    }

    /// Racing creators in one directory, under umask `0777`: every one succeeds, one owner-only file
    /// results, and no temporary name is left. This tests file creation without migrations, which
    /// race on their own.
    #[test]
    fn racing_creators_publish_one_owner_only_file_under_umask_0777() {
        const CASE: &str = "racing_creators_publish_one_owner_only_file_under_umask_0777";
        if let Some(dir) = child_dir(CASE) {
            let path = dir.join("hatid.db");
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..16).map(|_| scope.spawn(|| ensure(&path))).collect();
                for handle in handles {
                    handle
                        .join()
                        .expect("a creating thread")
                        .expect("every racing creator succeeds");
                }
            });
            let mode = fs::metadata(&path)
                .expect("the database file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o600);
            let names: Vec<_> = fs::read_dir(&dir)
                .expect("read dir")
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, ["hatid.db"], "no temporary name is left");
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        under_umask(CASE, dir.path(), "0777");
    }

    /// The exact inner `mode` forms from review that SQLite could take as a create: an inner `mode=rwc`
    /// under an outer `mode=memory`, or with the `mode` repeated. SQLite checks the inner mode against
    /// the incoming flags by number, and the memory flag passes that check, so none of these is left to
    /// SQLite. Each is refused with a configuration error, and creates nothing, under umask 0022 and 0777.
    /// The ordinary forms still open as before.
    #[test]
    fn coderabbit_inner_rwc_urls_create_no_file_under_any_umask() {
        const CASE: &str = "coderabbit_inner_rwc_urls_create_no_file_under_any_umask";
        if let Some(dir) = child_dir(CASE) {
            let refused = [
                "sqlite://file:{d}/x.db%3Fmode=rwc?mode=memory",
                "sqlite://file:{d}/x.db%3Fmode=memory%26mode=rwc?mode=rwc",
                "sqlite://file:{d}/x.db%3Fmode=memory%26mode=rwc",
                "sqlite://file:{d}/x.db%3Fmode=rwc",
            ];
            for (index, template) in refused.iter().enumerate() {
                let case = dir.join(format!("refused-{index}"));
                make_dir(&case);
                let url = template.replace("{d}", &case.display().to_string());
                let err = create_private(options(&url)).expect_err("the form is refused");
                assert!(
                    matches!(err, sqlx::Error::Configuration(_)),
                    "{url} is refused with a configuration error, not {err}"
                );
                assert!(entries(&case).is_empty(), "{url} left {:?}", entries(&case));
            }

            // Ordinary forms: a memory-only open creates nothing; an outer `rwc` with an inner `rwc`
            // creates the file owner-only.
            let memory = dir.join("memory-only");
            make_dir(&memory);
            for template in [
                "sqlite://file:{d}/x.db?mode=memory",
                "sqlite://file:{d}/x.db%3Fmode=memory?mode=rwc",
            ] {
                let url = template.replace("{d}", &memory.display().to_string());
                let checked = create_private(options(&url)).expect("a memory form is not refused");
                open(&checked).expect("the memory database opens");
                assert!(
                    entries(&memory).is_empty(),
                    "{url} left {:?}",
                    entries(&memory)
                );
            }
            let ordinary = dir.join("ordinary");
            make_dir(&ordinary);
            let url = format!(
                "sqlite://file:{}/x.db%3Fmode=rwc?mode=rwc",
                ordinary.display()
            );
            let checked = create_private(options(&url)).expect("an ordinary create is planned");
            open(&checked).expect("the created file opens");
            let db = ordinary.join("x.db");
            assert_eq!(
                fs::metadata(&db).expect("created").permissions().mode() & 0o7777,
                0o600
            );
            assert_eq!(entries(&ordinary), ["x.db"]);
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        for umask in ["0022", "0777"] {
            let run = dir.path().join(umask);
            make_dir(&run);
            under_umask(CASE, &run, umask);
        }
    }

    /// With an outer `vfs`, `SQLx` wraps the whole name as a literal path, so SQLite reads no inner option.
    /// The literal name is the file. A missing file is never created, whatever the inner options say,
    /// including `immutable` variants and memory-like names; `:memory:` itself stays in memory.
    #[test]
    fn outer_vfs_literal_names_create_no_file_under_any_umask() {
        const CASE: &str = "outer_vfs_literal_names_create_no_file_under_any_umask";
        if let Some(dir) = child_dir(CASE) {
            for (index, url) in [
                "sqlite://file:x.db%3Fmode=memory?mode=rwc&vfs=unix",
                "sqlite://file:x.db%3Fmode=rwc?mode=rwc&vfs=unix",
                "sqlite://file:x.db%3Fimmutable=1?mode=rwc&vfs=unix",
                "sqlite://file:x.db%3Fimmutable=2147483648?mode=rwc&vfs=unix",
                "sqlite://file:x.db%3Fimmutable=1%26mode=rwc?mode=rwc&vfs=unix",
                "sqlite://file::memory:?mode=rwc&vfs=unix",
                "sqlite://file:x.db%3Fmode=rwc?vfs=unix",
            ]
            .into_iter()
            .enumerate()
            {
                let case = dir.join(format!("vfs-{index}"));
                make_dir(&case);
                std::env::set_current_dir(&case).expect("enter the case directory");
                let result = create_private(options(url)).and_then(|checked| open(&checked));
                assert!(result.is_err(), "{url} must not open a new file");
                assert!(entries(&case).is_empty(), "{url} left {:?}", entries(&case));
            }
            // `:memory:` under a vfs is still memory: it opens, and nothing is created.
            let memory = dir.join("vfs-memory");
            make_dir(&memory);
            std::env::set_current_dir(&memory).expect("enter the case directory");
            let checked = create_private(options("sqlite://%3Amemory%3A?mode=rwc&vfs=unix"))
                .expect("memory is not refused");
            open(&checked).expect("the memory database opens");
            assert!(
                entries(&memory).is_empty(),
                "memory left {:?}",
                entries(&memory)
            );
            return;
        }
        let dir = tempfile::tempdir().expect("temp dir");
        for umask in ["0022", "0777"] {
            let run = dir.path().join(umask);
            make_dir(&run);
            under_umask(CASE, &run, umask);
        }
    }

    /// Inner `mode` sequences SQLite can take as a create are refused when the outer flags cannot
    /// vouch for them: a memory or read-only outer mode, or a repeated `mode`.
    #[test]
    fn inner_rwc_that_sqlite_could_take_as_a_create_is_refused_explicitly() {
        for url in [
            "sqlite://file:/srv/x.db%3Fmode=rwc?mode=memory",
            "sqlite://file:/srv/x.db%3Fmode=memory%26mode=rwc?mode=rwc",
            "sqlite://file:/srv/x.db%3Fmode=memory%26mode=rwc",
            "sqlite://file:/srv/x.db%3Fmode=rwc",
            "sqlite://file:/srv/x.db%3Fmode=rwc%26mode=ro?mode=rwc",
        ] {
            assert!(
                matches!(plan(&options(url)), Plan::Refuse { path: None, .. }),
                "{url} is refused explicitly"
            );
        }
        // Memory-only forms with no inner rwc are left to SQLite, which creates nothing.
        for url in [
            "sqlite://file:/srv/x.db?mode=memory",
            "sqlite://file:/srv/x.db%3Fmode=memory?mode=rwc",
        ] {
            assert!(matches!(plan(&options(url)), Plan::Leave), "{url} is left");
        }
    }

    /// Sets `path`'s mode, for a directory the test then restores.
    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// Restores a directory to a usable mode when dropped, so a failing case can still be removed.
    struct Restore<'a>(&'a Path);

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o755));
        }
    }

    /// Whether a search-only directory (mode `0300`) is really unreadable here. Running as root, it is
    /// readable, and the case is skipped, as the integration tests skip it.
    fn search_only_is_enforced(dir: &Path) -> bool {
        set_mode(dir, 0o300);
        fs::File::open(dir).is_err()
    }

    /// A new database under a directory that cannot be read is refused on the first attempt, on every
    /// retry, and for every racing creator, before any temporary name or entry is made. The directory
    /// is left with no entry, and its mode is not changed by the attempts.
    #[test]
    fn new_database_under_a_search_only_parent_leaves_no_entry() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("parent");
        make_dir(&parent);
        let _restore = Restore(&parent);
        if !search_only_is_enforced(&parent) {
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let db = parent.join("hatid.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        for attempt in 0..3 {
            let err = ensure(&db).expect_err("the attempt fails before anything is made");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "attempt {attempt}"
            );
            let err = create_private(options(&url)).expect_err("the checked open fails too");
            assert!(
                matches!(&err, sqlx::Error::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
                "attempt {attempt}: {err}"
            );
        }
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8).map(|_| scope.spawn(|| ensure(&db))).collect();
            for handle in handles {
                let err = handle
                    .join()
                    .expect("a racing thread")
                    .expect_err("a racing creator fails");
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            }
        });
        assert_eq!(
            fs::metadata(&parent).expect("parent").permissions().mode() & 0o7777,
            0o300,
            "the attempts leave the directory's mode alone"
        );
        set_mode(&parent, 0o700);
        assert!(
            entries(&parent).is_empty(),
            "no temporary name or entry is left: {:?}",
            entries(&parent)
        );
    }

    /// A database that already exists under a search-only directory opens as before. The checked open
    /// accepts it, publishes nothing, and changes neither the directory's mode nor the file's.
    #[test]
    fn existing_database_under_a_search_only_parent_opens_as_before() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("parent");
        make_dir(&parent);
        let _restore = Restore(&parent);
        let db = parent.join("hatid.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        create_private(options(&url))
            .and_then(|checked| open(&checked))
            .expect("the database is created under a readable parent");
        if !search_only_is_enforced(&parent) {
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let checked = create_private(options(&url))
            .expect("an existing file is accepted under a search-only parent");
        open(&checked).expect("the existing database opens");
        assert_eq!(
            fs::metadata(&parent).expect("parent").permissions().mode() & 0o7777,
            0o300,
            "the directory's mode is not changed"
        );
        set_mode(&parent, 0o700);
        assert_eq!(
            entries(&parent),
            ["hatid.db"],
            "nothing is published or added"
        );
        assert_eq!(
            fs::metadata(&db).expect("database").permissions().mode() & 0o7777,
            0o600
        );
    }
}
