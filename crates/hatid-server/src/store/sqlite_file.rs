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
//!     temporary file or entry is made, on every attempt and for every racing creator. The temporary
//!     file is created, linked and unlinked by name relative to that held handle (`openat`, `linkat`,
//!     `unlinkat`), so the file goes into the directory that is synced, even if the configured path
//!     has been moved and replaced in the meantime. After the new name is published, the held handle
//!     is synced, and the open fails if that fails. A racing creator that loses the link syncs the
//!     same way before it reports success, so it never reports a name that is not yet durable.
//!   - An existing name: this call publishes nothing. The entry is looked up in the held directory,
//!     and that directory is synced, so the entry a racing or crashed creator left is made durable as
//!     well. A directory that cannot be read is not an error for an existing file: the file is opened
//!     as before, and nothing is claimed about how it was published. Any other error from the open or
//!     the sync is returned. No mode is changed, neither the directory's nor the file's.
//!   - Identity: the device and inode of the held directory are compared with the configured parent
//!     path, following symbolic links, before anything is published and again after the sync. A
//!     parent that was replaced (moved aside and another directory put at its path) is refused with an
//!     error, and no success is reported. A configured parent that is a symbolic link to a directory
//!     still works, because the directory it names is the one held and compared.
//!   - The boundary: the identity check is made at two instants, not continuously. A parent replaced
//!     after the second check is not detected by this call, and the file it published stays in the
//!     directory that was held. The operator must keep the configured path stable while the database
//!     is created. A parent that cannot be read has no held identity: an existing file is accepted as
//!     before, and no durability is claimed for it. Nothing here simulates a power loss.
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

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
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

const PARENT_REPLACED: &str = "the directory of the database file was replaced while the file was made, so the file is not confirmed durable at its path; keep the configured path stable and start again";
const DANGLING: &str =
    "database path is a dangling symbolic link; create its target first, or remove the link";
const QUERY_REFUSED: &str = "a file: URI with query options cannot create a new database privately; use a plain path, or create the file first";
const VFS_REFUSED: &str = "a vfs option cannot create a new database privately; use the default VFS, or create the file first";
const URI_REFUSED: &str = "this file: URI cannot be checked for a private create; use a plain path";
const READ_ONLY_REFUSED: &str =
    "a read-only database URL cannot change the issuer; use a read-write URL";
const EXISTING_URI_REFUSED: &str =
    "this database name cannot be read for the issuer change; use a plain path";
const EXISTING_URI_OPTION_REFUSED: &str = "a file: URI with options other than mode=rw or mode=rwc cannot change the issuer; use a plain path";
const EXISTING_IMMUTABLE_REFUSED: &str =
    "an immutable database cannot change the issuer; use a read-write database";
const EXISTING_VFS_REFUSED: &str = "a vfs option cannot change the issuer; use the default VFS";
const EXISTING_FILE_PREFIX_REFUSED: &str = "a database path that begins with file: is ambiguous for the issuer change; use a path that does not";
const EXISTING_NOT_A_FILE: &str =
    "the database path is not a regular file, so the issuer was not changed";
const EXISTING_UNCHECKED: &str =
    "the database path cannot be checked, so the issuer was not changed";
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

/// Plans an open of a database that must already exist, for the issuer change. The name is read as SQLite
/// reads it, and the returned options open that same file under its literal path, with no URI option and
/// no creation. So SQLite cannot create a file through them, whatever the inner or outer options say.
///
/// Returns `Ok(None)` when the name names no file: memory, SQLite's temporary database, or a path that is
/// missing or is a dangling link. Nothing is created in that case. A form this planner cannot prove opens
/// the file it names is refused with an error, whether or not the file exists.
///
/// # Errors
///
/// Returns [`sqlx::Error::Configuration`] with fixed text for a refused form, and for a path that cannot be
/// checked. No error names the path or the URL.
pub(super) fn existing_only(
    options: SqliteConnectOptions,
) -> Result<Option<SqliteConnectOptions>, sqlx::Error> {
    // SQLx writes its flags back out as a URL, so the flags are read the same way `plan` reads them.
    let flags = options.clone().filename(FLAGS_ONLY_NAME).to_url_lossy();
    match query(&flags, "mode").as_deref() {
        Some("memory") => return Ok(None),
        Some("ro") => return Err(refused(READ_ONLY_REFUSED)),
        _ => {}
    }
    if query_has_key(&flags, "immutable") {
        return Err(refused(EXISTING_IMMUTABLE_REFUSED));
    }
    if query_has_key(&flags, "vfs") {
        return Err(refused(EXISTING_VFS_REFUSED));
    }
    let Some(text) = options.get_filename().to_str() else {
        return Err(refused(EXISTING_URI_REFUSED));
    };
    match sqlite_target(text) {
        // SQLite opens no file for this name.
        Target::Leave => Ok(None),
        Target::Refuse(reason) => Err(refused(reason)),
        Target::Path { path, query } => {
            // SQLite reads a file: URI's options. Only `mode=rw` and `mode=rwc` are accepted, and they
            // change nothing once the literal path is opened, so no other option can name another file.
            if query && !uri_options_are_mode_only(text) {
                return Err(refused(EXISTING_URI_OPTION_REFUSED));
            }
            let Some(literal) = path.to_str() else {
                return Err(refused(EXISTING_URI_REFUSED));
            };
            // With SQLITE_OPEN_URI set, a name that begins with `file:` is read as a URI again.
            if literal.starts_with("file:") {
                return Err(refused(EXISTING_FILE_PREFIX_REFUSED));
            }
            match fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {
                    Ok(Some(options.filename(&path).create_if_missing(false)))
                }
                Ok(_) => Err(refused(EXISTING_NOT_A_FILE)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(refused(EXISTING_UNCHECKED)),
            }
        }
    }
}

/// Whether every option of a `file:` URI is `mode` with the value `rw` or `rwc`.
fn uri_options_are_mode_only(text: &str) -> bool {
    uri_options(text).iter().all(|opt| {
        opt.name.as_deref() == Some("mode") && matches!(opt.value.as_deref(), Some("rw" | "rwc"))
    })
}

/// A fixed storage refusal. The text names the rule and carries no data.
fn refused(reason: &'static str) -> sqlx::Error {
    sqlx::Error::Configuration(reason.into())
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
    let name = leaf_name(path)?;
    let parent = parent_of(path);
    // The parent is opened once. Its identity is what durability is about: every check, the
    // publication and the sync go through this handle, never through the path. A configured parent
    // that is a symbolic link is followed here, so the directory it names is the one held.
    let dir = match open_parent(parent) {
        Ok(dir) => dir,
        // A parent that cannot be read cannot be held, so nothing is published under it. An existing
        // file is still opened as before, with no claim about its durability.
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            return ensure_unheld(path, err);
        }
        Err(err) => return Err(err),
    };
    let held = dir.metadata()?;
    seam(Seam::AfterOpen);
    // Before publishing: if the configured path no longer names the held directory, nothing is made.
    verify_parent(parent, &held)?;
    match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        // An entry that exists is used as it is. The open must reach a real file: a dangling link
        // would make SQLite create its target under the umask.
        Ok(_) => {
            if !entry_resolves_at(&dir, name)? {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, DANGLING));
            }
        }
        Err(Errno::NOENT) => {
            // A racing creator that loses the link finds the entry, and passes the same checks.
            publish_new_at(&dir, name)?;
            if !entry_resolves_at(&dir, name)? {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, DANGLING));
            }
        }
        Err(err) => return Err(err.into()),
    }
    seam(Seam::BeforeVerify);
    dir.sync_all()?;
    // After the sync: a parent replaced since the check has not been synced, so success is refused.
    verify_parent(parent, &held)
}

/// Opens `parent` as a held directory. The open is non-blocking and must reach a directory: a named
/// pipe or a regular file is refused at once, where a plain read-open of a pipe would wait for a
/// writer. A symbolic link to a directory is followed, as the path is opened by name.
fn open_parent(parent: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

/// The file name of `path`, which is the entry made in its parent.
fn leaf_name(path: &Path) -> io::Result<&OsStr> {
    path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path has no file name",
        )
    })
}

/// [`ensure`] for a parent that cannot be opened for reading. An existing file is accepted, with no
/// sync claimed. A missing file returns `open_err`, and nothing is made.
fn ensure_unheld(path: &Path, open_err: io::Error) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            if entry_resolves(path)? {
                Ok(())
            } else {
                Err(io::Error::new(io::ErrorKind::InvalidInput, DANGLING))
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(open_err),
        Err(err) => Err(err),
    }
}

/// Checks that the configured `parent` path still names the directory that is held, by device and
/// inode, following symbolic links. A replaced parent is refused with an error that names no path.
fn verify_parent(parent: &Path, held: &fs::Metadata) -> io::Result<()> {
    let now = fs::metadata(parent)?;
    if now.dev() == held.dev() && now.ino() == held.ino() {
        Ok(())
    } else {
        Err(io::Error::other(PARENT_REPLACED))
    }
}

/// Whether `name` in the held directory resolves to an existing file, following symbolic links.
fn entry_resolves_at(dir: &File, name: &OsStr) -> io::Result<bool> {
    match rustix::fs::statat(dir, name, AtFlags::empty()) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

/// The points inside [`ensure`] where a test can replace the parent directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Seam {
    /// After the parent is opened, before anything is published.
    AfterOpen,
    /// After the new name is published, before the held directory is synced and the result returned.
    BeforeVerify,
}

#[cfg(test)]
type SeamHook = Box<dyn FnOnce()>;

#[cfg(test)]
thread_local! {
    static SEAM: std::cell::RefCell<Option<(Seam, SeamHook)>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs the test hook registered for `point`, if there is one. Outside tests this does nothing.
#[cfg(test)]
fn seam(point: Seam) {
    let hook = SEAM.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.take() {
            Some((registered, hook)) if registered == point => Some(hook),
            other => {
                *slot = other;
                None
            }
        }
    });
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(not(test))]
fn seam(_point: Seam) {}

/// Whether `path` names an existing file, following symbolic links. A dangling link does not.
fn entry_resolves(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// Publishes a new owner-only file as `name` in the held directory `dir`, through a temporary name
/// this call creates in that directory. Every step is relative to `dir`, so a configured path that
/// has been replaced since the directory was opened receives nothing. A racing creator that publishes
/// first is not an error here: the caller checks the entry afterwards.
fn publish_new_at(dir: &File, name: &OsStr) -> io::Result<()> {
    for _ in 0..TEMP_ATTEMPTS {
        let mut suffix = [0u8; 9];
        rand::fill(&mut suffix[..]);
        let temp = OsString::from(format!("{TEMP_PREFIX}{}", URL_SAFE_NO_PAD.encode(suffix)));
        match create_empty_private_at(dir, &temp) {
            Ok(()) => return publish_owned_at(dir, &temp, name),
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

/// Links the temporary file this call created to `name` in `dir`, then removes the temporary name.
/// The name is removed whether the link worked or not, because this call created it.
fn publish_owned_at(dir: &File, temp: &OsStr, name: &OsStr) -> io::Result<()> {
    let linked = rustix::fs::linkat(dir, temp, dir, name, AtFlags::empty());
    let removed = rustix::fs::unlinkat(dir, temp, AtFlags::empty()).map_err(io::Error::from);
    match linked {
        // A racing creator that published first is the file to use, so it is not an error.
        Ok(()) | Err(Errno::EXIST) => removed,
        Err(err) => Err(err.into()),
    }
}

/// Creates `temp` in `dir` exclusively, owner-only, and syncs it. If this call created it and a later
/// step fails, the file it created is removed, relative to `dir`. A name that already exists is an
/// error, and is left as it is. The mode is also set on the open file, because the umask filters the
/// mode given to `open`.
fn create_empty_private_at(dir: &File, temp: &OsStr) -> io::Result<()> {
    let fd = rustix::fs::openat(
        dir,
        temp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(FILE_MODE),
    )
    .map_err(io::Error::from)?;
    let file = File::from(fd);
    let result = restrict_handle(&file).and_then(|()| file.sync_all());
    if let Err(err) = result {
        let _ = rustix::fs::unlinkat(dir, temp, AtFlags::empty());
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::str::FromStr as _;

    use sqlx::ConnectOptions as _;
    use sqlx::sqlite::SqliteConnectOptions;

    use super::{
        Plan, SEAM, Seam, create_empty_private_at, create_private, ensure, existing_only, plan,
        publish_new_at,
    };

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
        let held = fs::File::open(dir.path()).expect("the held directory");
        let err = create_empty_private_at(&held, "someone-else".as_ref())
            .expect_err("an existing name is not created");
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
        let held = fs::File::open(dir.path()).expect("the held directory");
        publish_new_at(&held, "link.db".as_ref()).expect("the race loser publishes nothing new");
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

    /// Registers `hook` to run at `point` in the next [`ensure`] on this thread.
    fn set_seam(point: Seam, hook: impl FnOnce() + 'static) {
        SEAM.with(|slot| *slot.borrow_mut() = Some((point, Box::new(hook))));
    }

    /// Moves the directory at `parent` aside to `moved`, and puts a new empty directory at `parent`.
    /// This is the operator's rename-and-replace of a configured parent path.
    fn replace_dir(parent: &Path, moved: &Path) {
        fs::rename(parent, moved).expect("move the directory aside");
        make_dir(parent);
    }

    /// The parent is replaced after it is opened and before anything is published. The database must
    /// not be created in the replacement, and the call must not report success. The replacement and
    /// the moved directory both stay empty.
    #[test]
    fn a_parent_replaced_after_open_is_refused_and_nothing_is_made() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        make_dir(&parent);
        let db = parent.join("hatid.db");
        set_seam(Seam::AfterOpen, {
            let (parent, moved) = (parent.clone(), moved.clone());
            move || replace_dir(&parent, &moved)
        });
        let result = ensure(&db);
        assert!(
            result.is_err(),
            "a replaced parent is refused, not reported durable: {result:?}"
        );
        assert!(
            entries(&parent).is_empty(),
            "the replacement got no entry: {:?}",
            entries(&parent)
        );
        assert!(
            entries(&moved).is_empty(),
            "the moved directory got no entry: {:?}",
            entries(&moved)
        );
    }

    /// The parent is replaced after the new name is published and before the directory is synced. The
    /// call must refuse, because the configured path no longer names the synced directory. The file
    /// stays where it was published, in the moved directory, and is not deleted. The replacement gets
    /// nothing.
    #[test]
    fn a_parent_replaced_after_publication_is_not_reported_as_durable() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        make_dir(&parent);
        let db = parent.join("hatid.db");
        set_seam(Seam::BeforeVerify, {
            let (parent, moved) = (parent.clone(), moved.clone());
            move || replace_dir(&parent, &moved)
        });
        let result = ensure(&db);
        assert!(
            result.is_err(),
            "a replaced parent is refused, not reported durable: {result:?}"
        );
        assert!(
            entries(&parent).is_empty(),
            "the replacement got no entry: {:?}",
            entries(&parent)
        );
        assert_eq!(
            entries(&moved),
            ["hatid.db"],
            "the published file stays where it was made"
        );
    }

    /// A configured parent that is a symbolic link to a real directory still works: the database is
    /// created in the directory the link names, and the call succeeds.
    #[test]
    fn a_parent_alias_creates_the_database_in_the_directory_it_names() {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().join("real");
        let alias = dir.path().join("alias");
        make_dir(&real);
        symlink(&real, &alias).expect("symlink");
        ensure(&alias.join("hatid.db")).expect("the alias is followed as before");
        assert_eq!(entries(&real), ["hatid.db"]);
        assert_eq!(
            fs::metadata(real.join("hatid.db"))
                .expect("database")
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }

    /// A configured parent that is a named pipe is refused at once. Opening a pipe for reading waits
    /// for a writer, so an open that is not made non-blocking would hang here, before `SQLx` runs. The
    /// worker is bounded: if the open blocks, the test opens the pipe for writing, which releases the
    /// blocked open, and then fails.
    #[test]
    fn a_fifo_parent_is_refused_without_blocking() {
        use std::os::unix::fs::FileTypeExt as _;
        use std::sync::mpsc;
        use std::time::Duration;

        use rustix::fs::{Mode, OFlags};

        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("parent");
        rustix::fs::mkfifoat(rustix::fs::CWD, &parent, Mode::from_raw_mode(0o600))
            .expect("make the fifo");
        let db = parent.join("hatid.db");
        let (sent, received) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            // The receiver may have given up; a late result is then dropped.
            let _ = sent.send(ensure(&db).is_err());
        });
        if let Ok(refused) = received.recv_timeout(Duration::from_secs(10)) {
            assert!(refused, "a fifo parent is refused, not accepted");
            worker.join().expect("the worker finishes");
        } else {
            // Release the blocked read open so the worker can end. The write end is then dropped.
            let _ = rustix::fs::open(
                &parent,
                OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            );
            panic!("opening a fifo parent blocked instead of being refused");
        }
        assert!(
            fs::symlink_metadata(&parent)
                .expect("the fifo is still there")
                .file_type()
                .is_fifo(),
            "the fifo is not removed or replaced"
        );
    }

    /// A configured parent that is a regular file is refused. Nothing is created, and the file is
    /// left as it was.
    #[test]
    fn a_regular_file_parent_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().expect("temp dir");
        let parent = dir.path().join("not-a-directory");
        fs::write(&parent, b"keep").expect("the regular file");
        let result = ensure(&parent.join("hatid.db"));
        assert!(result.is_err(), "a regular-file parent is refused");
        assert_eq!(
            fs::read(&parent).expect("the file is still readable"),
            b"keep",
            "the file is unchanged"
        );
    }

    /// The URL forms that name an existing file, as SQLite reads them. Each opens the same file, under its
    /// literal path, and the returned options cannot create one.
    #[test]
    fn existing_only_opens_the_file_each_alias_names_and_cannot_create() {
        let dir = tempfile::tempdir().expect("temp dir");
        let spaced = dir.path().join("a b");
        make_dir(&spaced);
        let db = spaced.join("hatid.db");
        fs::write(&db, b"").expect("an existing file");
        let path = db.display().to_string();
        let encoded = path.replace(' ', "%20");
        let urls = [
            format!("sqlite://{encoded}"),
            format!("sqlite://{encoded}?mode=rw"),
            format!("sqlite://{encoded}?mode=rwc"),
            format!("sqlite:file://{encoded}"),
            format!("sqlite:file:{encoded}?mode=rw"),
            format!("sqlite://file:{encoded}?mode=rwc"),
            format!("sqlite://file:{encoded}%3Fmode=rwc?mode=rwc"),
            format!("sqlite://file:{encoded}#fragment"),
        ];
        for (index, url) in urls.iter().enumerate() {
            let opened = existing_only(options(url))
                .unwrap_or_else(|_| panic!("alias {index} is refused"))
                .unwrap_or_else(|| panic!("alias {index} names no file"));
            assert_eq!(
                opened.get_filename(),
                db.as_path(),
                "alias {index} opens the file under its literal path"
            );
            let flags = opened.to_url_lossy();
            assert!(
                !flags.query().unwrap_or_default().contains("mode=rwc"),
                "alias {index} cannot create"
            );
            open(&opened).expect("the existing file opens");
        }
        assert_eq!(
            entries(&spaced),
            vec!["hatid.db".to_owned()],
            "no file is created beside the database"
        );
    }

    /// Memory, the temporary database, and a missing file name no file: the result is `None`, and nothing
    /// is created, even under an inner or outer `mode=rwc`.
    #[test]
    fn existing_only_names_no_file_for_memory_and_missing_names() {
        let dir = tempfile::tempdir().expect("temp dir");
        let absent = dir.path().join("absent.db");
        let absent_path = absent.display().to_string();
        let encoded = absent_path.replace(' ', "%20");
        let urls = [
            "sqlite::memory:".to_owned(),
            "sqlite://?mode=memory".to_owned(),
            "sqlite://?mode=rwc".to_owned(),
            "sqlite://file::memory:?mode=rwc".to_owned(),
            format!("sqlite://{encoded}?mode=rwc"),
            format!("sqlite://file:{encoded}?mode=rwc"),
            format!("sqlite://file:{encoded}%3Fmode=rwc?mode=rwc"),
            format!("sqlite://file:{encoded}%3Fmode=rwc?mode=memory"),
            format!("sqlite://file:{encoded}?mode=memory&mode=rwc"),
        ];
        for (index, url) in urls.iter().enumerate() {
            let named = existing_only(options(url))
                .unwrap_or_else(|_| panic!("case {index} is refused, not named as no file"));
            assert!(named.is_none(), "case {index} names no existing file");
        }
        assert!(
            entries(dir.path()).is_empty(),
            "nothing is created in the directory"
        );
    }

    /// Forms that are not proven to open the file they name are refused, whether or not the file exists.
    /// None of them is opened, and no file is created.
    #[test]
    fn existing_only_refuses_ambiguous_and_read_only_forms() {
        let dir = tempfile::tempdir().expect("temp dir");
        let db = dir.path().join("hatid.db");
        fs::write(&db, b"").expect("an existing file");
        let path = db.display().to_string();
        let urls = [
            format!("sqlite://{path}?mode=ro"),
            format!("sqlite://{path}?mode=rwc&vfs=unix"),
            format!("sqlite://{path}?immutable=true"),
            format!("sqlite://file:{path}?immutable=1"),
            format!("sqlite://file:{path}%3Fmode=memory?mode=rwc"),
            format!("sqlite://file:{path}%3Fmode=ro?mode=rwc"),
            format!("sqlite://file:{path}%3Fmode=memory%26mode=rwc?mode=rwc"),
            format!("sqlite://file:{path}%3Fcache=shared?mode=rwc"),
            format!("sqlite://file:{path}%3Fimmutable=1?mode=rwc"),
            format!("sqlite://file:{path}?vfs=unix"),
            format!("sqlite://{}", dir.path().display()),
        ];
        for (index, url) in urls.iter().enumerate() {
            assert!(
                existing_only(options(url)).is_err(),
                "form {index} is refused"
            );
        }
        assert_eq!(
            entries(dir.path()),
            vec!["hatid.db".to_owned()],
            "nothing else is created"
        );
    }
}
