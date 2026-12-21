//! Sign-in changes as transactions: how a login or logout reaches disk, and how an interrupted one
//! is finished. Every function here runs under the state lock.
//!
//! # What is authoritative
//!
//! The configuration names the one credential in force for a profile ([`authoritative`]). A
//! [`SLOT_LAYOUT`] entry names `profile@slot` in its store. A legacy entry names the plain key
//! `profile` in the file store, which lives in this configuration directory and so is unambiguous.
//! A legacy keyring entry is not named by anything: the keyring account of a legacy entry is shared
//! by every configuration directory, so it is never read or deleted. Nothing else is in force.
//!
//! # The switch
//!
//! A change never overwrites the credential in force. It writes a new credential in a new slot, and
//! the configuration is the commit point:
//!
//! 1. `JournalWrite`: the journal (`switch.journal`) lists the old credentials and the new one.
//! 2. `DestinationSave`: the new credential is saved and made durable by its store before it returns.
//! 3. `ConfigPublish`: the configuration is replaced, naming the new slot (or no slot, for logout).
//! 4. The old credentials are removed by [`settle`].
//!
//! # Settling
//!
//! [`settle`] runs at the start of every stateful command, and at the end of a change. It deletes
//! a journalled credential only if the configuration does not name it. That single rule makes every
//! cut point safe: a crash before step 3 keeps the old credential and drops the new one, a crash
//! after it keeps the new one and drops the old one, and running `settle` again changes nothing.
//! A journal entry that cannot be removed stays in the journal and is retried by the next command.
//!
//! The journal holds profile names, store kinds, and slot keys only. No token is ever written to it.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hatid::client::{TokenSet, validate_key, validate_profile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::profile::{self, Config, Entry, SLOT_LAYOUT, StoreKind};
use crate::{Failure, StoreOpener};

/// The journal's file name in the `hatid` directory.
pub const JOURNAL_FILE: &str = "switch.journal";

/// The journal format version. A journal with any other version is refused.
const JOURNAL_VERSION: u8 = 1;

/// One credential a change may create or remove. It names a store and a key, never a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ref {
    pub profile: String,
    pub store: StoreKind,
    pub key: String,
}

/// The journal file: the credentials that may need removing.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalFile {
    version: u8,
    #[serde(default)]
    refs: Vec<Ref>,
}

/// A point in a change where a failure is injected in tests. Each is reached before the step it
/// names. Production code passes [`no_faults`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Writing the journal that names the credentials this change may remove.
    JournalWrite,
    /// Saving the new credential to its store.
    DestinationSave,
    /// Replacing the configuration, which is the commit point.
    ConfigPublish,
    /// Just after the configuration was replaced: a failure here means the new configuration may be
    /// in place even though an error was returned.
    ConfigPublished,
    /// Syncing the configuration directory, before anything is removed on the strength of it.
    ConfigSync,
    /// Removing one credential the configuration does not name.
    Remove,
    /// Rewriting the journal after removals (or removing it).
    JournalRewrite,
}

/// Where failures are injected. Must not do I/O of its own.
pub type Hook<'a> = &'a dyn Fn(Op) -> Result<(), Failure>;

/// The hook for production: nothing is injected.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a Hook must return a Result, and production never fails"
)]
pub fn no_faults(_op: Op) -> Result<(), Failure> {
    Ok(())
}

/// What a sign-in change does to the profile.
#[derive(Debug)]
pub enum Change {
    /// Sign in with `tokens`, saved to `store`, for `server`.
    SignedIn {
        server: Url,
        store: StoreKind,
        tokens: TokenSet,
    },
    /// Sign out. The server and the recorded store are kept; the sign-in is removed.
    SignedOut {
        server: Url,
        store: Option<StoreKind>,
    },
}

/// The key of a slot-addressed credential: `profile@slot`.
#[must_use]
pub fn slot_key(profile: &str, slot: &str) -> String {
    format!("{profile}@{slot}")
}

/// A new, unique slot: 32 lower-case hex digits. It is never a legal profile name's character
/// sequence, since `@` is not legal in a profile name.
#[must_use]
pub fn new_slot() -> String {
    Uuid::new_v4().simple().to_string()
}

/// The credential in force for one configuration entry, checked against the layout rules:
///
/// - legacy (no layout): no slot allowed. A file-store entry, or one with no store, names the plain
///   key `profile` in the file store. A legacy keyring entry names nothing (not adopted).
/// - [`SLOT_LAYOUT`]: a store is required. No slot means signed out; a slot must be 32 lower-case
///   hex digits.
/// - Any other layout, or a layout whose fields disagree with it, is refused.
fn entry_credential(profile: &str, entry: &Entry) -> Result<Option<Ref>, Failure> {
    let invalid = || {
        Failure::Error(format!(
            "the configuration entry {profile:?} is not valid; fix or remove it in config.toml, then run: hatid --profile {profile} login --server <url>"
        ))
    };
    match (entry.layout, entry.store, entry.slot.as_deref()) {
        (None, None | Some(StoreKind::File), None) => Ok(Some(Ref {
            profile: profile.to_owned(),
            store: StoreKind::File,
            key: profile.to_owned(),
        })),
        (None, Some(StoreKind::Keyring), None) | (Some(SLOT_LAYOUT), Some(_), None) => Ok(None),
        (Some(SLOT_LAYOUT), Some(store), Some(slot)) => {
            let valid_slot = slot.len() == 32
                && slot
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if !valid_slot {
                return Err(invalid());
            }
            Ok(Some(Ref {
                profile: profile.to_owned(),
                store,
                key: slot_key(profile, slot),
            }))
        }
        _ => Err(invalid()),
    }
}

/// The credentials the configuration names for `profile`: the only ones in use. Empty when the
/// profile is signed out or unknown. An entry that breaks the layout rules is an error for that
/// profile alone, and nothing is removed on its account.
///
/// # Errors
/// Returns a failure naming the profile when its entry is not valid.
pub fn authoritative(config: &Config, profile: &str) -> Result<Vec<Ref>, Failure> {
    match config.profiles.get(profile) {
        None => Ok(Vec::new()),
        Some(entry) => Ok(entry_credential(profile, entry)?.into_iter().collect()),
    }
}

/// The other entry whose name differs from `profile` only by case, when that matters for `profile`.
///
/// It matters only for a legacy entry, whose sign-in is the plain file `profile.json`: on a
/// case-insensitive file system that file is the twin's `Twin.json`, so reading or removing it would
/// touch the twin's file. A slot-addressed entry (`profile@slot.json`) cannot alias any other name,
/// and a lone upper-case entry with no lower-case twin is inert. A profile that matters fails closed.
#[must_use]
pub fn case_collision(config: &Config, profile: &str) -> Option<String> {
    let legacy = config
        .profiles
        .get(profile)
        .is_some_and(|entry| entry.layout.is_none());
    if !legacy {
        return None;
    }
    config
        .profiles
        .keys()
        .find(|name| name.as_str() != profile && name.eq_ignore_ascii_case(profile))
        .cloned()
}

/// Fails when `profile` has a case-variant twin in the configuration. The message names both
/// entries and says how to recover, and changes nothing.
///
/// # Errors
/// Returns a failure naming the two entries when they differ only by case.
pub fn ensure_no_case_collision(config: &Config, profile: &str) -> Result<(), Failure> {
    match case_collision(config, profile) {
        None => Ok(()),
        Some(other) => Err(Failure::Error(format!(
            "profiles {other:?} and {profile:?} differ only by case and cannot be used safely; remove the entry {other:?} from config.toml, then run: hatid --profile {profile} login --server <url>"
        ))),
    }
}

/// The text of a failure, for a message that wraps it. Only the failure's own text is used.
#[must_use]
pub fn failure_text(failure: &Failure) -> String {
    match failure {
        Failure::Error(text) => text.clone(),
        Failure::NotSignedIn => "not signed in".to_owned(),
        Failure::Usage(text) => (*text).to_owned(),
    }
}

/// Whether a journalled credential has a shape this version writes: a valid profile, and a key that
/// is either the plain profile in the file store (legacy) or `profile@slot`. A legacy keyring key is
/// never valid, because this version never writes an unscoped keyring account.
fn is_valid_ref(r: &Ref) -> bool {
    if validate_profile(&r.profile).is_err() || validate_key(&r.key).is_err() {
        return false;
    }
    match r.key.split_once('@') {
        None => r.key == r.profile && r.store == StoreKind::File,
        Some((profile, _slot)) => profile == r.profile,
    }
}

/// The path of the journal in `hatid_dir`.
#[must_use]
pub fn journal_path(hatid_dir: &Path) -> PathBuf {
    hatid_dir.join(JOURNAL_FILE)
}

fn malformed(path: &Path) -> Failure {
    Failure::Error(format!(
        "the switch journal {} is malformed, so nothing was removed; if no sign-in change is running, remove that file",
        path.display()
    ))
}

/// Refuses a `hatid` directory that is not trusted to hold the sign-in state. On Unix the directory
/// must belong to the current user and must not be writable by group or others, so no other user can
/// plant a configuration or a journal in it. A directory that only its owner can write (0755 or
/// stricter) is trusted, as before. A missing directory is trusted: the state lock creates it
/// owner-only. Other platforms keep no such mode, so nothing is checked there.
///
/// # Errors
/// Returns a failure naming the directory when it is not trusted, or when its metadata cannot be read.
pub fn ensure_trusted_dir(hatid_dir: &Path) -> Result<(), Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = match fs::metadata(hatid_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(Failure::Error(format!(
                    "cannot read {}: {err}",
                    hatid_dir.display()
                )));
            }
        };
        let mode = meta.mode() & 0o777;
        if meta.uid() != rustix::process::geteuid().as_raw() || mode & 0o022 != 0 {
            return Err(Failure::Error(format!(
                "the configuration directory {} is not trusted: it must belong to you and must not be writable by other users (owner {}, mode {mode:o}); no sign-in was used or changed; fix its owner and permissions, for example with: chmod go-w {}",
                hatid_dir.display(),
                meta.uid(),
                hatid_dir.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = hatid_dir;
    }
    Ok(())
}

#[cfg(unix)]
fn untrusted_journal(path: &Path) -> Failure {
    Failure::Error(format!(
        "the switch journal {} is not trusted: it must be a regular file that only you can read and write, and not a link; nothing was removed; if no sign-in change is running, remove that file",
        path.display()
    ))
}

/// Reads the journal's text, or `None` when there is no journal. On Unix the file is opened without
/// following links, and its type, owner and mode are taken from the open file, so the checks apply to
/// the bytes that are read.
#[cfg(unix)]
fn read_journal_text(path: &Path) -> Result<Option<String>, Failure> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let read_error =
        |err: io::Error| Failure::Error(format!("cannot read {}: {err}", path.display()));
    // NONBLOCK: opening a named pipe for reading would otherwise wait for a writer. The type check on
    // the open file rejects the pipe, and a regular file is unaffected by the flag.
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP) => return Err(untrusted_journal(path)),
        Err(err) => return Err(read_error(err.into())),
    };
    let mut file = fs::File::from(fd);
    let meta = file.metadata().map_err(read_error)?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(untrusted_journal(path));
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(read_error)?;
    Ok(Some(text))
}

#[cfg(not(unix))]
fn read_journal_text(path: &Path) -> Result<Option<String>, Failure> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Failure::Error(format!(
            "cannot read {}: {err}",
            path.display()
        ))),
    }
}

/// Reads the journal. A missing file is an empty journal. A file that is not a valid journal, or is
/// not a private regular file of the current user, is an error: its entries are not trusted, so
/// nothing is removed on their account.
///
/// # Errors
/// Returns a failure when the file cannot be read, is not trusted, or does not validate.
pub fn read_journal(path: &Path) -> Result<Vec<Ref>, Failure> {
    let Some(text) = read_journal_text(path)? else {
        return Ok(Vec::new());
    };
    let file: JournalFile = toml::from_str(&text).map_err(|_| malformed(path))?;
    if file.version != JOURNAL_VERSION || !file.refs.iter().all(is_valid_ref) {
        return Err(malformed(path));
    }
    Ok(file.refs)
}

/// Replaces the journal with `refs`. An empty list removes the file. The caller holds the lock.
fn write_journal(path: &Path, refs: &[Ref]) -> Result<(), Failure> {
    if refs.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(Failure::Error(format!(
                    "cannot remove {}: {err}",
                    path.display()
                )));
            }
        }
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        return profile::sync_dir(dir)
            .map_err(|err| Failure::Error(format!("cannot sync {}: {err}", dir.display())));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| Failure::Error(format!("cannot create {}: {err}", parent.display())))?;
    }
    let file = JournalFile {
        version: JOURNAL_VERSION,
        refs: refs.to_vec(),
    };
    let text = toml::to_string(&file)
        .map_err(|err| Failure::Error(format!("cannot encode the switch journal: {err}")))?;
    profile::write_atomically(path, text.as_bytes())?;
    Ok(())
}

/// Removes the journalled credentials the configuration no longer names, and keeps the rest in the
/// journal for the next attempt. Returns what is still pending. Refs the configuration names are
/// dropped from the journal, since they are in force and must not be removed.
///
/// The caller holds the state lock.
///
/// # Errors
/// Returns a failure when the configuration or the journal cannot be read or rewritten. Nothing is
/// removed when the configuration cannot be read.
pub fn settle(hatid_dir: &Path, open: StoreOpener, hook: Hook<'_>) -> Result<Vec<Ref>, Failure> {
    ensure_trusted_dir(hatid_dir)?;
    let path = journal_path(hatid_dir);
    let refs = read_journal(&path)?;
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let config = profile::load(&profile::config_file(hatid_dir))?;
    // The configuration may be visible without being durable (its rename is done, its directory
    // sync failed). If a power loss brought back the previous configuration, the credentials it
    // names must still exist, so nothing is removed and no journal entry is dropped until the
    // configuration directory is synced. A failure here leaves the journal exactly as it was.
    hook(Op::ConfigSync)?;
    profile::sync_dir(hatid_dir)
        .map_err(|err| Failure::Error(format!("cannot sync {}: {err}", hatid_dir.display())))?;

    let mut pending: Vec<Ref> = Vec::new();
    for r in refs {
        // An entry of this profile that does not validate is not trusted to say what is in force.
        let Ok(in_force_list) = authoritative(&config, &r.profile) else {
            if !pending.contains(&r) {
                pending.push(r);
            }
            continue;
        };
        if in_force_list.contains(&r) {
            // In force: it is not removed, and its journal entry has done its job.
            continue;
        }
        if removal_is_shared(&config, &r) {
            // Another entry may still use the file or the account this removal would touch: nothing
            // is removed on its account until the configuration is repaired.
            if !pending.contains(&r) {
                pending.push(r);
            }
            continue;
        }
        let removed = hook(Op::Remove).and_then(|()| {
            open(r.store, hatid_dir).and_then(|store| store.delete(&r.key).map_err(Failure::from))
        });
        match removed {
            Ok(()) => {}
            Err(_) => {
                if !pending.contains(&r) {
                    pending.push(r);
                }
            }
        }
    }
    hook(Op::JournalRewrite)?;
    write_journal(&path, &pending)?;
    Ok(pending)
}

/// Whether removing `r` could remove a credential that some entry of `config` may still use. On a
/// case-insensitive volume, names that differ only by case are one file, so:
///
/// - a legacy plain key (`profile`, with no `@`) is shared with every legacy entry whose name differs
///   only by case, whatever layout the profile itself has now (after a switch it has a slot);
/// - any key is shared with a sign-in another entry names in the same store, if the two differ only
///   by case.
///
/// Only the entries of a name that differs from `r.profile` by case can share its credentials, because
/// every key begins with its profile's name. An entry that does not validate and has such a name may
/// name any of those credentials, so it shares them; any other invalid entry names nothing of this
/// profile's and does not hold the removal back.
fn removal_is_shared(config: &Config, r: &Ref) -> bool {
    let plain = !r.key.contains('@');
    let legacy_twin = config.profiles.iter().any(|(name, entry)| {
        plain
            && name.as_str() != r.profile
            && name.eq_ignore_ascii_case(&r.profile)
            && entry.layout.is_none()
    });
    legacy_twin
        || config
            .profiles
            .iter()
            .any(|(name, entry)| match entry_credential(name, entry) {
                Err(_) => name.eq_ignore_ascii_case(&r.profile),
                Ok(Some(other)) => {
                    other != *r && other.store == r.store && other.key.eq_ignore_ascii_case(&r.key)
                }
                Ok(None) => false,
            })
}

fn dedupe(refs: &mut Vec<Ref>) {
    let mut unique: Vec<Ref> = Vec::with_capacity(refs.len());
    for r in refs.drain(..) {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    *refs = unique;
}

fn describe(pending: &[Ref]) -> String {
    let mut kinds: Vec<&str> = pending.iter().map(|r| r.store.label()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    format!(
        "a previous sign-in could not be removed from the {} store; the next hatid command retries it",
        kinds.join(" and the ")
    )
}

/// Applies `change` to `profile_name`. The caller holds the state lock and has already settled.
///
/// Returns `Err` when the configuration was not replaced: the previous sign-in is still in force
/// once [`settle`] runs. Returns `Ok(None)` when the change is committed and cleaned up. Returns
/// `Ok(Some(note))` when it is committed but a removal is still pending; the note says so. A
/// failure after the configuration was replaced is not an error: the configuration is re-read to
/// decide, so a post-rename failure still reports the new sign-in.
///
/// # Errors
/// Returns the failure that stopped the change before its commit point.
pub fn apply(
    hatid_dir: &Path,
    open: StoreOpener,
    profile_name: &str,
    change: &Change,
    hook: Hook<'_>,
) -> Result<Option<String>, Failure> {
    ensure_trusted_dir(hatid_dir)?;
    let config_file = profile::config_file(hatid_dir);
    let journal = journal_path(hatid_dir);
    let config = profile::load(&config_file)?;
    ensure_no_case_collision(&config, profile_name)?;
    let old = authoritative(&config, profile_name)?;

    let (entry, new_ref, new_tokens) = match change {
        Change::SignedIn {
            server,
            store,
            tokens,
        } => {
            let slot = new_slot();
            let new_ref = Ref {
                profile: profile_name.to_owned(),
                store: *store,
                key: slot_key(profile_name, &slot),
            };
            let entry = Entry {
                server: server.clone(),
                store: Some(*store),
                layout: Some(SLOT_LAYOUT),
                slot: Some(slot),
            };
            (entry, Some(new_ref), Some(tokens))
        }
        Change::SignedOut { server, store } => (
            Entry {
                server: server.clone(),
                // A legacy entry with no store is the file store: a valid signed-out layout always
                // names one.
                store: Some(store.unwrap_or(StoreKind::File)),
                layout: Some(SLOT_LAYOUT),
                slot: None,
            },
            None,
            None,
        ),
    };

    // The journal keeps what an earlier change left pending, and adds this change's credentials.
    let mut refs = read_journal(&journal)?;
    refs.extend(old.iter().cloned());
    refs.extend(new_ref.iter().cloned());
    dedupe(&mut refs);
    hook(Op::JournalWrite)?;
    write_journal(&journal, &refs)?;

    if let (Some(new_ref), Some(tokens)) = (&new_ref, new_tokens) {
        // The store makes the save durable before it returns (the file store syncs the directory
        // through its handle), so nothing more is synced here.
        hook(Op::DestinationSave)?;
        open(new_ref.store, hatid_dir)?.save(&new_ref.key, tokens)?;
    }

    // The commit point. An error after the replacement may still have published the new entry, so
    // the configuration decides whether the change is committed.
    let published = hook(Op::ConfigPublish)
        .and_then(|()| {
            profile::write_entry(&config_file, profile_name, &entry).map_err(Failure::from)
        })
        .and_then(|()| hook(Op::ConfigPublished));
    if let Err(err) = published {
        let committed = profile::load(&config_file)
            .is_ok_and(|config| config.profiles.get(profile_name) == Some(&entry));
        if !committed {
            return Err(err);
        }
    }

    // Committed. Removing the old credentials is settling: they are no longer named. A failure
    // here does not undo the change; it is left in the journal and reported.
    match settle(hatid_dir, open, hook) {
        Ok(pending) if pending.is_empty() => Ok(None),
        Ok(pending) => Ok(Some(describe(&pending))),
        Err(err) => Ok(Some(format!(
            "the previous sign-in could not be cleaned up ({}); the next hatid command retries it",
            failure_text(&err)
        ))),
    }
}

/// The identity of a `hatid` directory: a digest of the exact native bytes of its canonical absolute
/// path. Canonicalizing resolves links and `.`/`..`, so every path that names one directory gives
/// the same identity, and a directory that does not exist yet gives the identity it will have
/// (its missing names are appended to the canonical form of the part that exists). Distinct
/// directories have distinct canonical paths, so they never share an identity: the bytes are not
/// converted lossily, and nothing is case-folded, which would merge directories on case-sensitive
/// volumes. Two spellings of one directory that differ only by case on a case-insensitive volume
/// may get different identities; that costs a new sign-in, and never a shared one.
///
/// Returns 32 hex digits (the first 16 bytes of SHA-256).
///
/// # Errors
/// Returns a failure when the path cannot be made absolute or its existing part cannot be resolved.
pub fn dir_identity(hatid_dir: &Path) -> Result<String, Failure> {
    let failure =
        |err: io::Error| Failure::Error(format!("cannot resolve {}: {err}", hatid_dir.display()));
    let absolute = std::path::absolute(hatid_dir).map_err(failure)?;
    let canonical = canonicalize_allowing_missing(&absolute).map_err(failure)?;
    let mut hasher = Sha256::new();
    hasher.update(b"hatid-dir-identity-v1\0");
    hasher.update(canonical.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Resolves the longest existing prefix of `path` through `fs::canonicalize`, then appends the
/// missing names. Missing names are never resolved, so the result is what they will resolve to
/// once they exist (they cannot contain links yet).
fn canonicalize_allowing_missing(path: &Path) -> io::Result<PathBuf> {
    let mut existing = path.to_path_buf();
    let mut missing: Vec<OsString> = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut base) => {
                base.extend(missing.iter().rev());
                return Ok(base);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // A dangling link is not a missing name: once its target appears it would resolve
                // elsewhere, so the identity would change under the same path. Refuse it.
                if fs::symlink_metadata(&existing).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a link in the path does not resolve",
                    ));
                }
                let (Some(name), Some(parent)) = (
                    existing.file_name().map(OsStr::to_owned),
                    existing.parent().map(Path::to_path_buf),
                ) else {
                    return Err(err);
                };
                missing.push(name);
                existing = parent;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    #[cfg(unix)]
    use std::ffi::OsStr;
    use std::fs;
    use std::path::PathBuf;

    use crate::test_keyring::token_store;
    use hatid::client::{ClientError, TokenSet, TokenStore};
    use time::OffsetDateTime;

    use super::*;
    use crate::lock::StateLock;

    const OLD_SLOT: &str = "00000000000000000000000000000001";

    /// The file store, and a directory standing in for the keyring. Keys are used as they are, so
    /// the fakes need no OS credential store.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the fake never fails"
    )]
    fn open_fake(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(match kind {
            StoreKind::Keyring => token_store(dir.join("fake-keyring")),
            StoreKind::File => token_store(dir.join("tokens")),
        })
    }

    /// Tokens with a fixed expiry, so two copies compare equal.
    fn tokens(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.to_owned(),
            refresh_token: Some(format!("{access}-refresh")),
            id_token: None,
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time"),
            scope: "openid".to_owned(),
        }
    }

    fn server() -> Url {
        Url::parse("http://localhost:8080").expect("a URL")
    }

    /// Fails the first time `target` is reached, and never again: a process that died there.
    fn fail_first(target: Op) -> impl Fn(Op) -> Result<(), Failure> {
        let fired = Cell::new(false);
        move |op| {
            if op == target && !fired.get() {
                fired.set(true);
                Err(Failure::Error(format!("injected failure at {op:?}")))
            } else {
                Ok(())
            }
        }
    }

    /// One starting state: a configuration, the credential it names (if any), and the change.
    struct Scenario {
        hatid_dir: PathBuf,
        old: Option<(Ref, TokenSet)>,
        change: Change,
        new_store: Option<StoreKind>,
        new_tokens: Option<TokenSet>,
    }

    /// The change each starting state of [`build`] applies.
    fn change_for(scenario: usize) -> Change {
        match scenario {
            0..=3 => Change::SignedIn {
                server: server(),
                store: if scenario == 0 || scenario == 3 {
                    StoreKind::Keyring
                } else {
                    StoreKind::File
                },
                tokens: tokens("new"),
            },
            4 => Change::SignedOut {
                server: server(),
                store: Some(StoreKind::File),
            },
            _ => Change::SignedOut {
                server: server(),
                store: Some(StoreKind::Keyring),
            },
        }
    }

    /// Writes `text` as an owner-only file, the way this version writes its own files.
    fn write_private(path: &Path, text: &str) {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(path)
            .expect("create the file")
            .write_all(text.as_bytes())
            .expect("write the file");
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set the mode");
    }

    /// The journal text naming one legacy plain file credential of `default`.
    #[cfg(unix)]
    const LEGACY_DEFAULT_JOURNAL: &str =
        "version = 1\n[[refs]]\nprofile = \"default\"\nstore = \"file\"\nkey = \"default\"\n";

    /// 0 legacy file to keyring, 1 keyring slot to file, 2 file slot to file (same store),
    /// 3 keyring slot to keyring (same store), 4 file slot to signed out, 5 keyring slot to signed out.
    fn build(scenario: usize, root: &Path) -> Scenario {
        let hatid_dir = root.join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        #[cfg(unix)]
        set_mode(&hatid_dir, 0o755);
        let (old_entry, old_ref) = match scenario {
            0 => (
                Entry {
                    server: server(),
                    store: Some(StoreKind::File),
                    layout: None,
                    slot: None,
                },
                Ref {
                    profile: "default".into(),
                    store: StoreKind::File,
                    key: "default".into(),
                },
            ),
            1 | 3 | 5 => (
                Entry {
                    server: server(),
                    store: Some(StoreKind::Keyring),
                    layout: Some(SLOT_LAYOUT),
                    slot: Some(OLD_SLOT.into()),
                },
                Ref {
                    profile: "default".into(),
                    store: StoreKind::Keyring,
                    key: slot_key("default", OLD_SLOT),
                },
            ),
            _ => (
                Entry {
                    server: server(),
                    store: Some(StoreKind::File),
                    layout: Some(SLOT_LAYOUT),
                    slot: Some(OLD_SLOT.into()),
                },
                Ref {
                    profile: "default".into(),
                    store: StoreKind::File,
                    key: slot_key("default", OLD_SLOT),
                },
            ),
        };
        profile::write_entry(&profile::config_file(&hatid_dir), "default", &old_entry)
            .expect("write the configuration");
        let old_tokens = tokens("old");
        open_fake(old_ref.store, &hatid_dir)
            .expect("store")
            .save(&old_ref.key, &old_tokens)
            .expect("store the old credential");

        let change = change_for(scenario);
        let (new_store, new_tokens) = match &change {
            Change::SignedIn { store, tokens, .. } => (Some(*store), Some(tokens.clone())),
            Change::SignedOut { .. } => (None, None),
        };
        Scenario {
            hatid_dir,
            old: Some((old_ref, old_tokens)),
            change,
            new_store,
            new_tokens,
        }
    }

    fn names_in(hatid_dir: &Path, folder: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(hatid_dir.join(folder)).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        );
        names.sort();
        names
    }

    /// Checks the disk. Before a restart, `committed` says whether the change must have reached its
    /// commit point. Afterwards, the disk alone decides. Either way: exactly the credentials the
    /// configuration names exist in the stores, with the right tokens, and no journal is left after
    /// a clean restart.
    fn check(sc: &Scenario, committed: Option<bool>, label: &str, clean: bool) {
        let config = profile::load(&profile::config_file(&sc.hatid_dir)).expect("config");
        let auth = authoritative(&config, "default").expect("a valid entry");
        let is_committed = match &sc.change {
            Change::SignedIn { .. } => {
                let old = sc.old.as_ref().map(|(r, _)| r);
                auth.len() == 1 && Some(&auth[0]) != old
            }
            Change::SignedOut { .. } => auth.is_empty(),
        };
        if let Some(expected) = committed {
            assert_eq!(is_committed, expected, "{label}: the commit point");
        }
        match (&sc.change, is_committed) {
            (Change::SignedIn { .. }, true) => {
                let cur = &auth[0];
                assert_eq!(
                    Some(cur.store),
                    sc.new_store,
                    "{label}: the new store is named"
                );
                assert_eq!(
                    open_fake(cur.store, &sc.hatid_dir)
                        .expect("store")
                        .load(&cur.key)
                        .expect("read"),
                    sc.new_tokens,
                    "{label}: the new sign-in is in force"
                );
            }
            (Change::SignedIn { .. }, false) => {
                let (old, old_tokens) = sc.old.clone().expect("an old sign-in");
                assert_eq!(
                    auth,
                    vec![old.clone()],
                    "{label}: the previous sign-in is in force"
                );
                assert_eq!(
                    open_fake(old.store, &sc.hatid_dir)
                        .expect("store")
                        .load(&old.key)
                        .expect("read"),
                    Some(old_tokens),
                    "{label}: the previous sign-in is intact"
                );
            }
            (Change::SignedOut { .. }, true) => {}
            (Change::SignedOut { .. }, false) => {
                let (old, old_tokens) = sc.old.clone().expect("an old sign-in");
                assert_eq!(auth, vec![old.clone()], "{label}: still signed in");
                assert_eq!(
                    open_fake(old.store, &sc.hatid_dir)
                        .expect("store")
                        .load(&old.key)
                        .expect("read"),
                    Some(old_tokens),
                    "{label}: the sign-in is intact"
                );
            }
        }
        // Stray credentials: every file in either store must be one the configuration names.
        // Before a clean restart, a credential the journal still names may remain: that is the
        // pending cleanup. Nothing else may.
        let journalled = read_journal(&journal_path(&sc.hatid_dir)).expect("the journal reads");
        let mut expected: Vec<String> = Vec::new();
        for r in auth.iter().chain(journalled.iter()) {
            let folder = if r.store == StoreKind::File {
                "tokens"
            } else {
                "fake-keyring"
            };
            let name = format!("{folder}/{}.json", r.key);
            if !expected.contains(&name) {
                expected.push(name);
            }
        }
        let mut actual: Vec<String> = Vec::new();
        for folder in ["tokens", "fake-keyring"] {
            for name in names_in(&sc.hatid_dir, folder) {
                actual.push(format!("{folder}/{name}"));
            }
        }
        expected.sort();
        actual.sort();
        if clean {
            assert_eq!(actual, expected, "{label}: stray credentials");
        } else {
            // A journalled credential may not have been saved yet, so it need not exist; anything
            // present must be one the configuration or the journal names.
            for name in &actual {
                assert!(expected.contains(name), "{label}: stray credential {name}");
            }
        }
        if clean {
            assert!(
                !journal_path(&sc.hatid_dir).exists(),
                "{label}: the journal is left behind"
            );
        }
    }

    /// Every cut point of every starting state recovers to exactly one sign-in in force, and a
    /// failure during recovery is recovered by the next restart. A change fails at `op` (its process
    /// is treated as dead), a restart may fail at `restart`, and a clean restart then runs.
    #[test]
    fn every_cut_point_recovers_to_exactly_one_sign_in() {
        let ops = [
            Op::JournalWrite,
            Op::DestinationSave,
            Op::ConfigSync,
            Op::ConfigPublish,
            Op::ConfigPublished,
            Op::Remove,
            Op::JournalRewrite,
        ];
        for scenario in 0..6 {
            for op in ops {
                for restart in std::iter::once(None).chain(ops.iter().copied().map(Some)) {
                    let root = tempfile::tempdir().expect("a temporary directory");
                    let sc = build(scenario, root.path());
                    let label = format!(
                        "scenario {scenario}, fail at {op:?}, restart fails at {restart:?}"
                    );

                    let first = apply(
                        &sc.hatid_dir,
                        open_fake,
                        "default",
                        &sc.change,
                        &fail_first(op),
                    );
                    check(
                        &sc,
                        Some(first.is_ok()),
                        &format!("{label}, after the change"),
                        false,
                    );

                    let restart_hook: Box<dyn Fn(Op) -> Result<(), Failure>> = match restart {
                        Some(target) => Box::new(fail_first(target)),
                        None => Box::new(no_faults),
                    };
                    let _ = settle(&sc.hatid_dir, open_fake, &*restart_hook);
                    settle(&sc.hatid_dir, open_fake, &no_faults).unwrap_or_else(|err| {
                        panic!("{label}: clean restart failed: {}", failure_text(&err))
                    });
                    check(&sc, None, &format!("{label}, after restart"), true);

                    let again = settle(&sc.hatid_dir, open_fake, &no_faults).expect("settle again");
                    assert!(again.is_empty(), "{label}: settle is idempotent");
                    check(&sc, None, &format!("{label}, after a second restart"), true);
                }
            }
        }
    }

    /// The deterministic first-login case: the change dies after its journal is written and before
    /// anything is saved, so the token directory never exists. The restart must finish the cleanup
    /// (there is nothing to remove, so no sync of a directory that is not there) and clear the journal.
    #[test]
    fn an_interrupted_first_login_is_cleaned_up_when_the_token_directory_never_existed() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        // The state lock creates the configuration directory owner-only before any command writes.
        crate::lock::make_private_dir(&hatid_dir);
        let change = Change::SignedIn {
            server: server(),
            store: StoreKind::File,
            tokens: tokens("first"),
        };

        let first = apply(
            &hatid_dir,
            open_fake,
            "default",
            &change,
            &fail_first(Op::DestinationSave),
        );

        assert!(
            first.is_err(),
            "the first login stopped before its commit point"
        );
        assert!(
            journal_path(&hatid_dir).exists(),
            "the journal names the credential it may create"
        );
        assert!(
            !hatid_dir.join("tokens").exists(),
            "the token directory was never created"
        );

        let pending = settle(&hatid_dir, open_fake, &no_faults).expect("the restart succeeds");
        assert!(pending.is_empty(), "nothing is left pending: {pending:?}");
        assert!(!journal_path(&hatid_dir).exists(), "the journal is cleared");
        assert!(
            !hatid_dir.join("tokens").exists(),
            "a restart creates nothing"
        );
        assert_eq!(
            authoritative(
                &profile::load(&profile::config_file(&hatid_dir)).expect("config"),
                "default"
            )
            .expect("valid"),
            Vec::new()
        );
    }

    /// A removal that fails before its journal entry is dropped keeps the entry, and the next
    /// command removes the credential.
    #[test]
    fn a_failed_removal_keeps_its_entry_until_a_later_command_removes_it() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let sc = build(1, root.path());
        let result = apply(
            &sc.hatid_dir,
            open_fake,
            "default",
            &sc.change,
            &fail_first(Op::Remove),
        );
        assert!(
            result.expect("committed").is_some(),
            "a pending removal is reported"
        );
        assert!(journal_path(&sc.hatid_dir).exists());

        let pending = settle(&sc.hatid_dir, open_fake, &no_faults).expect("settle");
        assert_eq!(pending, Vec::new());
        check(&sc, Some(true), "after the next command", true);
    }

    /// A legacy journal entry that names an unscoped keyring account is refused: nothing is removed,
    /// and the global account stays for the other directories that may use it.
    #[test]
    fn a_journal_naming_a_legacy_keyring_account_is_refused() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        let other = open_fake(StoreKind::Keyring, &hatid_dir).expect("store");
        other
            .save("default", &tokens("someone-elses"))
            .expect("store");
        let text = "version = 1\n[[refs]]\nprofile = \"default\"\nstore = \"keyring\"\nkey = \"default\"\n";
        write_private(&journal_path(&hatid_dir), text);

        let err = settle(&hatid_dir, open_fake, &no_faults).expect_err("the journal is refused");
        assert!(
            failure_text(&err).contains("malformed"),
            "{}",
            failure_text(&err)
        );
        assert!(other.load("default").expect("read").is_some());
    }

    #[test]
    fn a_malformed_journal_removes_nothing() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        let store = open_fake(StoreKind::File, &hatid_dir).expect("store");
        store.save("default", &tokens("kept")).expect("store");
        write_private(&journal_path(&hatid_dir), "not = [valid");

        assert!(settle(&hatid_dir, open_fake, &no_faults).is_err());
        assert!(store.load("default").expect("read").is_some());
        assert!(
            journal_path(&hatid_dir).exists(),
            "the malformed journal is kept"
        );
    }

    /// An entry that breaks the layout rules is refused for its profile alone. Its credentials are
    /// not removed, and the other profiles in the same file work.
    #[test]
    fn an_entry_that_breaks_the_layout_rules_is_refused_for_its_profile_only() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        let text = format!(
            "[profiles.default]\nserver = \"http://localhost:8080\"\nstore = \"file\"\nlayout = 3\nslot = \"{OLD_SLOT}\"\n\
             [profiles.other]\nserver = \"http://localhost:8080\"\nstore = \"file\"\nlayout = 2\nslot = \"{OLD_SLOT}\"\n"
        );
        fs::write(profile::config_file(&hatid_dir), &text).expect("write");
        let config = profile::load(&profile::config_file(&hatid_dir)).expect("config");

        assert!(
            authoritative(&config, "default").is_err(),
            "unknown layout 3 is refused"
        );
        assert_eq!(authoritative(&config, "other").expect("valid").len(), 1);
        let refused = apply(
            &hatid_dir,
            open_fake,
            "default",
            &Change::SignedIn {
                server: server(),
                store: StoreKind::File,
                tokens: tokens("x"),
            },
            &no_faults,
        );
        assert!(refused.is_err());
        assert_eq!(
            fs::read_to_string(profile::config_file(&hatid_dir)).expect("read"),
            text,
            "nothing was written"
        );
    }

    #[test]
    fn layout_and_store_must_agree() {
        let bad = [
            // A slot without the layout is a legacy entry with a slot: refused.
            Entry {
                server: server(),
                store: Some(StoreKind::File),
                layout: None,
                slot: Some(OLD_SLOT.into()),
            },
            // A layout without a store cannot say where its sign-in is.
            Entry {
                server: server(),
                store: None,
                layout: Some(SLOT_LAYOUT),
                slot: Some(OLD_SLOT.into()),
            },
            // A slot that is not 32 lower-case hex digits.
            Entry {
                server: server(),
                store: Some(StoreKind::File),
                layout: Some(SLOT_LAYOUT),
                slot: Some("../escape".into()),
            },
            Entry {
                server: server(),
                store: Some(StoreKind::File),
                layout: Some(SLOT_LAYOUT),
                slot: Some("ABCDEF".into()),
            },
        ];
        for entry in bad {
            let mut config = Config::default();
            config.profiles.insert("default".into(), entry.clone());
            assert!(
                authoritative(&config, "default").is_err(),
                "{entry:?} must be refused"
            );
        }
        let mut config = Config::default();
        config.profiles.insert(
            "default".into(),
            Entry {
                server: server(),
                store: Some(StoreKind::File),
                layout: Some(SLOT_LAYOUT),
                slot: None,
            },
        );
        assert!(
            authoritative(&config, "default").expect("valid").is_empty(),
            "signed out"
        );
    }

    #[test]
    fn slot_keys_never_collide_with_profile_names() {
        let slot = new_slot();
        assert_eq!(slot.len(), 32);
        let key = slot_key("default", &slot);
        assert!(
            validate_profile(&key).is_err(),
            "a slot key is not a profile name"
        );
        assert!(validate_key(&key).is_ok());
        assert!(validate_key(&slot_key("default", "ABCDEF")).is_err());
        assert!(validate_profile("Work").is_err(), "upper case is refused");
    }

    #[cfg(unix)]
    #[test]
    fn dir_identity_is_one_identity_for_one_directory() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let base = root.path();
        let hatid = base.join("hatid");
        fs::create_dir_all(base.join("x")).expect("create");
        fs::create_dir_all(&hatid).expect("create");
        std::os::unix::fs::symlink(&hatid, base.join("link")).expect("link");

        let direct = dir_identity(&hatid).expect("identity");
        assert_eq!(direct.len(), 32);
        for alias in [
            base.join(".").join("hatid"),
            base.join("x").join("..").join("hatid"),
            base.join("link"),
        ] {
            assert_eq!(
                dir_identity(&alias).expect("identity"),
                direct,
                "{}",
                alias.display()
            );
        }
    }

    /// Whether `a` and `b` name one directory: the same canonical path, or the same device and inode.
    /// On a case-insensitive volume `Hatid` and `hatid` are one directory, and only this check tells
    /// that apart from two directories.
    #[cfg(unix)]
    fn names_one_directory(a: &Path, b: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b))
            && ca == cb
        {
            return true;
        }
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
            _ => false,
        }
    }

    /// Case variants of a name are distinct directories on a case-sensitive volume, and those never
    /// share an identity. On a case-insensitive volume they are one directory, which the identity
    /// contract allows to get different identities (a new sign-in, never a shared one), so nothing
    /// is compared for that case.
    #[cfg(unix)]
    #[test]
    fn case_variants_that_are_distinct_directories_never_share_an_identity() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let base = root.path();
        let upper = base.join("Hatid");
        let lower = base.join("hatid");
        fs::create_dir_all(&upper).expect("create");
        fs::create_dir_all(&lower).expect("create");
        if names_one_directory(&upper, &lower) {
            dir_identity(&upper).expect("identity");
            dir_identity(&lower).expect("identity");
            return;
        }
        assert_ne!(
            dir_identity(&upper).expect("identity"),
            dir_identity(&lower).expect("identity")
        );
    }

    /// Names that differ only in non-UTF-8 bytes are distinct directories, and never share an
    /// identity, even though they are the same after a lossy UTF-8 conversion. macOS (APFS) rejects
    /// names that are not valid UTF-8, so the test runs on Unix systems other than macOS only.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn non_utf8_names_that_differ_only_in_bytes_never_share_an_identity() {
        use std::os::unix::ffi::OsStrExt;
        let root = tempfile::tempdir().expect("a temporary directory");
        let base = root.path();
        let a = base.join(OsStr::from_bytes(b"d\xff"));
        let b = base.join(OsStr::from_bytes(b"d\xfe"));
        fs::create_dir_all(&a).expect("create");
        fs::create_dir_all(&b).expect("create");
        assert_ne!(
            dir_identity(&a).expect("identity"),
            dir_identity(&b).expect("identity"),
            "names that differ only in non-UTF-8 bytes stay distinct"
        );
    }

    #[test]
    fn dir_identity_of_a_missing_directory_is_the_one_it_gets_when_created() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid = root.path().join("not-yet").join("hatid");
        let before = dir_identity(&hatid).expect("identity before creation");
        fs::create_dir_all(&hatid).expect("create");
        assert_eq!(
            dir_identity(&hatid).expect("identity after creation"),
            before
        );
    }

    /// A dangling link in the configuration path is not a missing name: its identity would change
    /// once the target appeared. The lookup fails instead.
    #[cfg(unix)]
    #[test]
    fn a_dangling_link_in_the_path_fails_closed() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let base = root.path();
        std::os::unix::fs::symlink(base.join("missing-target"), base.join("link")).expect("link");
        assert!(dir_identity(&base.join("link").join("hatid")).is_err());
    }

    /// The journal entry for a legacy plain file credential, as an earlier change would have written it.
    /// A legacy twin of `Work` in the configuration is the case that makes its removal unsafe.
    #[cfg(unix)] // needs a case-sensitive directory for two names that differ only by case
    #[test]
    fn a_legacy_plain_removal_is_kept_while_a_legacy_case_twin_exists_after_the_slot_is_published()
    {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        #[cfg(unix)]
        set_mode(&hatid_dir, 0o755);
        // `work` has moved to a slot. `Work` is a legacy keyring entry: it names nothing in force, but
        // on a case-insensitive volume its file would be `work.json`.
        let text = format!(
            "[profiles.work]\nserver = \"http://localhost:8080\"\nstore = \"file\"\nlayout = 2\nslot = \"{OLD_SLOT}\"\n\
             [profiles.Work]\nserver = \"http://localhost:8080\"\nstore = \"keyring\"\n"
        );
        write_private(&profile::config_file(&hatid_dir), &text);
        let store = token_store(hatid_dir.join("tokens"));
        store
            .save("work", &tokens("legacy-work"))
            .expect("the legacy credential");
        write_private(
            &journal_path(&hatid_dir),
            "version = 1\n[[refs]]\nprofile = \"work\"\nstore = \"file\"\nkey = \"work\"\n",
        );

        let pending = settle(&hatid_dir, open_fake, &no_faults).expect("settle");

        assert_eq!(
            pending,
            vec![Ref {
                profile: "work".into(),
                store: StoreKind::File,
                key: "work".into()
            }],
            "the removal waits for the configuration to stop naming a case twin"
        );
        assert!(
            store.load("work").expect("read").is_some(),
            "the file is not removed"
        );
    }

    /// A journalled slot key is kept when another entry names the same key in another case: on a
    /// case-insensitive volume they are one file.
    #[test]
    fn a_journalled_slot_key_is_kept_while_another_entry_names_it_in_another_case() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir.join("tokens"));
        #[cfg(unix)]
        set_mode(&hatid_dir, 0o755);
        let text = format!(
            "[profiles.Work]\nserver = \"http://localhost:8080\"\nstore = \"file\"\nlayout = 2\nslot = \"{OLD_SLOT}\"\n"
        );
        write_private(&profile::config_file(&hatid_dir), &text);
        // `Work`'s sign-in, as its file name is spelt on disk. Only its presence matters here.
        let twin = hatid_dir
            .join("tokens")
            .join(format!("Work@{OLD_SLOT}.json"));
        fs::write(&twin, "stand-in").expect("the twin's file");
        let journalled = format!(
            "version = 1\n[[refs]]\nprofile = \"work\"\nstore = \"file\"\nkey = \"work@{OLD_SLOT}\"\n"
        );
        write_private(&journal_path(&hatid_dir), &journalled);

        let pending = settle(&hatid_dir, open_fake, &no_faults).expect("settle");

        assert_eq!(pending.len(), 1, "the entry stays pending: {pending:?}");
        assert!(twin.exists(), "the twin's file is kept");
    }

    #[cfg(unix)]
    #[test]
    fn a_journal_that_is_a_link_is_refused_and_nothing_it_names_is_removed() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        set_mode(&hatid_dir, 0o755);
        let store = open_fake(StoreKind::File, &hatid_dir).expect("store");
        store.save("default", &tokens("kept")).expect("store");
        let victim = root.path().join("victim.toml");
        write_private(&victim, LEGACY_DEFAULT_JOURNAL);
        std::os::unix::fs::symlink(&victim, journal_path(&hatid_dir)).expect("link the journal");

        let err =
            settle(&hatid_dir, open_fake, &no_faults).expect_err("a linked journal is refused");

        assert!(
            failure_text(&err).contains("is not trusted"),
            "{}",
            failure_text(&err)
        );
        assert!(
            store.load("default").expect("read").is_some(),
            "nothing was removed"
        );
        assert_eq!(
            fs::read_to_string(&victim).expect("the target"),
            LEGACY_DEFAULT_JOURNAL
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_journal_that_others_can_read_is_refused() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        set_mode(&hatid_dir, 0o755);
        let store = open_fake(StoreKind::File, &hatid_dir).expect("store");
        store.save("default", &tokens("kept")).expect("store");
        fs::write(journal_path(&hatid_dir), LEGACY_DEFAULT_JOURNAL).expect("write the journal");
        set_mode(&journal_path(&hatid_dir), 0o644);

        let err = settle(&hatid_dir, open_fake, &no_faults)
            .expect_err("a journal others can read is refused");

        assert!(
            failure_text(&err).contains("is not trusted"),
            "{}",
            failure_text(&err)
        );
        assert!(
            store.load("default").expect("read").is_some(),
            "nothing was removed"
        );
    }

    /// A directory that others can write is not trusted: nothing is removed from it and no sign-in is
    /// written into it. A directory only its owner can write is trusted as before.
    #[cfg(unix)]
    #[test]
    fn a_directory_others_can_write_is_not_trusted_to_settle_or_sign_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        set_mode(&hatid_dir, 0o755);
        let store = open_fake(StoreKind::File, &hatid_dir).expect("store");
        store.save("default", &tokens("kept")).expect("store");
        write_private(&journal_path(&hatid_dir), LEGACY_DEFAULT_JOURNAL);
        set_mode(&hatid_dir, 0o775);

        let err =
            settle(&hatid_dir, open_fake, &no_faults).expect_err("the directory is not trusted");
        assert!(
            failure_text(&err).contains("is not trusted"),
            "{}",
            failure_text(&err)
        );
        assert!(
            store.load("default").expect("read").is_some(),
            "nothing was removed"
        );

        let change = Change::SignedIn {
            server: server(),
            store: StoreKind::File,
            tokens: tokens("new"),
        };
        let err = apply(&hatid_dir, open_fake, "default", &change, &no_faults)
            .expect_err("no sign-in is written");
        assert!(
            failure_text(&err).contains("is not trusted"),
            "{}",
            failure_text(&err)
        );
        assert_eq!(
            names_in(&hatid_dir, "tokens"),
            vec!["default.json".to_owned()],
            "no credential was added"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_only_its_owner_can_write_is_trusted() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        set_mode(&hatid_dir, 0o755);
        let store = open_fake(StoreKind::File, &hatid_dir).expect("store");
        store.save("default", &tokens("old")).expect("store");
        write_private(&journal_path(&hatid_dir), LEGACY_DEFAULT_JOURNAL);

        let pending =
            settle(&hatid_dir, open_fake, &no_faults).expect("a 0755 directory is trusted");

        assert_eq!(pending, Vec::new());
        assert!(
            store.load("default").expect("read").is_none(),
            "the legacy credential is removed"
        );
    }

    /// A store that keeps its tokens but refuses every save, as the owner-only check does on a file
    /// system that cannot keep files owner-only.
    #[cfg(unix)]
    struct RefusesSaves {
        inner: Box<dyn TokenStore>,
    }

    #[cfg(unix)]
    impl TokenStore for RefusesSaves {
        fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
            self.inner.load(profile)
        }

        fn save(&self, profile: &str, _ts: &TokenSet) -> Result<(), ClientError> {
            Err(ClientError::OwnerOnlyNotEnforced {
                path: profile.to_owned(),
            })
        }

        fn delete(&self, profile: &str) -> Result<(), ClientError> {
            self.inner.delete(profile)
        }
    }

    #[cfg(unix)]
    fn open_refusing_files(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        match kind {
            StoreKind::Keyring => open_fake(kind, dir),
            StoreKind::File => Ok(Box::new(RefusesSaves {
                inner: token_store(dir.join("tokens")),
            })),
        }
    }

    /// The destination refuses the new credential. The change stops before its commit point: the old
    /// configuration and the old credential are kept, its file is not rewritten, and the next command
    /// settles the journal.
    #[cfg(unix)]
    #[test]
    fn a_destination_that_refuses_owner_only_files_keeps_the_previous_sign_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let sc = build(2, root.path());
        let old_file = sc
            .hatid_dir
            .join("tokens")
            .join(format!("{}.json", slot_key("default", OLD_SLOT)));
        let before = fs::read(&old_file).expect("the old credential's file");

        let err = apply(
            &sc.hatid_dir,
            open_refusing_files,
            "default",
            &change_for(2),
            &no_faults,
        )
        .expect_err("the save is refused");

        assert!(
            failure_text(&err).contains("owner-only"),
            "{}",
            failure_text(&err)
        );
        check(&sc, Some(false), "after the refused save", false);
        assert_eq!(
            fs::read(&old_file).expect("still there"),
            before,
            "the old token is never rewritten"
        );
        let pending =
            settle(&sc.hatid_dir, open_fake, &no_faults).expect("the next command settles");
        assert_eq!(pending, Vec::new());
        check(&sc, None, "after the next command", true);
    }

    /// Restores a directory's mode when dropped, so a failing test still lets its directory be removed.
    #[cfg(unix)]
    struct ModeGuard {
        path: PathBuf,
        mode: u32,
    }

    #[cfg(unix)]
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            set_mode(&self.path, self.mode);
        }
    }

    /// A store whose save makes the `hatid` directory read-only, so the configuration cannot be
    /// replaced: a real file-system failure, not an injected one.
    #[cfg(unix)]
    struct LocksDirAfterSave {
        inner: Box<dyn TokenStore>,
        dir: PathBuf,
    }

    #[cfg(unix)]
    impl TokenStore for LocksDirAfterSave {
        fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
            self.inner.load(profile)
        }

        fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError> {
            self.inner.save(profile, ts)?;
            set_mode(&self.dir, 0o555);
            Ok(())
        }

        fn delete(&self, profile: &str) -> Result<(), ClientError> {
            self.inner.delete(profile)
        }
    }

    #[cfg(unix)]
    fn open_locking_after_save(
        kind: StoreKind,
        dir: &Path,
    ) -> Result<Box<dyn TokenStore>, Failure> {
        match kind {
            StoreKind::Keyring => open_fake(kind, dir),
            StoreKind::File => Ok(Box::new(LocksDirAfterSave {
                inner: token_store(dir.join("tokens")),
                dir: dir.to_owned(),
            })),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_real_configuration_write_failure_keeps_the_previous_sign_in_and_the_next_command_finishes()
    {
        let root = tempfile::tempdir().expect("a temporary directory");
        let sc = build(2, root.path());
        let _restore = ModeGuard {
            path: sc.hatid_dir.clone(),
            mode: 0o755,
        };

        let result = apply(
            &sc.hatid_dir,
            open_locking_after_save,
            "default",
            &change_for(2),
            &no_faults,
        );

        assert!(result.is_err(), "the configuration cannot be replaced");
        assert!(
            fs::write(sc.hatid_dir.join("probe"), b"x").is_err(),
            "the directory is read-only for this test; running as root would not fail"
        );
        check(&sc, Some(false), "after the failed publish", false);

        set_mode(&sc.hatid_dir, 0o755);
        settle(&sc.hatid_dir, open_fake, &no_faults)
            .expect("the next command finishes the cleanup");
        check(&sc, None, "after the next command", true);
    }

    /// The exit code of a child process that stopped at its cut point.
    const ABRUPT_EXIT_CODE: i32 = 86;
    /// The environment variable that turns [`abrupt_exit_child`] into the child process.
    const ABRUPT_CHILD_ENV: &str = "HATID_ABRUPT_EXIT_CHILD";
    /// Every point of a change where a failure is injected.
    const ALL_OPS: [Op; 7] = [
        Op::JournalWrite,
        Op::DestinationSave,
        Op::ConfigSync,
        Op::ConfigPublish,
        Op::ConfigPublished,
        Op::Remove,
        Op::JournalRewrite,
    ];

    /// Runs only as a child process of [`an_abrupt_exit_at_every_cut_point_is_recovered_by_the_next_command`]:
    /// it runs the change under the real state lock, and the process exits, without unwinding, just
    /// before the named step. Under a normal test run it does nothing.
    #[test]
    fn abrupt_exit_child() {
        let Ok(spec) = std::env::var(ABRUPT_CHILD_ENV) else {
            return;
        };
        let mut parts = spec.splitn(3, '|');
        let scenario: usize = parts
            .next()
            .and_then(|text| text.parse().ok())
            .expect("a scenario");
        let dir = PathBuf::from(parts.next().expect("a directory"));
        let step = parts.next().expect("a step");
        let target = *ALL_OPS
            .iter()
            .find(|op| format!("{op:?}") == step)
            .expect("a known step");
        let _lock = StateLock::acquire(&dir).expect("the state lock");
        let die_before = |op: Op| -> Result<(), Failure> {
            if op == target {
                std::process::exit(ABRUPT_EXIT_CODE);
            }
            Ok(())
        };
        let _ = apply(
            &dir,
            open_fake,
            "default",
            &change_for(scenario),
            &die_before,
        );
    }

    /// Adds an entry that breaks the layout rules, as a hand edit might leave it.
    fn add_malformed_entry(hatid_dir: &Path, name: &str) {
        let path = profile::config_file(hatid_dir);
        let mut text = fs::read_to_string(&path).expect("read the configuration");
        let _ = write!(
            text,
            "[profiles.{name}]\nserver = \"http://localhost:8080\"\nlayout = 3\n"
        );
        fs::write(&path, text).expect("write the configuration");
    }

    /// An entry of another profile that breaks the layout rules names no credential of this one, so it
    /// does not hold back this profile's cleanup: the switch is committed and the old credential removed.
    #[test]
    fn an_unrelated_malformed_entry_does_not_block_cleanup() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let sc = build(2, root.path());
        add_malformed_entry(&sc.hatid_dir, "broken");

        let note = apply(
            &sc.hatid_dir,
            open_fake,
            "default",
            &change_for(2),
            &no_faults,
        )
        .expect("the change is committed");

        assert_eq!(note, None, "nothing is left pending");
        check(&sc, None, "after the switch", true);
    }

    /// A malformed entry whose name differs from a legacy profile only by case may name that profile's
    /// file, so the removal waits until the configuration is repaired.
    #[cfg(unix)] // needs a case-sensitive directory for two names that differ only by case
    #[test]
    fn a_malformed_case_twin_still_holds_back_a_legacy_removal() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        #[cfg(unix)]
        set_mode(&hatid_dir, 0o755);
        let text = format!(
            "[profiles.work]\nserver = \"http://localhost:8080\"\nstore = \"file\"\nlayout = 2\nslot = \"{OLD_SLOT}\"\n\
             [profiles.Work]\nserver = \"http://localhost:8080\"\nlayout = 3\n"
        );
        write_private(&profile::config_file(&hatid_dir), &text);
        let store = token_store(hatid_dir.join("tokens"));
        store
            .save("work", &tokens("legacy-work"))
            .expect("the legacy credential");
        write_private(
            &journal_path(&hatid_dir),
            "version = 1\n[[refs]]\nprofile = \"work\"\nstore = \"file\"\nkey = \"work\"\n",
        );

        let pending = settle(&hatid_dir, open_fake, &no_faults).expect("settle");

        assert_eq!(pending.len(), 1, "the removal is held back: {pending:?}");
        assert!(
            store.load("work").expect("read").is_some(),
            "the file is kept"
        );
    }

    /// A journal that is a named pipe is refused without blocking: opening a FIFO for reading waits for
    /// a writer that never comes, so the check must run on a non-blocking open.
    #[cfg(unix)]
    #[test]
    fn a_journal_that_is_a_fifo_is_refused_without_blocking() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        set_mode(&hatid_dir, 0o755);
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            journal_path(&hatid_dir),
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .expect("make the FIFO");

        let (sent, received) = std::sync::mpsc::channel();
        let dir = hatid_dir.clone();
        std::thread::spawn(move || {
            let _ = sent.send(settle(&dir, open_fake, &no_faults).map(|_| ()));
        });
        let result = received
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("settle returns without a writer for the FIFO");

        let err = result.expect_err("a FIFO is not a journal");
        assert!(
            failure_text(&err).contains("is not trusted"),
            "{}",
            failure_text(&err)
        );
    }

    fn assert_journal_holds_no_tokens(hatid_dir: &Path) {
        if let Ok(text) = fs::read_to_string(journal_path(hatid_dir)) {
            for word in ["access_token", "refresh_token", "-refresh", "id_token"] {
                assert!(
                    !text.contains(word),
                    "the journal holds a token field: {text}"
                );
            }
        }
    }

    /// The process dies at each cut point of each starting state, in its own process, under the real
    /// state lock. The disk then holds exactly one sign-in in force, with its credential, and the next
    /// command (under the lock) leaves no stray credential and no journal secret behind.
    #[test]
    fn an_abrupt_exit_at_every_cut_point_is_recovered_by_the_next_command() {
        let exe = std::env::current_exe().expect("the test binary");
        for scenario in 0..6 {
            for op in ALL_OPS {
                if scenario >= 4 && op == Op::DestinationSave {
                    continue; // A sign-out saves no credential, so this step is never reached.
                }
                let root = tempfile::tempdir().expect("a temporary directory");
                let sc = build(scenario, root.path());
                let label = format!("scenario {scenario}, exit before {op:?}");

                let status = std::process::Command::new(&exe)
                    .args([
                        "--exact",
                        "transaction::tests::abrupt_exit_child",
                        "--test-threads=1",
                        "--nocapture",
                    ])
                    .env(
                        ABRUPT_CHILD_ENV,
                        format!("{scenario}|{}|{op:?}", sc.hatid_dir.display()),
                    )
                    .status()
                    .expect("run the child process");
                assert_eq!(
                    status.code(),
                    Some(ABRUPT_EXIT_CODE),
                    "{label}: the cut point was reached"
                );

                let committed = matches!(
                    op,
                    Op::ConfigPublished | Op::ConfigSync | Op::Remove | Op::JournalRewrite
                );
                check(
                    &sc,
                    Some(committed),
                    &format!("{label}, after the exit"),
                    false,
                );
                assert_journal_holds_no_tokens(&sc.hatid_dir);

                {
                    let _lock = StateLock::acquire(&sc.hatid_dir).expect("the state lock");
                    settle(&sc.hatid_dir, open_fake, &no_faults).unwrap_or_else(|err| {
                        panic!("{label}: the next command failed: {}", failure_text(&err))
                    });
                }
                check(&sc, None, &format!("{label}, after the next command"), true);
            }
        }
    }
}
