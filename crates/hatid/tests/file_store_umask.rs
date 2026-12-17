//! The file store under a restrictive umask. The umask is process-wide, so these tests live in their
//! own test binary, run one at a time under a lock, and restore the old umask when they end.

#![cfg(all(unix, feature = "client"))]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Mutex;

use hatid::client::{FileStore, TokenSet, TokenStore};
use rustix::fs::Mode;
use time::OffsetDateTime;

static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Sets the process umask and puts the old one back when dropped, even on a panic.
struct UmaskGuard {
    old: Mode,
    _held: std::sync::MutexGuard<'static, ()>,
}

impl UmaskGuard {
    fn set(mask: u32) -> Self {
        let held = UMASK_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old = rustix::process::umask(Mode::from_bits_truncate(mask));
        Self { old, _held: held }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        rustix::process::umask(self.old);
    }
}

fn sample() -> TokenSet {
    TokenSet {
        access_token: "at-value".to_owned(),
        refresh_token: Some("rt-value".to_owned()),
        id_token: None,
        expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time"),
        scope: "openid offline_access".to_owned(),
    }
}

fn mode_of(path: &std::path::Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn first_save_under_umask_0777_makes_a_0700_directory_and_a_0600_file() {
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir = root.path().join("tokens");
    let store = FileStore::new(&dir);
    {
        let _umask = UmaskGuard::set(0o777);
        store
            .save("work", &sample())
            .expect("the first save succeeds");
        store
            .save("work", &sample())
            .expect("a second save succeeds");
        assert_eq!(store.load("work").expect("load"), Some(sample()));
    }
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(mode_of(&dir.join("work.json")), 0o600);
}

#[test]
fn nested_missing_directories_are_made_0700_under_umask_0777() {
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir = root.path().join("a").join("b").join("tokens");
    let store = FileStore::new(&dir);
    {
        let _umask = UmaskGuard::set(0o777);
        store.save("work", &sample()).expect("save");
    }
    for path in [
        root.path().join("a"),
        root.path().join("a").join("b"),
        dir.clone(),
    ] {
        assert_eq!(mode_of(&path), 0o700, "{}", path.display());
    }
    assert_eq!(store.load("work").expect("load"), Some(sample()));
}

#[test]
fn an_existing_unreadable_directory_is_repaired_to_0700() {
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir = root.path().join("tokens");
    {
        // A directory left by an earlier run under this umask has mode 000.
        let _umask = UmaskGuard::set(0o777);
        fs::create_dir(&dir).expect("create");
        assert_eq!(mode_of(&dir), 0);
    }
    let store = FileStore::new(&dir);
    store.save("work", &sample()).expect("save repairs it");
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(mode_of(&dir.join("work.json")), 0o600);
    assert_eq!(store.load("work").expect("load"), Some(sample()));
}

#[test]
fn racing_first_saves_under_umask_0777_all_succeed() {
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir = root.path().join("tokens");
    let _umask = UmaskGuard::set(0o777);
    for round in 0..300 {
        let _ = fs::remove_dir_all(&dir);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = ["one", "two"]
            .into_iter()
            .map(|profile| {
                let barrier = barrier.clone();
                let dir = dir.clone();
                std::thread::spawn(move || {
                    let store = FileStore::new(dir);
                    barrier.wait();
                    store.save(profile, &sample())
                })
            })
            .collect();
        for handle in handles {
            handle
                .join()
                .expect("thread")
                .unwrap_or_else(|err| panic!("round {round}: {err}"));
        }
        assert_eq!(mode_of(&dir), 0o700, "round {round}");
        let mut names: Vec<_> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["one.json", "two.json"], "round {round}");
        for name in names {
            let path = dir.join(name);
            assert_eq!(mode_of(&path), 0o600);
            let json = fs::read(&path).expect("read");
            serde_json::from_slice::<TokenSet>(&json).expect("valid JSON");
        }
    }
}

#[test]
fn a_pre_existing_mode_000_leaf_is_repaired_by_save() {
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir = root.path().join("tokens");
    fs::create_dir(&dir).expect("create");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let store = FileStore::new(&dir);
    store.save("work", &sample()).expect("save repairs it");
    assert_eq!(mode_of(&dir), 0o700);
    assert_eq!(mode_of(&dir.join("work.json")), 0o600);
    assert_eq!(store.load("work").expect("load"), Some(sample()));
}

#[test]
fn a_readable_existing_leaf_is_tightened_to_0700_by_save() {
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir = root.path().join("tokens");
    fs::create_dir(&dir).expect("create");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    FileStore::new(&dir).save("work", &sample()).expect("save");
    assert_eq!(mode_of(&dir), 0o700);
}
