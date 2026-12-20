//! The data directory helpers, called directly. The real binary under `startup_data_dir.rs` covers
//! startup and `setup-link`.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use hatid_server::data_dir;

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// A directory this test owns, owner-only, so that it is a trusted parent.
fn trusted_dir(path: &Path) {
    fs::create_dir_all(path).expect("directory");
    set_mode(path, 0o700);
}

#[test]
fn ordinary_missing_path_is_made_owner_only() {
    let root = tempfile::tempdir().expect("temp dir");
    let data = root.path().join("a").join("b").join("data");
    data_dir::create(&data).expect("create");
    for dir in [
        root.path().join("a"),
        root.path().join("a").join("b"),
        data.clone(),
    ] {
        assert_eq!(mode_of(&dir), 0o700, "{}", dir.display());
    }
}

/// `trusted/missing/../data` is made the way the OS resolves it: `trusted/missing` is made on the
/// way, and `..` leads back to `trusted`, so the data directory is `trusted/data`.
#[test]
fn missing_component_before_a_parent_component_is_made_as_the_os_resolves_it() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    trusted_dir(&trusted);
    let path = trusted.join("missing").join("..").join("data");
    data_dir::create(&path).expect("create through a missing component and ..");
    assert_eq!(mode_of(&trusted.join("missing")), 0o700);
    assert_eq!(mode_of(&trusted.join("data")), 0o700);
}

/// An existing symbolic link followed by `..` resolves through the link's target, as the OS does.
/// Collapsing the text would put the data directory in the root instead.
#[test]
fn existing_symlink_followed_by_a_parent_component_resolves_through_its_target() {
    let root = tempfile::tempdir().expect("temp dir");
    let elsewhere = root.path().join("elsewhere");
    let target = elsewhere.join("inner");
    trusted_dir(&target);
    symlink(&target, root.path().join("link")).expect("symlink");
    data_dir::create(&root.path().join("link").join("..").join("data")).expect("create");
    assert_eq!(mode_of(&elsewhere.join("data")), 0o700);
    assert!(
        !root.path().join("data").exists(),
        "the path text must not be collapsed"
    );
}

#[test]
fn existing_symlink_to_a_directory_is_valid_and_its_target_keeps_its_mode() {
    let root = tempfile::tempdir().expect("temp dir");
    let real = root.path().join("real");
    fs::create_dir(&real).expect("directory");
    set_mode(&real, 0o755);
    let link = root.path().join("link");
    symlink(&real, &link).expect("symlink");
    data_dir::create(&link).expect("an existing symlink to a directory is valid");
    data_dir::prepare(&link).expect("prepare accepts it too");
    assert_eq!(mode_of(&real), 0o755, "the target is not changed");
}

#[test]
fn existing_regular_file_is_refused_by_create_and_prepare() {
    let root = tempfile::tempdir().expect("temp dir");
    let file = root.path().join("not-a-dir");
    fs::write(&file, b"keep").expect("file");
    let mode = mode_of(&file);

    assert!(
        data_dir::create(&file).is_err(),
        "create must refuse a file"
    );
    assert!(
        data_dir::prepare(&file).is_err(),
        "prepare must refuse a file"
    );
    assert!(
        data_dir::create(&file.join("sub")).is_err(),
        "a path under a file is refused"
    );
    assert_eq!(fs::read(&file).expect("file"), b"keep");
    assert_eq!(mode_of(&file), mode, "the file is not changed");
}

#[test]
fn existing_symlink_to_a_regular_file_is_refused() {
    let root = tempfile::tempdir().expect("temp dir");
    let file = root.path().join("not-a-dir");
    fs::write(&file, b"keep").expect("file");
    let link = root.path().join("link");
    symlink(&file, &link).expect("symlink");
    assert!(data_dir::create(&link).is_err(), "create must refuse it");
    assert!(data_dir::prepare(&link).is_err(), "prepare must refuse it");
}

/// After a missing component and `..`, an existing symbolic link is followed as the OS follows it:
/// `trusted/missing/../link/data` is `target/data`, and the link is not changed.
#[test]
fn missing_component_then_parent_then_existing_symlink_follows_the_link() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    let target = root.path().join("target");
    trusted_dir(&trusted);
    trusted_dir(&target);
    let link = trusted.join("link");
    symlink(&target, &link).expect("symlink");

    data_dir::create(&trusted.join("missing").join("..").join("link").join("data"))
        .expect("an existing symlink after .. is followed");
    assert_eq!(mode_of(&target.join("data")), 0o700);
    assert!(!trusted.join("data").exists(), "the link is not collapsed");
    assert!(
        fs::symlink_metadata(&link)
            .expect("link")
            .file_type()
            .is_symlink(),
        "the link is not replaced"
    );
    assert_eq!(mode_of(&target), 0o700, "the target keeps its mode");
}

/// After a missing component and `..`, an existing directory that is readable but not writable is
/// accepted as it is, with no chmod. Nothing is made in it, so the path is accepted.
#[test]
fn missing_component_then_parent_then_existing_read_only_dir_is_accepted_unchanged() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    trusted_dir(&trusted);
    let read_only = trusted.join("existing-ro-dir");
    fs::create_dir(&read_only).expect("directory");
    set_mode(&read_only, 0o555);

    data_dir::create(&trusted.join("missing").join("..").join("existing-ro-dir"))
        .expect("an existing read-only directory after .. is accepted");
    assert_eq!(mode_of(&read_only), 0o555, "the directory is not chmodded");
    set_mode(&read_only, 0o700);
}

/// After a missing component and `..`, an existing regular file is refused, and left unchanged.
#[test]
fn missing_component_then_parent_then_existing_regular_file_is_refused() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    trusted_dir(&trusted);
    let file = trusted.join("not-a-dir");
    fs::write(&file, b"keep").expect("file");
    let mode = mode_of(&file);

    assert!(
        data_dir::create(&trusted.join("missing").join("..").join("not-a-dir")).is_err(),
        "a regular file after .. is refused"
    );
    assert_eq!(fs::read(&file).expect("file"), b"keep");
    assert_eq!(mode_of(&file), mode);
}

/// After a missing component and `..`, a dangling symbolic link is refused, and its target is not
/// made through it.
#[test]
fn missing_component_then_parent_then_dangling_symlink_is_refused_and_not_followed() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    trusted_dir(&trusted);
    let nowhere = root.path().join("nowhere");
    symlink(&nowhere, trusted.join("dangling")).expect("symlink");

    assert!(
        data_dir::create(
            &trusted
                .join("missing")
                .join("..")
                .join("dangling")
                .join("data")
        )
        .is_err(),
        "a dangling link after .. is refused"
    );
    assert!(!nowhere.exists(), "the link's target is not made");
}
