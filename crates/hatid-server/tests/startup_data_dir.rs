//! Startup of the real `hatid-server` binary, under a restrictive umask set in a child shell. The
//! data directory and the master key are the subjects. The database is a file created by this
//! test outside the data directory, so the umask does not decide whether SQLite can open it.
//!
//! The server's output is discarded: a first start prints a setup link, and the master key must
//! never reach test output.
//!
//! Most tests here pre-create the database file, so the umask does not decide whether SQLite can
//! open it. The tests whose name says "default database" use the default SQLite URL instead: the
//! server creates `hatid.db` in the data directory itself, and it must be owner-only.

#![cfg(unix)]

use std::fs;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_hatid-server");
const TIMEOUT: Duration = Duration::from_secs(60);

/// A running server, killed when dropped so a failed assertion never leaves it behind.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `hatid-server` with `args` under `umask`, and with only the given variables. The shell is
/// `sh`, which sets the umask and then replaces itself with the server.
fn start(umask: &str, args: &[&str], env: &[(&str, String)]) -> Server {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg("umask \"$1\" && shift && exec \"$0\" \"$@\"")
        .arg(BIN)
        .arg(umask)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (name, value) in env {
        cmd.env(name, value);
    }
    Server(cmd.spawn().expect("start hatid-server"))
}

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind a loopback port")
        .local_addr()
        .expect("bound address")
}

/// The variables for one server: the data directory, the listen address, the issuer and a database
/// file the test has already created with owner-only access.
struct Setup {
    data_dir: PathBuf,
    addr: SocketAddr,
    env: Vec<(&'static str, String)>,
}

impl Setup {
    fn new(root: &Path, data_dir: PathBuf) -> Self {
        let db_dir = root.join("db");
        fs::create_dir(&db_dir).expect("database directory");
        let db = db_dir.join("hatid.db");
        fs::File::create(&db).expect("database file");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).expect("database mode");
        let addr = free_addr();
        let env = vec![
            ("HATID_DATA_DIR", data_dir.display().to_string()),
            ("HATID_LISTEN", addr.to_string()),
            ("HATID_ISSUER", format!("http://localhost:{}", addr.port())),
            (
                "HATID_DATABASE_URL",
                format!("sqlite://{}?mode=rw", db.display()),
            ),
        ];
        Self {
            data_dir,
            addr,
            env,
        }
    }

    /// The same server settings, with the data directory replaced.
    fn in_data_dir(&self, data_dir: PathBuf) -> Self {
        let env = self
            .env
            .iter()
            .map(|(name, value)| {
                if *name == "HATID_DATA_DIR" {
                    (*name, data_dir.display().to_string())
                } else {
                    (*name, value.clone())
                }
            })
            .collect();
        Self {
            data_dir,
            addr: self.addr,
            env,
        }
    }

    /// Settings with no database URL, so the server uses the default `data_dir/hatid.db`.
    fn default_database(data_dir: PathBuf) -> Self {
        let addr = free_addr();
        let env = vec![
            ("HATID_DATA_DIR", data_dir.display().to_string()),
            ("HATID_LISTEN", addr.to_string()),
            ("HATID_ISSUER", format!("http://localhost:{}", addr.port())),
        ];
        Self {
            data_dir,
            addr,
            env,
        }
    }

    fn with_env_key(mut self, key: &str) -> Self {
        self.env.push(("HATID_MASTER_KEY", key.to_owned()));
        self
    }

    fn start(&self, umask: &str, args: &[&str]) -> Server {
        start(umask, args, &self.env)
    }
}

/// Waits until the server accepts connections. A server that exits first gives its status.
fn wait_listening(server: &mut Server, addr: SocketAddr) -> Result<(), ExitStatus> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = server.0.try_wait().expect("poll the server") {
            return Err(status);
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        assert!(
            Instant::now() < deadline,
            "the server did not start listening"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits for a command to exit, and returns its status.
fn wait_exit(server: &mut Server) -> ExitStatus {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = server.0.try_wait().expect("poll the process") {
            return status;
        }
        assert!(Instant::now() < deadline, "the process did not exit");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

/// Whether this process can read a directory its owner has closed. A root process can, so the
/// tests that rely on that check are skipped there.
fn can_read_anyway(dir: &Path) -> bool {
    fs::File::open(dir).is_ok()
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[test]
fn serve_under_restrictive_umasks_creates_owner_only_data_dir_and_key() {
    for umask in ["0777", "0477", "0277", "0000"] {
        let root = tempfile::tempdir().expect("temp dir");
        let data_dir = root.path().join("a").join("b").join("data");
        let setup = Setup::new(root.path(), data_dir.clone());
        let mut server = setup.start(umask, &[]);
        wait_listening(&mut server, setup.addr)
            .unwrap_or_else(|status| panic!("umask {umask}: serve exited with {status}"));
        for dir in [
            root.path().join("a"),
            root.path().join("a").join("b"),
            data_dir.clone(),
        ] {
            assert_eq!(mode_of(&dir), 0o700, "umask {umask}: {}", dir.display());
        }
        assert_eq!(
            mode_of(&data_dir.join("master.key")),
            0o600,
            "umask {umask}"
        );
    }
}

/// The serving lease file is created owner-only under any umask, and a restart opens it without changing
/// its mode. Under umask 0777 a lease created with the umask applied would be unopenable by its owner.
#[test]
fn serve_under_umask_0777_pins_the_lease_file_owner_only_across_a_restart() {
    let root = tempfile::tempdir().expect("temp dir");
    let data_dir = root.path().join("a").join("data");
    let setup = Setup::default_database(data_dir.clone());
    let lease = data_dir.join("hatid.db-hatid-lease");

    let mut first = setup.start("0777", &[]);
    wait_listening(&mut first, setup.addr).expect("first start under umask 0777");
    assert_eq!(mode_of(&lease), 0o600, "a fresh lease file is owner-only");
    drop(first);

    let mut second = setup.start("0777", &[]);
    wait_listening(&mut second, setup.addr).expect("restart under umask 0777 opens the lease");
    assert_eq!(
        mode_of(&lease),
        0o600,
        "a restart leaves the existing lease file's mode alone"
    );
}

#[test]
fn serve_again_after_a_restart_reads_the_same_key_under_umask_0777() {
    let root = tempfile::tempdir().expect("temp dir");
    let setup = Setup::new(root.path(), root.path().join("a").join("data"));
    let mut first = setup.start("0777", &[]);
    wait_listening(&mut first, setup.addr).expect("first start");
    drop(first);
    let key_before = fs::read(setup.data_dir.join("master.key")).expect("key file");

    let mut second = setup.start("0777", &[]);
    wait_listening(&mut second, setup.addr).expect("restart reads the key");
    assert_eq!(
        fs::read(setup.data_dir.join("master.key")).expect("key file"),
        key_before,
        "the key is kept"
    );
}

#[test]
fn serve_with_env_key_under_umask_0777_prepares_the_directory_and_writes_no_key_file() {
    let root = tempfile::tempdir().expect("temp dir");
    let data_dir = root.path().join("a").join("data");
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let setup = Setup::new(root.path(), data_dir.clone()).with_env_key(key);
    let mut server = setup.start("0777", &[]);
    wait_listening(&mut server, setup.addr).expect("serve with an env key");
    assert_eq!(mode_of(&root.path().join("a")), 0o700);
    assert_eq!(mode_of(&data_dir), 0o700);
    assert!(
        !data_dir.join("master.key").exists(),
        "no key file with an env key"
    );
}

#[test]
fn an_invalid_env_key_exits_before_anything_is_created() {
    let root = tempfile::tempdir().expect("temp dir");
    let data_dir = root.path().join("a").join("data");
    let setup = Setup::new(root.path(), data_dir.clone()).with_env_key("not base64!");
    let mut server = setup.start("0777", &[]);
    let status = wait_exit(&mut server);
    assert!(!status.success(), "a bad env key must fail startup");
    assert!(
        !root.path().join("a").exists(),
        "a bad key creates no directory"
    );
}

#[test]
fn an_unopenable_parent_fails_startup_and_still_fails_on_retry() {
    let root = tempfile::tempdir().expect("temp dir");
    let parent = root.path().join("parent");
    fs::create_dir(&parent).expect("parent");
    set_mode(&parent, 0o300);
    if can_read_anyway(&parent) {
        set_mode(&parent, 0o700);
        eprintln!("skipped: the directory permission is not enforced (running as root)");
        return;
    }
    let data_dir = parent.join("data");
    let setup = Setup::new(root.path(), data_dir.clone());

    let mut first = setup.start("0777", &[]);
    let status = wait_exit(&mut first);
    assert!(!status.success(), "the first start must fail");
    drop(first);

    // The first start made nothing, so the retry starts from nothing. It must still fail, and must
    // not report a directory durable that it cannot sync.
    let mut retry = setup.start("0777", &[]);
    let status = wait_exit(&mut retry);
    assert!(
        !status.success(),
        "a retry while the parent is unopenable must fail"
    );
    drop(retry);
    assert!(
        !data_dir.exists(),
        "nothing is made under the closed parent"
    );

    set_mode(&parent, 0o700);
    let mut repaired = setup.start("0777", &[]);
    wait_listening(&mut repaired, setup.addr)
        .expect("startup succeeds once the parent is openable");
    assert_eq!(mode_of(&data_dir.join("master.key")), 0o600);
}

/// A data directory whose parent is shared and writable by others, and not sticky, is refused
/// before anything is made in it, under a restrictive umask. Another user could swap the new
/// directory's entry before its mode is changed by name.
#[test]
fn an_untrusted_parent_refuses_startup_and_makes_nothing() {
    let root = tempfile::tempdir().expect("temp dir");
    let parent = root.path().join("parent");
    fs::create_dir(&parent).expect("parent");
    set_mode(&parent, 0o777);
    let data_dir = parent.join("data");
    let setup = Setup::new(root.path(), data_dir.clone());

    let mut server = setup.start("0777", &[]);
    let status = wait_exit(&mut server);
    assert!(!status.success(), "an untrusted parent must fail startup");
    assert!(
        !data_dir.exists(),
        "nothing is made in the untrusted parent"
    );
    assert_eq!(
        mode_of(&parent),
        0o777,
        "the untrusted parent is not changed"
    );
}

/// `setup-link` prepares the data directory before it reads the database. On a fresh data
/// directory there is no tenant yet, so it then stops with `NotBootstrapped`, which is what the
/// captured error must say. The error text is not secret, and nothing is printed.
#[test]
fn setup_link_before_bootstrap_prepares_the_nested_data_dir_first() {
    let root = tempfile::tempdir().expect("temp dir");
    let data_dir = root.path().join("a").join("b").join("data");
    let setup = Setup::new(root.path(), data_dir.clone());
    let stderr_file = fs::File::create(root.path().join("stderr.txt")).expect("stderr file");
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg("umask \"$1\" && shift && exec \"$0\" \"$@\"")
        .arg(BIN)
        .arg("0777")
        .arg("setup-link")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_file);
    for (name, value) in &setup.env {
        cmd.env(name, value);
    }
    let mut child = Server(cmd.spawn().expect("start setup-link"));
    let status = wait_exit(&mut child);
    assert!(
        !status.success(),
        "a fresh data directory has no tenant to link"
    );
    drop(child);
    let stderr = fs::read_to_string(root.path().join("stderr.txt")).expect("stderr");
    assert!(
        stderr.contains("no default tenant exists"),
        "stderr did not name the bootstrap step"
    );
    assert_eq!(mode_of(&root.path().join("a")), 0o700);
    assert_eq!(mode_of(&root.path().join("a").join("b")), 0o700);
    assert_eq!(mode_of(&data_dir), 0o700);
}

/// After a bootstrap under umask `0777`, `setup-link` succeeds on the same nested data directory.
#[test]
fn setup_link_after_bootstrap_under_umask_0777_succeeds() {
    let root = tempfile::tempdir().expect("temp dir");
    let data_dir = root.path().join("a").join("b").join("data");
    let setup = Setup::new(root.path(), data_dir);
    let mut server = setup.start("0777", &[]);
    wait_listening(&mut server, setup.addr).expect("bootstrap");
    drop(server);
    let mut link = setup.start("0777", &["setup-link"]);
    let status = wait_exit(&mut link);
    assert!(status.success(), "setup-link exits with {status}");
}

/// A missing component before `..` in the data directory path is made the way the OS resolves it:
/// `trusted/missing/../data` is `trusted/data`, as before the data directory code checked the path.
#[test]
fn startup_through_a_missing_component_before_a_parent_component_creates_the_data_dir() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    fs::create_dir(&trusted).expect("trusted parent");
    set_mode(&trusted, 0o700);
    let data_dir = trusted.join("missing").join("..").join("data");
    let setup = Setup::new(root.path(), data_dir);
    let mut server = setup.start("0777", &[]);
    wait_listening(&mut server, setup.addr)
        .expect("startup succeeds through a missing component and ..");
    assert_eq!(mode_of(&trusted.join("data")), 0o700);
    assert_eq!(mode_of(&trusted.join("data").join("master.key")), 0o600);
}

/// A regular file where the data directory should be is refused by startup, with an env key, so
/// that no key file is involved. The file is left as it was.
#[test]
fn startup_with_a_regular_file_as_the_data_dir_fails_and_changes_nothing() {
    let root = tempfile::tempdir().expect("temp dir");
    let file = root.path().join("not-a-dir");
    fs::write(&file, b"keep").expect("file");
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let setup = Setup::new(root.path(), file.clone()).with_env_key(key);
    let mut server = setup.start("0777", &[]);
    match wait_listening(&mut server, setup.addr) {
        Ok(()) => panic!("startup served from a regular file"),
        Err(status) => assert!(!status.success(), "a regular file must fail startup"),
    }
    assert_eq!(fs::read(&file).expect("file"), b"keep");
}

/// `setup-link` refuses a regular file as its data directory, even though the database is elsewhere
/// and already bootstrapped. Nothing is linked from it.
#[test]
fn setup_link_with_a_regular_file_as_the_data_dir_fails() {
    let root = tempfile::tempdir().expect("temp dir");
    let data_dir = root.path().join("a").join("data");
    let setup = Setup::new(root.path(), data_dir);
    let mut server = setup.start("0777", &[]);
    wait_listening(&mut server, setup.addr).expect("bootstrap");
    drop(server);

    let file = root.path().join("not-a-dir");
    fs::write(&file, b"keep").expect("file");
    let mut link = setup
        .in_data_dir(file.clone())
        .start("0777", &["setup-link"]);
    let status = wait_exit(&mut link);
    assert!(!status.success(), "setup-link must refuse a regular file");
    assert_eq!(fs::read(&file).expect("file"), b"keep");
}

/// After a missing component and `..`, an existing symbolic link in the data directory path is
/// followed, so the server starts with its data directory behind the link's target.
#[test]
fn startup_through_a_missing_component_then_an_existing_symlink_follows_the_link() {
    let root = tempfile::tempdir().expect("temp dir");
    let trusted = root.path().join("trusted");
    let target = root.path().join("target");
    fs::create_dir(&trusted).expect("trusted parent");
    fs::create_dir(&target).expect("target");
    set_mode(&trusted, 0o700);
    set_mode(&target, 0o700);
    std::os::unix::fs::symlink(&target, trusted.join("link")).expect("symlink");
    let data_dir = trusted.join("missing").join("..").join("link").join("data");
    let setup = Setup::new(root.path(), data_dir);
    let mut server = setup.start("0777", &[]);
    wait_listening(&mut server, setup.addr).expect("startup follows the symlink after ..");
    assert_eq!(mode_of(&target.join("data")), 0o700);
    assert_eq!(mode_of(&target.join("data").join("master.key")), 0o600);
}

/// The two ways the master key can be supplied. `None` keeps the key file in the data directory.
const KEY_SOURCES: [Option<&str>; 2] = [None, Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")];

/// Every file of the default database, and its SQLite sidecars, that exists now, is owner-only.
fn assert_default_database_owner_only(data_dir: &Path, context: &str) {
    for name in [
        "hatid.db",
        "hatid.db-wal",
        "hatid.db-shm",
        "hatid.db-journal",
    ] {
        let path = data_dir.join(name);
        if path.exists() {
            assert_eq!(mode_of(&path), 0o600, "{context}: {name} is owner-only");
        }
    }
    assert!(
        data_dir.join("hatid.db").exists(),
        "{context}: the default database was created"
    );
}

/// The default database is created in the data directory under restrictive and ordinary umasks,
/// with either key source. The server then serves, and a restart, which opens the same file again,
/// also serves.
#[test]
fn serve_creates_an_owner_only_default_database_under_every_umask_and_key_source() {
    for umask in ["0777", "0477", "0277", "0000", "0022"] {
        for key in KEY_SOURCES {
            let root = tempfile::tempdir().expect("temp dir");
            let data_dir = root.path().join("a").join("data");
            let setup = Setup::default_database(data_dir.clone());
            let setup = match key {
                Some(key) => setup.with_env_key(key),
                None => setup,
            };
            let context = format!("umask {umask}, env key {}", key.is_some());

            let mut first = setup.start(umask, &[]);
            wait_listening(&mut first, setup.addr)
                .unwrap_or_else(|status| panic!("{context}: serve exited with {status}"));
            assert_default_database_owner_only(&data_dir, &context);
            drop(first);

            let mut second = setup.start(umask, &[]);
            wait_listening(&mut second, setup.addr)
                .unwrap_or_else(|status| panic!("{context}: restart exited with {status}"));
            assert_default_database_owner_only(&data_dir, &context);
        }
    }
}

/// `setup-link` on a fresh data directory creates the default database before it stops for lack of
/// a tenant. The database is owner-only, whatever the umask.
#[test]
fn setup_link_on_a_fresh_data_dir_creates_an_owner_only_default_database() {
    for umask in ["0777", "0022"] {
        let root = tempfile::tempdir().expect("temp dir");
        let data_dir = root.path().join("a").join("data");
        let setup = Setup::default_database(data_dir.clone());
        let stderr_file = fs::File::create(root.path().join("stderr.txt")).expect("stderr file");
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("umask \"$1\" && shift && exec \"$0\" \"$@\"")
            .arg(BIN)
            .arg(umask)
            .arg("setup-link")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_file);
        for (name, value) in &setup.env {
            cmd.env(name, value);
        }
        let mut child = Server(cmd.spawn().expect("start setup-link"));
        let status = wait_exit(&mut child);
        drop(child);
        assert!(!status.success(), "umask {umask}: no tenant to link yet");
        let stderr = fs::read_to_string(root.path().join("stderr.txt")).expect("stderr");
        assert!(
            stderr.contains("no default tenant exists"),
            "umask {umask}: stderr did not name the bootstrap step"
        );
        assert_default_database_owner_only(&data_dir, &format!("umask {umask}"));
    }
}

/// After a bootstrap through the default database, `setup-link` opens the same file and succeeds,
/// under restrictive and ordinary umasks and with either key source.
#[test]
fn setup_link_after_bootstrap_with_the_default_database_succeeds_under_every_key_source() {
    for umask in ["0777", "0022"] {
        for key in KEY_SOURCES {
            let root = tempfile::tempdir().expect("temp dir");
            let data_dir = root.path().join("a").join("b").join("data");
            let setup = Setup::default_database(data_dir.clone());
            let setup = match key {
                Some(key) => setup.with_env_key(key),
                None => setup,
            };
            let context = format!("umask {umask}, env key {}", key.is_some());
            let mut server = setup.start(umask, &[]);
            wait_listening(&mut server, setup.addr)
                .unwrap_or_else(|status| panic!("{context}: bootstrap exited with {status}"));
            drop(server);
            let mut link = setup.start(umask, &["setup-link"]);
            let status = wait_exit(&mut link);
            assert!(
                status.success(),
                "{context}: setup-link exits with {status}"
            );
            assert_default_database_owner_only(&data_dir, &context);
        }
    }
}
