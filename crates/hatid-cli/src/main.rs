//! Command-line client for hatid.
//!
//! Exit codes: 0 on success, 1 for any error, 2 when the profile has no stored sign-in.

mod binding;
mod commands;
mod display;
mod lock;
mod profile;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hatid::client::{ClientError, FileStore, KeyringStore, TokenStore, keyring_available};

use crate::profile::StoreKind;

/// Command-line client for hatid.
#[derive(Parser)]
#[command(name = "hatid", version, about)]
struct Cli {
    /// The profile to use: its server, and its stored sign-in.
    #[arg(long, global = true, default_value = "default")]
    profile: String,
    /// Print results as JSON on stdout. Tokens are never printed.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in through the browser. Saves the sign-in and the server for the profile. `--server`
    /// is required on every login; the saved server is used by the other commands.
    Login {
        /// The hatid server, such as `https://id.example.test`
        #[arg(long)]
        server: String,
    },
    /// Delete the stored sign-in for the profile. The saved server is kept.
    Logout,
    /// Show the signed-in user.
    Whoami,
    /// Manage users. Requires an administrator's sign-in.
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// List the users.
    List,
    /// Create a user.
    Add {
        /// The login name for the new user.
        username: String,
        /// The email address.
        #[arg(long)]
        email: Option<String>,
        /// The display name.
        #[arg(long)]
        name: Option<String>,
    },
}

/// Why a command stopped. `NotSignedIn` exits 2, and `Error` exits 1.
#[derive(Debug)]
pub enum Failure {
    NotSignedIn,
    Error(String),
}

impl From<ClientError> for Failure {
    fn from(err: ClientError) -> Self {
        Self::Error(err.to_string())
    }
}

impl From<profile::ConfigError> for Failure {
    fn from(err: profile::ConfigError) -> Self {
        Self::Error(err.to_string())
    }
}

/// What every command shares: the profile, the output mode, the `hatid` directory with its
/// configuration and lock, and the store that holds the sign-in.
pub struct Context {
    pub profile: String,
    pub json: bool,
    pub hatid_dir: PathBuf,
    pub config_file: PathBuf,
    /// The store the profile's tokens are read from. For a login this is only a stand-in that
    /// checks the profile name: a login chooses its destination under the lock, in
    /// [`commands::login::commit_sign_in`].
    pub store: Box<dyn TokenStore>,
    /// Whether `HATID_TOKEN_STORE=file` is set.
    pub env_file: bool,
    /// Opens a store of a given kind. Logout and login use it to reach stores other than `store`.
    /// A function pointer, so tests can supply fakes.
    pub open: StoreOpener,
    /// Whether the OS credential store works right now. Only a login that has to choose a store
    /// calls it, and only under the lock.
    pub probe: fn() -> bool,
}

/// Opens the token store of a kind, with `hatid_dir` as the `hatid` directory.
pub type StoreOpener = fn(StoreKind, &std::path::Path) -> Box<dyn TokenStore>;

/// Which token store a run uses.
///
/// - `HATID_TOKEN_STORE=file` forces the file store.
/// - Otherwise the store the profile recorded is used, and nothing else. It never probes and never
///   falls back, so a keyring that is unavailable is an error instead of a view of another store's
///   tokens.
/// - A profile with no recorded store (a new or legacy profile) uses the OS credential store if
///   it works right now, otherwise the file store. A login records that choice.
///
/// A login calls this under the profile lock, at commit time, so the answer matches the
/// configuration and the keyring as they are then.
pub(crate) fn choose_store_kind(
    env_file: bool,
    recorded: Option<StoreKind>,
    keyring_works: impl FnOnce() -> bool,
) -> StoreKind {
    if env_file {
        return StoreKind::File;
    }
    match recorded {
        Some(kind) => kind,
        None if keyring_works() => StoreKind::Keyring,
        None => StoreKind::File,
    }
}

fn open_store(kind: StoreKind, hatid_dir: &std::path::Path) -> Box<dyn TokenStore> {
    match kind {
        StoreKind::Keyring => Box::new(KeyringStore),
        StoreKind::File => Box::new(FileStore::new(hatid_dir.join("tokens"))),
    }
}

impl Context {
    /// The context for this run, with the token store chosen by [`choose_store_kind`]. The
    /// configuration is read first, so a malformed file stops the command before any token is
    /// touched.
    fn new(cli: &Cli) -> Result<Self, Failure> {
        let config_dir = dirs::config_dir().ok_or_else(|| {
            Failure::Error("cannot determine the configuration directory".to_owned())
        })?;
        let hatid_dir = config_dir.join("hatid");
        let config_file = profile::config_file(&hatid_dir);
        let config = profile::load(&config_file)?;
        let env_file = std::env::var("HATID_TOKEN_STORE").is_ok_and(|v| v == "file");
        let recorded = profile::store_for(&config, &cli.profile);
        // A login resolves its store later, under the lock. Nothing is probed here for it.
        let kind = if matches!(cli.command, Command::Login { .. }) {
            StoreKind::File
        } else {
            choose_store_kind(env_file, recorded, keyring_available)
        };
        Ok(Self {
            profile: cli.profile.clone(),
            json: cli.json,
            config_file,
            store: open_store(kind, &hatid_dir),
            env_file,
            open: open_store,
            probe: keyring_available,
            hatid_dir,
        })
    }
}

async fn run(cli: Cli) -> Result<(), Failure> {
    let ctx = Context::new(&cli)?;
    match cli.command {
        Command::Login { server } => commands::login::run(&ctx, &server).await,
        Command::Logout => commands::logout::run(&ctx),
        Command::Whoami => commands::whoami::run(&ctx).await,
        Command::User {
            command: UserCommand::List,
        } => commands::user::list(&ctx).await,
        Command::User {
            command:
                UserCommand::Add {
                    username,
                    email,
                    name,
                },
        } => commands::user::add(&ctx, username, email, name).await,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::NotSignedIn) => {
            eprintln!("Not signed in. Run: hatid login --server <url>");
            ExitCode::from(2)
        }
        Err(Failure::Error(message)) => {
            eprintln!("error: {}", display::escape_control(&message));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(works: bool) -> impl FnOnce() -> bool {
        move || works
    }

    #[test]
    fn the_environment_forces_the_file_store_without_probing() {
        for recorded in [None, Some(StoreKind::Keyring), Some(StoreKind::File)] {
            let kind = choose_store_kind(true, recorded, || {
                panic!("the keyring is not probed when the file store is forced")
            });
            assert_eq!(kind, StoreKind::File);
        }
    }

    #[test]
    fn a_recorded_store_is_used_whatever_the_keyring_does() {
        for works in [true, false] {
            assert_eq!(
                choose_store_kind(false, Some(StoreKind::File), probe(works)),
                StoreKind::File,
                "a file profile is not hidden by a keyring that works"
            );
            assert_eq!(
                choose_store_kind(false, Some(StoreKind::Keyring), probe(works)),
                StoreKind::Keyring,
                "a keyring profile never falls back to files"
            );
        }
        let kind = choose_store_kind(false, Some(StoreKind::File), || {
            panic!("a recorded store is not probed")
        });
        assert_eq!(kind, StoreKind::File);
    }

    #[test]
    fn a_profile_with_no_recorded_store_chooses_by_probing() {
        assert_eq!(
            choose_store_kind(false, None, probe(true)),
            StoreKind::Keyring
        );
        assert_eq!(
            choose_store_kind(false, None, probe(false)),
            StoreKind::File
        );
    }
}
