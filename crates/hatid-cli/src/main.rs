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
use hatid::client::{ClientError, FileStore, TokenStore, default_store};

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
    pub store: Box<dyn TokenStore>,
}

impl Context {
    /// The context for this run. `HATID_TOKEN_STORE=file` keeps tokens in a file under the
    /// `hatid` directory. Otherwise the OS credential store is used, with a file fallback.
    fn new(cli: &Cli) -> Result<Self, Failure> {
        let config_dir = dirs::config_dir().ok_or_else(|| {
            Failure::Error("cannot determine the configuration directory".to_owned())
        })?;
        let hatid_dir = config_dir.join("hatid");
        let store: Box<dyn TokenStore> =
            if std::env::var("HATID_TOKEN_STORE").is_ok_and(|v| v == "file") {
                Box::new(FileStore::new(hatid_dir.join("tokens")))
            } else {
                default_store()
            };
        Ok(Self {
            profile: cli.profile.clone(),
            json: cli.json,
            config_file: profile::config_file(&hatid_dir),
            hatid_dir,
            store,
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
