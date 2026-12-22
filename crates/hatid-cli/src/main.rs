//! Command-line client for hatid.
//!
//! Exit codes: 0 on success, 1 for any error, 2 when the profile has no stored sign-in or a flag is
//! refused as a usage error.

mod binding;
mod commands;
mod display;
mod lock;
mod profile;
#[cfg(test)]
mod test_keyring;
mod transaction;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgGroup, Args, Parser, Subcommand};
use hatid::client::{
    ClientError, FileStore, ScopedKeyringStore, TokenStore, keyring_available, validate_profile,
};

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
        /// Sign in with a code instead of the browser: the link and the code are printed on stderr,
        /// and no browser is opened.
        #[arg(long)]
        device: bool,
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
    /// Manage the OAuth applications that sign in through hatid. Requires an administrator's sign-in.
    App {
        #[command(subcommand)]
        command: AppCommand,
    },
    /// Manage the signing keys: list them, and rotate the key that signs now. Requires an administrator's sign-in.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Manage groups and their members. Requires an administrator's sign-in.
    Group {
        #[command(subcommand)]
        command: GroupCommand,
    },
    /// Manage a user's browser sessions. Requires an administrator's sign-in.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Read the audit log, oldest first, one page at a time. Requires an administrator's sign-in.
    Audit(commands::audit::Args),
}

/// Names a group: its name or group ID as a positional argument, or with `--group-name` or `--group-id`.
#[derive(Args)]
struct GroupTarget {
    /// A group name, or a group ID when no group has that name.
    group: Option<String>,
    /// Name the group by name only.
    #[arg(long = "group-name", value_name = "NAME", conflicts_with_all = ["group", "group_id"])]
    group_name: Option<String>,
    /// Name the group by group ID only.
    #[arg(long = "group-id", value_name = "GROUP_ID", conflicts_with_all = ["group", "group_name"])]
    group_id: Option<String>,
}

/// Names a user the way `hatid user show` does: a username or user ID as a positional argument, or with
/// `--username` or `--id`.
#[derive(Args)]
struct MemberTarget {
    /// A username, or a user ID when no username has that text.
    user: Option<String>,
    /// Name the user by username only.
    #[arg(long, value_name = "USERNAME", conflicts_with_all = ["user", "id"])]
    username: Option<String>,
    /// Name the user by user ID only.
    #[arg(long, value_name = "USER_ID", conflicts_with_all = ["user", "username"])]
    id: Option<String>,
}

#[derive(Subcommand)]
enum GroupCommand {
    /// List the groups, including the built-in `hatid-admins` group.
    List,
    /// Create a group. The name is 1 to 64 characters with no control characters and no leading or trailing
    /// whitespace, and it must be unused. `hatid-admins` is reserved for the built-in group.
    Add {
        /// The group name.
        name: String,
    },
    /// Show one group. Name it by its name or group ID, for example `hatid group show Engineering`, or with
    /// `--group-name` or `--group-id`.
    Show {
        #[command(flatten)]
        group: GroupTarget,
    },
    /// Rename a group, and keep its ID. The built-in group cannot be renamed. Name the group as `show` does.
    Update {
        #[command(flatten)]
        group: GroupTarget,
        /// The new name, with the same rules as `add`.
        #[arg(long, value_name = "NAME", required = true)]
        name: String,
    },
    /// Delete a group and its memberships. The users are kept. The built-in group cannot be deleted. Name the
    /// group as `show` does.
    Delete {
        #[command(flatten)]
        group: GroupTarget,
    },
    /// List the members of a group. Name the group as `show` does.
    Members {
        #[command(flatten)]
        group: GroupTarget,
    },
    /// Add a user to a group. Adding a member who already belongs changes nothing, and the reply says so. Name
    /// the group as `show` does, and the user as `hatid user show` does, for example
    /// `hatid group add-member Engineering carol`. With `--group-name` or `--group-id`, the first positional
    /// argument is the user, so name the user with `--username` or `--id`. A user with no usable sign-in
    /// factor, which is no passkey and no password and authenticator pair, does not count as a usable
    /// administrator of the built-in group.
    AddMember {
        #[command(flatten)]
        group: GroupTarget,
        #[command(flatten)]
        user: MemberTarget,
    },
    /// Remove a user from a group. Removing a user who is not a member changes nothing, and the reply says so.
    /// The last usable administrator cannot be removed from the built-in group. Name the group and the user as
    /// `add-member` does.
    RemoveMember {
        #[command(flatten)]
        group: GroupTarget,
        #[command(flatten)]
        user: MemberTarget,
    },
}

#[derive(Subcommand)]
enum SessionCommand {
    /// List a user's sessions that are not ended: each public session ID, when it began and ends, and whether it
    /// is active. An expired session still listed holds a sign-in that has not been ended. Name the user as
    /// `hatid user show` does, for example `hatid session list carol`, or with `--username` or `--id`.
    List {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
    /// End one session of a user, with its unused codes and refresh tokens. Name the session by the ID that
    /// `session list` prints. Give the user first and the session second, for example
    /// `hatid session revoke carol <session ID>`. With `--username` or `--id`, give only the session ID, for example
    /// `hatid session revoke --username carol <session ID>`. Ending a session that already ended changes nothing.
    Revoke {
        /// A username or user ID, or the session ID when `--username` or `--id` names the user.
        target: Option<String>,
        /// The session ID, when the first argument names the user.
        session: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with = "id")]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with = "username")]
        id: Option<String>,
    },
    /// End every session of a user, spend the unused codes and revoke the refresh tokens. Access tokens issued
    /// before the call are refused by the admin API and by userinfo at once, including this command's own token when
    /// the user is you. Access tokens verified offline stay valid until they expire. A fresh sign-in works. The last
    /// usable administrator may be ended this way. Name the user as `list` does.
    RevokeAll {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
}

#[derive(Subcommand)]
enum AppCommand {
    /// Register an application. A confidential application (the default) prints its client secret once.
    /// A public application gets no secret and must use PKCE. Name it later by its client ID.
    #[command(
        after_long_help = "Examples:\n  hatid app add resource --resource-only\n  hatid app add caller --target <UUID> --scope api:read"
    )]
    Add {
        /// The display name. It is a label, never the identifier.
        name: String,
        /// `confidential` (the default) gets a secret. `public` gets none.
        #[arg(
            long = "type",
            value_name = "TYPE",
            default_value = "confidential",
            value_parser = ["confidential", "public"]
        )]
        client_type: String,
        /// Human clients require at least one exact redirect URI. Repeat for each one.
        #[arg(long = "redirect", value_name = "URI", required_unless_present_any = ["target", "resource_only"], conflicts_with_all = ["target", "resource_only"])]
        redirect_uris: Vec<String>,
        /// Register a confidential service caller targeting a canonical application UUID. Requires `--scope`; implies `client_credentials`.
        #[arg(long, requires = "scopes", conflicts_with_all = ["resource_only", "grant_types", "require_consent", "post_logout_redirect_uris"])]
        target: Option<String>,
        /// Register a confidential resource without grants or redirects.
        #[arg(long, conflicts_with_all = ["target", "grant_types", "scopes", "require_consent", "post_logout_redirect_uris"])]
        resource_only: bool,
        /// A grant type: `authorization_code`, `refresh_token`, or `urn:ietf:params:oauth:grant-type:device_code`
        /// for the device grant, which a human client has only when it names it. Repeat for each one. Omitted
        /// means `authorization_code` and `refresh_token`.
        #[arg(long = "grant", value_name = "GRANT")]
        grant_types: Vec<String>,
        /// A scope the application may request. Repeat the flag for each one. For humans, omitted means the standard
        /// scopes, which never include `hatid:admin` unless it is named.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Require the consent screen. Each authorization asks the user on a consent page, and nothing is remembered.
        #[arg(long)]
        require_consent: bool,
        /// An exact URI the browser may return to after logout. Repeat the flag for each one. Omitted means none.
        #[arg(long = "post-logout-redirect", value_name = "URI")]
        post_logout_redirect_uris: Vec<String>,
        /// The algorithm of the ID tokens this application receives: `ES256` (the default) or `RS256`. Access tokens
        /// are always ES256. Not for a machine or resource application.
        #[arg(
            long = "id-token-alg",
            value_name = "ALG",
            value_parser = ["ES256", "RS256"],
            conflicts_with_all = ["target", "resource_only"]
        )]
        id_token_alg: Option<String>,
    },
    /// List the applications, including the built-in `hatid-cli`.
    List,
    /// Show one application. Name it by its client ID, as `hatid app list` prints it.
    Show {
        /// The client ID.
        client_id: String,
    },
    /// Change the fields you name, and keep the rest. A repeated list flag replaces that whole list.
    /// The type is fixed. The built-in `hatid-cli` cannot be changed.
    #[command(group(
        ArgGroup::new("change")
            .required(true)
            .multiple(true)
            .args([
                "name",
                "redirect_uris",
                "grant_types",
                "scopes",
                "skip_consent",
                "require_consent",
                "post_logout_redirect_uris",
                "clear_post_logout_redirects",
                "id_token_alg",
            ])
    ))]
    Update {
        /// The client ID.
        client_id: String,
        /// A new display name.
        #[arg(long)]
        name: Option<String>,
        /// A redirect URI. Repeat the flag to replace the whole list.
        #[arg(long = "redirect", value_name = "URI")]
        redirect_uris: Vec<String>,
        /// A grant type. Repeat the flag to replace the whole list.
        #[arg(long = "grant", value_name = "GRANT")]
        grant_types: Vec<String>,
        /// A scope. Repeat the flag to replace the whole list.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Skip the consent screen.
        #[arg(long, conflicts_with = "require_consent")]
        skip_consent: bool,
        /// Require the consent screen. Each authorization asks the user on a consent page, and nothing is remembered.
        #[arg(long)]
        require_consent: bool,
        /// An exact URI the browser may return to after logout. Repeat the flag to replace the whole list. Cannot
        /// be combined with `--clear-post-logout-redirects`.
        #[arg(
            long = "post-logout-redirect",
            value_name = "URI",
            conflicts_with = "clear_post_logout_redirects"
        )]
        post_logout_redirect_uris: Vec<String>,
        /// Remove every post-logout redirect URI. Cannot be combined with `--post-logout-redirect`.
        #[arg(long, conflicts_with = "post_logout_redirect_uris")]
        clear_post_logout_redirects: bool,
        /// The algorithm of this application's ID tokens: `ES256` or `RS256`. The next ID token uses it, so change
        /// the relying party at the same time. Access tokens stay ES256.
        #[arg(long = "id-token-alg", value_name = "ALG", value_parser = ["ES256", "RS256"])]
        id_token_alg: Option<String>,
    },
    /// Delete an application, with its authorization codes and refresh tokens.
    Delete {
        /// The client ID.
        client_id: String,
    },
    /// Replace a confidential application's secret. The new secret is printed once, and the old one
    /// stops working at once.
    RotateSecret {
        /// The client ID.
        client_id: String,
    },
}

#[derive(Subcommand)]
enum KeyCommand {
    /// List the signing keys, newest first, with the times each one signs and is published.
    List,
    /// Rotate the key that is signing now. Name it by its key ID, as `hatid key list` prints it. The new key
    /// signs at once, and tokens the old key signed stay valid for their normal life. Apps that cached the key
    /// set may refuse sign-ins until they fetch it again.
    Rotate {
        /// The key ID of the key that is signing now.
        kid: String,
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
    /// Issue a new enrollment link for a user who has no usable sign-in factor, which is no passkey and no
    /// password and authenticator pair. The link sets up a passkey or a password and authenticator pair.
    /// Any earlier link for that user stops working. Name the user by username or user ID, for example
    /// `hatid user enroll carol`, or use `--username` or `--id` to say which one is meant.
    Enroll {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
    /// Issue a one-hour account-recovery link for a user who has a passkey or a password and authenticator
    /// pair. Opening it and completing a new passkey or pair replaces every passkey and pair of that user
    /// and ends their sessions. Any earlier reset link for that user stops working. Name the user the same way as `enroll`: by username or user ID, for
    /// example `hatid user reset carol`, or with `--username` or `--id`.
    Reset {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
    /// Show one user: the username, the address and whether it is verified, the display name, whether the
    /// user is enabled, and whether the user is an administrator. Name the user by username or user ID, for
    /// example `hatid user show carol`, or with `--username` or `--id`.
    Show {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
    /// Change the fields you name, and keep the rest. `--clear-email` and `--clear-name` remove a field.
    /// A new address is verified unless `--unverify-email` says otherwise. Removing the address also
    /// unverifies it, and `--verify-email` with `--clear-email` is refused. Name the user as `show` does.
    #[command(group(
        ArgGroup::new("change")
            .required(true)
            .multiple(true)
            .args(["new_username", "email", "clear_email", "name", "clear_name", "verify_email", "unverify_email"])
    ))]
    Update {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
        /// A new login name for the user.
        #[arg(long = "new-username", value_name = "NAME")]
        new_username: Option<String>,
        /// A new email address. It is verified unless `--unverify-email` is given, and an unchanged address keeps
        /// its state.
        #[arg(long, value_name = "ADDRESS", conflicts_with = "clear_email")]
        email: Option<String>,
        /// Remove the email address. A removed address is not verified.
        #[arg(long, conflicts_with = "email")]
        clear_email: bool,
        /// A new display name.
        #[arg(long, value_name = "NAME", conflicts_with = "clear_name")]
        name: Option<String>,
        /// Remove the display name.
        #[arg(long, conflicts_with = "name")]
        clear_name: bool,
        /// Mark the email address as verified.
        #[arg(long, conflicts_with = "unverify_email")]
        verify_email: bool,
        /// Mark the email address as not verified.
        #[arg(long, conflicts_with = "verify_email")]
        unverify_email: bool,
    },
    /// Disable a user. The user's sessions, codes, refresh tokens and links end at once, and the user cannot
    /// sign in until enabled. The last usable administrator cannot be disabled. Name the user as `show` does.
    Disable {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
    /// Enable a user again. Sign-in is restored, but no session, code, refresh token or link that the
    /// disable ended comes back. Name the user as `show` does.
    Enable {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
    /// Delete a user, with the passkeys, the password and authenticator pair, sessions, codes, refresh
    /// tokens, links and group memberships that depend on it. The audit trail is kept. The last usable administrator cannot be deleted. Name the
    /// user as `show` does.
    Delete {
        /// A username, or a user ID when no username has that text.
        target: Option<String>,
        /// Name the user by username only.
        #[arg(long, value_name = "USERNAME", conflicts_with_all = ["target", "id"])]
        username: Option<String>,
        /// Name the user by user ID only.
        #[arg(long, value_name = "USER_ID", conflicts_with_all = ["target", "username"])]
        id: Option<String>,
    },
}

/// Why a command stopped. `NotSignedIn` exits 2, and `Error` exits 1.
#[derive(Debug)]
pub enum Failure {
    NotSignedIn,
    /// A flag or argument was refused before anything was sent. Exits 2, as a usage error does.
    Usage(&'static str),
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
/// configuration and lock, and the opener for the token stores. No store is chosen here: every
/// stateful command reads the configuration under the lock and opens the store it names.
pub struct Context {
    pub profile: String,
    pub json: bool,
    pub hatid_dir: PathBuf,
    pub config_file: PathBuf,
    /// Whether `HATID_TOKEN_STORE=file` is set.
    pub env_file: bool,
    /// Opens a store of a given kind under `hatid_dir`. A failure to scope the keyring is returned
    /// here, and never falls back to the unscoped keyring. A function pointer, so tests can supply
    /// fakes.
    pub open: StoreOpener,
    /// Whether the OS credential store works right now. Only a login that has to choose a store
    /// calls it, and only under the lock.
    pub probe: fn() -> bool,
}

/// Opens the token store of a kind for the `hatid` directory.
pub type StoreOpener = fn(StoreKind, &Path) -> Result<Box<dyn TokenStore>, Failure>;

/// Which token store a run uses for a new sign-in.
///
/// - `HATID_TOKEN_STORE=file` forces the file store.
/// - Otherwise the store the profile recorded is used, and nothing else. It never probes and never
///   falls back, so a keyring that is unavailable is an error instead of a view of another store's
///   tokens.
/// - A profile with no recorded store (a new or legacy profile) uses the OS credential store if
///   it works right now, otherwise the file store.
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

/// The store of `kind` for `hatid_dir`. The keyring is scoped to the directory's identity, so it
/// never shares accounts with another configuration directory.
///
/// # Errors
/// Returns a failure when the directory's identity cannot be resolved, or the keyring scope is refused.
pub fn open_store(kind: StoreKind, hatid_dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
    match kind {
        StoreKind::Keyring => {
            let scope = transaction::dir_identity(hatid_dir)?;
            let store = ScopedKeyringStore::new(scope).map_err(Failure::from)?;
            Ok(Box::new(store))
        }
        StoreKind::File => Ok(Box::new(FileStore::new(hatid_dir.join("tokens")))),
    }
}

/// A profile name given on the command line must be valid. An upper-case name gets a message that
/// says how to recover: a sign-in saved under it is not used.
fn validate_cli_profile(profile: &str) -> Result<(), Failure> {
    match validate_profile(profile) {
        Ok(()) => Ok(()),
        Err(err) => {
            let lower = profile.to_ascii_lowercase();
            if profile != lower && validate_profile(&lower).is_ok() {
                Err(Failure::Error(format!(
                    "invalid profile name {profile:?}: profile names are lower case, and a sign-in saved under {profile:?} is not used; sign in again with: hatid --profile {lower} login --server <url>"
                )))
            } else {
                Err(err.into())
            }
        }
    }
}

impl Context {
    /// The context for this run. The profile name is validated first, then the configuration is
    /// read, so a malformed file stops the command before any token is touched.
    fn new(cli: &Cli) -> Result<Self, Failure> {
        validate_cli_profile(&cli.profile)?;
        let config_dir = dirs::config_dir().ok_or_else(|| {
            Failure::Error("cannot determine the configuration directory".to_owned())
        })?;
        let hatid_dir = config_dir.join("hatid");
        let config_file = profile::config_file(&hatid_dir);
        profile::load(&config_file)?;
        let env_file = std::env::var("HATID_TOKEN_STORE").is_ok_and(|v| v == "file");
        Ok(Self {
            profile: cli.profile.clone(),
            json: cli.json,
            config_file,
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
        Command::Login { server, device } => commands::login::run(&ctx, &server, device).await,
        Command::Logout => commands::logout::run(&ctx).await,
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
        Command::User {
            command:
                UserCommand::Enroll {
                    target,
                    username,
                    id,
                },
        } => commands::user::enroll(&ctx, target, username, id).await,
        Command::User {
            command:
                UserCommand::Reset {
                    target,
                    username,
                    id,
                },
        } => commands::user::reset(&ctx, target, username, id).await,
        Command::User {
            command:
                UserCommand::Show {
                    target,
                    username,
                    id,
                },
        } => commands::user::show(&ctx, target, username, id).await,
        Command::User {
            command:
                UserCommand::Update {
                    target,
                    username,
                    id,
                    new_username,
                    email,
                    clear_email,
                    name,
                    clear_name,
                    verify_email,
                    unverify_email,
                },
        } => {
            let changes = commands::user::Changes {
                new_username,
                email,
                clear_email,
                name,
                clear_name,
                verify_email,
                unverify_email,
            };
            commands::user::update(&ctx, target, username, id, changes).await
        }
        Command::User {
            command:
                UserCommand::Disable {
                    target,
                    username,
                    id,
                },
        } => commands::user::disable(&ctx, target, username, id).await,
        Command::User {
            command:
                UserCommand::Enable {
                    target,
                    username,
                    id,
                },
        } => commands::user::enable(&ctx, target, username, id).await,
        Command::User {
            command:
                UserCommand::Delete {
                    target,
                    username,
                    id,
                },
        } => commands::user::delete(&ctx, target, username, id).await,
        Command::App { command } => run_app(&ctx, command).await,
        Command::Key { command } => run_key(&ctx, command).await,
        Command::Group { command } => run_group(&ctx, command).await,
        Command::Session { command } => run_session(&ctx, command).await,
        Command::Audit(args) => commands::audit::list(&ctx, args).await,
    }
}

async fn run_session(ctx: &Context, command: SessionCommand) -> Result<(), Failure> {
    use commands::session;
    match command {
        SessionCommand::List {
            target,
            username,
            id,
        } => session::list(ctx, target, username, id).await,
        SessionCommand::Revoke {
            target,
            session: session_arg,
            username,
            id,
        } => session::revoke(ctx, target, session_arg, username, id).await,
        SessionCommand::RevokeAll {
            target,
            username,
            id,
        } => session::revoke_all(ctx, target, username, id).await,
    }
}

async fn run_group(ctx: &Context, command: GroupCommand) -> Result<(), Failure> {
    use commands::group;
    match command {
        GroupCommand::List => group::list(ctx).await,
        GroupCommand::Add { name } => group::add(ctx, name).await,
        GroupCommand::Show {
            group:
                GroupTarget {
                    group,
                    group_name,
                    group_id,
                },
        } => group::show(ctx, group, group_name, group_id).await,
        GroupCommand::Update {
            group:
                GroupTarget {
                    group,
                    group_name,
                    group_id,
                },
            name,
        } => group::update(ctx, group, group_name, group_id, name).await,
        GroupCommand::Delete {
            group:
                GroupTarget {
                    group,
                    group_name,
                    group_id,
                },
        } => group::delete(ctx, group, group_name, group_id).await,
        GroupCommand::Members {
            group:
                GroupTarget {
                    group,
                    group_name,
                    group_id,
                },
        } => group::members(ctx, group, group_name, group_id).await,
        GroupCommand::AddMember { group, user } => {
            group::add_member(ctx, group_args(group), user_args(user)).await
        }
        GroupCommand::RemoveMember { group, user } => {
            group::remove_member(ctx, group_args(group), user_args(user)).await
        }
    }
}

fn group_args(target: GroupTarget) -> commands::group::GroupArgs {
    commands::group::GroupArgs {
        target: target.group,
        name: target.group_name,
        id: target.group_id,
    }
}

fn user_args(target: MemberTarget) -> commands::group::UserArgs {
    commands::group::UserArgs {
        target: target.user,
        username: target.username,
        id: target.id,
    }
}

fn validate_app_type(client_type: &str, machine: bool) -> Result<(), Failure> {
    if machine && client_type != "confidential" {
        return Err(Failure::Usage(
            "service and resource applications must be confidential",
        ));
    }
    Ok(())
}

async fn run_key(ctx: &Context, command: KeyCommand) -> Result<(), Failure> {
    use commands::key;
    match command {
        KeyCommand::List => key::list(ctx).await,
        KeyCommand::Rotate { kid } => key::rotate(ctx, &kid).await,
    }
}

async fn run_app(ctx: &Context, command: AppCommand) -> Result<(), Failure> {
    use commands::app;
    match command {
        AppCommand::Add {
            name,
            client_type,
            redirect_uris,
            target,
            resource_only,
            grant_types,
            scopes,
            require_consent,
            post_logout_redirect_uris,
            id_token_alg,
        } => {
            validate_app_type(&client_type, target.is_some() || resource_only)?;
            let mut request = app::new_request(
                name,
                client_type,
                redirect_uris,
                grant_types,
                scopes,
                require_consent,
                post_logout_redirect_uris,
            );
            request = app::machine_request(request, target, resource_only);
            request = app::registration_alg(request, id_token_alg);
            app::add(ctx, request).await
        }
        AppCommand::List => app::list(ctx).await,
        AppCommand::Show { client_id } => app::show(ctx, &client_id).await,
        AppCommand::Update {
            client_id,
            name,
            redirect_uris,
            grant_types,
            scopes,
            skip_consent,
            require_consent,
            post_logout_redirect_uris,
            clear_post_logout_redirects,
            id_token_alg,
        } => {
            let request = app::update_request(
                name,
                redirect_uris,
                grant_types,
                scopes,
                skip_consent,
                require_consent,
                app::post_logout_change(post_logout_redirect_uris, clear_post_logout_redirects),
            );
            let request = app::update_alg(request, id_token_alg);
            app::update(ctx, &client_id, request).await
        }
        AppCommand::Delete { client_id } => app::delete(ctx, &client_id).await,
        AppCommand::RotateSecret { client_id } => app::rotate_secret(ctx, &client_id).await,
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
        Err(Failure::Usage(message)) => {
            eprintln!("error: {message}");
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

    #[test]
    fn the_id_token_algorithm_is_parsed_with_its_conflicts() {
        use clap::Parser;
        let human = [
            "hatid",
            "app",
            "add",
            "notes",
            "--redirect",
            "https://app.example.test/cb",
            "--id-token-alg",
            "RS256",
        ];
        assert!(
            Cli::try_parse_from(human).is_ok(),
            "a human app may name RS256"
        );
        assert!(
            Cli::try_parse_from([
                "hatid",
                "app",
                "add",
                "notes",
                "--redirect",
                "https://a.example/cb",
                "--id-token-alg",
                "HS256",
            ])
            .is_err(),
            "an algorithm outside ES256 and RS256 is refused"
        );
        assert!(
            Cli::try_parse_from([
                "hatid",
                "app",
                "add",
                "caller",
                "--target",
                "id",
                "--scope",
                "api:read",
                "--id-token-alg",
                "RS256",
            ])
            .is_err(),
            "a machine caller may not name the algorithm at add"
        );
        assert!(
            Cli::try_parse_from([
                "hatid",
                "app",
                "add",
                "resource",
                "--resource-only",
                "--id-token-alg",
                "ES256",
            ])
            .is_err(),
            "a resource may not name the algorithm at add"
        );
        assert!(
            Cli::try_parse_from(["hatid", "app", "update", "id", "--id-token-alg", "RS256"])
                .is_ok(),
            "update may change the algorithm alone"
        );
        assert!(
            Cli::try_parse_from(["hatid", "app", "update", "id", "--id-token-alg", "none"])
                .is_err(),
            "update refuses a value outside the two algorithms"
        );
    }

    #[test]
    fn key_commands_are_parsed() {
        use clap::Parser;
        assert!(Cli::try_parse_from(["hatid", "key", "list"]).is_ok());
        assert!(Cli::try_parse_from(["hatid", "key", "rotate", "kid-1"]).is_ok());
        assert!(
            Cli::try_parse_from(["hatid", "key", "rotate"]).is_err(),
            "rotate names the key that is signing now"
        );
    }

    #[test]
    fn machine_add_arguments_are_checked_before_signin() {
        use clap::Parser;
        assert!(matches!(
            validate_app_type("public", true),
            Err(Failure::Usage(_))
        ));
        assert!(validate_app_type("confidential", true).is_ok());
        assert!(
            Cli::try_parse_from(["hatid", "app", "add", "resource", "--resource-only"]).is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "hatid", "app", "add", "caller", "--target", "id", "--scope", "api:read"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["hatid", "app", "add", "caller", "--target", "id"]).is_err());
        assert!(
            Cli::try_parse_from([
                "hatid",
                "app",
                "add",
                "resource",
                "--resource-only",
                "--grant",
                "client_credentials"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["hatid", "app", "add", "human"]).is_err());
        assert!(
            Cli::try_parse_from([
                "hatid",
                "app",
                "add",
                "resource",
                "--resource-only",
                "--post-logout-redirect",
                "https://example.test"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hatid",
                "app",
                "add",
                "caller",
                "--target",
                "id",
                "--scope",
                "api:read",
                "--post-logout-redirect",
                "https://example.test"
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn public_machine_add_is_usage_before_signin() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let ctx = Context {
            profile: "default".to_owned(),
            json: false,
            hatid_dir: temp.path().to_owned(),
            config_file: temp.path().join("config.toml"),
            env_file: false,
            open: open_store,
            probe: keyring_available,
        };
        for args in [
            vec![
                "hatid",
                "app",
                "add",
                "resource",
                "--resource-only",
                "--type",
                "public",
            ],
            vec![
                "hatid", "app", "add", "caller", "--target", "id", "--scope", "api:read", "--type",
                "public",
            ],
        ] {
            let cli = Cli::try_parse_from(args).expect("valid argument syntax");
            let Command::App { command } = cli.command else {
                panic!("expected app command")
            };
            assert!(matches!(
                run_app(&ctx, command).await,
                Err(Failure::Usage(_))
            ));
        }
    }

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
