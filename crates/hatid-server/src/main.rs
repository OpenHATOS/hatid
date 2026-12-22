use std::collections::HashMap;
use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
use hatid_server::bootstrap;
use hatid_server::build_app_with_state;
use hatid_server::config::{Config, LogFormat, LogLevel};
use hatid_server::crypto::master_key::MasterKey;
use hatid_server::data_dir;
use hatid_server::key_rotation;
use hatid_server::probe;
use hatid_server::store;
use tokio::net::TcpListener;
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use url::Url;

mod change_issuer_cli;

/// The crates whose events reach the log at the configured level. Every other crate, such as the
/// database driver, HTTP stack and HTTP client, is capped at `warn`, so a debug or trace setting
/// cannot switch on their request, URL or SQL logging.
const SERVER_TARGETS: [&str; 2] = ["hatid_server", "hatid"];

/// Identity provider server for hatid.
#[derive(Parser)]
#[command(name = "hatid-server", version, about)]
struct Cli {
    /// Optional TOML config file. `HATID_*` environment variables override it.
    #[arg(long, value_name = "PATH", global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Bootstrap the server and start it. This is the default.
    Serve,
    /// Print a fresh setup link without starting the server. Local recovery path.
    SetupLink,
    /// Exit 0 only if the server on the configured address answers `/readyz` with 200. For
    /// container health checks. Prints nothing on success and a fixed line on failure.
    Healthcheck,
    /// Move a stopped instance to a new HTTPS issuer. Stop every other hatid process first. Both flags
    /// are required. The command never creates a data directory or reads the master key.
    ChangeIssuer {
        /// The issuer the database stores now, as the server is configured for it.
        #[arg(long, value_name = "URL")]
        from: Option<String>,
        /// The new issuer: an https origin with a domain name, such as <https://id.example.org>.
        #[arg(long, value_name = "URL")]
        to: Option<String>,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // clap quotes the argument it refused, so a usage error prints only a fixed line. Help and version
    // keep clap's static text.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                err.exit();
            }
            eprintln!("hatid-server: invalid command line. Run hatid-server --help for usage.");
            return ExitCode::from(2);
        }
    };
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hatid-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    // Only the HATID_* variables are passed on, and only as a map. The library never reads the
    // process environment itself.
    let mut env: HashMap<String, String> = HashMap::new();
    for (key, value) in std::env::vars_os() {
        // Names that are not UTF-8 cannot be HATID_ variables.
        let Ok(key) = key.into_string() else { continue };
        if !key.starts_with("HATID_") {
            continue;
        }
        // Refuse rather than drop: a dropped HATID_MASTER_KEY would silently select the file key.
        let value = value
            .into_string()
            .map_err(|_| format!("environment variable {key} is not valid UTF-8"))?;
        env.insert(key, value);
    }

    let command = cli.command.unwrap_or(Command::Serve);
    // The flags are checked before any configuration or database is read, and the command logs nothing.
    if let Command::ChangeIssuer { from, to } = &command {
        return change_issuer_command(cli.config.as_deref(), &env, from.as_deref(), to.as_deref())
            .await;
    }
    let config = match Config::load(cli.config.as_deref(), &env) {
        Ok(config) => config,
        // The probe prints only its fixed line. A configuration error can echo the raw setting it
        // rejected, so that text is replaced here.
        Err(_) if matches!(command, Command::Healthcheck) => {
            return Err(Box::new(probe::ProbeError::Config));
        }
        Err(err) => return Err(Box::new(err)),
    };
    // The probe installs no logger: it prints only its fixed failure line and writes nothing else.
    if matches!(command, Command::Healthcheck) {
        probe::readyz(config.listen).await?;
        return Ok(());
    }
    init_logging(&config);

    match command {
        Command::Serve => serve(config, &env).await?,
        Command::SetupLink => {
            data_dir::prepare(&config.data_dir)?;
            let store = store::connect_shared(&config.database_url).await?;
            let link = bootstrap::mint_setup_link(&store).await?;
            println!("{link}");
        }
        Command::Healthcheck | Command::ChangeIssuer { .. } => {}
    }
    Ok(())
}

/// Runs `change-issuer`: checks both flags, then loads the configuration, then changes the stored issuer.
/// Every error is fixed text from [`change_issuer_cli::CliError`].
async fn change_issuer_command(
    config_file: Option<&std::path::Path>,
    env: &HashMap<String, String>,
    from: Option<&str>,
    to: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = change_issuer_cli::request(from, to)?;
    let config = Config::load(config_file, env).map_err(|_| change_issuer_cli::CliError::Config)?;
    change_issuer_cli::apply(&config.database_url, &request).await?;
    Ok(())
}

/// Installs the log subscriber on stderr. The configured level applies to the server's own crates
/// only. Every other crate is capped at `warn`, whatever the level, so no dependency's request,
/// URL or statement logging can be switched on. `HATID_LOG_FORMAT` picks the line format; when it
/// is unset, JSON is used unless stderr is a terminal.
fn init_logging(config: &Config) {
    let targets = log_targets(config.log_level);
    let json = match config.log_format {
        Some(LogFormat::Json) => true,
        Some(LogFormat::Text) => false,
        None => !std::io::stderr().is_terminal(),
    };
    if json {
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr)
                    .with_filter(targets),
            )
            .init();
    } else {
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(targets),
            )
            .init();
    }
}

fn log_targets(log_level: LogLevel) -> Targets {
    let level = LevelFilter::from_level(log_level.to_tracing());
    let dependencies = level.min(LevelFilter::WARN);
    SERVER_TARGETS.into_iter().fold(
        Targets::new().with_default(dependencies),
        |targets, target| targets.with_target(target, level),
    )
}

/// Bootstraps the store, then serves HTTP on the configured address until the process stops.
async fn serve(
    config: Config,
    env: &HashMap<String, String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let master = MasterKey::load_or_create(
        &config.data_dir,
        env.get("HATID_MASTER_KEY").map(String::as_str),
    )?;
    let listen = config.listen;
    let (app, boot, state) = build_app_with_state(config, master).await?;
    if let Some(link) = &boot.setup_link {
        // The credential goes only to the banner on stdout. The log records that it exists.
        tracing::warn!(
            "no administrator exists; open the setup link printed on stdout to create one"
        );
        print_setup_banner(link);
    }
    tracing::info!("bootstrap complete");

    let listener = TcpListener::bind(listen).await?;
    tracing::info!(address = %listen, "serving HTTP");
    // One scheduler per serving process. It runs at startup and then hourly, and stops with the server.
    let rotation = key_rotation::spawn(state);
    // The TCP peer is recorded for every request, so rate limits can key by the real address.
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;
    rotation.abort();
    served?;
    tracing::info!("HTTP server stopped");
    Ok(())
}

/// Resolves when the process is asked to stop: Ctrl-C everywhere, and SIGTERM on Unix, which is
/// what `podman stop` and `docker stop` send. PID 1 in a container has no default SIGTERM
/// handler, so the server installs one itself. A signal that cannot be listened for is logged and
/// then never fires, so a failed setup does not stop the server.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received; finishing in-flight requests");
}

/// Prints the setup link in a box on stdout.
fn print_setup_banner(link: &Url) {
    let lines = [
        "First-run setup: open this link to create the administrator.".to_owned(),
        link.to_string(),
        "The link expires in one hour.".to_owned(),
    ];
    let width = lines
        .iter()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0);
    let border = format!("+{}+", "-".repeat(width + 2));
    println!("{border}");
    for line in &lines {
        println!("| {line:<width$} |");
    }
    println!("{border}");
}

#[cfg(test)]
mod logging_tests {
    use super::*;
    use tracing::Level;

    #[test]
    fn dependency_logging_never_exceeds_warn() {
        let trace = log_targets(LogLevel::Trace);
        assert!(trace.would_enable("hatid_server::web", &Level::TRACE));
        for target in ["sqlx::query", "hyper::proto", "reqwest::connect"] {
            assert!(!trace.would_enable(target, &Level::INFO));
            assert!(!trace.would_enable(target, &Level::DEBUG));
            assert!(!trace.would_enable(target, &Level::TRACE));
            assert!(trace.would_enable(target, &Level::WARN));
            assert!(!log_targets(LogLevel::Error).would_enable(target, &Level::WARN));
        }
    }
}
