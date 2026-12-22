//! Server configuration: an optional TOML file, overridden by `HATID_*` environment variables.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use url::{Host, Url};

use crate::client_ip::Cidr;

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_ISSUER: &str = "http://localhost:8080";
const CONTAINER_DATA_DIR: &str = "/var/lib/hatid";

/// Default attempts per 15-minute window for the `ip` scope: the browser passkey routes (sign-in,
/// setup, enrollment and reset), every attempt counted, including malformed and unknown ones. The
/// token endpoint has its own scopes, `token_ip` and `client`.
pub const DEFAULT_RATE_LIMIT_IP: u32 = 100;
/// Default attempts per window for the `account` scope, keyed by user ID.
pub const DEFAULT_RATE_LIMIT_ACCOUNT: u32 = 20;
/// Default attempts per window for the `token-ip` scope, covering every token, revoke, device and
/// introspection request from one client address, successful or not. Sized so a shared NAT or proxy with many
/// legitimate clients is not throttled as one.
pub const DEFAULT_RATE_LIMIT_TOKEN_IP: u32 = 300;
/// Default attempts per window for the `client` scope, covering every token, revoke, device and
/// introspection request for one OAuth client ID, across all addresses. Bounds a distributed attack on a single
/// client.
pub const DEFAULT_RATE_LIMIT_CLIENT: u32 = 120;
/// The largest limit an operator may set. Anything larger is refused at load.
pub const MAX_RATE_LIMIT: u32 = 10_000;

/// Effective server configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    /// Address the HTTP server binds to.
    pub listen: SocketAddr,
    /// Public issuer URL. Its trailing `/` is stripped before parsing.
    pub issuer: Url,
    /// Database connection URL. May contain a password; `Debug` redacts it.
    pub database_url: String,
    /// Directory that holds the database and other server state.
    pub data_dir: PathBuf,
    /// Peers whose `X-Forwarded-For` header is read. Empty by default, so no forwarded address is
    /// believed until an operator names the reverse proxy.
    pub trusted_proxies: Vec<Cidr>,
    /// Attempts allowed per fixed 15-minute window, for each rate-limit scope.
    pub rate_limits: RateLimits,
    /// Days between scheduled signing key activations. Defaults to 90.
    pub key_rotation_days: u16,
    /// The most verbose level logged for this server's own crates. Dependencies are capped at
    /// `warn`. Defaults to `info`.
    pub log_level: LogLevel,
    /// The log line format. `None` selects JSON when stderr is not a terminal and text when it is.
    pub log_format: Option<LogFormat>,
}

/// The log levels an operator may choose, from least to most verbose. Dependencies are never more
/// verbose than `warn`, so no level turns on request, URL or SQL logging from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// The default: startup, shutdown and warnings.
    Info,
    /// Adds debugging detail from this server's own crates.
    Debug,
    /// The most detail from this server's own crates. Still no SQL statements and no credentials.
    Trace,
}

impl LogLevel {
    /// Parses the level name exactly: `error`, `warn`, `info`, `debug` or `trace`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    /// The matching `tracing` level.
    #[must_use]
    pub fn to_tracing(self) -> tracing::Level {
        match self {
            Self::Error => tracing::Level::ERROR,
            Self::Warn => tracing::Level::WARN,
            Self::Info => tracing::Level::INFO,
            Self::Debug => tracing::Level::DEBUG,
            Self::Trace => tracing::Level::TRACE,
        }
    }
}

/// The log line formats an operator may choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable lines.
    Text,
    /// One JSON object per line, for log collectors.
    Json,
}

impl LogFormat {
    /// Parses the format name exactly: `text` or `json`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "text" => Some(Self::Text),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// Attempts allowed per fixed window, for each rate-limit scope. Each value is in
/// `1..=MAX_RATE_LIMIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimits {
    /// Attempts per client address (IPv6 by its /64).
    pub ip: u32,
    /// Attempts per resolved user account.
    pub account: u32,
    /// Token, revoke, device and introspection requests per client address, successful or not.
    pub token_ip: u32,
    /// Token, revoke, device and introspection requests per OAuth client ID, successful or not.
    pub client: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        RateLimits {
            ip: DEFAULT_RATE_LIMIT_IP,
            account: DEFAULT_RATE_LIMIT_ACCOUNT,
            token_ip: DEFAULT_RATE_LIMIT_TOKEN_IP,
            client: DEFAULT_RATE_LIMIT_CLIENT,
        }
    }
}

// Manual `Debug` so a password in `database_url` never reaches logs or panic messages.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("issuer", &self.issuer)
            .field("database_url", &redact_database_url(&self.database_url))
            .field("data_dir", &self.data_dir)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("rate_limits", &self.rate_limits)
            .field("key_rotation_days", &self.key_rotation_days)
            .field("log_level", &self.log_level)
            .field("log_format", &self.log_format)
            .finish()
    }
}

/// Why the configuration could not be loaded.
///
/// No variant carries the text of the config file, and no issuer variant carries URL
/// credentials, so `Debug` and `Display` are safe to log.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "ConfigError is the name fixed by the server design"
)]
pub enum ConfigError {
    /// The config file could not be read.
    #[error("cannot read config file: {0}")]
    Io(#[from] std::io::Error),
    /// The config file is not valid TOML for this schema. `line` and `column` are 1-based;
    /// both are 0 when the parser gave no position.
    #[error("cannot parse config file at line {line}, column {column}")]
    Parse { line: usize, column: usize },
    /// The issuer uses plain `http` on a host other than `localhost`, `127.0.0.1` or `::1`.
    #[error("insecure issuer: {0}")]
    InsecureIssuer(&'static str),
    /// The issuer is rejected. The reason is a fixed string; the input is never included.
    #[error("invalid issuer: {0}")]
    InvalidIssuer(&'static str),
    /// The listen address is not a socket address.
    #[error("invalid listen address `{0}`")]
    InvalidListen(String),
    /// No data directory was given and the platform has none.
    #[error("no data directory is available; set HATID_DATA_DIR")]
    NoDataDir,
    /// The data directory is relative. It must be absolute so the database URL is unambiguous.
    #[error("data directory `{}` must be an absolute path", .0.display())]
    InvalidDataDir(PathBuf),
    /// A trusted proxy entry is not an IP address or CIDR range, or is empty. The entry is not
    /// included, so a malformed value cannot leak through diagnostics.
    #[error(
        "trusted proxies must be IP addresses or CIDR ranges, such as 10.0.0.1 or 10.0.0.0/8, \
         and no entry may be empty"
    )]
    InvalidTrustedProxy,
    /// A rate limit is not a whole number from 1 to 10000. `0`, negative and too-large values
    /// are refused. The name is the setting's key, never the value.
    #[error("rate limit {0} must be a whole number from 1 to 10000")]
    InvalidRateLimit(&'static str),
    /// The signing key rotation period is outside the supported range.
    #[error("key_rotation_days must be a whole number from 7 to 365")]
    InvalidKeyRotationDays,
    /// The log level is not one of the five names. The value is not included.
    #[error(
        "log level must be one of error, warn, info, debug or trace (set HATID_LOG_LEVEL or log_level)"
    )]
    InvalidLogLevel,
    /// The log format is not `text` or `json`. The value is not included.
    #[error("log format must be text or json (set HATID_LOG_FORMAT or log_format)")]
    InvalidLogFormat,
}

/// The keys the TOML file may set. Unknown keys are an error so typos surface.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: Option<String>,
    issuer: Option<String>,
    database_url: Option<String>,
    data_dir: Option<PathBuf>,
    trusted_proxies: Option<Vec<String>>,
    // Read as `i64` so that out-of-range values reach the limit check and get the fixed message.
    rate_limit_ip: Option<i64>,
    rate_limit_account: Option<i64>,
    rate_limit_token_ip: Option<i64>,
    rate_limit_client: Option<i64>,
    key_rotation_days: Option<i64>,
    log_level: Option<String>,
    log_format: Option<String>,
}

impl Config {
    /// The issuer as a string with any trailing `/` removed, for `iss` claims and discovery URLs.
    #[must_use]
    pub fn issuer_str(&self) -> &str {
        self.issuer.as_str().trim_end_matches('/')
    }

    /// Builds the configuration from defaults, then the optional TOML `file`, then `env`.
    ///
    /// `env` is the `HATID_*` map supplied by the caller, and this function reads no `HATID_*`
    /// setting from the process environment. The default data directory is the exception: when
    /// neither `env` nor `file` names one, it comes from the platform's data directory
    /// (`dirs::data_dir`), which reads the process environment (such as `XDG_DATA_HOME` or
    /// `HOME`).
    ///
    /// # Errors
    ///
    /// Returns an error if `file` cannot be read or parsed, if `HATID_LISTEN` or the issuer
    /// is malformed, if the issuer is plain `http` on a non-loopback host, if the data
    /// directory is relative, or if no data directory can be chosen.
    pub fn load(file: Option<&Path>, env: &HashMap<String, String>) -> Result<Config, ConfigError> {
        let file = match file {
            Some(path) => {
                let text = std::fs::read_to_string(path)?;
                toml::from_str::<FileConfig>(&text).map_err(|err| parse_error(&text, &err))?
            }
            None => FileConfig::default(),
        };

        let listen_raw = env
            .get("HATID_LISTEN")
            .cloned()
            .or(file.listen)
            .unwrap_or_else(|| DEFAULT_LISTEN.to_owned());
        let listen = listen_raw
            .parse::<SocketAddr>()
            .map_err(|_| ConfigError::InvalidListen(listen_raw))?;

        let issuer_raw = env
            .get("HATID_ISSUER")
            .cloned()
            .or(file.issuer)
            .unwrap_or_else(|| DEFAULT_ISSUER.to_owned());
        let issuer = parse_issuer(&issuer_raw)?;

        let data_dir = match env
            .get("HATID_DATA_DIR")
            .map(PathBuf::from)
            .or(file.data_dir)
        {
            Some(dir) => dir,
            None => default_data_dir(is_container(env))?,
        };
        if !data_dir.is_absolute() {
            return Err(ConfigError::InvalidDataDir(data_dir));
        }

        let database_url = env
            .get("HATID_DATABASE_URL")
            .cloned()
            .or(file.database_url)
            .unwrap_or_else(|| default_sqlite_url(&data_dir));

        let trusted_proxies = match env.get("HATID_TRUSTED_PROXIES") {
            Some(raw) => parse_trusted_env(raw)?,
            None => parse_trusted_file(file.trusted_proxies.as_deref().unwrap_or_default())?,
        };

        let rate_limits = RateLimits {
            ip: resolve_rate_limit(
                "rate_limit_ip",
                env,
                "HATID_RATE_LIMIT_IP",
                file.rate_limit_ip,
                DEFAULT_RATE_LIMIT_IP,
            )?,
            account: resolve_rate_limit(
                "rate_limit_account",
                env,
                "HATID_RATE_LIMIT_ACCOUNT",
                file.rate_limit_account,
                DEFAULT_RATE_LIMIT_ACCOUNT,
            )?,
            token_ip: resolve_rate_limit(
                "rate_limit_token_ip",
                env,
                "HATID_RATE_LIMIT_TOKEN_IP",
                file.rate_limit_token_ip,
                DEFAULT_RATE_LIMIT_TOKEN_IP,
            )?,
            client: resolve_rate_limit(
                "rate_limit_client",
                env,
                "HATID_RATE_LIMIT_CLIENT",
                file.rate_limit_client,
                DEFAULT_RATE_LIMIT_CLIENT,
            )?,
        };

        let log_level = match env.get("HATID_LOG_LEVEL").or(file.log_level.as_ref()) {
            Some(raw) => LogLevel::parse(raw).ok_or(ConfigError::InvalidLogLevel)?,
            None => LogLevel::Info,
        };
        let log_format = match env.get("HATID_LOG_FORMAT").or(file.log_format.as_ref()) {
            Some(raw) => Some(LogFormat::parse(raw).ok_or(ConfigError::InvalidLogFormat)?),
            None => None,
        };

        Ok(Config {
            listen,
            issuer,
            database_url,
            data_dir,
            trusted_proxies,
            rate_limits,
            key_rotation_days: rotation_days(env, file.key_rotation_days)?,
            log_level,
            log_format,
        })
    }
}

fn rotation_days(env: &HashMap<String, String>, file: Option<i64>) -> Result<u16, ConfigError> {
    let days = match env.get("HATID_KEY_ROTATION_DAYS") {
        Some(raw) => raw.trim().parse::<u16>().ok(),
        None => u16::try_from(file.unwrap_or(90)).ok(),
    };
    days.filter(|n| (7..=365).contains(n))
        .ok_or(ConfigError::InvalidKeyRotationDays)
}

/// Parses the `HATID_TRUSTED_PROXIES` value. Entries are separated by commas, and whitespace
/// around each entry is ignored. A blank value means no proxy is trusted, and it replaces any
/// list in the file. An empty entry between commas is an error.
fn parse_trusted_env(raw: &str) -> Result<Vec<Cidr>, ConfigError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',').map(parse_trusted_entry).collect()
}

/// Parses the `trusted_proxies` list from the TOML file, with the same entry rules as the env
/// value.
fn parse_trusted_file(entries: &[String]) -> Result<Vec<Cidr>, ConfigError> {
    entries
        .iter()
        .map(|entry| parse_trusted_entry(entry))
        .collect()
}

/// Parses one trusted entry: an IP address or a CIDR range, with surrounding whitespace removed.
fn parse_trusted_entry(entry: &str) -> Result<Cidr, ConfigError> {
    Cidr::parse(entry.trim()).ok_or(ConfigError::InvalidTrustedProxy)
}

/// The effective value of one rate-limit setting: the env value if set, else the file value,
/// else `default`. The value must be a whole number from 1 to `MAX_RATE_LIMIT`.
fn resolve_rate_limit(
    name: &'static str,
    env: &HashMap<String, String>,
    env_key: &str,
    file: Option<i64>,
    default: u32,
) -> Result<u32, ConfigError> {
    let value = match env.get(env_key) {
        Some(raw) => Some(
            raw.trim()
                .parse::<i64>()
                .map_err(|_| ConfigError::InvalidRateLimit(name))?,
        ),
        None => file,
    };
    let Some(value) = value else {
        return Ok(default);
    };
    u32::try_from(value)
        .ok()
        .filter(|limit| (1..=MAX_RATE_LIMIT).contains(limit))
        .ok_or(ConfigError::InvalidRateLimit(name))
}

/// Turns a TOML parse failure into a position-only error. The document text is never kept,
/// because the file may hold secrets such as a database password.
fn parse_error(text: &str, err: &toml::de::Error) -> ConfigError {
    let Some(span) = err.span() else {
        return ConfigError::Parse { line: 0, column: 0 };
    };
    let before = text.get(..span.start).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    ConfigError::Parse { line, column }
}

/// Parses the issuer, strips its trailing `/`, and enforces the scheme, credential, query,
/// fragment and plain-`http` host rules. Errors carry a fixed reason, never any input.
pub(crate) fn parse_issuer(raw: &str) -> Result<Url, ConfigError> {
    let Ok(url) = Url::parse(raw.trim_end_matches('/')) else {
        return Err(ConfigError::InvalidIssuer("issuer is not a valid URL"));
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ConfigError::InvalidIssuer("issuer must use http or https"));
    }
    if has_credentials(&url) {
        return Err(ConfigError::InvalidIssuer(
            "issuer must not contain credentials",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::InvalidIssuer(
            "issuer must not contain a query or fragment",
        ));
    }
    if url.scheme() == "http" && !is_loopback_host(&url) {
        return Err(ConfigError::InsecureIssuer(
            "plain http is only allowed for localhost, 127.0.0.1 and ::1",
        ));
    }
    Ok(url)
}

/// Whether the URL carries a username or password.
fn has_credentials(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// Fixed-shape form of `database_url` for diagnostics: its scheme and `://[redacted]`, such as
/// `postgres://[redacted]`. Everything after `://` is dropped, so no part of a password, user,
/// host, path, query value or fragment can appear. Input without a valid scheme becomes
/// `[redacted]`.
fn redact_database_url(raw: &str) -> String {
    match raw.split_once("://") {
        Some((scheme, _)) if is_scheme(scheme) => format!("{scheme}://[redacted]"),
        _ => "[redacted]".to_owned(),
    }
}

/// Whether `text` is a syntactically valid URL scheme (RFC 3986 section 3.1).
fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Whether the URL's host is one that may use plain `http`.
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// The data directory used when none is configured.
fn default_data_dir(container: bool) -> Result<PathBuf, ConfigError> {
    if container {
        Ok(PathBuf::from(CONTAINER_DATA_DIR))
    } else {
        dirs::data_dir()
            .map(|dir| dir.join("hatid"))
            .ok_or(ConfigError::NoDataDir)
    }
}

/// The SQLite URL for `data_dir/hatid.db`. The path is percent-encoded, so `?`, `#`, `%` and
/// spaces in it reach sqlx's parser unchanged.
fn default_sqlite_url(data_dir: &Path) -> String {
    let db = data_dir.join("hatid.db");
    format!(
        "sqlite://{}?mode=rwc",
        percent_encode_path(db.as_os_str().as_encoded_bytes())
    )
}

/// Percent-encodes every byte except ASCII alphanumerics, `-`, `.`, `_`, `~` and `/`.
fn percent_encode_path(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    out
}

/// Whether hatid is running in a container: `HATID_CONTAINER=1` or `/.dockerenv` exists.
fn is_container(env: &HashMap<String, String>) -> bool {
    env.get("HATID_CONTAINER").is_some_and(|value| value == "1") || dockerenv_exists()
}

/// Whether `/.dockerenv` exists. Kept separate so the env-map logic above stays testable.
fn dockerenv_exists() -> bool {
    Path::new("/.dockerenv").exists()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::str::FromStr;

    use sqlx::sqlite::SqliteConnectOptions;
    use tempfile::NamedTempFile;

    use super::{Config, ConfigError};

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// A TOML file holding `contents`, deleted when the returned handle is dropped.
    fn temp_toml(contents: &str) -> NamedTempFile {
        let file = tempfile::Builder::new()
            .suffix(".toml")
            .tempfile()
            .expect("create temp config file");
        std::fs::write(file.path(), contents).expect("write temp config file");
        file
    }

    /// Fails if `text` contains `secret`. The secret itself is not printed.
    fn assert_no_secret(text: &str, secret: &str) {
        assert!(!text.contains(secret), "a secret leaked into diagnostics");
    }

    #[test]
    fn defaults_with_no_input() {
        let cfg = Config::load(None, &HashMap::new()).expect("defaults load");
        assert_eq!(cfg.listen, "0.0.0.0:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(
            cfg.issuer.as_str().trim_end_matches('/'),
            "http://localhost:8080"
        );
        assert!(
            cfg.database_url.ends_with("hatid.db?mode=rwc"),
            "database_url was {}",
            cfg.database_url
        );
    }

    #[test]
    fn env_overrides_file() {
        let file = temp_toml("issuer = \"https://a.example\"\n");
        let cfg = Config::load(
            Some(file.path()),
            &env(&[("HATID_ISSUER", "https://b.example")]),
        )
        .expect("load");
        assert_eq!(
            cfg.issuer.as_str().trim_end_matches('/'),
            "https://b.example"
        );
    }

    #[test]
    fn file_values_apply_without_env() {
        let file = temp_toml("issuer = \"https://a.example\"\n");
        let cfg = Config::load(Some(file.path()), &HashMap::new()).expect("load");
        assert_eq!(
            cfg.issuer.as_str().trim_end_matches('/'),
            "https://a.example"
        );
    }

    #[test]
    fn rejects_http_non_localhost() {
        let err =
            Config::load(None, &env(&[("HATID_ISSUER", "http://id.example.org")])).unwrap_err();
        assert!(matches!(err, ConfigError::InsecureIssuer(_)), "{err:?}");
    }

    #[test]
    fn allows_http_loopback() {
        for issuer in [
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
            "http://localhost:9000",
        ] {
            let cfg = Config::load(None, &env(&[("HATID_ISSUER", issuer)])).expect(issuer);
            assert_eq!(cfg.issuer.as_str().trim_end_matches('/'), issuer);
        }
    }

    #[test]
    fn rejects_issuer_with_query_or_fragment() {
        for issuer in ["https://a.example/?x=1", "https://a.example/#frag"] {
            let err = Config::load(None, &env(&[("HATID_ISSUER", issuer)])).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidIssuer(_)),
                "{issuer}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_non_http_scheme() {
        let err = Config::load(None, &env(&[("HATID_ISSUER", "ftp://a.example")])).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidIssuer(_)), "{err:?}");
    }

    #[test]
    fn rejects_issuer_with_credentials_and_does_not_echo_them() {
        for issuer in [
            "https://svc-user:s3cret@id.example",
            "http://svc-user:s3cret@id.example",
            "ftp://svc-user:s3cret@id.example",
            "ht tp://svc-user:s3cret@id.example",
        ] {
            let err = Config::load(None, &env(&[("HATID_ISSUER", issuer)])).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidIssuer(_)), "{err:?}");
            for text in [format!("{err:?}"), format!("{err}")] {
                assert_no_secret(&text, "s3cret");
                assert_no_secret(&text, "svc-user");
            }
        }
    }

    #[test]
    fn config_debug_hides_database_secrets() {
        // Password in userinfo, a query value, a fragment, and malformed input.
        for raw in [
            "postgres://u:s3cret@h/db",
            "postgres://u@h/db?password=s3cret",
            "postgres://u:pw@h/db#s3cret",
            "not a url s3cret",
        ] {
            let cfg = Config::load(None, &env(&[("HATID_DATABASE_URL", raw)])).expect("load");
            let debug = format!("{cfg:?}");
            assert_no_secret(&debug, "s3cret");
            assert!(debug.contains("[redacted]"), "{debug}");
        }

        let cfg = Config::load(
            None,
            &env(&[("HATID_DATABASE_URL", "postgres://u:s3cret@h/db")]),
        )
        .expect("load");
        assert!(
            format!("{cfg:?}").contains("database_url: \"postgres://[redacted]\""),
            "{cfg:?}"
        );
    }

    #[test]
    fn invalid_issuer_errors_hide_query_fragment_and_malformed_input() {
        for issuer in [
            "https://id.example/?token=s3cret",
            "https://id.example/#s3cret",
            "http://id.example/?token=s3cret",
            "ht tp://id.example s3cret",
            "not a url s3cret",
        ] {
            let err = Config::load(None, &env(&[("HATID_ISSUER", issuer)])).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidIssuer(_)), "{err:?}");
            assert_no_secret(&format!("{err:?}"), "s3cret");
            assert_no_secret(&format!("{err}"), "s3cret");
        }
    }

    #[test]
    fn parse_error_reports_position_not_document() {
        let file = temp_toml("database_url = \"postgres://u:s3cret@h/db\"\nlisten = \n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { line: 2, .. }), "{err:?}");
        assert_no_secret(&format!("{err:?}"), "s3cret");
        assert_no_secret(&format!("{err}"), "s3cret");

        let file = temp_toml("databse_url = \"postgres://u:s3cret@h/db\"\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert_no_secret(&format!("{err:?}"), "s3cret");
        assert_no_secret(&format!("{err}"), "s3cret");
    }

    #[test]
    fn strips_trailing_slash_from_issuer() {
        let cfg =
            Config::load(None, &env(&[("HATID_ISSUER", "https://a.example/auth/")])).expect("load");
        assert_eq!(cfg.issuer.as_str(), "https://a.example/auth");
    }

    #[test]
    #[cfg(unix)]
    fn container_flag_selects_var_lib() {
        let cfg = Config::load(None, &env(&[("HATID_CONTAINER", "1")])).expect("load");
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/hatid"));
        assert_eq!(
            cfg.database_url,
            "sqlite:///var/lib/hatid/hatid.db?mode=rwc"
        );
    }

    #[test]
    fn data_dir_env_drives_database_url() {
        #[cfg(unix)]
        let dir = PathBuf::from("/srv/hatid");
        #[cfg(not(unix))]
        let temp = tempfile::tempdir().expect("create a data directory");
        #[cfg(not(unix))]
        let dir = temp.path().join("hatid");
        let cfg = Config::load(
            None,
            &env(&[("HATID_DATA_DIR", dir.to_str().expect("utf-8 path"))]),
        )
        .expect("load");
        assert_eq!(cfg.data_dir, dir);
        #[cfg(unix)]
        assert_eq!(cfg.database_url, "sqlite:///srv/hatid/hatid.db?mode=rwc");
        let opts = SqliteConnectOptions::from_str(&cfg.database_url).expect("sqlx parses the URL");
        assert_eq!(opts.get_filename(), dir.join("hatid.db").as_path());
    }

    #[test]
    fn default_sqlite_url_round_trips_through_sqlx() {
        // `?`, `#`, `%` and a space are the characters sqlx's parser would misread.
        // Windows filenames cannot contain `?`; still exercise the other characters on a
        // native absolute path, including its drive letter and directory separators.
        #[cfg(unix)]
        let dir = PathBuf::from("/srv/odd ?dir%#/x");
        #[cfg(not(unix))]
        let temp = tempfile::tempdir().expect("create a data directory");
        #[cfg(not(unix))]
        let dir = temp.path().join("odd dir%#").join("x");
        let cfg = Config::load(
            None,
            &env(&[("HATID_DATA_DIR", dir.to_str().expect("utf-8 path"))]),
        )
        .expect("load");
        let opts = SqliteConnectOptions::from_str(&cfg.database_url).expect("sqlx parses the URL");
        assert_eq!(opts.get_filename(), dir.join("hatid.db").as_path());
    }

    #[test]
    fn issuer_str_has_no_trailing_slash() {
        let cfg =
            Config::load(None, &env(&[("HATID_ISSUER", "http://localhost:8080")])).expect("load");
        assert_eq!(cfg.issuer_str(), "http://localhost:8080");

        let cfg = Config::load(None, &env(&[("HATID_ISSUER", "https://id.example/base/")]))
            .expect("load");
        assert_eq!(cfg.issuer_str(), "https://id.example/base");
    }

    #[test]
    fn rejects_relative_data_dir_from_env() {
        let err = Config::load(None, &env(&[("HATID_DATA_DIR", "data")])).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataDir(_)), "{err:?}");
    }

    #[test]
    fn rejects_relative_data_dir_from_file() {
        let file = temp_toml("data_dir = \"data\"\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataDir(_)), "{err:?}");
    }

    fn trusted_texts(cfg: &Config) -> Vec<String> {
        cfg.trusted_proxies
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn defaults_trust_no_proxy_and_use_documented_limits() {
        let cfg = Config::load(None, &HashMap::new()).expect("defaults load");
        assert_eq!(cfg.trusted_proxies.len(), 0);
        assert_eq!(cfg.rate_limits.ip, 100);
        assert_eq!(cfg.rate_limits.account, 20);
        assert_eq!(cfg.rate_limits.token_ip, 300);
        assert_eq!(cfg.rate_limits.client, 120);
    }

    #[test]
    fn env_trusted_proxies_accept_addresses_and_ranges_with_whitespace() {
        let cfg = Config::load(
            None,
            &env(&[(
                "HATID_TRUSTED_PROXIES",
                " 10.0.0.1 ,192.168.0.0/16 , 2001:db8::/32 ",
            )]),
        )
        .expect("load");
        assert_eq!(
            trusted_texts(&cfg),
            ["10.0.0.1/32", "192.168.0.0/16", "2001:db8::/32"]
        );
    }

    #[test]
    fn empty_env_trusted_proxies_trusts_nothing_and_overrides_the_file() {
        let file = temp_toml("trusted_proxies = [\"10.0.0.1\"]\n");
        let cfg = Config::load(Some(file.path()), &env(&[("HATID_TRUSTED_PROXIES", "   ")]))
            .expect("load");
        assert_eq!(cfg.trusted_proxies.len(), 0);
    }

    #[test]
    fn file_trusted_proxies_apply_without_env() {
        let file = temp_toml("trusted_proxies = [\" 10.0.0.0/8\", \"127.0.0.1\"]\n");
        let cfg = Config::load(Some(file.path()), &HashMap::new()).expect("load");
        assert_eq!(trusted_texts(&cfg), ["10.0.0.0/8", "127.0.0.1/32"]);
    }

    #[test]
    fn malformed_trusted_proxies_fail_closed_without_echoing_input() {
        let cases: [&str; 6] = [
            "10.0.0.0/33s3cret",
            "10.0.0.1,,192.168.0.1",
            "10.0.0.1,s3cret",
            "10.0.0.1,",
            "2001:db8::/129 s3cret",
            "not-an-ip s3cret",
        ];
        for raw in cases {
            let err = Config::load(None, &env(&[("HATID_TRUSTED_PROXIES", raw)])).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidTrustedProxy),
                "{raw}: {err:?}"
            );
            assert_no_secret(&format!("{err:?}"), "s3cret");
            assert_no_secret(&format!("{err}"), "s3cret");
        }
    }

    #[test]
    fn file_trusted_proxy_entries_are_validated_too() {
        let file = temp_toml("trusted_proxies = [\"10.0.0.1\", \"\"]\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidTrustedProxy), "{err:?}");
        let file = temp_toml("trusted_proxies = [\"10.0.0.0/40 s3cret\"]\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidTrustedProxy), "{err:?}");
        assert_no_secret(&format!("{err:?}"), "s3cret");
    }

    #[test]
    fn rate_limit_env_overrides_file_and_accepts_bounds() {
        let file = temp_toml("rate_limit_ip = 5\n");
        let cfg = Config::load(
            Some(file.path()),
            &env(&[
                ("HATID_RATE_LIMIT_IP", " 1 "),
                ("HATID_RATE_LIMIT_ACCOUNT", "10000"),
                ("HATID_RATE_LIMIT_TOKEN_IP", "3"),
                ("HATID_RATE_LIMIT_CLIENT", "10000"),
            ]),
        )
        .expect("load");
        assert_eq!(cfg.rate_limits.ip, 1);
        assert_eq!(cfg.rate_limits.account, 10_000);
        assert_eq!(cfg.rate_limits.token_ip, 3);
        assert_eq!(cfg.rate_limits.client, 10_000);
    }

    #[test]
    fn file_rate_limits_apply_without_env() {
        let file =
            temp_toml("rate_limit_ip = 7\nrate_limit_token_ip = 9\nrate_limit_client = 11\n");
        let cfg = Config::load(Some(file.path()), &HashMap::new()).expect("load");
        assert_eq!(cfg.rate_limits.ip, 7);
        assert_eq!(cfg.rate_limits.account, 20);
        assert_eq!(cfg.rate_limits.token_ip, 9);
        assert_eq!(cfg.rate_limits.client, 11);
    }

    #[test]
    fn out_of_range_rate_limits_are_refused_by_name_and_value() {
        let bad = [
            "0",
            "-1",
            "10001",
            "4294967295",
            "4294967296",
            "99999999999999999999999",
            "",
            "abc",
            "12s3cret",
        ];
        for key in [
            "HATID_RATE_LIMIT_IP",
            "HATID_RATE_LIMIT_ACCOUNT",
            "HATID_RATE_LIMIT_TOKEN_IP",
            "HATID_RATE_LIMIT_CLIENT",
        ] {
            for raw in bad {
                let err = Config::load(None, &env(&[(key, raw)])).unwrap_err();
                assert!(
                    matches!(err, ConfigError::InvalidRateLimit(_)),
                    "{key}={raw}: {err:?}"
                );
                assert_no_secret(&format!("{err:?}"), "s3cret");
                assert_no_secret(&format!("{err}"), "s3cret");
            }
        }
    }

    #[test]
    fn out_of_range_file_rate_limits_are_refused() {
        for value in ["0", "-5", "10001", "4294967295"] {
            let file = temp_toml(&format!("rate_limit_account = {value}\n"));
            let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidRateLimit(_)),
                "{value}: {err:?}"
            );
        }
        // A number beyond i64 never reaches the limit check: the TOML parser refuses it with a
        // position-only error, which is still a refusal and echoes nothing.
        let file = temp_toml("rate_limit_account = 99999999999999999999999\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }), "{err:?}");
    }
}

#[cfg(test)]
mod log_settings_tests {
    use super::*;

    fn temp_toml(contents: &str) -> tempfile::NamedTempFile {
        let file = tempfile::Builder::new()
            .suffix(".toml")
            .tempfile()
            .expect("create temp config file");
        std::fs::write(file.path(), contents).expect("write temp config file");
        file
    }

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn logging_defaults_to_info_and_automatic_format() {
        let cfg = Config::load(None, &HashMap::new()).expect("defaults load");
        assert_eq!(cfg.log_level, LogLevel::Info);
        assert_eq!(cfg.log_format, None);
    }

    #[test]
    fn logging_env_selects_level_and_format() {
        let cfg = Config::load(
            None,
            &env(&[("HATID_LOG_LEVEL", " debug "), ("HATID_LOG_FORMAT", "json")]),
        )
        .expect("load");
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.log_format, Some(LogFormat::Json));
    }

    #[test]
    fn every_level_name_is_accepted_and_nothing_else() {
        for (name, level) in [
            ("error", LogLevel::Error),
            ("warn", LogLevel::Warn),
            ("info", LogLevel::Info),
            ("debug", LogLevel::Debug),
            ("trace", LogLevel::Trace),
        ] {
            let cfg = Config::load(None, &env(&[("HATID_LOG_LEVEL", name)])).expect(name);
            assert_eq!(cfg.log_level, level, "{name}");
        }
        for bad in ["", "INFO", "information", "info,hatid=trace", "0"] {
            let err = Config::load(None, &env(&[("HATID_LOG_LEVEL", bad)])).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidLogLevel), "{bad:?}");
        }
    }

    #[test]
    fn invalid_logging_values_are_refused_without_echo() {
        let err = Config::load(None, &env(&[("HATID_LOG_LEVEL", "loud-marker")])).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("HATID_LOG_LEVEL"), "{text}");
        assert!(!text.contains("loud-marker"), "{text}");

        let err = Config::load(None, &env(&[("HATID_LOG_FORMAT", "xml-marker")])).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("HATID_LOG_FORMAT"), "{text}");
        assert!(!text.contains("xml-marker"), "{text}");
    }

    #[test]
    fn logging_file_keys_apply_and_env_overrides_them() {
        let file = temp_toml("log_level = \"warn\"\nlog_format = \"text\"\n");
        let cfg = Config::load(Some(file.path()), &HashMap::new()).expect("file load");
        assert_eq!(cfg.log_level, LogLevel::Warn);
        assert_eq!(cfg.log_format, Some(LogFormat::Text));

        let cfg = Config::load(
            Some(file.path()),
            &env(&[("HATID_LOG_LEVEL", "error"), ("HATID_LOG_FORMAT", "json")]),
        )
        .expect("env load");
        assert_eq!(cfg.log_level, LogLevel::Error);
        assert_eq!(cfg.log_format, Some(LogFormat::Json));
    }

    #[test]
    fn invalid_logging_file_values_are_refused() {
        let file = temp_toml("log_level = \"loud\"\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidLogLevel));
    }
}
