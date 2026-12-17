//! Server configuration: an optional TOML file, overridden by `HATID_*` environment variables.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use url::{Host, Url};

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_ISSUER: &str = "http://localhost:8080";
const CONTAINER_DATA_DIR: &str = "/var/lib/hatid";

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
}

// Manual `Debug` so a password in `database_url` never reaches logs or panic messages.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("issuer", &self.issuer)
            .field("database_url", &redact_database_url(&self.database_url))
            .field("data_dir", &self.data_dir)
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
}

/// The keys the TOML file may set. Unknown keys are an error so typos surface.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: Option<String>,
    issuer: Option<String>,
    database_url: Option<String>,
    data_dir: Option<PathBuf>,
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

        Ok(Config {
            listen,
            issuer,
            database_url,
            data_dir,
        })
    }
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
fn parse_issuer(raw: &str) -> Result<Url, ConfigError> {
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
        let cfg = Config::load(None, &env(&[("HATID_DATA_DIR", "/srv/hatid")])).expect("load");
        assert_eq!(cfg.data_dir, PathBuf::from("/srv/hatid"));
        assert_eq!(cfg.database_url, "sqlite:///srv/hatid/hatid.db?mode=rwc");
    }

    #[test]
    fn default_sqlite_url_round_trips_through_sqlx() {
        // `?`, `#`, `%` and a space are the characters sqlx's parser would misread.
        let dir = PathBuf::from("/srv/odd ?dir%#/x");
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
}
