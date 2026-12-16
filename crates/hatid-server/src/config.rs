//! Server configuration: an optional TOML file, overridden by `HATID_*` environment variables.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use url::{Host, Url};

const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
const DEFAULT_ISSUER: &str = "http://localhost:8080";
const CONTAINER_DATA_DIR: &str = "/var/lib/hatid";

/// Effective server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Address the HTTP server binds to.
    pub listen: SocketAddr,
    /// Public issuer URL. Its trailing `/` is stripped before parsing.
    pub issuer: Url,
    /// Database connection URL.
    pub database_url: String,
    /// Directory that holds the database and other server state.
    pub data_dir: PathBuf,
}

/// Why the configuration could not be loaded.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "ConfigError is the name fixed by the server design"
)]
pub enum ConfigError {
    /// The config file could not be read.
    #[error("cannot read config file: {0}")]
    Io(#[from] std::io::Error),
    /// The config file is not valid TOML for this schema.
    #[error("cannot parse config file: {0}")]
    Parse(#[from] toml::de::Error),
    /// The issuer uses plain `http` on a host other than `localhost`, `127.0.0.1` or `::1`.
    #[error("issuer {0} uses plain http on a non-loopback host")]
    InsecureIssuer(Url),
    /// The issuer is not an `http` or `https` URL without a query or fragment.
    #[error("invalid issuer `{0}`: must be an http or https URL without query or fragment")]
    InvalidIssuer(String),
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
    /// `env` is the `HATID_*` map supplied by the caller. This function never reads the
    /// process environment.
    ///
    /// # Errors
    ///
    /// Returns an error if `file` cannot be read or parsed, if `HATID_LISTEN` or the issuer
    /// is malformed, if the issuer is plain `http` on a non-loopback host, if the data
    /// directory is relative, or if no data directory can be chosen.
    pub fn load(file: Option<&Path>, env: &HashMap<String, String>) -> Result<Config, ConfigError> {
        let file = match file {
            Some(path) => toml::from_str::<FileConfig>(&std::fs::read_to_string(path)?)?,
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
            .unwrap_or_else(|| {
                format!("sqlite://{}?mode=rwc", data_dir.join("hatid.db").display())
            });

        Ok(Config {
            listen,
            issuer,
            database_url,
            data_dir,
        })
    }
}

/// Parses the issuer, strips its trailing `/`, and enforces the scheme, query, fragment and
/// plain-`http` host rules.
fn parse_issuer(raw: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(raw.trim_end_matches('/'))
        .map_err(|_| ConfigError::InvalidIssuer(raw.to_owned()))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ConfigError::InvalidIssuer(raw.to_owned()));
    }
    if url.scheme() == "http" && !is_loopback_host(&url) {
        return Err(ConfigError::InsecureIssuer(url));
    }
    Ok(url)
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
    use std::path::{Path, PathBuf};

    use super::{Config, ConfigError};

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// A TOML file written for one test and removed when the test ends.
    struct TempToml(PathBuf);

    impl TempToml {
        fn new(name: &str, contents: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "hatid-config-test-{}-{name}.toml",
                std::process::id()
            ));
            std::fs::write(&path, contents).expect("write temp config file");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempToml {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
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
        let file = TempToml::new("env-overrides", "issuer = \"https://a.example\"\n");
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
        let file = TempToml::new("file-only", "issuer = \"https://a.example\"\n");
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
        let file = TempToml::new("relative-data-dir", "data_dir = \"data\"\n");
        let err = Config::load(Some(file.path()), &HashMap::new()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidDataDir(_)), "{err:?}");
    }
}
