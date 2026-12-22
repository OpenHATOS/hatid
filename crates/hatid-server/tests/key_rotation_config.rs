//! Configuration contract for signing key rotation: `key_rotation_days`.
//!
//! The setting comes from `HATID_KEY_ROTATION_DAYS` first, then the `key_rotation_days` TOML
//! integer, then the default of 90. Accepted values are 7 to 365 inclusive. Every refusal is a
//! fixed message that never echoes the rejected input.

use std::collections::HashMap;
use std::fmt::{Debug, Display};
use std::path::{Path, PathBuf};

use hatid_server::config::Config;

const DAYS_VAR: &str = "HATID_KEY_ROTATION_DAYS";
const DEFAULT_DAYS: u16 = 90;

/// The variables every configuration needs, with a data directory under `dir`.
fn base_env(dir: &Path) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("HATID_DATA_DIR".to_owned(), dir.display().to_string());
    env.insert(
        "HATID_ISSUER".to_owned(),
        "http://localhost:9000".to_owned(),
    );
    env.insert(
        "HATID_DATABASE_URL".to_owned(),
        format!("sqlite://{}/hatid.db?mode=rwc", dir.display()),
    );
    env
}

/// The base environment with the rotation variable set to `value`.
fn env_days(dir: &Path, value: &str) -> HashMap<String, String> {
    let mut env = base_env(dir);
    env.insert(DAYS_VAR.to_owned(), value.to_owned());
    env
}

/// Writes `body` as a TOML file under `dir` and returns its path.
fn write_toml(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write the TOML configuration");
    path
}

/// The rotation days from a successful load. Fails the test if the load was refused.
fn accepted<E: Display + Debug>(result: Result<Config, E>, label: &str) -> u16 {
    match result {
        Ok(config) => config.key_rotation_days,
        Err(_) => panic!("{label}: the configuration must be accepted"),
    }
}

/// The text of a refusal, both Display and Debug. Fails the test if the load was accepted.
fn refusal<E: Display + Debug>(result: Result<Config, E>, label: &str) -> String {
    match result {
        Ok(_) => panic!("{label}: the configuration must be refused"),
        Err(err) => format!("{err} {err:?}"),
    }
}

#[test]
fn default_is_ninety_days_when_nothing_is_set() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let days = accepted(Config::load(None, &base_env(dir.path())), "no setting");
    assert!(days == DEFAULT_DAYS, "the default is 90 days");
}

#[test]
fn env_accepts_the_inclusive_bounds_and_values_between() {
    for (value, expected) in [("7", 7), ("8", 8), ("30", 30), ("364", 364), ("365", 365)] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let days = accepted(
            Config::load(None, &env_days(dir.path(), value)),
            "env in range",
        );
        assert!(days == expected, "an in-range environment value is kept");
    }
}

/// The fixed refusal text for an out-of-range or invalid environment value.
const RANGE_MESSAGE: &str = "key_rotation_days must be a whole number from 7 to 365";

#[test]
fn env_refuses_values_outside_seven_to_three_hundred_sixty_five() {
    for value in ["0", "6", "366", "4096", "65535"] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let text = refusal(
            Config::load(None, &env_days(dir.path(), value)),
            "env out of range",
        );
        assert!(
            text.contains(RANGE_MESSAGE),
            "an out-of-range value gets the fixed message"
        );
    }
}

#[test]
fn env_refuses_text_and_non_integer_syntax() {
    for value in ["", "ninety", "90.0", "1e2", "-7", "30 days"] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let text = refusal(
            Config::load(None, &env_days(dir.path(), value)),
            "env not an integer",
        );
        assert!(
            text.contains(RANGE_MESSAGE),
            "an invalid environment value gets the fixed message"
        );
    }
}

#[test]
fn env_trims_surrounding_whitespace_before_parsing() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let days = accepted(
        Config::load(None, &env_days(dir.path(), " 30 ")),
        "env with surrounding spaces",
    );
    assert!(
        days == 30,
        "surrounding whitespace is trimmed before parsing"
    );
}

#[test]
fn refusals_do_not_echo_the_rejected_input() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let text = refusal(
        Config::load(None, &env_days(dir.path(), "7x-raw-input")),
        "env text",
    );
    assert!(
        !text.contains("7x-raw-input"),
        "a text refusal does not echo the input"
    );

    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let range = refusal(
        Config::load(None, &env_days(dir.path(), "4096")),
        "env out of range",
    );
    assert!(
        !range.contains("4096"),
        "a range refusal does not echo the input"
    );
}

#[test]
fn toml_integer_sets_the_days_and_accepts_the_bounds() {
    for (body_days, expected) in [(7, 7), (30, 30), (365, 365)] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let path = write_toml(
            dir.path(),
            "hatid.toml",
            &format!("key_rotation_days = {body_days}\n"),
        );
        let days = accepted(
            Config::load(Some(path.as_path()), &base_env(dir.path())),
            "toml in range",
        );
        assert!(days == expected, "a TOML integer in range is kept");
    }
}

#[test]
fn toml_refuses_out_of_range_integers_and_other_types() {
    for body in [
        "key_rotation_days = 6\n",
        "key_rotation_days = 366\n",
        "key_rotation_days = -1\n",
        "key_rotation_days = \"30\"\n",
        "key_rotation_days = 30.0\n",
        "key_rotation_days = true\n",
    ] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let path = write_toml(dir.path(), "hatid.toml", body);
        refusal(
            Config::load(Some(path.as_path()), &base_env(dir.path())),
            "toml refused",
        );
    }
}

#[test]
fn env_overrides_the_toml_value() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let path = write_toml(dir.path(), "hatid.toml", "key_rotation_days = 30\n");
    let days = accepted(
        Config::load(Some(path.as_path()), &env_days(dir.path(), "45")),
        "env over toml",
    );
    assert!(days == 45, "the environment value wins over TOML");
}

#[test]
fn an_invalid_env_value_is_refused_even_with_a_valid_toml_value() {
    for value in ["ninety", "366", "6", ""] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let path = write_toml(dir.path(), "hatid.toml", "key_rotation_days = 30\n");
        refusal(
            Config::load(Some(path.as_path()), &env_days(dir.path(), value)),
            "invalid env must not fall back to TOML",
        );
    }
}

#[test]
fn toml_applies_when_the_environment_variable_is_absent() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let path = write_toml(dir.path(), "hatid.toml", "key_rotation_days = 120\n");
    let days = accepted(
        Config::load(Some(path.as_path()), &base_env(dir.path())),
        "toml without env",
    );
    assert!(days == 120, "the TOML value applies without the variable");
}
