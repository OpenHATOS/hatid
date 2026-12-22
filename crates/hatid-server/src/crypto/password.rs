//! Password hashing for hatid: Argon2id under one fixed cost, and the rules for a new password.
//! Nothing here reads the store, the routes or an account.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::{self, PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, PasswordHash, Version};
use serde::{Deserialize, Deserializer};
use thiserror::Error;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// The minimum length of a new password, in Unicode scalar values.
pub const PASSWORD_MIN_CHARS: usize = 12;
/// The maximum length of a new password, in UTF-8 bytes. 256 characters of any script fit.
pub const PASSWORD_MAX_BYTES: usize = 1024;
/// The most hashes that run at once on one host.
pub const HASH_PERMITS_MAX: usize = 4;
/// How long a request waits for a hash slot before it is refused as busy.
pub const HASH_WAIT: Duration = Duration::from_secs(2);

/// Argon2 memory cost in KiB. Fixed, so a stored hash cannot choose a larger one.
const M_COST_KIB: u32 = 19_456;
/// Argon2 time cost (passes).
const T_COST: u32 = 2;
/// Argon2 parallelism (lanes).
const P_COST: u32 = 1;
/// Argon2 output length in bytes.
const OUTPUT_LEN: usize = 32;
/// Argon2 salt length in bytes, as generated for a new hash.
const SALT_LEN: usize = 16;
/// The PHC parameter string every stored hash must carry, exactly.
const STORED_PARAMS: &str = "m=19456,t=2,p=1";
/// The Argon2 version every stored hash must carry (0x13).
const STORED_VERSION: u32 = 19;
/// The PHC algorithm name every stored hash must carry.
const STORED_ALGORITHM: &str = "argon2id";
/// A fixed salt for the hash run when there is no stored hash, so an unknown user costs the same.
const DUMMY_SALT: [u8; SALT_LEN] = *b"hatid-dummy-salt";

/// The Argon2 parameters. `Params::new` is `const`, so an invalid constant fails the build.
const PARAMS: Params = match Params::new(M_COST_KIB, T_COST, P_COST, Some(OUTPUT_LEN)) {
    Ok(params) => params,
    Err(_) => panic!("the fixed Argon2 parameters are valid"),
};

/// A password as typed. It is wiped on drop and never printed.
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Takes ownership of `raw`, without trimming or changing it.
    #[must_use]
    pub fn new(raw: String) -> Self {
        Self(Zeroizing::new(raw))
    }

    /// The password text, for hashing and comparison only.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Why a new password was refused. Sign-in never checks these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PasswordRule {
    /// Fewer than `PASSWORD_MIN_CHARS` characters.
    #[error("the password is shorter than the minimum length")]
    TooShort,
    /// More than `PASSWORD_MAX_BYTES` bytes.
    #[error("the password is longer than the maximum length")]
    TooLong,
    /// The same as the username, ignoring letter case.
    #[error("the password is the same as the username")]
    IsUsername,
}

/// Checks a new password against the rules. For a new password only; sign-in never calls this.
///
/// # Errors
///
/// Returns the first rule the password breaks.
pub fn check_new_password(password: &Secret, username: &str) -> Result<(), PasswordRule> {
    let text = password.expose();
    if text.len() > PASSWORD_MAX_BYTES {
        return Err(PasswordRule::TooLong);
    }
    if text.chars().count() < PASSWORD_MIN_CHARS {
        return Err(PasswordRule::TooShort);
    }
    if text.to_lowercase() == username.to_lowercase() {
        return Err(PasswordRule::IsUsername);
    }
    Ok(())
}

/// A password operation that failed. The messages are fixed and carry no input.
#[derive(Debug, Error)]
pub enum PasswordError {
    /// No hash slot became free within `HASH_WAIT`.
    #[error("the password service is busy")]
    Busy,
    /// The stored hash is not one this server wrote.
    #[error("the stored password hash is not in the expected form")]
    Corrupt,
    /// The hash could not be computed.
    #[error("the password could not be processed")]
    Failed,
}

/// Runs Argon2id with a bounded number of concurrent hashes. Each hash holds a slot from the
/// request until the hash itself ends, even if the request is dropped.
#[derive(Clone)]
pub struct PasswordHasher {
    permits: Arc<Semaphore>,
    wait: Duration,
}

impl fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHasher").finish_non_exhaustive()
    }
}

impl PasswordHasher {
    /// A hasher with `permits` slots (at least one) and `wait` for a slot.
    #[must_use]
    pub fn new(permits: usize, wait: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits.max(1))),
            wait,
        }
    }

    /// A hasher sized to this host: one slot per core, between 1 and `HASH_PERMITS_MAX`.
    #[must_use]
    pub fn for_this_host() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Self::new(cores.clamp(1, HASH_PERMITS_MAX), HASH_WAIT)
    }

    /// Hashes a new password into a PHC string.
    ///
    /// # Errors
    ///
    /// Returns `Busy` if no slot frees within the wait, and `Failed` if hashing fails.
    pub async fn hash(&self, password: Secret) -> Result<String, PasswordError> {
        self.run(move || hash_blocking(&password)).await?
    }

    /// Checks a password against a stored hash. With no stored hash it still runs one hash, and
    /// returns `false`.
    ///
    /// # Errors
    ///
    /// Returns `Corrupt` for a stored string this server did not write (checked before any hash
    /// runs), `Busy` if no slot frees within the wait, and `Failed` if hashing fails.
    pub async fn verify(
        &self,
        password: Secret,
        stored: Option<String>,
    ) -> Result<bool, PasswordError> {
        match stored {
            None => self.run(move || dummy_hash(&password)).await?,
            Some(stored) => {
                check_stored(&stored)?;
                self.run(move || verify_blocking(&password, &stored))
                    .await?
            }
        }
    }

    /// Takes a slot, then runs `work` on a blocking thread. The slot moves into that thread, so
    /// it is released only when `work` ends.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PasswordError> {
        let permit = tokio::time::timeout(self.wait, Arc::clone(&self.permits).acquire_owned())
            .await
            .map_err(|_| PasswordError::Busy)?
            .map_err(|_| PasswordError::Failed)?;
        tokio::task::spawn_blocking(move || {
            // Held until `work` ends, even if the caller has gone.
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| PasswordError::Failed)
    }
}

/// The Argon2id context for every hash, with the fixed cost.
fn engine() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, PARAMS)
}

fn hash_blocking(password: &Secret) -> Result<String, PasswordError> {
    engine()
        .hash_password(password.expose().as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|_| PasswordError::Failed)
}

/// Runs the hash for a missing user, so the answer takes as long as for a real one.
fn dummy_hash(password: &Secret) -> Result<bool, PasswordError> {
    engine()
        .hash_password_with_salt(password.expose().as_bytes(), &DUMMY_SALT)
        .map_err(|_| PasswordError::Failed)?;
    Ok(false)
}

fn verify_blocking(password: &Secret, stored: &str) -> Result<bool, PasswordError> {
    let parsed = parse_stored(stored)?;
    match engine().verify_password(password.expose().as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(password_hash::Error::PasswordInvalid) => Ok(false),
        Err(_) => Err(PasswordError::Failed),
    }
}

/// Refuses any stored string this server did not write, before a hash runs on it. Argon2 takes
/// its cost from the string, so a planted one could ask for gigabytes.
fn check_stored(stored: &str) -> Result<(), PasswordError> {
    parse_stored(stored).map(|_| ())
}

fn parse_stored(stored: &str) -> Result<PasswordHash, PasswordError> {
    let parsed = PasswordHash::new(stored).map_err(|_| PasswordError::Corrupt)?;
    let shape_ok = parsed.algorithm.as_str() == STORED_ALGORITHM
        && parsed.version == Some(STORED_VERSION)
        && parsed.params.as_str() == STORED_PARAMS
        && parsed
            .salt
            .as_ref()
            .is_some_and(|salt| salt.len() == SALT_LEN)
        && parsed
            .hash
            .as_ref()
            .is_some_and(|out| out.len() == OUTPUT_LEN);
    if shape_ok {
        Ok(parsed)
    } else {
        Err(PasswordError::Corrupt)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;

    use super::{
        HASH_WAIT, PASSWORD_MAX_BYTES, PasswordError, PasswordHasher, PasswordRule, Secret,
        check_new_password,
    };

    const MARKER: &str = "MARKER-ABC-123456";
    const USER: &str = "example-user-name";

    fn pw(text: &str) -> Secret {
        Secret::new(text.to_owned())
    }

    #[test]
    fn new_passwords_are_counted_in_characters() {
        assert!(
            matches!(
                check_new_password(&pw(&"a".repeat(11)), USER),
                Err(PasswordRule::TooShort)
            ),
            "11 ASCII characters are refused"
        );
        assert!(
            check_new_password(&pw(&"a".repeat(12)), USER).is_ok(),
            "12 ASCII characters are accepted"
        );
        assert!(
            matches!(
                check_new_password(&pw(&"\u{1F600}".repeat(11)), USER),
                Err(PasswordRule::TooShort)
            ),
            "11 four-byte characters are refused"
        );
        assert!(
            check_new_password(&pw(&"\u{1F600}".repeat(12)), USER).is_ok(),
            "12 four-byte characters are accepted"
        );
        assert!(
            check_new_password(&pw(&"\u{1F600}".repeat(64)), USER).is_ok(),
            "64 four-byte characters are accepted"
        );
    }

    #[test]
    fn long_passwords_are_bounded_in_bytes() {
        assert!(
            check_new_password(&pw(&"a".repeat(PASSWORD_MAX_BYTES)), USER).is_ok(),
            "1024 bytes are accepted"
        );
        assert!(
            matches!(
                check_new_password(&pw(&"a".repeat(PASSWORD_MAX_BYTES + 1)), USER),
                Err(PasswordRule::TooLong)
            ),
            "1025 bytes are refused"
        );
        assert!(
            check_new_password(&pw(&"\u{1F600}".repeat(256)), USER).is_ok(),
            "256 four-byte characters are accepted"
        );
    }

    #[tokio::test]
    async fn spaces_are_kept_and_counted() {
        let spaced = "  abcdefghij  ";
        assert!(
            check_new_password(&pw(spaced), USER).is_ok(),
            "12 characters with spaces at both ends are accepted"
        );
        let hasher = PasswordHasher::new(1, HASH_WAIT);
        let stored = hasher.hash(pw(spaced)).await.expect("hash");
        assert!(
            hasher
                .verify(pw(spaced), Some(stored.clone()))
                .await
                .expect("verify"),
            "the spaced password verifies"
        );
        assert!(
            !hasher
                .verify(pw("abcdefghij"), Some(stored))
                .await
                .expect("verify"),
            "the trimmed password does not verify"
        );
    }

    #[test]
    fn a_password_equal_to_the_username_is_refused() {
        assert!(
            matches!(
                check_new_password(&pw("example-user-name"), USER),
                Err(PasswordRule::IsUsername)
            ),
            "the same text is refused"
        );
        assert!(
            matches!(
                check_new_password(&pw("EXAMPLE-user-NAME"), USER),
                Err(PasswordRule::IsUsername)
            ),
            "the same text in other letter case is refused"
        );
    }

    #[tokio::test]
    async fn hashes_are_salted_argon2id_with_our_cost() {
        let hasher = PasswordHasher::new(1, HASH_WAIT);
        let password = "correct horse battery";
        let first = hasher.hash(pw(password)).await.expect("hash");
        let second = hasher.hash(pw(password)).await.expect("hash");
        assert!(
            first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "the hash carries our algorithm, version and cost"
        );
        assert!(first != second, "two hashes of one password differ by salt");
        assert!(
            hasher
                .verify(pw(password), Some(first.clone()))
                .await
                .expect("verify"),
            "the first hash verifies"
        );
        assert!(
            hasher
                .verify(pw(password), Some(second))
                .await
                .expect("verify"),
            "the second hash verifies"
        );
        assert!(
            !hasher
                .verify(pw("wrong horse battery"), Some(first))
                .await
                .expect("verify"),
            "a wrong password is false"
        );
    }

    /// A PHC-shaped string with the given parts. Salt and output are fixed bytes.
    fn stored(alg: &str, version: &str, params: &str, salt_len: usize, out_len: usize) -> String {
        format!(
            "${alg}${version}${params}${}${}",
            STANDARD_NO_PAD.encode(vec![7_u8; salt_len]),
            STANDARD_NO_PAD.encode(vec![9_u8; out_len]),
        )
    }

    #[tokio::test]
    async fn a_stored_hash_of_another_shape_is_corrupt() {
        let hasher = PasswordHasher::new(1, HASH_WAIT);
        let good = stored("argon2id", "v=19", "m=19456,t=2,p=1", 16, 32);
        assert!(
            matches!(hasher.verify(pw(MARKER), Some(good)).await, Ok(false)),
            "the well-formed control string is a plain mismatch, not corrupt"
        );
        let refused = [
            stored("argon2id", "v=19", "m=65536,t=2,p=1", 16, 32),
            stored("argon2id", "v=19", "m=19456,t=3,p=1", 16, 32),
            stored("argon2id", "v=19", "m=19456,t=2,p=2", 16, 32),
            stored("argon2id", "v=19", "t=2,m=19456,p=1", 16, 32),
            stored("argon2id", "v=19", "m=19456,t=2,p=1,x=1", 16, 32),
            stored("argon2i", "v=19", "m=19456,t=2,p=1", 16, 32),
            stored("argon2id", "v=16", "m=19456,t=2,p=1", 16, 32),
            stored("argon2id", "v=19", "m=19456,t=2,p=1", 8, 32),
            stored("argon2id", "v=19", "m=19456,t=2,p=1", 16, 31),
            stored("argon2id", "v=19", "m=19456,t=2,p=1", 16, 33),
            "$argon2id$v=19$m=19456,t=2,p=1".to_owned(),
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "not a password hash".to_owned(),
        ];
        for shape in refused {
            assert!(
                matches!(
                    hasher.verify(pw(MARKER), Some(shape)).await,
                    Err(PasswordError::Corrupt)
                ),
                "a stored hash of another shape is corrupt"
            );
        }
    }

    #[tokio::test]
    async fn no_stored_hash_is_false_and_takes_a_slot() {
        let hasher = PasswordHasher::new(1, Duration::ZERO);
        let held = Arc::clone(&hasher.permits)
            .acquire_owned()
            .await
            .expect("permit");
        assert!(
            matches!(
                hasher.verify(pw(MARKER), None).await,
                Err(PasswordError::Busy)
            ),
            "with the only slot held and no wait, the check is busy"
        );
        drop(held);
        assert!(
            matches!(hasher.verify(pw(MARKER), None).await, Ok(false)),
            "with no stored hash the check is false"
        );
    }

    #[tokio::test]
    async fn busy_ends_when_a_slot_is_free() {
        let hasher = PasswordHasher::new(1, Duration::ZERO);
        let held = Arc::clone(&hasher.permits)
            .acquire_owned()
            .await
            .expect("permit");
        assert!(
            matches!(
                hasher.hash(pw("correct horse battery")).await,
                Err(PasswordError::Busy)
            ),
            "busy while the slot is held"
        );
        drop(held);
        assert!(
            hasher.hash(pw("correct horse battery")).await.is_ok(),
            "the hash works once the slot is free"
        );
    }

    #[tokio::test]
    async fn a_dropped_request_keeps_its_slot() {
        let hasher = PasswordHasher::new(1, Duration::ZERO);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let worker = hasher.clone();
        let caller = tokio::spawn(async move {
            worker
                .run(move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                })
                .await
        });
        started_rx.await.expect("the work started");
        caller.abort();
        let _ = caller.await;
        assert!(
            matches!(hasher.run(|| ()).await, Err(PasswordError::Busy)),
            "a dropped request still holds its slot"
        );
        release_tx.send(()).expect("the work is still waiting");
        let patient = PasswordHasher {
            wait: Duration::from_secs(30),
            ..hasher.clone()
        };
        assert!(
            patient.run(|| ()).await.is_ok(),
            "the slot is free once the work ends"
        );
    }

    #[tokio::test]
    async fn secrets_and_errors_print_nothing() {
        let secret = pw(MARKER);
        let hasher = PasswordHasher::new(1, HASH_WAIT);
        let texts = [
            format!("{secret:?}"),
            format!("{hasher:?}"),
            format!("{:?}", PasswordError::Busy),
            format!("{}", PasswordError::Busy),
            format!("{:?}", PasswordError::Corrupt),
            format!("{}", PasswordError::Corrupt),
            format!("{:?}", PasswordError::Failed),
            format!("{}", PasswordError::Failed),
            format!("{:?}", PasswordRule::TooShort),
            format!("{}", PasswordRule::IsUsername),
        ];
        for text in texts {
            assert!(!text.contains(MARKER), "no output carries the marker");
        }
    }
}
