//! Keys for hatid: the master key that seals secrets at rest, and the per-tenant ES256 and RS256
//! signing keys that the master key protects. `key_material` generates, seals and opens both
//! algorithms. `signing` reads a tenant's keys from the store on each use and signs and verifies
//! with them: access tokens are always ES256, and ID tokens use the algorithm of their client.
//!
//! `password` hashes and checks passwords with Argon2id under a fixed cost. `totp` creates and
//! seals TOTP keys and checks codes. Neither knows about the store, the routes or accounts.

pub mod key_material;
pub mod master_key;
pub mod password;
pub mod signing;
pub mod totp;
pub(crate) mod user_code_key;
