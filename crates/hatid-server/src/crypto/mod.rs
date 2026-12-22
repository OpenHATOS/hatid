//! Keys for hatid: the master key that seals secrets at rest, and the per-tenant ES256 and RS256
//! signing keys that the master key protects. `key_material` generates, seals and opens both
//! algorithms; `signing` holds the ES256 signing and verification that the server uses today.

pub mod key_material;
pub mod master_key;
pub mod signing;
pub(crate) mod user_code_key;
