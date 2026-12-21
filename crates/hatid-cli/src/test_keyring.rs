//! A stand-in for a token store in the command tests, where the real file store cannot run.
//!
//! [`hatid::client::FileStore`] keeps tokens owner-only, and off Unix it refuses to save at all
//! (`PermissionsUnavailable`). The command tests exercise login, logout, refresh and the transaction
//! journal, which do not depend on how a file is protected, so off Unix they use [`TestKeyring`]:
//! one `{key}.json` file per entry, with the same key rules, written through a temporary file and a
//! rename. It does no owner-only check, because that check belongs to the file store under test.
//!
//! On Unix, [`token_store`] returns the real `FileStore`, so Unix runs are unchanged. The refusal
//! off Unix is tested directly: in `hatid` and by a CLI test that a file sign-in is refused and
//! writes no token file.

use std::fs;
use std::path::PathBuf;

use hatid::client::{ClientError, FileStore, TokenSet, TokenStore, validate_key};

/// The store a command test uses for a directory `dir`: the real `FileStore` on Unix, and
/// [`TestKeyring`] elsewhere.
pub(crate) fn token_store(dir: PathBuf) -> Box<dyn TokenStore> {
    if cfg!(unix) {
        Box::new(FileStore::new(dir))
    } else {
        Box::new(TestKeyring::new(dir))
    }
}

pub(crate) struct TestKeyring {
    dir: PathBuf,
}

impl TestKeyring {
    pub(crate) fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }
}

impl TokenStore for TestKeyring {
    fn load(&self, key: &str) -> Result<Option<TokenSet>, ClientError> {
        validate_key(key)?;
        match fs::read(self.path(key)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn save(&self, key: &str, ts: &TokenSet) -> Result<(), ClientError> {
        validate_key(key)?;
        let json = serde_json::to_vec(ts)?;
        fs::create_dir_all(&self.dir)?;
        let temp = self.dir.join(format!(".{key}.{}.tmp", std::process::id()));
        fs::write(&temp, json)?;
        fs::rename(&temp, self.path(key))?;
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), ClientError> {
        validate_key(key)?;
        match fs::remove_file(self.path(key)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}
