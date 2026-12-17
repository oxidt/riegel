//! The vault file on disk: create, unlock and read-modify-write it safely.
//! Shared by the CLI, the native host and the desktop UI.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use riegel_core::{KdfParams, Vault, VaultFile};

use crate::paths;
#[cfg(not(target_os = "ios"))]
use crate::{biometric, yubikey};

pub struct VaultStore {
    path: PathBuf,
}

impl VaultStore {
    /// The vault at the default location (see [`paths::vault`]).
    pub fn open() -> Result<Self> {
        Ok(Self::at(paths::vault()?))
    }

    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn load(&self) -> Result<VaultFile> {
        VaultFile::load(&self.path).with_context(|| format!("no vault at {} — run `riegel init`", self.path.display()))
    }

    /// Creates a new vault; fails if one already exists.
    pub fn create(&self, password: &str) -> Result<Vault> {
        self.create_with(|| Ok(Vault::create(password, KdfParams::new())?))
    }

    /// Writes the vault built by `make`; fails if one already exists.
    pub fn create_with(&self, make: impl FnOnce() -> Result<Vault>) -> Result<Vault> {
        crate::vaults::refuse_registry_path(&self.path)?;
        std::fs::create_dir_all(self.path.parent().context("vault path has no parent")?)?;
        let _lock = VaultFile::lock(&self.path)?;
        if self.exists() {
            bail!("vault already exists at {}", self.path.display());
        }
        let vault = make()?;
        vault.to_file()?.save(&self.path)?;
        Ok(vault)
    }

    pub fn unlock_password(&self, password: &str) -> Result<Vault> {
        Ok(Vault::unlock_with_password(&self.load()?, password)?)
    }

    /// Prompts for Touch ID / Windows Hello; `reason` as for [`biometric::load`].
    #[cfg(not(target_os = "ios"))]
    pub fn unlock_biometric(&self, reason: &str) -> Result<Vault> {
        let key = biometric::load(&self.path, reason)?;
        Vault::unlock_with_key(&self.load()?, key)
            .context("biometric key does not match the vault — re-run `riegel biometric enable`")
    }

    /// Waits for a touch on a registered YubiKey.
    #[cfg(not(target_os = "ios"))]
    pub fn unlock_yubikey(&self) -> Result<Vault> {
        let key = yubikey::load(&self.path)?;
        Vault::unlock_with_key(&self.load()?, key)
            .context("YubiKey key does not match the vault — remove and re-add it with `riegel yubikey`")
    }

    /// Under the vault lock: re-reads the file with `vault`'s key so changes
    /// made elsewhere meanwhile aren't overwritten, applies `f`, saves, and
    /// replaces `vault` with the result.
    /// [`VaultStore::modify`] for callers that hold only the local key.
    pub fn modify_with_key<T>(
        &self,
        key: &riegel_core::VaultKey,
        f: impl FnOnce(&mut Vault) -> Result<T>,
    ) -> Result<T> {
        let _lock = VaultFile::lock(&self.path)?;
        let mut fresh = Vault::unlock_with_key(&self.load()?, key.clone())?;
        let out = f(&mut fresh)?;
        // Purges and set-aside expiry also for vaults that never sync.
        // Housekeeping never stops a save.
        let _ = fresh.housekeep(riegel_core::now_ms() / 1000);
        fresh.to_file()?.save(&self.path)?;
        Ok(out)
    }

    pub fn modify<T>(&self, vault: &mut Vault, f: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        let _lock = VaultFile::lock(&self.path)?;
        let mut fresh = Vault::unlock_with_key(&self.load()?, vault.key().clone())?;
        let out = f(&mut fresh)?;
        // Housekeeping never stops a save.
        let _ = fresh.housekeep(riegel_core::now_ms() / 1000);
        fresh.to_file()?.save(&self.path)?;
        *vault = fresh;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use riegel_core::{EntryInput, MatchMode};

    fn input(name: &str) -> EntryInput {
        EntryInput {
            name: name.into(),
            url: None,
            username: "u".into(),
            password: "p".into(),
            notes: String::new(),
            match_mode: MatchMode::Domain,
            otp: None,
        }
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.json"));
        store.create("pw").unwrap();
        assert!(store.create("other").is_err());
        assert!(store.unlock_password("pw").is_ok());
    }

    #[test]
    fn modify_keeps_changes_made_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.json"));
        let mut a = store.create("pw").unwrap();
        let mut b = store.unlock_password("pw").unwrap();
        store.modify(&mut a, |v| Ok(v.add(input("one")).id)).unwrap();
        // `b` is stale; its write must not drop "one".
        store.modify(&mut b, |v| Ok(v.add(input("two")).id)).unwrap();
        assert_eq!(b.entries().len(), 2);
        assert_eq!(store.unlock_password("pw").unwrap().entries().len(), 2);
    }

    /// A vault that never syncs still purges deleted entries after 90 days:
    /// every save runs the housekeeping.
    #[test]
    fn saving_purges_old_deletions_also_without_sync() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.json"));
        let mut v = store.create("pw").unwrap();
        let id = store.modify(&mut v, |v| Ok(v.add(input("old")).id)).unwrap();
        // A deletion from long ago (time 1), as another copy would bring it.
        let delete = riegel_core::log::Op::write(
            v.vault_id(),
            riegel_core::log::Body {
                device: uuid::Uuid::new_v4(),
                time: 1,
                entry: id,
                fields: [(
                    "_deleted".to_owned(),
                    riegel_core::log::FieldValue {
                        rev: 5,
                        value: serde_json::Value::Bool(true),
                    },
                )]
                .into(),
            },
        )
        .unwrap();
        let mut json = serde_json::to_value(v.shared_payload()).unwrap();
        json["ops"].as_array_mut().unwrap().push(delete.text.0.clone().into());
        let old: riegel_core::Payload = serde_json::from_value(json).unwrap();
        store.modify(&mut v, |v| Ok(v.merge(&old)?)).unwrap();
        assert!(v.get(id).is_err());
        assert!(v.deleted().unwrap().is_empty(), "purged on save");
    }
}
