//! Platform biometric keystore: holds the raw vault key, released only after
//! a successful biometric check. macOS: data-protection Keychain item with
//! `biometryCurrentSet` (re-enrolling a finger invalidates it), optionally
//! or the Mac login password. Windows:
//! Windows Hello, see the `imp` module below.
//!
//! Each vault (by path) gets its own keystore record, so enrolling or
//! disabling one vault never touches another.

use std::path::Path;

use anyhow::Result;
use riegel_core::VaultKey;
use sha2::{Digest, Sha256};

#[cfg(target_os = "macos")]
mod imp {
    use anyhow::{Context, Result, bail};
    use riegel_core::{KEY_LENGTH, VaultKey};
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::passwords::{
        AccessControlOptions, PasswordOptions, delete_generic_password_options, set_generic_password_options,
    };
    use zeroize::Zeroizing;

    pub const NAME: &str = "Touch ID";
    const SERVICE: &str = "Riegel vault key";
    /// Must match `keychain-access-groups` in `macos/riegel.entitlements`
    /// (and in the AutoFill extension's, which reads these items too).
    const ACCESS_GROUP: &str = "BGST57SQUV.com.oxidt.riegel";

    const ERR_NOT_FOUND: i32 = -25300; // errSecItemNotFound
    const ERR_MISSING_ENTITLEMENT: i32 = -34018;
    const ERR_USER_CANCELED: i32 = -128;
    const ERR_AUTH_FAILED: i32 = -25293;
    const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308;

    fn options(id: &str) -> PasswordOptions {
        let mut o = PasswordOptions::new_generic_password(SERVICE, id);
        o.use_protected_keychain();
        o.set_access_group(ACCESS_GROUP);
        o
    }

    fn explain(e: security_framework::base::Error) -> anyhow::Error {
        if e.code() == ERR_MISSING_ENTITLEMENT {
            anyhow::anyhow!("binary lacks keychain entitlement — run the signed Riegel.app build ({e})")
        } else {
            e.into()
        }
    }

    /// The item's label when it also opens with the Mac login password, so
    /// [`allows_password`] can tell without asking.
    const PASSWORD_LABEL: &str = "Riegel vault key (Touch ID or Mac login password)";

    /// The current fingerprints, or with `allow_password` also the Mac login
    /// password (which the system asks for when no sensor is usable).
    pub(super) fn access(allow_password: bool) -> AccessControlOptions {
        if allow_password {
            AccessControlOptions::BIOMETRY_CURRENT_SET
                | AccessControlOptions::OR
                | AccessControlOptions::DEVICE_PASSCODE
        } else {
            AccessControlOptions::BIOMETRY_CURRENT_SET
        }
    }

    pub fn store(id: &str, key: &VaultKey, allow_password: bool) -> Result<()> {
        // Build the access control first: if that fails, the old item stays.
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
            access(allow_password).bits(),
        )?;
        // Updating in place would need a Touch ID prompt and keep the old ACL,
        // so replace the item.
        let _ = delete_generic_password_options(options(id));
        let mut o = options(id);
        o.set_access_control(access);
        if allow_password {
            o.set_label(PASSWORD_LABEL);
        }
        set_generic_password_options(key.as_slice(), o)
            .map_err(explain)
            .context(
                "storing key failed; Touch ID unlock is now off for this vault — run `riegel biometric enable` again",
            )
    }

    /// Triggers the Touch ID prompt, which says `"Riegel" is trying to <reason>.`
    /// With no usable sensor, an item that allows the Mac login password asks
    /// for that instead; one that doesn't fails with [`super::Unavailable`].
    pub fn load(id: &str, reason: &str) -> Result<VaultKey> {
        use core_foundation::base::{CFType, TCFType};
        use objc2_foundation::NSString;
        use objc2_local_authentication::LAContext;
        use security_framework::item::{ItemClass, ItemSearchOptions, Limit, SearchResult};
        // Before the read: a failed attempt can lock Touch ID, after which
        // it looks unavailable too.
        let could_ask = available();
        // SAFETY: a fresh context and a plain setter; an LAContext is an
        // Objective-C object, which the Keychain takes as a CFTypeRef. A
        // keychain read with this context shows its reason on the sheet.
        let context = unsafe {
            let context = LAContext::new();
            context.setLocalizedReason(&NSString::from_str(reason));
            CFType::wrap_under_get_rule((&*context as *const LAContext).cast())
        };
        let found = ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .ignore_legacy_keychains()
            .service(SERVICE)
            .account(id)
            .access_group(ACCESS_GROUP)
            .local_authentication_context(Some(context))
            .load_data(true)
            .limit(Limit::Max(1))
            .search()
            .map_err(|e| match e.code() {
                ERR_NOT_FOUND => super::NotEnrolled("Touch ID unlock not enabled (or fingerprints changed)").into(),
                ERR_AUTH_FAILED => auth_failed(could_ask, || allows_password(id), e.to_string()),
                ERR_USER_CANCELED => super::Cancelled(e.to_string()).into(),
                _ => explain(e),
            })?;
        let bytes = Zeroizing::new(match found.into_iter().next() {
            Some(SearchResult::Data(bytes)) => bytes,
            _ => bail!("stored key could not be read"),
        });
        if bytes.len() != KEY_LENGTH {
            bail!("stored key has wrong length");
        }
        let mut key = Zeroizing::new([0u8; KEY_LENGTH]);
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    /// "User name or passphrase not correct" from the read. With no usable
    /// sensor before it, a fingerprint-only item could not ask: unavailable.
    /// Otherwise the check was made and failed (a finger that didn't match
    /// and locked Touch ID, a wrong Mac password): not approved.
    pub(super) fn auth_failed(could_ask: bool, allows_password: impl FnOnce() -> bool, e: String) -> anyhow::Error {
        if !could_ask && !allows_password() {
            super::Unavailable("Touch ID is not available right now (lid closed, or no fingerprint set up)").into()
        } else {
            super::Cancelled(e).into()
        }
    }

    /// Whether the item also opens with the Mac login password (by its
    /// label), without asking.
    /// Whether a refused attribute read still means the item is there: a
    /// missing item is "not found", before any access rule is looked at.
    pub fn exists(code: i32) -> bool {
        matches!(code, ERR_INTERACTION_NOT_ALLOWED | ERR_AUTH_FAILED)
    }

    pub fn allows_password(id: &str) -> bool {
        find(id, Some(PASSWORD_LABEL))
    }

    pub fn has(id: &str) -> bool {
        find(id, None)
    }

    /// Reads attributes only, with a context that may not ask: an item that
    /// would need Touch ID fails with "interaction not allowed" instead, or
    /// with "authentication failed" when no sensor is usable (lid closed).
    fn find(id: &str, label: Option<&str>) -> bool {
        use core_foundation::base::{CFType, TCFType};
        use objc2_local_authentication::LAContext;
        use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
        // SAFETY: a fresh context and a plain setter; an LAContext is an
        // Objective-C object, which the Keychain takes as a CFTypeRef.
        let context = unsafe {
            let context = LAContext::new();
            context.setInteractionNotAllowed(true);
            CFType::wrap_under_get_rule((&*context as *const LAContext).cast())
        };
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::generic_password())
            .ignore_legacy_keychains()
            .service(SERVICE)
            .account(id)
            .access_group(ACCESS_GROUP)
            .local_authentication_context(Some(context))
            .load_attributes(true)
            .limit(Limit::Max(1));
        if let Some(label) = label {
            search.label(label);
        }
        match search.search() {
            Ok(items) => !items.is_empty(),
            Err(e) => exists(e.code()),
        }
    }

    pub fn remove(id: &str) -> Result<()> {
        match delete_generic_password_options(options(id)) {
            Err(e) if e.code() == ERR_NOT_FOUND => Ok(()),
            r => r.map_err(explain).context("removing keychain item"),
        }
    }

    /// False when no sensor is usable right now, e.g. the lid is closed on a
    /// docking station or no finger is enrolled.
    pub fn available() -> bool {
        use objc2_local_authentication::{LAContext, LAPolicy};
        // SAFETY: plain Objective-C calls on a fresh context; no UI is shown.
        unsafe { LAContext::new().canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics) }.is_ok()
    }
}

/// Windows Hello has no "secret released on biometric check" store. Instead a
/// Hello key credential (TPM-backed RSA) signs a fixed challenge; RSA PKCS#1
/// v1.5 signatures are deterministic, so SHA-256(signature) is a stable
/// device key that only exists after a Hello verification. It seals the vault
/// key into a local file.
#[cfg(windows)]
mod imp {
    use anyhow::{Context, Result, bail};
    use riegel_core::{KEY_LENGTH, VaultKey, open_key, seal_key};
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;
    use windows::Security::Credentials::{
        KeyCredentialAttestationStatus, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
    };
    use windows::Security::Cryptography::CryptographicBuffer;
    use windows::core::{Array, HSTRING};
    use zeroize::{Zeroize, Zeroizing};

    pub const NAME: &str = "Windows Hello";
    const CHALLENGE: &[u8] = b"pw-rs:v1:windows-hello-device-key";

    fn credential(id: &str) -> HSTRING {
        HSTRING::from(format!("riegel-{id}"))
    }

    fn sealed_path(id: &str) -> Result<PathBuf> {
        Ok(dirs::data_local_dir()
            .context("no local app data dir")?
            .join("riegel")
            .join(format!("hello-{id}.key")))
    }

    /// Prompts for Windows Hello and derives the device key.
    fn device_key(id: &str, create: bool) -> Result<Zeroizing<[u8; KEY_LENGTH]>> {
        let name = credential(id);
        let retrieval = if create {
            KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::ReplaceExisting)?.join()?
        } else {
            KeyCredentialManager::OpenAsync(&name)?.join()?
        };
        match retrieval.Status()? {
            KeyCredentialStatus::Success => {}
            KeyCredentialStatus::NotFound => bail!("Windows Hello unlock not enabled"),
            KeyCredentialStatus::UserCanceled => bail!("Windows Hello cancelled"),
            s => bail!("Windows Hello failed: {s:?}"),
        }
        let cred = retrieval.Credential()?;
        // Hello falls back to software keys without a TPM; then a stolen disk
        // image would be enough to derive the device key.
        if cred.GetAttestationAsync()?.join()?.Status()? == KeyCredentialAttestationStatus::NotSupported {
            bail!("this Windows Hello key isn't hardware-backed (no TPM) — biometric unlock refused");
        }
        let challenge = CryptographicBuffer::CreateFromByteArray(CHALLENGE)?;
        let signed = cred.RequestSignAsync(&challenge)?.join()?;
        if signed.Status()? != KeyCredentialStatus::Success {
            bail!("Windows Hello signing failed: {:?}", signed.Status()?);
        }
        let mut sig = Array::<u8>::new();
        CryptographicBuffer::CopyToByteArray(&signed.Result()?, &mut sig)?;
        let key = Zeroizing::new(Sha256::digest(&sig[..]).into());
        sig[..].zeroize();
        Ok(key)
    }

    pub fn store(id: &str, key: &VaultKey) -> Result<()> {
        let sealed = seal_key(key, &*device_key(id, true)?)?;
        let path = sealed_path(id)?;
        let dir = path.parent().expect("has parent");
        std::fs::create_dir_all(dir)?;
        // Atomic replace: a failed write never leaves a half-written file.
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut tmp, sealed.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn load(id: &str, _reason: &str) -> Result<VaultKey> {
        let sealed = match std::fs::read_to_string(sealed_path(id)?) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(super::NotEnrolled("Windows Hello unlock not enabled").into());
            }
            r => r.context("Windows Hello unlock not enabled")?,
        };
        Ok(open_key(&sealed, &*device_key(id, false)?)?)
    }

    pub fn remove(id: &str) -> Result<()> {
        match std::fs::remove_file(sealed_path(id)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        // Without the sealed file the credential is useless; still remove it.
        KeyCredentialManager::DeleteAsync(&credential(id))?
            .join()
            .or_else(|e| if retrieval_missing(&e) { Ok(()) } else { Err(e) })?;
        Ok(())
    }

    /// `DeleteAsync` on a credential that doesn't exist fails with NTE_NOT_FOUND.
    fn retrieval_missing(e: &windows::core::Error) -> bool {
        e.code().0 as u32 == 0x8009_0011
    }

    pub fn available() -> bool {
        KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| op.join())
            .unwrap_or(false)
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    use anyhow::{Result, bail};
    use riegel_core::VaultKey;

    pub const NAME: &str = "";

    pub fn store(_: &str, _: &VaultKey) -> Result<()> {
        bail!("biometric unlock not supported on this platform yet")
    }
    pub fn load(_: &str, _: &str) -> Result<VaultKey> {
        Err(super::NotEnrolled("biometric unlock not supported on this platform yet").into())
    }
    pub fn remove(_: &str) -> Result<()> {
        Ok(())
    }
    pub fn available() -> bool {
        false
    }
}

/// Stable keystore id for the vault at `vault` (hash of its canonical path).
fn vault_id(vault: &Path) -> String {
    let path = std::fs::canonicalize(vault).unwrap_or_else(|_| vault.to_path_buf());
    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    digest[..12].iter().map(|b| format!("{b:02x}")).collect()
}

/// Biometric unlock is not set up for this vault, or not possible here:
/// there was nothing to prompt for.
#[derive(Debug)]
pub struct NotEnrolled(pub &'static str);

impl std::fmt::Display for NotEnrolled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for NotEnrolled {}

/// Biometric unlock is set up, but no sensor can be used right now (e.g. the
/// lid is closed): turning it on again would not help.
#[derive(Debug)]
pub struct Unavailable(pub &'static str);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Unavailable {}

/// The user cancelled the biometric prompt, or no finger matched.
#[derive(Debug)]
pub struct Cancelled(pub String);

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Cancelled {}

/// Debug builds with `RIEGEL_DEV_NO_HARDWARE`: refuse before any keystore access.
fn check_enabled() -> Result<()> {
    if crate::hardware_unlock_disabled() {
        return Err(NotEnrolled("biometric unlock is off (RIEGEL_DEV_NO_HARDWARE)").into());
    }
    Ok(())
}

/// `allow_password` (macOS only): the Mac login password releases the key
/// too, also when no sensor is usable.
pub fn store(vault: &Path, key: &VaultKey, allow_password: bool) -> Result<()> {
    check_enabled()?;
    #[cfg(target_os = "macos")]
    return imp::store(&vault_id(vault), key, allow_password);
    #[cfg(not(target_os = "macos"))]
    {
        if allow_password {
            anyhow::bail!("allowing the login password is only possible on macOS");
        }
        imp::store(&vault_id(vault), key)
    }
}

/// Prompts for biometrics; [`NotEnrolled`] when there is nothing to prompt
/// for, [`Unavailable`] when no sensor can be used right now (macOS).
/// `reason` completes the macOS sheet's `"Riegel" is trying to …` and says
/// what the check releases (put typed or stored text in [`quoted`]).
/// Windows Hello shows no reason.
pub fn load(vault: &Path, reason: &str) -> Result<VaultKey> {
    check_enabled()?;
    imp::load(&vault_id(vault), reason)
}

/// Printable ASCII except `"`: a character the sheet shows as itself and
/// that can't close the quote around it.
fn plain(c: char) -> bool {
    (' '..='~').contains(&c) && c != '"'
}

/// A character of a name the sheet shows as itself: [`plain`], or a letter
/// or digit that is not right-to-left (which would reorder the sentence).
/// Combining marks, format characters and other symbols are not.
fn name_char(c: char) -> bool {
    let rtl = matches!(c, '\u{590}'..='\u{8ff}' | '\u{fb1d}'..='\u{fdff}' | '\u{fe70}'..='\u{feff}');
    plain(c) || (c.is_alphanumeric() && !rtl)
}

/// `"text"` for a biometric reason, always one quoted phrase: `"` becomes
/// `'` and anything not [`name_char`] a space.
pub fn quoted(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| match c {
            '"' => '\'',
            c if name_char(c) => c,
            _ => ' ',
        })
        .collect();
    format!("\"{clean}\"")
}

/// Whether a name (entry, vault, search) shows unaltered in [`quoted`]:
/// letters and digits (not right-to-left) and printable ASCII but `"`.
/// Text that must be shown exactly is refused or left out otherwise.
pub fn shown_exactly(text: &str) -> bool {
    text.chars().all(name_char)
}

/// The stricter rule for commands, directories and paths on the sheet:
/// printable ASCII but `"` only, so nothing in them can look like
/// something else.
pub fn plain_ascii(text: &str) -> bool {
    text.chars().all(plain)
}

/// `unlock the vault "Personal"`: the reason when a check only opens the
/// vault at `vault` (without the name if it can't be shown exactly).
pub fn unlock_reason(vault: &Path) -> String {
    match crate::vaults::name_of(vault) {
        Some(name) if shown_exactly(&name) => format!("unlock the vault {}", quoted(&name)),
        _ => "unlock the vault".into(),
    }
}

/// Whether `vault` has a Touch ID key, without asking for Touch ID.
#[cfg(target_os = "macos")]
pub fn has(vault: &Path) -> bool {
    !crate::hardware_unlock_disabled() && imp::has(&vault_id(vault))
}

/// Whether `vault`'s key also opens with the Mac login password, without asking.
#[cfg(target_os = "macos")]
pub fn allows_password(vault: &Path) -> bool {
    !crate::hardware_unlock_disabled() && imp::allows_password(&vault_id(vault))
}

pub fn remove(vault: &Path) -> Result<()> {
    check_enabled()?;
    imp::remove(&vault_id(vault))
}

/// User-facing name of the biometric method, if available on this machine.
pub fn name() -> Option<&'static str> {
    (!crate::hardware_unlock_disabled() && imp::available()).then_some(imp::NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn the_mac_password_is_allowed_only_when_asked_for() {
        use security_framework::passwords::AccessControlOptions as A;
        assert_eq!(imp::access(false), A::BIOMETRY_CURRENT_SET);
        assert_eq!(imp::access(true), A::BIOMETRY_CURRENT_SET | A::OR | A::DEVICE_PASSCODE);
    }

    /// With the lid closed the Keychain refuses the silent check with
    /// "authentication failed"; the item is still there.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_refused_silent_check_still_finds_the_item() {
        assert!(imp::exists(-25308), "interaction not allowed");
        assert!(imp::exists(-25293), "authentication failed: no usable sensor");
        assert!(!imp::exists(-25300), "not found");
        assert!(!imp::exists(-34018), "missing entitlement");
    }

    /// Unavailable only when nothing could have asked; a check that was made
    /// and failed is final.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_failed_read_is_unavailable_only_when_nothing_could_ask() {
        let failed = |could_ask, password| imp::auth_failed(could_ask, || password, "not correct".into());
        assert!(
            failed(false, false).is::<Unavailable>(),
            "lid closed, fingerprint-only item"
        );
        assert!(
            failed(true, false).is::<Cancelled>(),
            "Touch ID was asked (and may now be locked)"
        );
        assert!(failed(false, true).is::<Cancelled>(), "wrong Mac password");
        assert!(failed(true, true).is::<Cancelled>());
    }

    #[test]
    fn only_visible_unambiguous_characters_are_shown_exactly() {
        assert!(shown_exactly("stripe-key 2 (Zürich) ~/a_b!"));
        assert!(shown_exactly("Ünïcode Straße 東京 Москва"));
        for c in [
            '"', '\n', '\t', '\u{7}', '\u{7f}', '\u{85}', '\u{ad}', '\u{34f}', '\u{301}', '\u{200b}', '\u{200d}',
            '\u{200f}', '\u{2028}', '\u{202e}', '\u{2060}', '\u{2066}', '\u{feff}', '\u{e000}', '→', '✓', 'א', 'ب',
            '\u{fb1d}', '\u{fe70}',
        ] {
            let text = format!("a{c}b");
            assert!(!shown_exactly(&text), "{:?}", c);
            let q = quoted(&text);
            assert_eq!(q.chars().filter(|&c| c == '"').count(), 2, "{:?}", c);
            assert!(q[1..q.len() - 1].chars().all(name_char), "{:?}", c);
        }
        assert!(plain_ascii("/usr/bin/env -i 'a b' ~/x"));
        for bad in ["Zürich", "a\"b", "a\tb", "a\u{7f}b"] {
            assert!(!plain_ascii(bad), "{bad:?}");
        }
    }
}
