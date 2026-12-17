//! One-time codes (TOTP). An entry stores what the site gave the user: an
//! `otpauth://totp/...` URI (from the QR code) or a bare base32 secret.

use totp_rs::{Builder, Secret, Totp};

use crate::{Error, Result};

pub struct Otp(Totp);

/// A code and how many seconds it stays valid.
#[derive(Debug, PartialEq, Eq)]
pub struct Code {
    pub code: String,
    pub remaining: u64,
    pub period: u64,
}

impl Otp {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        let bad = |e: &dyn std::fmt::Display| Error::Otp(e.to_string());
        // Accept secrets shorter than the RFC's 128 bits: many sites use 80.
        let totp = if input.starts_with("otpauth://") {
            Totp::from_url_unchecked(input).map_err(|e| bad(&e))?
        } else {
            let cleaned: String = input
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
                .collect();
            let secret = Secret::try_from_base32(cleaned.to_ascii_uppercase()).map_err(|e| bad(&e))?;
            Builder::new().with_secret(secret).build_noncompliant()
        };
        if totp.secret().as_bytes().is_empty() {
            return Err(Error::Otp("empty secret".into()));
        }
        // Codes are made later, where a period of 0 divides by zero and
        // more than 9 digits overflow.
        if totp.step() == 0 {
            return Err(Error::Otp("period must be at least 1 second".into()));
        }
        if !(1..=9).contains(&totp.digits()) {
            return Err(Error::Otp(format!("{} digits: must be 1 to 9", totp.digits())));
        }
        Ok(Self(totp))
    }

    pub fn code_at(&self, unix_secs: u64) -> Code {
        let period = self.0.step();
        Code {
            code: self.0.generate(unix_secs).to_string(),
            remaining: period - unix_secs % period,
            period,
        }
    }

    pub fn now(&self) -> Code {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.code_at(secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 test secret "12345678901234567890" (SHA1, 8 digits).
    const RFC_URI: &str = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";

    #[test]
    fn matches_rfc_6238_vectors() {
        let otp = Otp::parse(RFC_URI).unwrap();
        assert_eq!(otp.code_at(59).code, "94287082");
        assert_eq!(otp.code_at(1111111109).code, "07081804");
        assert_eq!(otp.code_at(59).remaining, 1);
    }

    #[test]
    fn accepts_bare_secrets_as_sites_show_them() {
        let otp = Otp::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(otp.code_at(59).code, "287082"); // 6-digit default
        assert!(Otp::parse("JBSWY3DPEHPK3PXP").is_ok()); // 80-bit, common in the wild
    }

    #[test]
    fn rejects_garbage() {
        assert!(Otp::parse("not a secret!").is_err());
        assert!(Otp::parse("").is_err());
        assert!(Otp::parse("otpauth://totp/x?issuer=nosecret").is_err());
    }

    #[test]
    fn rejects_settings_no_code_can_be_made_with() {
        let uri = |q: &str| format!("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&{q}");
        for bad in ["period=0", "digits=0", "digits=10", "digits=255"] {
            assert!(Otp::parse(&uri(bad)).is_err(), "{bad}");
        }
        for ok in ["period=1", "digits=1", "digits=9"] {
            let otp = Otp::parse(&uri(ok)).unwrap();
            assert!(!otp.now().code.is_empty(), "{ok}");
        }
    }
}
