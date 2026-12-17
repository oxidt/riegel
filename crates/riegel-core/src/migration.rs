//! Login CSV and Enpass JSON interchange. An import is staged until the user confirms.
//! Never include a field value in a diagnostic.
use std::collections::HashSet;
use std::io::{Read, Write};

use serde::Deserialize;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{EntryInput, Error, MatchMode, Otp, Result, Vault};

#[derive(Deserialize)]
struct Enpass {
    items: Vec<EnpassItem>,
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct EnpassItem {
    #[serde(default)]
    title: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    template_type: String,
    #[serde(default, deserialize_with = "flag")]
    archived: bool,
    #[serde(default, deserialize_with = "flag")]
    trashed: bool,
    fields: Option<Vec<EnpassField>>,
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct EnpassField {
    #[serde(rename = "type")]
    kind: String,
    value: Option<String>,
    #[serde(default, deserialize_with = "flag")]
    deleted: bool,
}

// Enpass flags are usually 0/1. Also accept JSON booleans.
fn flag<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Bool(b) => Ok(b),
        serde_json::Value::Number(n) => Ok(n.as_u64() != Some(0)),
        _ => Err(serde::de::Error::custom("invalid flag")),
    }
}

#[derive(Default)]
pub struct LoginImport {
    rows: Vec<EntryInput>,
    pub duplicates: usize,
    pub skipped: usize,
}

impl LoginImport {
    pub fn count(&self) -> usize {
        self.rows.len()
    }

    pub fn read(reader: impl Read, vault: &Vault) -> Result<Self> {
        const LIMIT: u64 = 16 * 1024 * 1024;
        let mut bytes = Zeroizing::new(Vec::new());
        reader.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::InvalidFile("choose a login export no larger than 16 MiB".into()));
        }
        let data = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        let mut plan = Self::default();
        if data.trim_ascii_start().starts_with(b"{") {
            plan.enpass(data)?;
        } else {
            plan.csv(data)?;
        }
        plan.remove_duplicates(vault);
        Ok(plan)
    }

    fn enpass(&mut self, data: &[u8]) -> Result<()> {
        let export: Enpass =
            serde_json::from_slice(data).map_err(|_| Error::InvalidFile("expected an Enpass JSON export".into()))?;
        for item in export.items {
            let category = item.template_type.split('.').next().unwrap_or_default();
            if item.trashed || item.archived || !matches!(category, "login" | "password" | "") {
                self.skipped += 1;
                continue;
            }
            // Field types are stable across translations. Ignore deleted
            // fields and old values from the field's history.
            let field = |kind: &str| {
                item.fields
                    .iter()
                    .flatten()
                    .filter(|f| !f.deleted && f.kind == kind)
                    .filter_map(|f| f.value.as_deref())
                    .find(|v| !v.is_empty())
                    .unwrap_or("")
            };
            let username = field("username");
            self.stage(
                &item.title,
                field("url"),
                if username.is_empty() { field("email") } else { username },
                field("password"),
                &item.note,
                field("totp"),
            );
        }
        Ok(())
    }

    /// Apple Passwords, 1Password 8 and Bitwarden login CSV.
    fn csv(&mut self, reader: &[u8]) -> Result<()> {
        let invalid = || Error::InvalidFile("expected a UTF-8 login CSV with a header row".into());
        let mut csv = csv::Reader::from_reader(reader);
        let headers = csv.headers().map_err(|_| invalid())?.clone();
        let col = |key: &str| headers.iter().position(|h| h.trim().eq_ignore_ascii_case(key));
        let bitwarden = col("login_password").is_some();
        let (title, site, user, pass, otp) = if bitwarden {
            ("name", "login_uri", "login_username", "login_password", "login_totp")
        } else {
            ("title", "url", "username", "password", "otpauth")
        };
        let [title, site, user, pass] = [title, site, user, pass].map(col);
        let (Some(title), Some(site), Some(user), Some(pass)) = (title, site, user, pass) else {
            return Err(invalid());
        };
        let (otp, notes, kind, archived) = (col(otp), col("notes"), col("type"), col("archived"));
        for (i, record) in csv.records().enumerate() {
            let r = record.map_err(|_| Error::InvalidFile(format!("cannot read CSV record {}", i + 2)))?;
            let get = |idx: Option<usize>| idx.and_then(|j| r.get(j)).unwrap_or("");
            let url = r[site].trim();
            if (bitwarden && kind.is_some() && !get(kind).eq_ignore_ascii_case("login"))
                || matches!(get(archived).trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
                || (bitwarden && url.contains(','))
            {
                self.skipped += 1;
                continue;
            }
            self.stage(&r[title], url, &r[user], &r[pass], get(notes), get(otp));
        }
        Ok(())
    }

    fn stage(&mut self, title: &str, url: &str, username: &str, password: &str, notes: &str, otp: &str) {
        let url = url.trim();
        let name = if title.trim().is_empty() { url } else { title.trim() };
        let secret = otp.trim();
        if name.is_empty()
            || (password.is_empty() && secret.is_empty())
            || (!secret.is_empty() && Otp::parse(secret).is_err())
        {
            self.skipped += 1;
            return;
        }
        self.rows.push(EntryInput {
            name: name.into(),
            url: (!url.is_empty()).then(|| url.into()),
            username: username.into(),
            password: password.into(),
            notes: notes.into(),
            otp: (!secret.is_empty()).then(|| secret.into()),
            match_mode: MatchMode::Exact,
        });
    }

    fn remove_duplicates(&mut self, vault: &Vault) {
        let mut seen: HashSet<_> = vault
            .entries()
            .iter()
            .map(|e| (e.url.clone().unwrap_or_else(|| e.name.clone()), e.username.clone()))
            .collect();
        let before = self.count();
        self.rows
            .retain(|e| seen.insert((e.url.clone().unwrap_or_else(|| e.name.clone()), e.username.clone())));
        self.duplicates += before - self.count();
    }

    pub fn apply(mut self, vault: &mut Vault) -> Result<usize> {
        // Another writer may have added a login since the preview.
        self.remove_duplicates(vault);
        let added = self.count();
        vault.add_logins(self.rows)?;
        Ok(added)
    }
}

impl Vault {
    /// Plaintext interchange only. Passkeys, matching rules, history and
    /// device data are intentionally outside the CSV format.
    pub fn export_logins(&self, out: impl Write) -> Result<usize> {
        let mut csv = csv::Writer::from_writer(out);
        csv.write_record(["Title", "URL", "Username", "Password", "Notes", "OTPAuth"])
            .map_err(std::io::Error::from)?;
        let mut count = 0;
        for e in self.entries() {
            if e.password.is_empty() && e.otp.is_none() {
                continue;
            }
            csv.write_record([
                &e.name,
                e.url.as_deref().unwrap_or(""),
                &e.username,
                &e.password,
                &e.notes,
                e.otp.as_deref().unwrap_or(""),
            ])
            .map_err(std::io::Error::from)?;
            count += 1;
        }
        csv.flush()?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, VaultFile};

    fn vault() -> Vault {
        Vault::create("example", KdfParams::with_costs(8, 1, 1)).unwrap()
    }

    #[test]
    fn enpass_json_stages_active_logins_by_field_type() {
        let data = r#" {
            "folders": [],
            "items": [
                {"title":"Shop", "template_type":"login.default", "note":"one\ntwo", "trashed":0, "fields":[
                    {"type":"section"},
                    {"type":"email","value":"email@example.org"},
                    {"type":"username","label":"Benutzername","value":"alice"},
                    {"type":"password","deleted":1,"value":"removed"},
                    {"type":"password","deleted":0,"value":" current ","history":[{"value":"old"}]},
                    {"type":"url","value":"https://shop.example.org"},
                    {"type":"url","value":"https://other.example.org"},
                    {"type":"totp","value":"JBSWY3DPEHPK3PXP"}
                ]},
                {"title":"Mail","template_type":"password.default","fields":[
                    {"type":"email","value":"bob@example.org"},{"type":"password","value":"demo"}
                ]},
                {"title":"Duplicate","fields":[{"type":"username","value":"alice"},
                    {"type":"url","value":"https://shop.example.org"},{"type":"password","value":"another"}]},
                {"title":"Trash","trashed":1,"fields":[{"type":"password","value":"demo"}]},
                {"title":"Archive","archived":true,"fields":[{"type":"password","value":"demo"}]},
                {"title":"Note","template_type":"note.default","fields":[{"type":"password","value":"demo"}]},
                {"title":"Empty","fields":null},
                {"title":"Invalid","fields":[{"type":"totp","value":"!!!"}]}
            ]
        }"#;
        let mut v = vault();
        let plan = LoginImport::read(data.as_bytes(), &v).unwrap();
        assert_eq!((plan.count(), plan.duplicates, plan.skipped), (2, 1, 5));
        assert!(v.entries().is_empty());
        assert_eq!(plan.apply(&mut v).unwrap(), 2);
        let e = &v.entries()[0];
        assert_eq!(e.name, "Shop");
        assert_eq!(e.username, "alice");
        assert_eq!(e.password, " current ");
        assert_eq!(e.notes, "one\ntwo");
        assert_eq!(e.url.as_deref(), Some("https://shop.example.org"));
        assert_eq!(e.match_mode, MatchMode::Exact);
        assert_eq!(e.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(v.entries()[1].username, "bob@example.org");
        assert_eq!(LoginImport::read(data.as_bytes(), &v).unwrap().count(), 0);
    }

    #[test]
    fn invalid_enpass_json_does_not_expose_values() {
        for data in [r#"{"items":[{"fields":"sensitive"}]}"#, r#"{"note":"sensitive"}"#] {
            let Err(e) = LoginImport::read(data.as_bytes(), &vault()) else {
                panic!("invalid export accepted")
            };
            assert!(e.to_string().contains("Enpass"));
            assert!(!e.to_string().contains("sensitive"));
        }
    }

    #[test]
    fn apple_csv_round_trip_and_duplicate_preview() {
        let mut v = vault();
        let csv = "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\r\n\
                   Example,https://example.org,alice,\" x,y \",\"a\nb\",JBSWY3DPEHPK3PXP\r\n\
                   Again,https://example.org,alice,other,,\r\n";
        let plan = LoginImport::read(csv.as_bytes(), &v).unwrap();
        assert_eq!((plan.count(), plan.duplicates), (1, 1));
        assert!(v.entries().is_empty());
        let concurrent = LoginImport::read(csv.as_bytes(), &v).unwrap();
        assert_eq!(plan.apply(&mut v).unwrap(), 1);
        assert_eq!(concurrent.apply(&mut v).unwrap(), 0);
        let mut out = vec![];
        assert_eq!(v.export_logins(&mut out).unwrap(), 1);
        let mut other = vault();
        LoginImport::read(&out[..], &other).unwrap().apply(&mut other).unwrap();
        let e = &other.entries()[0];
        assert_eq!(e.password, " x,y ");
        assert_eq!(e.notes, "a\nb");
        assert_eq!(e.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(e.match_mode, MatchMode::Exact);
    }

    #[test]
    fn known_formats_and_bad_rows() {
        let mut v = vault();
        for csv in [
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nA,,me,test,,,false,,hello\nB,,me,old,,,true,,\n",
            "type,name,notes,login_uri,login_username,login_password,login_totp\nlogin,B,hello,https://b.org,me,test,\nnote,C,data,,,,\n",
            "Title,URL,Username,Password,OTPAuth,Notes\nC,,me,test,,hello\nD,,me,test,!!!,\n",
        ] {
            let plan = LoginImport::read(csv.as_bytes(), &v).unwrap();
            assert_eq!((plan.count(), plan.skipped), (1, 1));
            plan.apply(&mut v).unwrap();
        }
        assert!(v.entries().iter().all(|e| e.notes == "hello"));
        assert!(LoginImport::read("name,secret\na,b".as_bytes(), &v).is_err());
        let bad = "Title,URL,Username,Password\na,,me,test\nb,,secret";
        assert!(LoginImport::read(bad.as_bytes(), &v).is_err());
        assert_eq!(v.entries().len(), 3);
    }

    #[test]
    fn backup_and_restore_are_independent_and_keep_history() {
        let mut v = vault();
        let mut row = EntryInput::default();
        row.name = "example".into();
        row.password = "first".into();
        let id = v.add(row.clone()).id;
        row.password = "second".into();
        v.update(id, row.clone()).unwrap();
        let gone = v.add(row).id;
        v.remove(gone).unwrap();
        v.link("other.json".into(), vault().key()).unwrap();
        let file: VaultFile = v.offline_copy("backup").unwrap().to_file().unwrap();
        assert!(Vault::unlock_with_password(&file, "wrong").is_err());
        let saved = Vault::unlock_with_password(&file, "backup").unwrap();
        let restored = saved.offline_copy("new").unwrap();
        assert_ne!(v.vault_id(), restored.vault_id());
        assert_ne!(saved.log_device(), restored.log_device());
        assert!(saved.key() != restored.key());
        assert!(saved.links().is_empty());
        assert!(restored.sync_config().is_none());
        assert_eq!(restored.history(id).unwrap().len(), 2);
        assert_eq!(restored.get(id).unwrap().password, "second");
        assert_eq!(restored.deleted().unwrap().len(), 1);
    }
}
