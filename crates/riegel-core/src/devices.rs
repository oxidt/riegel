//! The devices of a synced vault: who gets the sync key. The list travels
//! inside the encrypted payload; see `docs/sync-protocol.md`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::UnknownFields;

/// [`Device::kind`] of a recovery kit.
pub const KIND_RECOVERY_KIT: &str = "recovery-kit";

/// One member of a synced vault (a computer, a phone, a recovery kit).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    /// Kind of key: [`crate::kem::ALG_MLKEM768_P256`] for every key made
    /// now, [`crate::kem::ALG_P256`] for older ones.
    pub alg: String,
    /// The public key, base64 (for P-256 an uncompressed SEC1 point).
    pub kem_pub: String,
    /// Unix milliseconds.
    pub added_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<Uuid>,
    /// Unix milliseconds. Once set it stays set: a removed id never returns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<u64>,
    /// What kind of member this is, if not a device someone uses: e.g.
    /// [`KIND_RECOVERY_KIT`]. Fixed once the entry is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The entry whose key this one replaced (a re-key of the same device):
    /// what that one added counts as added by this one. Fixed once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<Uuid>,
    #[serde(flatten)]
    pub unknown: UnknownFields,
}

impl Device {
    /// A new device entry (fresh id, added now) for a public key made by
    /// [`crate::kem::generate`] (MLKEM768-P256).
    pub fn new(name: &str, public: &[u8], added_by: Option<Uuid>) -> Self {
        use base64::{Engine, engine::general_purpose::STANDARD as B64};
        Self {
            id: Uuid::new_v4(),
            name: crate::pairing::clean_name(name).unwrap_or_else(|| "Device".into()),
            alg: crate::kem::ALG_MLKEM768_P256.into(),
            kem_pub: B64.encode(public),
            added_at: crate::now_ms(),
            added_by,
            removed_at: None,
            kind: None,
            replaces: None,
            unknown: UnknownFields::default(),
        }
    }

    pub fn is_recovery_kit(&self) -> bool {
        self.kind.as_deref() == Some(KIND_RECOVERY_KIT)
    }

    /// Whether its key is post-quantum: anything but P-256 (a key type this
    /// build doesn't know comes from a newer build). A device with a P-256
    /// key replaces it on its next sync with this version; a recovery kit
    /// can't: a new kit replaces it.
    pub fn is_post_quantum(&self) -> bool {
        self.alg != crate::kem::ALG_P256
    }

    pub fn is_removed(&self) -> bool {
        self.removed_at.is_some()
    }

    /// Same entry but for `removed_at`: the fields that never change once a
    /// device is known (key, kind, name, who added it and when).
    pub(crate) fn same_identity(&self, other: &Device) -> bool {
        self.id == other.id
            && self.kem_pub == other.kem_pub
            && self.alg == other.alg
            && self.name == other.name
            && self.added_by == other.added_by
            && self.added_at == other.added_at
            && self.kind == other.kind
            && self.replaces == other.replaces
    }
}

/// Merges `remote` into `local`: by id; new ids are appended; a removal
/// always wins (the earlier time if both have one). The other fields of a
/// known id are kept as they are: verification rejects any copy that
/// changes them (`Rejected::Unverified`), so here they only differ for
/// copies that were never verified.
pub(crate) fn merge(local: &mut Vec<Device>, remote: &[Device]) {
    for r in remote {
        match local.iter_mut().find(|l| l.id == r.id) {
            Some(l) => {
                l.removed_at = match (l.removed_at, r.removed_at) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                // Fields a newer build added to the entry: kept and synced
                // like unknown payload fields (the remote value wins, a field
                // it lacks is kept).
                for (k, v) in &r.unknown.0 {
                    if let Some(mut old) = l.unknown.0.insert(k.clone(), v.clone()) {
                        crate::unknown::wipe(&mut old);
                    }
                }
            }
            None => local.push(r.clone()),
        }
    }
}

/// Same devices, in any order.
pub(crate) fn same(a: &[Device], b: &[Device]) -> bool {
    a.len() == b.len() && a.iter().all(|d| b.contains(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str) -> Device {
        Device {
            id: Uuid::new_v4(),
            name: name.into(),
            alg: crate::kem::ALG_P256.into(),
            kem_pub: "cHVi".into(),
            added_at: 1,
            added_by: None,
            removed_at: None,
            kind: None,
            replaces: None,
            unknown: UnknownFields::default(),
        }
    }

    /// Only P-256 is flagged: a key type from a newer build is not.
    #[test]
    fn only_a_p256_key_is_not_post_quantum() {
        let mut d = device("a");
        assert!(!d.is_post_quantum());
        for alg in [crate::kem::ALG_MLKEM768_P256, "hpke-newer"] {
            d.alg = alg.into();
            assert!(d.is_post_quantum(), "{alg}");
        }
    }

    fn merged(a: &[Device], b: &[Device]) -> Vec<Device> {
        let mut out = a.to_vec();
        merge(&mut out, b);
        out
    }

    #[test]
    fn removal_wins_and_is_permanent() {
        let mac = device("Mac");
        let phone = device("Phone");
        let mut removed = phone.clone();
        removed.removed_at = Some(50);
        let base = vec![mac.clone(), phone.clone()];
        let with_removal = vec![mac.clone(), removed.clone()];
        // Whichever side has the removal, it stays.
        assert!(merged(&base, &with_removal)[1].is_removed());
        assert!(merged(&with_removal, &base)[1].is_removed());
        // A copy "re-adding" the device (removed_at cleared) or renaming it
        // changes nothing here (verification refuses such a copy anyway).
        let mut readded = removed.clone();
        readded.removed_at = None;
        readded.name = "Phone again".into();
        let after = merged(&with_removal, &[readded]);
        assert_eq!((after[1].removed_at, after[1].name.as_str()), (Some(50), "Phone"));
        // The earlier removal time wins.
        let mut later = removed.clone();
        later.removed_at = Some(90);
        assert_eq!(merged(&[later], &[removed])[0].removed_at, Some(50));
    }

    #[test]
    fn merge_is_commutative_and_idempotent() {
        let a1 = device("A");
        let b1 = device("B");
        let c1 = device("C");
        let mut b_removed = b1.clone();
        b_removed.removed_at = Some(7);
        let left = vec![a1.clone(), b1.clone(), c1.clone()];
        let right = vec![b_removed, c1.clone(), device("D")];
        let lr = merged(&left, &right);
        let rl = merged(&right, &left);
        assert!(same(&lr, &rl));
        assert!(same(&merged(&lr, &right), &lr));
        assert!(same(&merged(&lr, &left), &lr));
        assert!(same(&merged(&lr, &lr), &lr));
        assert_eq!(lr.len(), 4);
    }

    #[test]
    fn fields_a_newer_build_added_to_a_device_survive_a_merge() {
        let d = device("Mac");
        let mut newer = d.clone();
        newer.unknown.0.insert("secure_enclave".into(), serde_json::json!(true));
        let after = merged(&[d], &[newer]);
        assert_eq!(after[0].unknown.0.get("secure_enclave"), Some(&serde_json::json!(true)));
        // A copy without the field keeps it.
        let plain = device("Other");
        let mut with = vec![after[0].clone(), plain];
        let lacking = vec![{
            let mut x = after[0].clone();
            x.unknown.0.clear();
            x
        }];
        merge(&mut with, &lacking);
        assert!(with[0].unknown.0.contains_key("secure_enclave"));
    }
}
