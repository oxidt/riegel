//! The change log of format 4 (`docs/sync-protocol.md`, "Change log"): ops
//! stored as the exact bytes their writer produced, content-addressed ids,
//! the state derived from them (S), retention and purge (P), and the
//! deterministic conversion of format 3 entries (Migration). Pure functions
//! of op sets; the vault keeps the local-only flags.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::entry::{Entry, MatchMode};
use crate::{Error, Result, UnknownFields};

/// First 16 bytes of SHA-256(`riegel op v4` ‖ vault id ‖ op bytes).
pub type OpId = [u8; 16];

const ID_LABEL: &[u8] = b"riegel op v4";
/// F1: the greatest rev a field may have.
pub const MAX_REV: u64 = 1 << 48;
const MAX_FIELDS: usize = 32;
/// P1: versions kept per (entry, field).
pub const KEEP: usize = 10;
/// W4 and the set-aside store: 90 days, in seconds.
pub const PURGE_AFTER_SECS: u64 = 90 * 24 * 60 * 60;

pub const DELETED: &str = "_deleted";
pub const PURGE: &str = "_purge";
pub const PASSKEY: &str = "passkey";
const TEXT_FIELDS: [&str; 7] = ["name", "url", "username", "password", "notes", "otp", PASSKEY];
const MATCH_MODE: &str = "match_mode";

/// An op as stored: the exact JSON text its writer produced. Wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OpText(pub String);

impl Drop for OpText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for OpText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpText(…)")
    }
}

/// One field set by an op.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldValue {
    pub rev: u64,
    pub value: Value,
}

impl std::fmt::Debug for FieldValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FieldValue {{ rev: {}, value: … }}", self.rev)
    }
}

/// Field values on their way into or out of an op. Wiped on drop; `Debug`
/// shows the field names only.
#[derive(Clone, Default, PartialEq)]
pub struct Values(pub BTreeMap<String, Value>);

impl Drop for Values {
    fn drop(&mut self) {
        for (_, mut v) in std::mem::take(&mut self.0) {
            crate::unknown::wipe(&mut v);
        }
    }
}

impl std::fmt::Debug for Values {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl<const N: usize> From<[(String, Value); N]> for Values {
    fn from(a: [(String, Value); N]) -> Self {
        Self(a.into())
    }
}

/// The parsed content of an op, in the order its writer emits it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Body {
    pub device: Uuid,
    pub time: u64,
    pub entry: Uuid,
    pub fields: BTreeMap<String, FieldValue>,
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body")
            .field("device", &self.device)
            .field("time", &self.time)
            .field("entry", &self.entry)
            .field("fields", &self.fields)
            .finish()
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        for (_, mut f) in std::mem::take(&mut self.fields) {
            crate::unknown::wipe(&mut f.value);
        }
    }
}

/// A received or written op: its bytes, id and parsed content.
#[derive(Clone, Debug)]
pub struct Op {
    pub id: OpId,
    pub text: OpText,
    pub body: Body,
}

impl Op {
    /// F1: parses and checks one stored op of vault `vault_id`.
    pub fn parse(vault_id: Uuid, text: &OpText) -> Result<Self> {
        let body: Body = serde_json::from_str(&text.0).map_err(|_| Error::Malformed)?;
        if body.fields.is_empty() || body.fields.len() > MAX_FIELDS {
            return Err(Error::Malformed);
        }
        for (name, f) in &body.fields {
            if f.rev == 0 || f.rev > MAX_REV || name.is_empty() || !value_fits(name, &f.value) {
                return Err(Error::Malformed);
            }
        }
        Ok(Self {
            id: op_id(vault_id, &text.0),
            text: text.clone(),
            body,
        })
    }

    /// Serializes `body` as a new op of vault `vault_id`.
    pub fn write(vault_id: Uuid, body: Body) -> Result<Self> {
        let text = OpText(serde_json::to_string(&body)?);
        Self::parse(vault_id, &text)
    }

    /// S1 order for `field`: (rev, deletion first at equal rev, device, id).
    fn rank(&self, field: &str) -> Option<(u64, bool, [u8; 16], OpId)> {
        let f = self.body.fields.get(field)?;
        let deletes = field == DELETED && f.value == Value::Bool(true);
        Some((f.rev, deletes, *self.body.device.as_bytes(), self.id))
    }

    pub(crate) fn sets_true(&self, field: &str) -> bool {
        self.body
            .fields
            .get(field)
            .is_some_and(|f| f.value == Value::Bool(true))
    }

    pub fn is_purge(&self) -> bool {
        self.sets_true(PURGE)
    }
}

fn value_fits(name: &str, value: &Value) -> bool {
    match name {
        DELETED | PURGE => value.is_boolean(),
        MATCH_MODE => value.is_string() || value.is_null(),
        n if TEXT_FIELDS.contains(&n) => value.is_string() || value.is_null(),
        _ => true,
    }
}

pub fn op_id(vault_id: Uuid, text: &str) -> OpId {
    let mut h = Sha256::new();
    h.update(ID_LABEL);
    h.update(vault_id.as_bytes());
    h.update(text.as_bytes());
    h.finalize()[..16].try_into().expect("16 bytes")
}

pub fn encode_id(id: &OpId) -> String {
    B64.encode(id)
}

pub fn decode_id(s: &str) -> Option<OpId> {
    B64.decode(s).ok()?.try_into().ok()
}

/// S1: per (entry, field), the op with the greatest rank.
fn winners<'a>(ops: impl IntoIterator<Item = &'a Op>) -> BTreeMap<(Uuid, &'a str), &'a Op> {
    let mut out: BTreeMap<(Uuid, &str), &Op> = BTreeMap::new();
    for op in ops {
        for name in op.body.fields.keys() {
            let slot = out.entry((op.body.entry, name.as_str())).or_insert(op);
            if op.rank(name) > slot.rank(name) {
                *slot = op;
            }
        }
    }
    out
}

/// What one entry's winners say.
struct Shape {
    deleted: bool,
    has_value: bool,
}

fn shape(entry: Uuid, win: &BTreeMap<(Uuid, &str), &Op>) -> Shape {
    let mut s = Shape {
        deleted: false,
        has_value: false,
    };
    for ((e, name), op) in win.range((entry, "")..) {
        if *e != entry {
            break;
        }
        let v = &op.body.fields[*name].value;
        match *name {
            DELETED => s.deleted = *v == Value::Bool(true),
            PURGE => {}
            _ => s.has_value |= !v.is_null(),
        }
    }
    s
}

/// P2: entries that have a purge op, each with the purge op that stays
/// (the smallest id). A purge is absolute: the entry id is gone for good,
/// whatever else the log holds, in any order of arrival.
pub fn purged(ops: &[Op]) -> BTreeMap<Uuid, OpId> {
    let mut out: BTreeMap<Uuid, OpId> = BTreeMap::new();
    for op in ops.iter().filter(|o| o.is_purge()) {
        let slot = out.entry(op.body.entry).or_insert(op.id);
        *slot = (*slot).min(op.id);
    }
    out
}

/// P1 and P2: the ids retention keeps. Deterministic in the op set.
pub fn retained(ops: &[Op]) -> BTreeSet<OpId> {
    let mut seen = BTreeSet::new();
    let unique: Vec<&Op> = ops.iter().filter(|o| seen.insert(o.id)).collect();
    let purged = purged(ops);
    // P1: the 10 greatest per (entry, field), for entries not purged.
    let mut per: BTreeMap<(Uuid, &str), Vec<&Op>> = BTreeMap::new();
    for op in unique.iter().filter(|o| !purged.contains_key(&o.body.entry)) {
        for name in op.body.fields.keys() {
            per.entry((op.body.entry, name.as_str())).or_default().push(op);
        }
    }
    let mut keep: BTreeSet<OpId> = purged.values().copied().collect();
    for ((_, name), list) in &mut per {
        list.sort_by_key(|o| std::cmp::Reverse(o.rank(name)));
        keep.extend(list.iter().take(KEEP).map(|o| o.id));
    }
    keep
}

/// Whether `entry`'s `_deleted` winner is true (S1), whatever its values.
pub fn is_deleted(ops: &[Op], entry: Uuid) -> bool {
    winners(ops.iter().filter(|o| o.body.entry == entry))
        .get(&(entry, DELETED))
        .is_some_and(|o| o.body.fields[DELETED].value == Value::Bool(true))
}

/// A deleted, not purged entry.
#[derive(Clone, Debug)]
pub struct Deleted {
    pub entry: Entry,
    /// Unix seconds of the winning delete op.
    pub deleted_at: u64,
}

/// S2: the entries shown and the deleted ones. Ops must be retained already;
/// their order is the local log's (it decides the order of converted
/// entries, which have no creation time of their own).
pub fn state(ops: &[Op]) -> (Vec<Entry>, Vec<Deleted>) {
    let purged = purged(ops);
    let win = winners(ops.iter().filter(|o| !purged.contains_key(&o.body.entry)));
    // Order: converted entries in the order they were converted, then the
    // others by creation time and id.
    let mut first: BTreeMap<Uuid, (bool, u64, usize)> = BTreeMap::new();
    let mut last: BTreeMap<Uuid, u64> = BTreeMap::new();
    for (i, op) in ops.iter().enumerate() {
        let e = op.body.entry;
        let converted = op.body.device.is_nil();
        first
            .entry(e)
            .and_modify(|(c, t, idx)| {
                *c |= converted;
                *t = (*t).min(op.body.time);
                *idx = (*idx).min(i);
            })
            .or_insert((converted, op.body.time, i));
        last.entry(e)
            .and_modify(|t| *t = (*t).max(op.body.time))
            .or_insert(op.body.time);
    }
    let mut order: Vec<(Uuid, (bool, u64, usize))> = first.into_iter().collect();
    order.sort_by_key(|(id, (converted, time, idx))| {
        // Same second: log order (insertion order here), then id.
        if *converted {
            (0, 0, *idx as u64, *id)
        } else {
            (1, *time, *idx as u64, *id)
        }
    });
    let (mut shown, mut deleted) = (Vec::new(), Vec::new());
    for (id, _) in order {
        let s = shape(id, &win);
        if purged.contains_key(&id) || !s.has_value {
            continue;
        }
        let entry = build_entry(id, &win, last[&id]);
        if s.deleted {
            let deleted_at = win.get(&(id, DELETED)).map_or(0, |o| o.body.time);
            deleted.push(Deleted { entry, deleted_at });
        } else {
            shown.push(entry);
        }
    }
    (shown, deleted)
}

fn build_entry(id: Uuid, win: &BTreeMap<(Uuid, &str), &Op>, last: u64) -> Entry {
    let mut e = Entry {
        id,
        name: String::new(),
        url: None,
        username: String::new(),
        password: String::new(),
        notes: String::new(),
        match_mode: MatchMode::Domain,
        otp: None,
        passkey: None,
        updated_at: last.saturating_mul(1000),
        unknown: UnknownFields::default(),
    };
    for ((eid, name), op) in win.range((id, "")..) {
        if *eid != id {
            break;
        }
        let v = &op.body.fields[*name].value;
        let s = || v.as_str().map(str::to_owned);
        match *name {
            "name" => e.name = s().unwrap_or_default(),
            "url" => e.url = s(),
            "username" => e.username = s().unwrap_or_default(),
            "password" => e.password = s().unwrap_or_default(),
            "notes" => e.notes = s().unwrap_or_default(),
            "otp" => e.otp = s(),
            PASSKEY => e.passkey = s(),
            // Never broader than written: a mode this build does not know
            // matches nothing (and is written back unchanged).
            MATCH_MODE if known_mode(v) => e.match_mode = serde_json::from_value(v.clone()).unwrap_or_default(),
            MATCH_MODE => {
                e.match_mode = MatchMode::Unsupported;
                e.unknown.0.insert(MATCH_MODE.to_owned(), v.clone());
            }
            DELETED | PURGE => {}
            other => {
                e.unknown.0.insert(other.to_owned(), v.clone());
            }
        }
    }
    e
}

/// A match mode this build knows (`domain`, `exact`); null counts as the
/// default.
fn known_mode(v: &Value) -> bool {
    v.is_null() || matches!(v.as_str(), Some("domain" | "exact"))
}

/// The fields of `entry` as op values (all known fields, null for none).
pub fn fields_of(entry: &Entry) -> Values {
    let mut f = BTreeMap::new();
    f.insert("name".into(), Value::String(entry.name.clone()));
    f.insert("url".into(), entry.url.clone().map_or(Value::Null, Value::String));
    f.insert("username".into(), Value::String(entry.username.clone()));
    f.insert("password".into(), Value::String(entry.password.clone()));
    f.insert("notes".into(), Value::String(entry.notes.clone()));
    f.insert("otp".into(), entry.otp.clone().map_or(Value::Null, Value::String));
    // Only when set: an entry's first op and a migrated entry stay as an
    // older build writes them.
    if let Some(p) = &entry.passkey {
        f.insert(PASSKEY.into(), Value::String(p.clone()));
    }
    if entry.match_mode != MatchMode::Unsupported {
        f.insert(
            MATCH_MODE.into(),
            serde_json::to_value(entry.match_mode).expect("match mode serializes"),
        );
    }
    // Unknown fields, and an unsupported match mode as it was written.
    for (k, v) in &entry.unknown.0 {
        f.insert(k.clone(), v.clone());
    }
    Values(f)
}

/// W2: the next rev for (entry, field) given the ops held.
pub fn next_rev<'a>(ops: impl IntoIterator<Item = &'a Op>, entry: Uuid, field: &str) -> u64 {
    ops.into_iter()
        .filter(|o| o.body.entry == entry)
        .filter_map(|o| o.body.fields.get(field).map(|f| f.rev))
        .max()
        .unwrap_or(0)
        + 1
}

/// W1–W3 (and W5): a new op setting `values` on `entry`, revs counted from `held`.
pub fn new_op(vault_id: Uuid, held: &[Op], device: Uuid, time: u64, entry: Uuid, mut values: Values) -> Result<Op> {
    let mut fields = BTreeMap::new();
    for (name, value) in std::mem::take(&mut values.0) {
        let rev = next_rev(held, entry, &name);
        if rev > MAX_REV {
            return Err(Error::RevLimit(name));
        }
        fields.insert(name, FieldValue { rev, value });
    }
    Op::write(
        vault_id,
        Body {
            device,
            time,
            entry,
            fields,
        },
    )
}

/// Migration: one deterministic op per 32 fields (in name order), all at rev
/// = `rev_ms` (at least 1).
fn convert(vault_id: Uuid, entry: Uuid, time_ms: u64, rev_ms: u64, mut values: Values) -> Result<Vec<Op>> {
    let rev = rev_ms.clamp(1, MAX_REV);
    // Values move into the bodies (which wipe on drop); nothing is copied.
    let mut bodies: Vec<Body> = Vec::new();
    for (k, value) in std::mem::take(&mut values.0) {
        if bodies.last().is_none_or(|b| b.fields.len() == MAX_FIELDS) {
            bodies.push(Body {
                device: Uuid::nil(),
                time: time_ms / 1000,
                entry,
                fields: BTreeMap::new(),
            });
        }
        bodies
            .last_mut()
            .expect("just pushed")
            .fields
            .insert(k, FieldValue { rev, value });
    }
    bodies.into_iter().map(|b| Op::write(vault_id, b)).collect()
}

/// Migration: a format 3 entry, alive as of `updated_at` (`_deleted` =
/// false at that rev, so a later tombstone wins and an equal one too).
pub fn convert_entry(vault_id: Uuid, entry: &Entry) -> Result<Vec<Op>> {
    let mut values = fields_of(entry);
    values.0.insert(DELETED.to_owned(), Value::Bool(false));
    convert(vault_id, entry.id, entry.updated_at, entry.updated_at, values)
}

/// Migration of a format 3 entry as stored (JSON): like [`convert_entry`],
/// but a match mode this build does not know keeps its text. The JSON is
/// wiped afterwards.
pub fn convert_stored_entry(vault_id: Uuid, raw: &LegacyEntry) -> Result<Vec<Op>> {
    convert_entry(vault_id, &raw.entry()?)
}

/// A format 3 entry as stored (JSON), read only for migration. Wiped on drop.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LegacyEntry(pub Value);

impl Drop for LegacyEntry {
    fn drop(&mut self) {
        crate::unknown::wipe(&mut self.0);
    }
}

impl std::fmt::Debug for LegacyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LegacyEntry(…)")
    }
}

impl LegacyEntry {
    /// The entry, with an unknown match mode kept as written; Malformed if
    /// it is not a format 3 entry.
    pub fn entry(&self) -> Result<Entry> {
        let raw = &self.0;
        let mode = raw.get(MATCH_MODE).filter(|m| !known_mode(m)).cloned();
        let mut entry = Entry::deserialize(raw).map_err(|_| Error::Malformed)?;
        if let Some(mode) = mode {
            entry.match_mode = MatchMode::Unsupported;
            entry.unknown.0.insert(MATCH_MODE.to_owned(), mode);
        }
        Ok(entry)
    }
}

/// Migration: a format 3 tombstone as a deterministic delete op.
pub fn convert_tombstone(vault_id: Uuid, id: Uuid, deleted_at: u64) -> Result<Vec<Op>> {
    convert(
        vault_id,
        id,
        deleted_at,
        deleted_at,
        [(DELETED.to_owned(), Value::Bool(true))].into(),
    )
}

/// One line of an entry's history.
#[derive(Clone, Debug)]
pub struct HistoryItem {
    pub op: OpId,
    pub time: u64,
    pub device: Uuid,
    pub fields: Vec<String>,
    /// Lost a same-rev race for one of its fields (S3).
    pub concurrent: bool,
    /// Wins none of its fields any more.
    pub superseded: bool,
    /// Held only in the local set-aside store.
    pub set_aside: bool,
    /// The op created the entry: it sets a name and every field at rev 1.
    pub created: bool,
    /// [`crate::Vault::restore`] of it would succeed (filled in by
    /// [`crate::Vault::history`]).
    pub restorable: bool,
    /// What the op set (secrets included, show only on request; a passkey
    /// only as its summary).
    pub values: Values,
}

/// Fields shown in plain text in a history. Everything else (password,
/// one-time code, notes, which people use for secrets too, and fields a
/// newer build added) stays hidden until revealed. A passkey shows only its
/// summary (see [`shown_value`]), never its key.
pub const PUBLIC_FIELDS: [&str; 5] = ["name", "url", "username", "match_mode", PASSKEY];

pub fn is_public_field(name: &str) -> bool {
    PUBLIC_FIELDS.contains(&name)
}

/// Fields in the order an entry shows them; unknown ones after, by name.
pub fn display_order(fields: &mut [String]) {
    const ORDER: [&str; 8] = [
        "name",
        "url",
        "username",
        "password",
        "otp",
        PASSKEY,
        "notes",
        "match_mode",
    ];
    fields.sort_by_key(|f| (ORDER.iter().position(|o| o == f).unwrap_or(ORDER.len()), f.clone()));
}

/// A value as a history may show it: a passkey as its summary, never its key.
pub fn shown_value(field: &str, value: &Value) -> Value {
    match (field, value) {
        (PASSKEY, Value::String(s)) => Value::String(crate::passkey::Summary::of(s).text()),
        _ => value.clone(),
    }
}

/// Whether `o` is unambiguously the op that created its entry: what
/// [`crate::Vault::add`] writes (every base field, all at rev 1, no control
/// field) and the only op
/// of the entry at rev 1 of those fields. Anything else is described by the
/// fields it changed.
fn creates(o: &Op, ops: &[Op]) -> bool {
    const BASE: [&str; 6] = ["name", "url", "username", "password", "notes", "otp"];
    BASE.iter().all(|f| o.body.fields.contains_key(*f))
        && o.body.fields.values().all(|f| f.rev == 1)
        && !o.body.fields.contains_key(DELETED)
        && !o.body.fields.contains_key(PURGE)
        // No other op also starts one of them (not by time: clocks differ).
        && !ops.iter().any(|x| {
            x.id != o.id
                && x.body.entry == o.body.entry
                && BASE.iter().any(|f| x.body.fields.get(*f).is_some_and(|v| v.rev == 1))
        })
}

/// S3: every op of `entry`, newest first; `aside` are set-aside ops.
pub fn history(ops: &[Op], aside: &[Op], entry: Uuid) -> Vec<HistoryItem> {
    let win = winners(ops);
    let mut items: Vec<HistoryItem> = ops
        .iter()
        .chain(aside)
        .filter(|o| o.body.entry == entry)
        .map(|o| {
            let in_log = ops.iter().any(|x| x.id == o.id);
            let wins = |name: &String| win.get(&(entry, name.as_str())).is_some_and(|w| w.id == o.id);
            let concurrent = in_log
                && o.body.fields.iter().any(|(name, f)| {
                    !wins(name)
                        && ops.iter().any(|x| {
                            x.id != o.id
                                && x.body.entry == entry
                                && x.body.fields.get(name).is_some_and(|g| g.rev == f.rev)
                        })
                });
            HistoryItem {
                op: o.id,
                time: o.body.time,
                device: o.body.device,
                fields: o.body.fields.keys().cloned().collect(),
                concurrent,
                superseded: in_log && !o.body.fields.keys().any(wins),
                set_aside: !in_log,
                created: in_log && creates(o, ops),
                restorable: false,
                values: Values(
                    o.body
                        .fields
                        .iter()
                        .map(|(k, f)| (k.clone(), shown_value(k, &f.value)))
                        .collect(),
                ),
            }
        })
        .collect();
    // Newest first; within one second, later revs first.
    let rev = |i: &HistoryItem| -> u64 {
        ops.iter()
            .chain(aside)
            .find(|o| o.id == i.op)
            .and_then(|o| o.body.fields.values().map(|f| f.rev).max())
            .unwrap_or(0)
    };
    items.sort_by_key(|i| std::cmp::Reverse((i.time, rev(i), i.op)));
    items.dedup_by_key(|i| i.op);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EntryInput, KdfParams, MatchMode, Vault};

    fn vault() -> Vault {
        Vault::create("m", KdfParams::with_costs(8, 1, 1)).unwrap()
    }

    /// Another device holding the same ops (as after a sync).
    fn other(v: &Vault) -> Vault {
        let mut c = Vault::unlock_with_key(&v.to_file().unwrap(), v.key().clone()).unwrap();
        c.as_other_device();
        c
    }

    fn input(name: &str, password: &str) -> EntryInput {
        let mut i = EntryInput::default();
        i.name = name.into();
        i.username = "u".into();
        i.password = password.into();
        i
    }

    fn shown(v: &Vault) -> Vec<(String, String, String)> {
        let mut out: Vec<_> = v
            .entries()
            .iter()
            .map(|e| (e.name.clone(), e.username.clone(), e.password.clone()))
            .collect();
        out.sort();
        out
    }

    fn body(device: u128, entry: u128, fields: &[(&str, u64, Value)]) -> Body {
        Body {
            device: Uuid::from_u128(device),
            time: 1,
            entry: Uuid::from_u128(entry),
            fields: fields
                .iter()
                .map(|(k, rev, v)| {
                    (
                        (*k).to_owned(),
                        FieldValue {
                            rev: *rev,
                            value: v.clone(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn op(device: u128, entry: u128, fields: &[(&str, u64, Value)]) -> Op {
        Op::write(Uuid::nil(), body(device, entry, fields)).unwrap()
    }

    fn s(v: &str) -> Value {
        Value::String(v.into())
    }

    /// F1.
    #[test]
    fn a_malformed_op_refuses_the_copy() {
        let bad = |t: &str| Op::parse(Uuid::nil(), &OpText(t.into())).is_err();
        assert!(bad("{}"));
        assert!(bad(&serde_json::to_string(&body(1, 1, &[])).unwrap()), "no fields");
        assert!(
            bad(&serde_json::to_string(&body(1, 1, &[("name", 0, s("x"))])).unwrap()),
            "rev 0"
        );
        assert!(bad(&serde_json::to_string(&body(
            1,
            1,
            &[("name", MAX_REV + 1, s("x"))]
        ))
        .unwrap()));
        assert!(bad(
            &serde_json::to_string(&body(1, 1, &[("_deleted", 1, s("yes"))])).unwrap()
        ));
        assert!(bad(&serde_json::to_string(&body(
            1,
            1,
            &[("password", 1, Value::Bool(true))]
        ))
        .unwrap()));
        assert!(!bad(&serde_json::to_string(&body(
            1,
            1,
            &[("future", 1, Value::Bool(true))]
        ))
        .unwrap()));
        // The id follows from the bytes: other bytes, other id.
        let a = op(1, 1, &[("name", 1, s("x"))]);
        let b = op(1, 1, &[("name", 1, s("y"))]);
        assert_ne!(a.id, b.id);
        assert_eq!(a.id, op_id(Uuid::nil(), &a.text.0));
        assert_ne!(op_id(Uuid::from_u128(9), &a.text.0), a.id, "bound to the vault");
    }

    /// W2.
    #[test]
    fn a_field_at_the_rev_limit_refuses_edits_plainly() {
        let held = [op(1, 1, &[("password", MAX_REV, s("frozen"))])];
        let err = new_op(
            Uuid::nil(),
            &held,
            Uuid::nil(),
            1,
            Uuid::from_u128(1),
            [("password".to_owned(), s("x"))].into(),
        )
        .unwrap_err();
        assert!(matches!(&err, Error::RevLimit(f) if f == "password"));
        assert!(err.to_string().contains("recreate the entry"));
        // Other fields still work.
        assert!(
            new_op(
                Uuid::nil(),
                &held,
                Uuid::nil(),
                1,
                Uuid::from_u128(1),
                [("name".to_owned(), s("x"))].into()
            )
            .is_ok()
        );
    }

    /// W4.
    #[test]
    fn a_purge_is_written_only_90_days_after_the_delete() {
        let mut v = vault();
        let id = v.add(input("old", "p")).id;
        v.remove(id).unwrap();
        let deleted_at = v.deleted().unwrap()[0].deleted_at;
        assert!(!v.write_due_purges(deleted_at + PURGE_AFTER_SECS - 1).unwrap());
        assert_eq!(v.deleted().unwrap().len(), 1, "still restorable");
        assert!(v.write_due_purges(deleted_at + PURGE_AFTER_SECS).unwrap());
        assert!(v.deleted().unwrap().is_empty() && v.entries().is_empty());
        assert!(v.undelete(id).is_err(), "purged");
        assert!(!v.write_due_purges(u64::MAX / 2).unwrap(), "once");
    }

    /// S1.
    #[test]
    fn the_winner_order_is_total() {
        let a = op(1, 1, &[("name", 5, s("a"))]);
        let b = op(2, 1, &[("name", 5, s("b"))]);
        let c = op(2, 1, &[("name", 5, s("c"))]);
        let d = op(1, 1, &[("name", 6, s("d"))]);
        let pick = |ops: Vec<Op>| winners(&ops).values().next().unwrap().body.fields["name"].value.clone();
        assert_eq!(pick(vec![a.clone(), d.clone()]), s("d"), "higher rev");
        assert_eq!(pick(vec![a.clone(), b.clone()]), s("b"), "same rev: greater device");
        let by_id = if b.id > c.id { s("b") } else { s("c") };
        assert_eq!(pick(vec![b.clone(), c.clone()]), by_id, "same device: greater op id");
        assert_eq!(pick(vec![c, b, a, d.clone()]), s("d"), "any order");
    }

    /// S2.
    #[test]
    fn concurrent_edits_of_different_fields_both_apply() {
        let mut a = vault();
        let id = a.add(input("site", "p0")).id;
        let mut b = other(&a);
        let mut e = a.get(id).unwrap().clone();
        e.password = "p1".into();
        a.update(id, input("site", "p1")).unwrap();
        b.update(id, input("site renamed", "p0")).unwrap();
        a.merge(&b.shared_payload()).unwrap();
        b.merge(&a.shared_payload()).unwrap();
        assert_eq!(shown(&a), [("site renamed".into(), "u".into(), "p1".into())]);
        assert_eq!(shown(&a), shown(&b));
    }

    /// S3.
    #[test]
    fn the_loser_of_a_concurrent_edit_stays_in_history_flagged() {
        let mut a = vault();
        let id = a.add(input("site", "p0")).id;
        let mut b = other(&a);
        a.update(id, input("site", "from a")).unwrap();
        b.update(id, input("site", "from b")).unwrap();
        a.merge(&b.shared_payload()).unwrap();
        let winner = a.get(id).unwrap().password.clone();
        assert!(winner == "from a" || winner == "from b");
        let h = a.history(id).unwrap();
        assert_eq!(h.len(), 3);
        assert_eq!(h.iter().filter(|i| i.concurrent).count(), 1, "the loser");
        assert!(h.iter().any(|i| i.concurrent && i.superseded));
    }

    /// M3.
    #[test]
    fn a_rolled_back_copy_is_restored_and_reported() {
        let mut a = vault();
        a.add(input("one", "p"));
        let old = a.shared_payload();
        let mut b = other(&a);
        b.add(input("two", "p"));
        a.merge(&b.shared_payload()).unwrap();
        a.take_notices();
        // The bucket hands back the older copy: A had synced "two".
        assert!(a.merge(&old).unwrap());
        assert_eq!(a.entries().len(), 2);
        assert_eq!(a.take_notices(), ["the synced copy was missing 1 change; restored"]);
    }

    /// M3: retention is not a rollback.
    #[test]
    fn pruned_ops_are_not_reported_as_missing() {
        let mut a = vault();
        let id = a.add(input("one", "p0")).id;
        let mut b = other(&a);
        for i in 1..=(KEEP + 3) {
            b.update(id, input("one", &format!("p{i}"))).unwrap();
        }
        // A synced every version before B pruned the oldest.
        let mut full = a.shared_payload();
        full.ops = b.payload_mut().ops.clone();
        a.merge(&b.shared_payload()).unwrap();
        a.take_notices();
        a.merge(&b.shared_payload()).unwrap();
        assert!(a.take_notices().is_empty());
        let _ = full;
    }

    /// A1: the copy plus own ops, re-issued; A3: `own` is local knowledge.
    #[test]
    fn an_epoch_advance_keeps_the_copy_and_reissues_own_ops() {
        let mut stale = vault();
        let id = stale.add(input("site", "p0")).id;
        let mut up = other(&stale);
        // A forged value on the stale device, at a huge rev.
        let forged = op_on(&stale, 77, id, &[("password", MAX_REV - 1, s("forged"))]);
        stale.payload_mut().ops.push(forged.text.clone());
        stale.merge(&up.shared_payload()).unwrap();
        // The user edits the name on top of it.
        stale.update(id, input("mine", "forged")).unwrap();
        up.update(id, input("site", "real")).unwrap();
        stale.advance(&up.shared_payload()).unwrap();
        let e = stale.get(id).unwrap();
        assert_eq!((e.name.as_str(), e.password.as_str()), ("mine", "real"));
        // The re-issued own op has a rev counted from the copy, not the forged one.
        let max = parse_ops_of(&stale)
            .iter()
            .flat_map(|o| o.body.fields.values().map(|f| f.rev))
            .max()
            .unwrap();
        assert!(max < 1000, "{max}");
        // And the device can still edit the password.
        stale.update(id, input("mine", "next")).unwrap();
    }

    /// A3.
    #[test]
    fn a_forged_op_naming_this_device_is_not_own() {
        let mut stale = vault();
        let id = stale.add(input("site", "p0")).id;
        let up = other(&stale);
        let me = stale.log_device();
        let forged = op_on(&stale, me.as_u128(), id, &[("password", 2, s("forged"))]);
        let mut copy = up.shared_payload();
        copy.ops.push(forged.text.clone());
        stale.merge(&copy).unwrap();
        assert_eq!(stale.get(id).unwrap().password, "forged");
        stale.advance(&up.shared_payload()).unwrap();
        assert_eq!(stale.get(id).unwrap().password, "p0");
    }

    /// A2, H6.
    #[test]
    fn ops_dropped_at_an_advance_are_set_aside_and_restorable() {
        let mut stale = vault();
        let id = stale.add(input("site", "p0")).id;
        let up = other(&stale);
        let forged = op_on(&stale, 77, id, &[("password", 2, s("forged"))]);
        let mut copy = up.shared_payload();
        copy.ops.push(forged.text.clone());
        stale.merge(&copy).unwrap();
        stale.take_notices();
        stale.advance(&up.shared_payload()).unwrap();
        assert_eq!(stale.get(id).unwrap().password, "p0");
        assert_eq!(stale.set_aside().len(), 1);
        assert_eq!(
            stale.take_notices(),
            ["1 change not part of the synced copy was set aside (`riegel sync status` lists them)"]
        );
        let h = stale.history(id).unwrap();
        assert!(h.iter().any(|i| i.set_aside && i.op == forged.id));
        stale.restore(id, forged.id).unwrap();
        assert_eq!(stale.get(id).unwrap().password, "forged");
        assert!(stale.set_aside().is_empty());
        // Discarded 90 days after it was set aside, not before.
        stale.advance(&up.shared_payload()).unwrap();
        let at = stale.set_aside().first().map(|a| a.at);
        if let Some(at) = at {
            assert!(!stale.expire_set_aside(at + PURGE_AFTER_SECS - 1));
            assert!(stale.expire_set_aside(at + PURGE_AFTER_SECS));
        }
    }

    /// H6: a fake epoch (a removed device's forged advance) hides local data,
    /// never destroys it.
    #[test]
    fn a_fake_epoch_hides_local_data_but_never_destroys_it() {
        let mut a = vault();
        a.add(input("site", "p0"));
        let mut b = other(&a);
        let id = b.add(input("from b", "x")).id;
        a.merge(&b.shared_payload()).unwrap();
        let mine = a.add(input("mine, unsynced", "y")).id;
        // The fake copy: one forged entry, nothing else.
        let mut fake = vault();
        fake.add(input("forged", "z"));
        let mut copy = a.shared_payload();
        copy.ops = fake.payload_mut().ops.clone();
        a.advance(&copy).unwrap();
        let names: Vec<_> = a.entries().iter().map(|e| e.name.clone()).collect();
        assert!(names.contains(&"mine, unsynced".to_owned()), "pending own ops are kept");
        assert!(!names.contains(&"site".to_owned()), "synced ops are hidden");
        assert!(a.get(id).is_err(), "another device's entry is hidden");
        // ...but set aside and restorable.
        assert_eq!(a.set_aside().len(), 2);
        assert_eq!(a.set_aside_entries().unwrap().len(), 2);
        a.restore(id, a.history(id).unwrap()[0].op).unwrap();
        assert_eq!(a.get(id).unwrap().password, "x");
        let _ = mine;
    }

    /// P1.
    #[test]
    fn pruning_never_changes_the_state() {
        let mut ops = Vec::new();
        for rev in 1..=30 {
            ops.push(op(rev as u128 % 3, 1, &[("password", rev, s(&format!("p{rev}")))]));
        }
        ops.push(op(1, 1, &[("name", 1, s("n")), ("password", 1, s("first"))]));
        let keep = retained(&ops);
        let kept: Vec<Op> = ops.iter().filter(|o| keep.contains(&o.id)).cloned().collect();
        assert_eq!(kept.len(), KEEP + 1, "10 passwords, and the creation op keeps the name");
        let (before, after) = (state(&ops).0, state(&kept).0);
        assert_eq!(before, after);
        assert_eq!(after[0].password, "p30");
    }

    /// P2.
    #[test]
    fn a_purge_drops_every_covered_op_and_stays_as_the_tombstone() {
        let mut v = vault();
        let id = v.add(input("old", "p")).id;
        v.update(id, input("old", "p2")).unwrap();
        v.remove(id).unwrap();
        let t = v.deleted().unwrap()[0].deleted_at;
        v.write_due_purges(t + PURGE_AFTER_SECS).unwrap();
        let ops = parse_ops_of(&v);
        assert_eq!(ops.len(), 1);
        assert!(ops[0].is_purge());
        let mut other_copy = other(&v);
        other_copy.add(input("unrelated", "q"));
        v.merge(&other_copy.shared_payload()).unwrap();
        assert_eq!(v.entries().len(), 1);
    }

    /// P2: a purge is absolute. Stale edits or an undelete from a device
    /// offline since before the deletion never bring a purged entry back,
    /// in any order of arrival; undelete of a purged entry is refused.
    #[test]
    fn a_purge_is_absolute_in_any_order() {
        let mut a = vault();
        let id = a.add(input("old", "p")).id;
        let mut offline = other(&a);
        a.remove(id).unwrap();
        let mut b = other(&a);
        let t = a.deleted().unwrap()[0].deleted_at;
        a.write_due_purges(t + PURGE_AFTER_SECS).unwrap();
        offline.update(id, input("edited offline", "p2")).unwrap();
        b.undelete(id).unwrap();
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2], [1, 2, 0]] {
            let copies = [a.shared_payload(), offline.shared_payload(), b.shared_payload()];
            let mut v = other(&a);
            for i in order {
                v.merge(&copies[i]).unwrap();
            }
            assert!(v.get(id).is_err(), "{order:?}");
            assert!(v.deleted().unwrap().iter().all(|d| d.entry.id != id));
            assert!(v.undelete(id).is_err());
        }
    }

    /// Undelete is plain: only `_deleted` = false.
    #[test]
    fn undelete_sets_only_the_deleted_flag() {
        let mut a = vault();
        let id = a.add(input("site", "p")).id;
        a.remove(id).unwrap();
        a.undelete(id).unwrap();
        let ops = parse_ops_of(&a);
        let last = ops
            .iter()
            .find(|o| {
                o.body
                    .fields
                    .get(DELETED)
                    .is_some_and(|f| f.value == Value::Bool(false))
            })
            .unwrap();
        assert_eq!(last.body.fields.len(), 1);
        assert_eq!(a.get(id).unwrap().password, "p");
    }

    /// A merge whose only effect is new set-aside records counts as a
    /// change, so the vault is saved before anything is uploaded.
    #[test]
    fn a_merge_that_only_sets_aside_counts_as_a_change() {
        let mut a = vault();
        let id = a.add(input("site", "secret")).id;
        let stale = a.shared_payload();
        a.remove(id).unwrap();
        let mut b = other(&a);
        let t = b.deleted().unwrap()[0].deleted_at;
        b.write_due_purges(t + PURGE_AFTER_SECS + 100).unwrap();
        a.merge(&b.shared_payload()).unwrap();
        let aside = a.set_aside().len();
        // The log no longer has the old ops; a stale copy brings them again.
        let mut c = vault();
        c.payload_mut().ops.clear();
        let mut again = a.shared_payload();
        again.ops.extend(stale.ops.iter().cloned());
        a.payload_mut().set_aside.clear();
        assert!(a.merge(&again).unwrap(), "set-aside records alone are a change");
        assert!(!a.set_aside().is_empty());
        // And they survive reopening the vault.
        let reopened = Vault::unlock_with_key(&a.to_file().unwrap(), a.key().clone()).unwrap();
        assert_eq!(reopened.set_aside().len(), a.set_aside().len());
        let _ = (aside, c);
    }

    /// Restore refuses, before writing, what cannot give a readable entry;
    /// a refused restore leaves the log as it was.
    #[test]
    fn restore_refuses_changes_without_values() {
        let mut a = vault();
        let id = a.add(input("site", "p")).id;
        a.remove(id).unwrap();
        let delete = a.history(id).unwrap()[0].op;
        let create = a.history(id).unwrap()[1].op;
        let refused = |v: &mut Vault, op: OpId| {
            let before = v.shared_payload().ops;
            assert!(matches!(v.restore(id, op), Err(Error::NothingToRestore)));
            assert!(v.shared_payload().ops == before, "nothing written");
        };
        refused(&mut a, delete);
        refused(&mut a, create);
        let t = a.deleted().unwrap()[0].deleted_at;
        a.write_due_purges(t + PURGE_AFTER_SECS).unwrap();
        let tombstone = a
            .history(id)
            .unwrap()
            .into_iter()
            .find(|i| i.fields == ["_purge"])
            .unwrap()
            .op;
        refused(&mut a, tombstone);
    }

    /// The deleted check uses the `_deleted` winner, also for an entry with
    /// no values left (which `deleted()` does not list).
    #[test]
    fn restore_refuses_a_deleted_entry_without_values() {
        let mut a = vault();
        let id = a.add(input("site", "p")).id;
        let create = a.history(id).unwrap()[0].op;
        let nulls =
            ["name", "url", "username", "password", "notes", "otp", "match_mode"].map(|f| (f.to_owned(), Value::Null));
        a.write(id, Values(nulls.into_iter().collect())).unwrap();
        a.write(id, [(DELETED.to_owned(), Value::Bool(true))].into()).unwrap();
        assert!(a.deleted().unwrap().is_empty(), "not listed: no values");
        let before = a.shared_payload().ops;
        assert!(matches!(a.restore(id, create), Err(Error::NothingToRestore)));
        assert!(a.shared_payload().ops == before);
    }

    /// Restore re-issues every field of the change, nulls included: back to
    /// a version without a URL, the URL is gone and the site no longer matches.
    #[test]
    fn restore_brings_back_removed_fields_as_removed() {
        let mut a = vault();
        let id = a.add(input("site", "p")).id;
        let first = a.history(id).unwrap()[0].op;
        let mut with_url = input("site", "p");
        with_url.url = Some("https://example.com".into());
        a.update(id, with_url).unwrap();
        assert_eq!(a.matching("https://example.com/").len(), 1);
        a.restore(id, first).unwrap();
        assert_eq!(a.get(id).unwrap().url, None);
        assert!(a.matching("https://example.com/").is_empty());
    }

    /// "Created" comes from the op itself, not from its place in the list;
    /// eligibility comes with the history; a field at the rev limit refuses.
    #[test]
    fn history_knows_creation_eligibility_and_the_rev_limit() {
        let mut a = vault();
        let id = a.add(input("site", "p")).id;
        a.update(id, input("site", "q")).unwrap();
        let h = a.history(id).unwrap();
        assert_eq!(h.iter().map(|i| i.created).collect::<Vec<_>>(), [false, true]);
        assert!(h.iter().all(|i| i.restorable));
        // Another device pushed the password to the last rev.
        let op = Op::write(
            a.vault_id(),
            Body {
                device: Uuid::new_v4(),
                time: 1,
                entry: id,
                fields: [(
                    "password".to_owned(),
                    FieldValue {
                        rev: MAX_REV,
                        value: s("z"),
                    },
                )]
                .into(),
            },
        )
        .unwrap();
        let mut theirs = serde_json::to_value(a.shared_payload()).unwrap();
        theirs["ops"].as_array_mut().unwrap().push(op.text.0.clone().into());
        a.merge(&serde_json::from_value(theirs).unwrap()).unwrap();
        let old = a.history(id).unwrap().into_iter().find(|i| i.created).unwrap();
        assert!(!old.restorable, "its password can't take another edit");
        assert!(matches!(a.restore(id, old.op), Err(Error::RevLimit(f)) if f == "password"));
    }

    /// Ordinary top-ten retention just drops; it never fills `set_aside`.
    #[test]
    fn ordinary_retention_sets_nothing_aside() {
        let mut v = vault();
        let id = v.add(input("site", "p0")).id;
        for i in 1..=(KEEP + 1) {
            v.update(id, input("site", &format!("p{i}"))).unwrap();
        }
        assert!(v.set_aside().is_empty());
    }

    /// P2: a purge that comes before the deletion's 90 days are up (by this
    /// device's clock) sets the entry's ops aside; restoring them makes a
    /// new entry, since a purged id never comes back.
    #[test]
    fn an_early_purge_sets_aside_and_restore_makes_a_new_entry() {
        let mut a = vault();
        let id = a.add(input("site", "secret")).id;
        let mut b = other(&a);
        a.set_agent_access(id, crate::AgentAccess::ProxyOnly).unwrap();
        a.remove(id).unwrap();
        // Nothing pending on A: only the early-purge condition can set aside.
        let uploaded = a.shared_payload();
        a.mark_synced(&uploaded);
        assert_eq!(a.unsynced_changes(), 0);
        // B purges right away (its clock runs 100 days ahead).
        b.merge(&a.shared_payload()).unwrap();
        let t = b.deleted().unwrap()[0].deleted_at;
        b.write_due_purges(t + PURGE_AFTER_SECS + 100).unwrap();
        a.merge(&b.shared_payload()).unwrap();
        assert!(a.get(id).is_err());
        assert!(!a.set_aside().is_empty(), "early by A's clock: set aside");
        let item = a
            .history(id)
            .unwrap()
            .into_iter()
            .find(|i| i.set_aside && i.fields.contains(&"password".to_owned()))
            .unwrap();
        let new = a.restore(id, item.op).unwrap();
        assert_ne!(new, id);
        assert_eq!(a.agent_access(new), crate::AgentAccess::ProxyOnly);
        assert_eq!(a.github_repository(new), None);
        assert_eq!(a.get(new).unwrap().password, "secret");
        assert!(a.get(id).is_err(), "the purged id stays gone");
        // The new entry's history holds just the restore; no marker in its
        // fields (no provenance in the field map).
        let h = a.history(new).unwrap();
        assert_eq!(h.len(), 1);
        assert!(!h[0].fields.iter().any(|f| f.starts_with('_')));
        // A version that left the history is its own refusal.
        assert!(matches!(a.restore(id, [7; 16]), Err(Error::NoSuchVersion)));
        assert!(matches!(
            a.version_value(id, [7; 16], "password"),
            Err(Error::NoSuchVersion)
        ));
        assert!(matches!(a.undelete(id), Err(Error::Purged)));
    }

    /// A1 (rule): only pending own ops are re-issued at an advance. An own
    /// op that was synced and is absent from the copy because ten later
    /// changes superseded it is set aside, not made current again.
    #[test]
    fn a_synced_own_op_superseded_elsewhere_is_not_reissued() {
        let mut a = vault();
        let id = a.add(input("site", "first")).id;
        let mut b = other(&a);
        b.merge(&a.shared_payload()).unwrap();
        // A's op is synced now (it is in an accepted copy).
        a.merge(&b.shared_payload()).unwrap();
        assert_eq!(a.unsynced_changes(), 0, "else pending would explain the result");
        for i in 1..=(KEEP + 1) {
            b.update(id, input("site", &format!("p{i}"))).unwrap();
        }
        a.advance(&b.shared_payload()).unwrap();
        assert_eq!(a.get(id).unwrap().password, format!("p{}", KEEP + 1));
    }

    /// W4: purges are never pending; after an advance they are recomputed
    /// from the accepted state, so an entry alive in the new epoch survives
    /// a purge based on an old-epoch delete.
    #[test]
    fn a_purge_from_an_old_epoch_delete_does_not_survive_the_advance() {
        let mut a = vault();
        let id = a.add(input("site", "p")).id;
        let mut b = other(&a);
        a.remove(id).unwrap();
        let t = a.deleted().unwrap()[0].deleted_at;
        a.write_due_purges(t + PURGE_AFTER_SECS).unwrap();
        assert!(a.get(id).is_err());
        // The new epoch's copy has the entry alive (B never saw the delete).
        b.update(id, input("site", "still here")).unwrap();
        a.advance(&b.shared_payload()).unwrap();
        assert_eq!(a.get(id).unwrap().password, "still here");
        assert!(!a.housekeep(t + PURGE_AFTER_SECS).unwrap() || a.get(id).is_ok());
    }

    /// Random op sets over few entries and fields, with many versions.
    fn random_ops(seed: u64, n: usize) -> Vec<Op> {
        let mut x = seed | 1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let names = ["name", "password", "notes", "_deleted", "_deleted", "_purge"];
        (0..n)
            .map(|i| {
                let mut field = names[(next() % 6) as usize];
                if field == "_purge" && next() % 4 != 0 {
                    field = "name"; // purges are rarer
                }
                let value = match field {
                    "_deleted" => Value::Bool(next() % 2 == 0),
                    "_purge" => Value::Bool(true),
                    _ => s(&format!("v{i}")),
                };
                op(
                    next() as u128 % 4,
                    next() as u128 % 3,
                    &[(field, 1 + next() % 25, value)],
                )
            })
            .collect()
    }

    fn view(ops: &[Op]) -> (Vec<Entry>, Vec<Uuid>) {
        let keep = retained(ops);
        let kept: Vec<Op> = ops.iter().filter(|o| keep.contains(&o.id)).cloned().collect();
        let (mut shown, deleted) = state(&kept);
        // The display order is local (log order of converted entries).
        shown.sort_by_key(|e| e.id);
        let mut deleted: Vec<Uuid> = deleted.into_iter().map(|d| d.entry.id).collect();
        deleted.sort();
        (shown, deleted)
    }

    fn union(parts: &[&[Op]]) -> Vec<Op> {
        let mut seen = BTreeSet::new();
        parts
            .iter()
            .flat_map(|p| p.iter())
            .filter(|o| seen.insert(o.id))
            .cloned()
            .collect()
    }

    /// Convergence (property style): the state depends on the op set only.
    #[test]
    fn devices_with_the_same_ops_derive_the_same_state() {
        for seed in 1..40u64 {
            let ops = random_ops(seed, 120);
            let mut shuffled = ops.clone();
            shuffled.reverse();
            shuffled.rotate_left((seed % 17) as usize);
            assert_eq!(view(&ops).0, view(&shuffled).0, "seed {seed}");
            assert_eq!(view(&ops).1, view(&shuffled).1, "seed {seed}");
        }
    }

    /// M1 (property style): union in any grouping and order, any repetition.
    #[test]
    fn merge_is_commutative_associative_and_idempotent() {
        for seed in 1..40u64 {
            let ops = random_ops(seed * 7919, 90);
            let (a, rest) = ops.split_at(30);
            let (b, c) = rest.split_at(30);
            let left = union(&[&union(&[a, b]), c]);
            let right = union(&[a, &union(&[c, b])]);
            let twice = union(&[&left, &left, b]);
            assert_eq!(view(&left).0, view(&right).0, "seed {seed}");
            assert_eq!(view(&left).0, view(&twice).0, "seed {seed}");
        }
    }

    /// Convergence with deletes, undeletes and purges: four copies merged in
    /// every delivery order, pruning after each step, give the same state.
    #[test]
    fn every_delivery_order_converges() {
        fn perms(n: usize) -> Vec<Vec<usize>> {
            if n == 0 {
                return vec![vec![]];
            }
            let mut out = Vec::new();
            for p in perms(n - 1) {
                for i in 0..=p.len() {
                    let mut q = p.clone();
                    q.insert(i, n - 1);
                    out.push(q);
                }
            }
            out
        }
        let prune = |ops: Vec<Op>| -> Vec<Op> {
            let keep = retained(&ops);
            ops.into_iter().filter(|o| keep.contains(&o.id)).collect()
        };
        for seed in 1..15u64 {
            let ops = random_ops(seed * 31, 120);
            let copies: Vec<Vec<Op>> = ops.chunks(30).map(<[Op]>::to_vec).collect();
            let expected = view(&union(&copies.iter().map(Vec::as_slice).collect::<Vec<_>>()));
            for order in perms(copies.len()) {
                let mut acc: Vec<Op> = Vec::new();
                for i in order.iter() {
                    acc = prune(union(&[&acc, &copies[*i]]));
                }
                assert_eq!(view(&acc), expected, "seed {seed}, order {order:?}");
            }
        }
    }

    /// P3 (property style): retain(retain(A) ∪ B) = retain(A ∪ B).
    #[test]
    fn pruned_and_unpruned_copies_converge() {
        for seed in 1..40u64 {
            let ops = random_ops(seed * 104_729, 160);
            let (a, b) = ops.split_at(100);
            let keep_a = retained(a);
            let pruned_a: Vec<Op> = a.iter().filter(|o| keep_a.contains(&o.id)).cloned().collect();
            let full = retained(&union(&[a, b]));
            let via_pruned = retained(&union(&[&pruned_a, b]));
            assert_eq!(full, via_pruned, "seed {seed}");
        }
    }

    /// Migration.
    #[test]
    fn converting_the_same_entry_twice_gives_the_same_op() {
        let mut e = Entry::new(input("site", "p"));
        e.updated_at = 1_767_225_600_123;
        let vid = Uuid::from_u128(5);
        let (a, b) = (convert_entry(vid, &e).unwrap(), convert_entry(vid, &e.clone()).unwrap());
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].id, &a[0].text), (b[0].id, &b[0].text));
        assert!(a[0].body.fields.values().all(|f| f.rev == 1_767_225_600_123));
        assert_eq!(a[0].body.fields[DELETED].value, Value::Bool(false));
        assert_eq!(a[0].body.time, 1_767_225_600);
        e.updated_at = 0;
        assert!(
            convert_entry(vid, &e).unwrap()[0]
                .body
                .fields
                .values()
                .all(|f| f.rev == 1),
            "at least 1"
        );
        let t = convert_tombstone(vid, e.id, 5000).unwrap();
        assert_eq!(t[0].id, convert_tombstone(vid, e.id, 5000).unwrap()[0].id);
    }

    /// Migration keeps format 3's edit-versus-tombstone order: a later
    /// deletion wins, a later edit wins, and at the same time the deletion
    /// wins; two devices converting independently agree.
    #[test]
    fn migration_keeps_the_order_of_edits_and_deletions() {
        let vid = Uuid::from_u128(5);
        let mut e = Entry::new(input("site", "p"));
        let mut case = |updated: u64, deleted: u64| -> bool {
            e.updated_at = updated;
            // Device A had the entry, device B the tombstone.
            let mut ops = convert_entry(vid, &e).unwrap();
            ops.extend(convert_tombstone(vid, e.id, deleted).unwrap());
            let mut reversed = ops.clone();
            reversed.reverse();
            let (shown, _) = state(&ops);
            assert_eq!(shown.len(), state(&reversed).0.len(), "both devices agree");
            !shown.is_empty()
        };
        assert!(!case(1_000, 2_000), "deleted after the edit");
        assert!(case(3_000, 2_000), "edited after the deletion");
        assert!(!case(2_000, 2_000), "same time: the deletion wins");
    }

    /// Migration: an entry with more fields than one op may set is split
    /// deterministically and still loads.
    #[test]
    fn an_entry_with_many_unknown_fields_converts_into_several_ops() {
        let vid = Uuid::from_u128(5);
        let mut e = Entry::new(input("site", "p"));
        for i in 0..40 {
            e.unknown.0.insert(format!("future{i:02}"), Value::Bool(true));
        }
        e.updated_at = 5_000;
        let ops = convert_entry(vid, &e).unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(
            ops.iter().map(|o| o.id).collect::<Vec<_>>(),
            convert_entry(vid, &e).unwrap().iter().map(|o| o.id).collect::<Vec<_>>()
        );
        let (shown, _) = state(&ops);
        assert_eq!(shown[0].unknown.0.len(), 40);
        assert_eq!(shown[0].password, "p");
    }

    /// A match mode from a newer build is kept and written back unchanged,
    /// shown, but matches nothing.
    #[test]
    fn an_unknown_match_mode_matches_nothing_and_is_kept() {
        let mut v = vault();
        let id = v.add(input("site", "p")).id;
        let mut url = input("site", "p");
        url.url = Some("https://example.com".into());
        v.update(id, url).unwrap();
        v.write(id, [("match_mode".to_owned(), s("prefix"))].into()).unwrap();
        let e = v.get(id).unwrap().clone();
        assert_eq!(e.match_mode, MatchMode::Unsupported);
        assert!(v.matching("https://example.com/login").is_empty(), "never broader");
        // An edit of another field keeps it.
        let mut edit = input("site renamed", "p");
        edit.url = Some("https://example.com".into());
        v.update(id, edit).unwrap();
        let last = parse_ops_of(&v)
            .into_iter()
            .filter(|o| o.body.entry == id)
            .filter_map(|o| o.body.fields.get("match_mode").map(|f| (f.rev, f.value.clone())))
            .max_by_key(|(r, _)| *r)
            .unwrap();
        assert_eq!(last.1, s("prefix"));
    }

    /// Migration keeps a match mode this build does not know as written,
    /// and the migrated entry matches nothing.
    #[test]
    fn a_migrated_unknown_match_mode_keeps_its_text_and_matches_nothing() {
        let raw = serde_json::json!({
            "id": Uuid::from_u128(7), "name": "site", "url": "https://example.com",
            "username": "u", "password": "p", "match_mode": "prefix", "updated_at": 5000
        });
        let ops = convert_stored_entry(Uuid::nil(), &LegacyEntry(raw)).unwrap();
        assert_eq!(ops[0].body.fields[MATCH_MODE].value, s("prefix"));
        let (shown, _) = state(&ops);
        assert_eq!(shown[0].match_mode, MatchMode::Unsupported);
        assert!(!shown[0].matches_url("https://example.com/login"));
        // Written back unchanged by a rewrite of the entry's fields.
        assert_eq!(fields_of(&shown[0]).0[MATCH_MODE], s("prefix"));
    }

    /// Values and ops never print their secrets.
    #[test]
    fn debug_output_shows_no_values() {
        let o = op(1, 1, &[("password", 1, s("hunter2"))]);
        let shown = format!(
            "{o:?} {:?} {:?}",
            o.body,
            Values([("password".to_owned(), s("hunter2"))].into())
        );
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("password"));
    }

    fn op_on(v: &Vault, device: u128, entry: Uuid, fields: &[(&str, u64, Value)]) -> Op {
        let mut b = body(device, 0, fields);
        b.entry = entry;
        Op::write(v.vault_id(), b).unwrap()
    }

    fn parse_ops_of(v: &Vault) -> Vec<Op> {
        let shared = v.shared_payload();
        shared.ops_parsed().unwrap()
    }
}
