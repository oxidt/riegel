# Riegel sync protocol (format 4)

**Status.** Format 4, the change log, is implemented; it changes only the shared payload of
format 3. Marks: **[4]** new or changed in format 4; everything else holds
for both. Test names in *italics* are the format 4 tests.

Per-device keys, versioned sync keys and pairing through the bucket. Code:
`crates/riegel-core/src/vault/remote.rs` (object, acceptance), `crates/riegel-core/src/pairing.rs`
(pairing and kit messages), `crates/riegel-core/src/kem.rs` (HPKE, HKDF, HMAC),
`crates/riegel-platform/src/{sync,pairing}.rs` (S3 transport, steps). Tests named below are in
those files (`core::…` = `riegel-core`, `platform::…` = `riegel-platform`).

## Security goals

- **G1** The pairing code holds no vault key and no long-lived S3 credential, is useless after
  10 minutes or one use, and someone who photographed it cannot join unless the owner types a
  code shown on the attacker's own device.
- **G2** A removed device cannot read anything written afterwards; the other devices continue
  without re-pairing.
- **G3** Without a current sync key nobody can make an up-to-date device accept data or a new
  key. A removed device that keeps the S3 credentials and knows every device public key cannot
  introduce a key of its own or change the device list (add a device, re-add itself, remove one)
  as seen by any device that has already processed its removal, and cannot get entries accepted by
  such a device directly. [4] What it forges under its last key no longer reaches up-to-date
  devices through a stale device either: the stale device drops it when it accepts the new epoch
  (H2).
- **G4** A hostile or buggy bucket (rollback, garbage, deletion, huge epochs) causes at most a
  visible, non-destructive failure: nothing is overwritten or deleted because of it, local vaults
  stay usable. [4] A rollback at the same epoch is undone by a device that had synced the missing
  ops (H4).
- **G5** (accepted limit) A removed device R with bucket write access can still deny service
  (delete or corrupt the object) and can deceive a device S that has not yet seen its removal: S
  accepts a copy forged under the last key R knew, including a forged removal of an honest device
  (removals are permanent, so S then refuses the real copy and must be paired again). [4] S shows
  R's forged values until it accepts the new epoch; then it keeps only the copy's ops and its own
  (A1), so nothing R forged travels on with S's next upload, unlike format 3. An edit S's user made
  on top of a forged value is S's own op and stays, with only the fields the user changed. A stale
  device that runs `repair` gives R a wrap for the new key (the confirmation names every device
  that gets one). Cutting R off completely needs a new bucket access key at the provider.
- **H1** [4] Attribution is recorded, not proven: an op's `device` is what its writer says. Any
  current member can write an op naming another device.
- **H2** [4] Removal: after a device accepts the epoch that removed R, nothing R wrote after its
  removal is in its state or re-uploaded by it. Up-to-date devices never accept it.
- **H3** [4] No silent loss: concurrent edits of different fields of an entry both apply; of the
  same field, one wins and the other stays in the history, flagged as concurrent.
- **H4** [4] A rollback at the same epoch is restored and reported by a device that had synced the
  missing ops.
- **H5** [4] Bounded: the object size is bounded by entries × fields × 10 versions (plus one
  tombstone per purged entry); pruning never changes the state; copies converge.
- **H6** [4] A remote copy can hide local data, never destroy it within 90 days: whatever a sync
  removes from the log is set aside locally and restorable.

## Keys

| Key | Scope | Where | Purpose |
| --- | --- | --- | --- |
| Local key | one device, random 256 bit | vault file, wrapped by Argon2id(master password); Touch ID / YubiKey keystores | encrypts the local vault file (`riegel:v3:payload`; [4] `riegel:v4:payload` for format 4 files, so a mislabelled file does not unlock). `riegel rotate-key` replaces it; purely local, and it protects only later writes: an old copy of a synced vault's file still holds the device key, sync keys and bucket credentials (a leak means removing the device) |
| Sync key *k*ₙ | shared, random 256 bit, epoch *n* ≥ 1 | inside the encrypted payload: full history `sync_keys` = [(epoch, key)] | remote data and proofs, via HKDF subkeys |
| Device key | one device per vault, MLKEM768-P256 (older: P-256) | private key (32 bytes: the hybrid's seed, or the P-256 scalar) in the local payload (`member.secret`); public key and `alg` in the device list | receives *k*ₙ (HPKE) |

HPKE: RFC 9180 base mode, HKDF-SHA256, AES-256-GCM (`hpke` 0.15.1), over one of two KEMs, named by
the device entry's `alg`:

| `alg` | KEM | Checked against |
| --- | --- | --- |
| `hpke-mlkem768p256-draft04-sha256-aes256gcm` | MLKEM768-P256, KEM id 0x0050 of draft-ietf-hpke-pq-04: ML-KEM-768 and P-256 combined, secure while either holds | the hpke-pq vector (hpkewg/hpke-pq 6433c8f; AES-128-GCM, the set has no AES-256-GCM one), sender and receiver: `core::kem::tests::hpke_pq_vectors_mlkem768p256_sha256_base` |
| `hpke-p256-sha256-aes256gcm` | DHKEM(P-256, HKDF-SHA256) | the CFRG vectors: `core::kem::tests::rfc9180_vectors_p256_sha256_aes256gcm_base` |

Every key made now (sync init, pairing, recovery, the version 2 upgrade, recovery kits) is
MLKEM768-P256; P-256 keys are only kept, until replaced (Re-key). The draft is in the `alg`: a final
standard that changes the KEM gets a new name. Each wrap is sealed with its device's `alg`; a device
reads its own KEM from its own entry in the device list, never from a local field (a build that
doesn't know a field drops it on save, and a hybrid seed also parses as a P-256 scalar). A device
with an unknown `alg` makes uploads fail with "update Riegel" rather than silently dropping it: a
build before the post-quantum keys keeps reading a vault with hybrid devices while it has nothing
to upload; once it has, its syncs fail with "update Riegel" and change nothing, the pull included.
A pairing request or recovery kit with an unknown `alg` also says "update Riegel"; only P-256 is
marked "not quantum-safe".
A device re-keyed by a newer build and then opened by an older one reads its hybrid key as P-256:
it syncs at the same epoch (held key) until it has something to upload, and after the next
rotation it reports that it cannot open the copy
(`core::…::an_unknown_alg_stops_uploads_and_never_unlocks_as_another`,
`core::…::a_p256_device_keeps_syncing_beside_hybrid_ones`; checked once by hand across builds, the
CLI at `9081030` then this one: re-key, kit note, old build refused without changes, version 1 kit
recovered).

Subkeys (HKDF-SHA256, no salt, ikm = *k*ₙ, 32 bytes): `dataₙ` = info `riegel:v3:data-key`,
`proofₙ` = info `riegel:v3:proof-key`. The sync key itself is used only for HKDF and as the
input of SHA-256 (anchor).

## Local state (inside the local encrypted payload)

Shared (uploaded): `entries`, `tombstones` ([4] replaced by `ops`), unknown top-level fields not
named `local_*`, `devices`, `sync_keys` (epochs ≤ the verified epoch).
Local only: `sync` (S3 settings incl. secret), `member` = {device_id, secret (device private key),
epoch (verified high-water mark), confirmed}, `legacy_keys` (version 2 shared keys until the
upgrade), `local_pending_rekey` (Re-key), `local_*` fields. [4] `device_id`, `format_seen`, notices, `pending`, `set_aside`
(Change log).

`confirmed` is false only between `sync init` and its first upload: until then a missing object
may be created. Afterwards a missing object is an error (`RemoteMissing`).

## Remote object `<prefix><vault id>.json`

```json
{ "version": 3, "vault_id": "…", "epoch": n,
  "wraps":  { "<device id>": "b64(enc ‖ ct)", … },
  "proofs": { "<m>": "b64(hmac)", … },
  "data":   "b64(nonce ‖ AES-256-GCM ct ‖ tag)" }
```

[4] `"version": 4`.

- `wraps[d]` = HPKE-Seal(pk_d, info = `"riegel wrap v3"` ‖ vault_id(16) ‖ n (u64 BE) ‖ d(16),
  aad = "", pt = *k*ₙ) for every device in the list that is not removed.
- `proofs[m]` = HMAC-SHA256(`proof_m`, `"riegel epoch v3"` ‖ vault_id ‖ m (u64 BE) ‖ n (u64 BE) ‖
  SHA-256(*k*ₙ)) for every m < n in the history.
- `data` = AES-256-GCM(`dataₙ`, shared payload JSON, aad = `"riegel:v3:remote"` ‖ vault_id ‖ n BE).
  [4] aad label `"riegel:v4:remote"`, so the unauthenticated `version` is bound to the payload
  format; the plaintext is the payload JSON followed by spaces up to the next multiple of 4096 bytes
  (JSON allows trailing whitespace).

`epoch`, `wraps` and `proofs` are unauthenticated hints.

### Device list and merge

Device = {id, name, alg, kem_pub, added_at, added_by, removed_at, kind, replaces} (`kind` =
`recovery-kit` for a kit, else absent; `replaces` = the entry a re-key replaced, else absent). A list that names one id twice is rejected (Unverified). **Entries are immutable:** once
a device knows an id, a verified copy in which that id has another `kem_pub`, `alg`, `name`,
`added_by`, `added_at`, `kind` or `replaces`, or no longer has a `removed_at` this device knows, is rejected as
Unverified — at the same epoch and inside a new epoch's list (acceptance step 5). `removed_at` only
goes from unset to set. Without this a member could, before its removal, swap an honest device's
public key for its own under the same id and name, and keep receiving that device's wrap after
its removal (`core::vault::remote::tests::a_device_entry_can_not_be_changed_once_known`).

Merge by id; new ids are appended; `removed_at` once set stays set (the earlier time wins); a
removed id is never re-added (re-pairing creates a new id); the other fields of a known id are
kept, and fields a newer version added to an entry merge like unknown payload fields. Entries merge as before (newer `updated_at`, tombstones); [4] ops merge as in Change log. Sync keys: epochs ≤ the local
verified epoch that are missing locally are added. Merge is commutative and idempotent
(`core::devices::tests::merge_is_commutative_and_idempotent`,
`core::vault::remote::tests::merge_with_device_lists_is_commutative_and_idempotent`).

`added_by` is written by the device that adds an entry and proves nothing: a member can pair a
device under a false `added_by` before it is removed. `Vault::added_through` (devices added by a
device, directly or in turn) is therefore a hint for removal; the apps show **all** remaining
devices for review when one is removed.

## Accepting a remote object

Device with verified epoch *v* and history *H* (all keys ≤ *v*):

1. `version` 2 → **Rollback** (a v2 copy after the upgrade); > 3 → "newer version"; `vault_id`
   differs → **Undecryptable**; `epoch` = 0 → **Malformed**. [4] > 4 → "newer version"; 3 after a
   version 4 copy was accepted (`format_seen`) → **Rollback**, before that it is the upgrade
   (Migration).
2. `epoch` < *v* → **Rollback**.
3. `epoch` = *v*: decrypt `data` with `data_v`. Not even well-formed → **Malformed**; does not
   authenticate → **Undecryptable** (damaged or foreign).
4. `epoch` = *n* > *v*: no wrap for this device, or it does not open → **NoWrap** ("cannot open
   the remote copy: this device may have been removed, or the copy is damaged"). Else candidate
   *k*′; `proofs[v]` must verify (constant time) under `proof_v` for (*v*, *n*, SHA-256(*k*′))
   → else **Unverified**; decrypt `data` under *k*′ with aad epoch *n* → else **Unverified**.
5. For both 3 and 4, on the decrypted payload: `sync_keys` holds (*n*, key used), no epoch twice,
   none above *n*, and every key in *H* unchanged; every device this device knows is unchanged
   (immutable fields, no removal undone) → else **Unverified**; the device list contains this
   device → removed: **Removed**, absent: **Unverified**.
6. Only then: adopt *k*ₙ and set the verified epoch to *n* (the only place it advances). When the
   epoch advances, the device list becomes **exactly** the accepted copy's list (ids, removals and
   all fields), not a union with the local one; then entries, tombstones and keys merge as usual.
   Same-epoch acceptances merge the device list as a union. Any rejection changes nothing locally
   and uploads nothing. A huge epoch never moves the mark. [4] The log then follows M (same epoch)
   or A (advance).

   Why replacing is safe: a new epoch is only written by a device that fully accepted the latest
   copy first, and every membership change (pairing approval, recovery kit, recovery, removal,
   repair, upgrade) is saved locally only after its upload succeeded; conditional writes make a
   concurrent change at the old epoch restart the rotation on top of it. So a legitimate change is
   never only local. Why it is needed: otherwise a stale device that accepted a forged
   old-epoch copy (G5) carried an added device, or a removal, into the new epoch with its next
   upload, and every up-to-date device accepted that
   (`core::…::forged_membership_from_before_a_removal_does_not_cross_into_the_next_epoch`,
   `platform::sync::tests::forged_membership_does_not_survive_into_the_next_epoch`).

Upload: always at the verified epoch, `If-Match: <etag>` (or `If-None-Match: *` before the first
confirmed upload), wraps for every non-removed device, proofs for all older epochs. A device
uploads when content, device list or wrap set differ from the accepted copy.

## Change log [4]

Format 4 changes only the shared payload: `entries` and `tombstones` are replaced by `ops`, a log of
field-level changes, and entries are derived from it. Device entries, pairing (offer, code,
response), the recovery kit, wraps, proofs, epochs and the acceptance steps stay as in format 3.
There are no signatures: only current members can write a copy at the current epoch, and members
are trusted until they are removed (G3, H1).

### Ops

Each op is stored as the exact UTF-8 bytes its writer produced, a JSON string in the payload's
`ops` array. The writer emits the keys in this order and the fields sorted by name:

```json
{"device":"<device id>","time":1767225600,"entry":"<entry id>",
 "fields":{"_deleted":{"rev":2,"value":false},"password":{"rev":7,"value":"…"}}}
```

- **id** = the first 16 bytes of SHA-256(`"riegel op v4"` ‖ vault_id (16) ‖ the op's bytes),
  computed on receipt and never stored. An id cannot have two contents; changing an op only ever
  makes another op.
- `device`: the device that says it wrote the op. Recorded, not proven (H1).
- `time`: unix seconds; display only, and the local trigger for a purge (W4).
- `fields`: name → {rev, value}. Names: `name`, `url`, `username`, `password`, `notes`, `otp`,
  `passkey`, `match_mode`, `_deleted` (bool), `_purge` (bool). Unknown names from a newer version are
  kept and travel on. A `match_mode` this build does not know is kept and shown but matches nothing for
  autofill, never something broader, also when it comes from a migrated entry
  (*`core::log::tests::an_unknown_match_mode_matches_nothing_and_is_kept`*,
  *`core::log::tests::a_migrated_unknown_match_mode_keeps_its_text_and_matches_nothing`*).
- `passkey`: one passkey as a JSON string, keys in this order (binary values base64url without
  padding, `created_at` unix seconds). ES256 (version 1, the private key PKCS#8 DER of a P-256 key):
  `{"v":1,"rp_id":"…","credential_id":"…","user_handle":"…","user_name":"…","user_display_name":"…","private_key":"…","created_at":…}`.
  ML-DSA (version 2, `alg` its COSE id -48/-49/-50, the private key the 32-byte FIPS 204 seed):
  `{"v":2,"alg":-49,"rp_id":"…",…}`, same keys after `alg`. ES256 passkeys stay version 1, so
  builds before ML-DSA keep using them
  (*`core::passkey::tests::an_ml_dsa_passkey_round_trips_as_version_2`*,
  *`core::passkey::tests::ml_dsa_keys_match_rfc_9964`*).
  A `v` this build does not know, or a string that does not parse, is kept and written back
  unchanged, shown as a passkey from a newer version, and never used
  (*`core::vault::tests::an_unknown_passkey_version_is_kept_and_never_used`*). Being one field, a
  merge never mixes two passkeys; the loser stays in the history
  (*`core::vault::tests::concurrent_passkeys_on_one_entry_keep_one_whole_and_the_other_in_history`*).
  Histories show only its site, user name and date
  (*`core::vault::tests::a_passkey_is_never_revealed_by_history`*). Builds from before it keep it
  as an unknown field.
- **F1 Form.** 1 ≤ rev ≤ 2⁴⁸, 1–32 fields, values of the right type (strings or null, bools for `_deleted`
  and `_purge`); the 16 MiB cap bounds the size. A copy with a malformed op — or, in format 3, an entry that is not a format 3
  entry — is Malformed as a whole, in verification, so sync and repair agree
  (*`core::vault::remote::tests::a_format_3_copy_with_an_invalid_entry_is_malformed`*,
  *`platform::sync::tests::an_invalid_format_3_entry_is_malformed_for_sync_and_repair`*)
  (*`core::log::tests::a_malformed_op_refuses_the_copy`*).

Payload [4]: `ops` (strings), and `repaired_from` (epoch, set by a repair, cleared by the next
rotation). Local only: `pending` (ids of own ops — written here, re-issued, or converted here — not
yet in an accepted copy or a confirmed upload; every other op counts as synced, so marking an upload
only shrinks the list and never grows the file), `device_id`, `format_seen` (4 for vaults made by
this build and once a format 4 copy was accepted or written; a change of it is saved like any
other acceptance), `notices`, `set_aside`.

### Writing (W)

- **W1** A new op has `device` = this vault's device id, `time` = now and is pending.
- **W2** For each field, rev = 1 + the greatest rev this device holds for that (entry, field), 1 if
  none. A field whose next rev would exceed 2⁴⁸ cannot be edited; the error says so and advises
  recreating the entry (*`core::log::tests::a_field_at_the_rev_limit_refuses_edits_plainly`*).
- **W3** An edit sets only the fields the user changed; delete sets `_deleted` = true, undelete
  `_deleted` = false (nothing else: within the 90 days the values are still in the log)
  (*`core::log::tests::undelete_sets_only_the_deleted_flag`*).
- **W4** A device writes a purge op for a deleted entry once its own clock is past the winning
  delete op's `time` + 90 days: just `_purge` = true (at rev 1; it needs no rev, so the rev limit
  never applies). Purges are never pending: an epoch advance drops this device's unsent purges, and
  they are written again from the accepted state if still due. Housekeeping that fails for one entry
  never stops a save or a sync (*`core::log::tests::a_purge_is_written_only_90_days_after_the_delete`*,
  *`core::log::tests::a_purge_from_an_old_epoch_delete_does_not_survive_the_advance`*). Purges and
  the set-aside expiry run on every save and every sync, also in vaults that never sync
  (*`platform::store::tests::saving_purges_old_deletions_also_without_sync`*). A repair marks exactly
  the ops it uploaded as synced (*`platform::sync::tests::a_repair_marks_its_upload_synced`*).
- **W5 Re-issue.** An op is re-issued as a new own op with the same entry, values and `time` and the
  revs W2 gives against the current log; the result has a new id.

### State (S)

- **S1** Per (entry, field), the winner is the op with the greatest (rev, device id, op id); for
  `_deleted`, at an equal rev true wins over false (deletion first). A total order
  (*`core::log::tests::the_winner_order_is_total`*).
- **S2** An entry with any purge op is **purged** (P2). Otherwise it is **deleted** if its `_deleted`
  winner is true, else shown if some field other than `_deleted`/`_purge` has a value; its fields
  are the winners' values. Stale field values never revive a deleted entry. Different fields never
  conflict (*`core::log::tests::concurrent_edits_of_different_fields_both_apply`*).
  Order of the list (display only, local): converted entries in the order they were converted, then
  the others by creation time, then position in the local log.
- **S3** History: every op of the entry (and its set-aside ops), newest first. A loser with the same
  rev as another op of its field is flagged *concurrent*
  (*`core::log::tests::the_loser_of_a_concurrent_edit_stays_in_history_flagged`*). Best effort:
  retention, migrated revs and rev jumps can make a concurrent loser look like an older version.

### Merge at the same epoch (M)

- **M1** Union by id (*`core::log::tests::merge_is_commutative_associative_and_idempotent`*).
- **M2** Retention (P) on the union.
- **M3 Rollback notice (H4).** Synced ops held here (not pending, not purges) that the accepted copy
  lacks and retention keeps are restored by M1, counted in a notice "the synced copy was missing N changes; restored",
  and uploaded (*`core::log::tests::a_rolled_back_copy_is_restored_and_reported`*,
  *`core::log::tests::pruned_ops_are_not_reported_as_missing`*).
- **M4** The copy's ops stop being pending; so do the ops of a confirmed upload.
- **M5** Upload when the merged log differs from the copy. A merge whose only effect is local
  (new set-aside records, notices, pending flags) still counts as a change, so it is saved before
  any upload (*`core::log::tests::a_merge_that_only_sets_aside_counts_as_a_change`*).

### Epoch advance (A): the security rule

- **A1** When acceptance advances the verified epoch to a copy whose `repaired_from` is not this
  device's previous verified epoch, the log becomes the copy's ops plus this device's **pending**
  ops that the copy lacks, **re-issued** (W5) against the copy's log, so no rev a forged copy pushed
  survives in their revs. Own ops that were already synced and are absent from the copy (superseded
  there, e.g. by ten later changes) are not re-issued; they go to `set_aside` like every other op
  (*`core::log::tests::a_synced_own_op_superseded_elsewhere_is_not_reissued`*) (*`core::log::tests::an_epoch_advance_keeps_the_copy_and_reissues_own_ops`*,
  *`platform::sync::tests::a_stale_device_drops_forged_ops_when_it_accepts_the_new_epoch`*).
  Pending ops converted from this device's own format 3 state (`device` = the zero id) are kept
  as they are, not re-issued, so format 3's order by time holds: a newer edit or deletion in the
  copy still wins (*`core::vault::remote::tests::a_format_3_device_upgrading_after_a_new_epoch_keeps_newer_edits`*).
- **A2** Every other op held here and absent from the copy goes to `set_aside` (H6), with a notice "N
  changes not part of the synced copy were set aside (`riegel sync status` lists them)"
  (ops retention would drop are not counted); purges are dropped (W4) (*`core::log::tests::ops_dropped_at_an_advance_are_set_aside_and_restorable`*).
- **A3** Pending is local knowledge, never derived from an op's `device`, so a forged op naming this
  device is not kept (*`core::log::tests::a_forged_op_naming_this_device_is_not_own`*).
- **A4 Repair.** If the copy's `repaired_from` equals this device's previous verified epoch, the
  device merges by union (M) instead: it held only ops from legitimate copies of the epoch the
  repair replaced. A device further behind applies A1
  (*`core::vault::remote::tests::a_repair_keeps_the_ops_of_devices_at_the_replaced_epoch`*, *`platform::sync::tests::a_repair_keeps_the_ops_of_devices_at_the_replaced_epoch`*).
- **A5** Then retention runs and the device uploads if it added ops.

Why A1 keeps every legitimate op: a rotation starts from a full acceptance of the latest copy under
the sync lock, and its PUT is conditional on that copy's ETag, so an op another device uploaded at
the old epoch is in the copy the rotation started from, or the PUT fails with 412 and the rotation
restarts on top of it; after the PUT nobody can upload at the old epoch. A stale device can hold
more only from a copy forged under an old key (G5) or from its own edits, which it re-issues. All
writers (sync, pairing approve, recovery: same epoch; removal, `sync rotate`, a rotation whose save
was lost: from a full acceptance; upgrade to v4: same epoch) satisfy this except repair, handled by
A4.

Limits of A: a rollback right before a rotation drops at the advance the ops the rotating device
never saw; their authors re-add them at their next sync if they were still pending there; ops whose
author already counted them as synced, or never syncs again, are lost to the copy (they are in
`set_aside` on the devices that had them, restorable). A stale device
shows forged values until it accepts the new epoch; an own edit made on top of a forged value keeps
only the fields the user changed.

### Retention (P)

- **P1** Per (entry, field), the ops with the 10 greatest (rev, device id, op id) are kept for that
  field; an op is dropped when none of its fields keeps it. The winner is always kept, so pruning
  never changes the state (*`core::log::tests::pruning_never_changes_the_state`*).
- **P2 Purge is absolute.** If any purge op for an entry is in the log, the entry id is gone for
  good: one purge op stays as the tombstone (the smallest id) and every other op of the entry is
  dropped, whatever its rev and in any order of arrival; no undelete or edit brings it back
  (*`core::log::tests::a_purge_is_absolute_in_any_order`*,
  *`core::log::tests::a_purge_drops_every_covered_op_and_stays_as_the_tombstone`*). Dropped ops go
  to `set_aside` when they are pending on this device, or when this device's own clock says the
  purge came early (the latest deletion's time + 90 days has not passed); otherwise they are simply
  dropped. Ordinary top-ten retention (P1) never sets anything aside
  (*`core::log::tests::ordinary_retention_sets_nothing_aside`*,
  *`core::log::tests::an_early_purge_sets_aside_and_restore_makes_a_new_entry`*).
- **P3** retain(retain(A) ∪ B) = retain(A ∪ B): an op retain(A) drops has, in each of its fields, 10
  kept ops above it in A; an op kept in A ∪ B is in some field's top 10 there and so also in A's. The
  purge rule depends only on whether a purge op is in the op set, so every delivery order and every
  mix of pruned and unpruned copies converges (*`core::log::tests::every_delivery_order_converges`*). Pruned and unpruned copies converge
  (*`core::log::tests::pruned_and_unpruned_copies_converge`*).

### Set aside (H6)

Ops that A2 or P2 remove from the log are moved, not deleted, to the local-only `set_aside` store
(op bytes, reason, local time). `riegel sync status` lists the entries that have set-aside changes,
by name and id; `riegel history` and `riegel restore` find them, also when the entry exists nowhere
else. The history shows them as "set aside"; restore re-issues their values
as own ops (W5) — for a purged entry into a **new** entry, since a purged id never comes back — and
removes the source from the store only once the result is visible. Restore is refused before
anything is written when it cannot give a readable entry: a change without values (a deletion, a
purge, only nulls) or an entry that is deleted (undelete it first)
(*`core::log::tests::restore_refuses_changes_without_values`*); the user can discard them, and the device discards them itself 90 days after they
were set aside, by its own clock. Never uploaded, not an input to the state or to convergence
(*`core::log::tests::a_fake_epoch_hides_local_data_but_never_destroys_it`*).

### Convergence

State, flags and retention are functions of the op set alone. Not inputs: arrival order, clocks,
`pending`, `set_aside`, the device list, the epoch. At an advance every device keeps the copy's
log plus its own ops re-issued, and uploads those; devices on the same epoch converge on the next
round (*`core::log::tests::devices_with_the_same_ops_derive_the_same_state`*, a property test over
random op sets, merge orders and pruning).

### Unsynced vaults

Every vault gets a `device_id` (random UUID, local payload) when it is created or converted; its ops
carry it and are `own`. `sync init` uses it as the first device entry's id. Joining (pairing or
recovery) creates a vault whose `device_id` is the id the approver or the recovery assigned.
`sync off` keeps the id and every op.

## Rotation

Under the sync lock: fetch and fully accept the latest copy (abort on any rejection), draw
*k*ₙ₊₁, apply the change (removal marks) to a copy, upload epoch *n*+1 with wraps for the
remaining devices and proofs for all *m* ≤ *n*, conditional PUT. Only after the PUT succeeded is
the change saved locally. PUT fails → nothing changed (`platform::sync::tests::a_rotation_whose_upload_fails_changes_nothing`).
PUT succeeded but the save was lost → the next sync takes *k*ₙ₊₁ through the device's own wrap
(`platform::…::a_rotation_whose_local_save_is_lost_is_recovered_by_the_next_sync`,
`core::…::a_lost_local_save_after_a_rotation_is_recovered_through_the_own_wrap`). A 412 restarts
from step one, so concurrent edits are merged into the new epoch
(`platform::…::removed_device_is_cut_off_and_the_others_continue`).

Rotation happens on device removal (same write), `riegel sync rotate`, repair, and migration
(epoch 1).

## Pairing (E approves N, the bucket is the only meeting point)

Objects: `<prefix>pair/<id>.req`, `<prefix>pair/<id>.res`.

1. **Offer (E)**, after a successful sync: one-time secret *s* (256 bit), rendezvous id (UUID),
   validity 600 s, and two SigV4 query-signed URLs with that expiry: PUT `.req` with the header
   `if-none-match: *` signed (create-only), GET `.res`. Encoded as
   `riegel-pair-1.` + base64url(format byte 1 ‖ id ‖ *s* ‖ vault_id ‖ epoch u64 ‖ SHA-256(*k*_epoch)
   ‖ signed_at u64 ‖ expires_in u32 ‖
   PUT signature (32) ‖ GET signature (32) ‖ endpoint, region, bucket, prefix, access key id as
   u16-length-prefixed strings). N rebuilds the URLs by signing the same canonical request with an
   empty secret and substituting the signatures. No vault key, no S3 secret. The (vault id, epoch,
   key hash) triple is N's trust anchor.
2. **Request (N)**: fresh device key pair; uploads to `.req` with the create-only URL:
   AES-256-GCM(HKDF(*s*, `riegel pair request v1`), JSON {kem_pub, name, alg}, aad =
   `riegel pair request v1` ‖ id). HTTP 412 → "already used". `alg` is MLKEM768-P256; E refuses a
   P-256 request (a build before the post-quantum keys) as outdated, so no new P-256 device joins
   (`core::pairing::tests::a_p256_join_request_is_refused_as_outdated`).
3. **Code**: both compute HKDF-SHA256(ikm *s*, info = `riegel pair code v1` ‖ id ‖ u16 len ‖
   kem_pub ‖ u16 len ‖ name)[0..8] as u64 mod 10⁶, six digits. N displays it. E fetches `.req`,
   decrypts it, shows the name and asks the user to **type** the code shown on N (constant-time
   compare, spaces ignored). Three wrong codes, or the user rejecting, void the offer: E writes a
   *refusal* to `.res` (HPKE-sealed to N like an approval, JSON {"refused": true}) so N stops
   waiting, and removes both objects shortly after. A refusal proves nothing about E; whoever holds
   the offer could write one, which at worst ends N's wait.
4. **Approve (E)**: N's device entry (new id, `added_by` = E) goes into the list, the vault is
   uploaded at the same epoch with a wrap for N (saved locally only after the upload). Then `.res`
   = HPKE-Seal(pk_N, info = `riegel pair response v1` ‖ id, aad = "", JSON {S3 settings incl.
   credentials, vault_id, vault name, N's device id}); E deletes `.req`.
5. **Finish (N)**: polls `.res` (404/403 = not yet; gives up at expiry) and opens it. Before using
   anything in it, its endpoint, region, bucket, prefix, access key id and vault id must equal the
   offer's (`.res` is only sealed to N; whoever holds the offer and the bucket key could write
   one). N then fetches the vault object, opens its wrap and checks it against the **offer's**
   anchor: same epoch → SHA-256 of the key equals the anchor; later epoch → the history's key for
   the anchor epoch hashes to the anchor and `proofs[anchor]` verifies under it; earlier →
   Rollback. Then the list must contain N. Only then N creates its local vault (fresh local key,
   its own master password), registers it (iPhone: in its vault list) and **then** deletes `.res`
   (`pairing::acknowledge`), so E's "picked up" means "joined"; a failure before that leaves
   `.res` for a retry with the same key until expiry. On the iPhone, cancelling and creating the
   vault exclude each other: once creation started, a cancel is refused.
6. **Cleanup (E)**: `check_pickup` — 404 before the expiry: joined; 403, or 404 after the expiry
   (a cleanup may have deleted it): approved but unconfirmed (without `s3:ListBucket` a deleted
   object reads 403, but so does a missing permission), and `.res` is left until the code
   expires; still there after expiry: not picked up. Then E deletes what is left: right away, or
   for an unconfirmed approval at the expiry, while E's process still runs (also when
   "unconfirmed" stays on screen). E records each offer's id and expiry in its encrypted vault
   (local only, never uploaded) before the offer exists anywhere else; every later sync on E,
   failed or not, deletes `<prefix>pair/<id>.req` and `.res` of expired offers (each on its own)
   and forgets an offer once both are gone. Only those two names, derived from the id under the
   vault's own prefix, can be deleted, and no bucket listing is needed. Moving sync to another
   bucket or turning it off clears the list, so deletes never go to another bucket. Clearing it
   revokes nothing: until an offer's own deadline its signed URLs still work, so a joiner can
   still submit `.req` or fetch `.res`, and the old bucket keeps those objects (sealed; nobody
   deletes them there). Each run of the cleanup is bounded (about one request timeout) and stops
   at the first network failure, leaving the rest for the next sync. An approval retried after a failed step reuses the same device
   entry; one device id per offer.

Platform API (steps for UIs): `create_offer` → `submit_request` (→ code) → `fetch_request`
(→ name) → `approve(typed code)` → `poll_response`/`await_response` → `finish`;
`await_pickup`, `PairingOffer::cancel`.

## Re-key (P-256 → MLKEM768-P256)

A device whose own key is P-256 replaces it in the upload of its next `sync` (`run_noting` with a
re-key), so nothing it still has to upload goes out under the old key first
(`platform::sync::tests::unsynced_edits_go_out_only_with_the_rekey`):

1. `Vault::prepare_rekey`: a new entry {fresh id, same name, MLKEM768-P256 key, `added_by` and
   `replaces` = the current id} and its private key, saved locally as `local_pending_rekey`, not yet
   in effect, **before** anything is uploaded. Reused by every attempt until it is in effect.
2. `Vault::apply_rekey`, on the copy to upload (after the merge): the new entry becomes this
   device's identity, and a rotation (*n* + 1, fresh key) removes the old id. So the old key gets no
   wrap from then on, and nothing it could open later is written. Saved locally only after the upload.
3. If that save is lost, the old id has no wrap any more: the next sync opens the copy as the
   prepared identity (`Vault::rekeyed`) and adopts it
   (`platform::sync::tests::a_rekey_whose_local_save_is_lost_is_recovered_by_the_next_sync`,
   `core::…::a_lost_save_after_a_rekey_is_recovered_through_the_new_wrap`).

Ops written afterwards carry the new id. `added_through` follows `replaces` back, so removing a
re-keyed device "with what it added" also finds what it added under its old key
(`core::…::what_a_device_added_before_its_rekey_goes_with_it`), and a removal chosen before the
planning sync re-keyed the device is planned for the entry that replaced it (`Vault::successor`,
`platform::sync::tests::a_removal_planned_across_a_rekey_targets_the_new_entry`). Both follow
`replaces` only for a re-key: the entry was added by the one it replaces, and that one is removed.
Any member can write a new entry, so one that merely claims to replace an active device neither
redirects that device's removal nor pulls in what it added
(`core::…::an_entry_that_claims_to_replace_an_active_device_is_not_its_rekey`). E reports a
P-256 pairing request as "update that device", not as an unreadable one
(`platform::pairing::tests::a_p256_request_says_to_update_the_other_device`). A recovery kit can't re-key (its
key is only on paper), and a device that never syncs with this version again doesn't either: the CLI
(`sync`, `sync devices`), the desktop and the iPhone mark every member that is not post-quantum, and
say to make a new kit and remove the old one, or to remove the device
(`core::…::a_p256_device_is_rekeyed_and_its_old_key_opens_nothing_after`,
`platform::sync::tests::a_sync_rekeys_a_p256_device`).

**Quantum-safe** means: no member that is not removed has a P-256 key. Every removal rotates, so
from then on every new copy's *k*ₙ is wrapped only with MLKEM768-P256. Copies written before stay
as safe as P-256: someone who stored them can read what they held once P-256 falls.

## Removal, recovery, repair

- `riegel sync devices [--all]`; `riegel sync remove-device <name|id> [--this-device]
  [--with-added] [--yes]`: a rotation without that device. The last device can't be removed; this
  device only with the flag, and sync is turned off locally afterwards. Devices and recovery kits
  the removed device added (`added_by`, transitively: also devices recovered through a kit it
  made) **keep their wraps** unless removed in the same rotation: the CLI lists them and asks;
  `--with-added` removes them, `--yes` alone does not. The confirmation is built from the latest
  verified copy (`sync::plan_removal`: target, added through it, every remaining device);
  `sync::execute_removal` removes only if the copy it uploads still gives the same sets, else
  `RemovalChanged` and nothing happens, so the user confirms again
  (`platform::sync::tests::a_removal_plan_that_no_longer_matches_removes_nothing`).
  `sync::remove_devices(ids, with_added, …)` (no plan) recomputes the set on the copy it uploads
  (`core::…::devices_added_by_a_removed_device_are_found_and_can_go_with_it`,
  `platform::pairing::tests::devices_added_by_a_removed_device_go_with_it_only_when_asked`).
- **Recovery kit** (`riegel sync recovery-kit`, master password required): a device "Recovery
  kit" whose private key exists only in `riegel-recovery-2.` + base64url(JSON {vault_id,
  device_id, alg, secret, S3 settings incl. credentials, vault name}) (a `riegel-recovery-1.` kit
  has no `alg` and is P-256; `core::pairing::tests::a_version_1_kit_is_p256_and_only_version_2_names_its_alg`,
  `platform::pairing::tests::a_p256_recovery_kit_still_recovers`), shown once on the alternate
  screen (text, then QR; `--print` writes it to stdout). `riegel sync recover` opens the object
  through the kit's wrap (no anchor, see threats), creates a new local vault, registers a new
  device key for this device in the same conditional write, and continues as a normal device. The
  kit stays valid until removed (removal rotates). It is as sensitive as the vault.
- **Repair** (`riegel sync repair`, typed confirmation): only when the copy is missing (a 403
  without `s3:ListBucket` is tried as missing: the upload is create-only), rolled back, malformed,
  too large to read (replaced only on the ETag of that very response, and only if its first bytes
  show a known `version`) or failed verification; a copy whose `version` (read on its own first)
  is newer is never repaired. A 403 is its own case ("unreadable") and is repaired only
  create-only. The repair uploads only if the devices that get the key are still exactly the ones
  the user confirmed (`RepairChanged` otherwise) — never when it is fine and never in the NoWrap/Removed
  state. Uploads this device's vault as epoch max(*v*, claimed epoch, capped at 2⁶²) + 1 with wraps
  for the devices this device knows, which the confirmation lists by name. Never offered
  automatically. A device that has not seen a removal (G5) wraps the key for the removed device
  too, and the removed device can provoke a repair by damaging the copy; repair from a device that
  saw the removal (`platform::sync::tests::a_repair_from_a_stale_device_names_everyone_who_gets_the_key`).

## Migration

- Local files: v1 and v2 load (`core::vault::tests::migrates_version_1_files`,
  `…::migrates_version_2_files`); every save writes v3. A v2 vault's key stays its local key.
  For a v2 vault with sync settings, that key (and an unfinished rotation's previous key) are kept
  as `legacy_keys`, so `rotate-key` stays local even before the upgrade.
- A v2-synced vault: the first device with this build that syncs, under the sync lock, opens the
  v2 copy with its legacy keys, merges it, makes its device key, the device list [itself] and a
  fresh epoch-1 key (not the old shared key), saves them locally as a *pending* upgrade (not in
  effect), uploads v3 with `If-Match`, and only then puts the upgrade into effect. If that last
  save is lost, the next sync finds a v3 copy, opens it through the pending identity's own wrap and
  continues (`platform::sync::tests::an_upgrade_whose_local_save_is_lost_is_recovered_by_the_next_sync`);
  without the pending save nobody would hold the only key that opens the vault. Devices holding only the old shared key: this build reports **NeedsPairing** ("pair
  this device again", local data usable); older builds refuse a version 3 copy ("update this
  device"), as they always did. Two upgraders racing: one wins, the other gets NeedsPairing
  (`platform::…::version_2_vaults_are_upgraded_by_the_first_device_and_others_must_pair`).
  The upgraded device's local key is still the old shared key: run `riegel rotate-key` on it if
  old join strings may have leaked.
- [4] **Format 4.** Local files v1–v3 convert on load. Each entry becomes one op (several, split in
  field-name order, when it has more than 32 fields): `device` = the zero id, `time` = updated_at
  (seconds), every field — and `_deleted` = false — at rev = updated_at in milliseconds (at least
  1); each tombstone a `_deleted` = true op the same way (rev = deleted_at ms). So format 3's order
  holds: a later deletion wins, a later edit wins, and at the same time the deletion wins
  (*`core::log::tests::migration_keeps_the_order_of_edits_and_deletions`*,
  *`core::log::tests::an_entry_with_many_unknown_fields_converts_into_several_ops`*). Its id follows from
  its bytes, so two devices that convert the same data produce identical ops and the union dedupes
  (*`core::log::tests::converting_the_same_entry_twice_gives_the_same_op`*). Converted ops are
  pending on the device that converted them. Pairing or recovering against a format 3 copy converts
  it before anything else (*`core::vault::remote::tests::a_device_paired_against_a_format_3_copy_gets_its_entries`*,
  *`platform::sync::tests::recovering_against_a_format_3_copy_keeps_its_entries`*). A copy counts as
  up to date only in format 4, so even an empty format 3 copy is upgraded
  (*`core::vault::remote::tests::an_empty_format_3_copy_is_upgraded`*). One-time window: a device that was stale across a removal when
  it upgraded keeps values it had accepted from a forged copy before the upgrade.
- [4] **A v3-synced vault** is upgraded in place by whichever device with this build syncs first:
  it accepts the v3 copy (format 3 rules), converts the copy's entries and tombstones the same way,
  unions them with its own converted ops and uploads version 4 at the **same epoch** with `If-Match`.
  The others, on their next sync with this build, see version 4, convert their local state the same
  way and merge (M); one whose copy has since moved to a new epoch (a re-key or a removal) advances
  (A1), keeping its converted ops as they are. Nobody pairs again
  (*`core::vault::remote::tests::a_v3_vault_is_upgraded_in_place_and_others_merge`*).
- [4] Old builds refuse version 4 as "newer version", and they cannot overwrite it: they upload
  only after accepting the latest copy, and every PUT is conditional on the ETag they accepted, so a
  v3 upload racing the upgrade fails with 412 and the refetch shows version 4; their `repair`
  refuses a newer version; `init` refuses buckets that ignore conditions
  (*`platform::sync::tests::an_old_build_cannot_overwrite_a_version_4_copy`*). Once a device has
  accepted a version 4 copy (`format_seen` = 4), a genuine version 3 copy is a **Rollback**, decided
  in verification so that sync and repair agree (*`platform::sync::tests::a_format_3_copy_after_the_upgrade_is_a_rollback_for_sync_and_repair`*)
  (*`core::vault::remote::tests::a_version_3_copy_after_the_upgrade_is_a_rollback`*).

## Limits and measured sizes [4]

Measured with a throwaway generator (not committed): three devices, realistic fields (20-character
passwords, 30 % notes, 20 % OTP URIs), each change one or two fields (60 % password changes), the
op JSON above, retention P1, payload padded to 4 KiB. "Object" includes AES-GCM and the base64 of
`data`.

| Vault | Format 3 object | Format 4 ops kept | Format 4 object |
| --- | --- | --- | --- |
| 300 entries × 3 changes | 122 KiB | 900 of 900 | 353 KiB |
| 500 entries × 10 changes | 223 KiB | 5 000 of 5 000 | 1 563 KiB |
| 500 entries × 100 changes | 239 KiB | 23 137 of 50 000 | 6 891 KiB (14 368 KiB without retention) |

One password change costs about 210 bytes in the payload; ops average 230–300 bytes.

1. **Bounded by entries, not by time (H5).** Per entry at most 1 + 10 × (fields that were ever
   edited) ops, plus one tombstone op per purged entry, kept for good. Typical vaults change mostly
   passwords: about 11 ops (≈ 2.5 KB) per entry, so about 4 800 entries fit under the 16 MiB cap; if
   every field of every entry was edited ten times or more, about 70 ops (≈ 16 KB) per entry and
   about 750 entries. Above that, saving fails with "too large" (visible, nothing lost).
2. **Time per op** (release build, Apple Silicon): 5 000 ops load in 11 ms and one edit takes 7 ms;
   20 000 ops load in 47 ms, one edit 35 ms, encrypting for the save 29 ms
   (`core::vault::tests::timing_of_load_and_one_edit`, ignored by default).
3. **Every upload sends the whole object**: 1.5 MiB per edit at 500 × 10, 7× format 3.
4. **What sizes reveal.** Padding to 4 KiB costs at most 4 KiB per object and hides the length of
   single values per upload, which format 3 showed. The bucket provider still sees the size in
   4 KiB steps (roughly the number of ops, ±18), when uploads happen, and when an upload crosses a
   4 KiB boundary. No compression: it would make the size depend on whether a value repeats text
   elsewhere in the vault (a URL or username a website got saved next to a password), an oracle for
   anyone who sees sizes.
5. **No memory on new devices.** A freshly paired or recovered device has no memory of earlier copies; it
   cannot notice a rollback that happened before it joined. It takes the copy it got as the truth
   until a device that holds the missing ops syncs (M3 there).
6. **Members are trusted.** Any current member can write an op naming another device, change an
   existing op (M1 keeps the smaller version of an id), or drop ops from its upload (healed by M3 on
   devices that had them).

## API [4]

Core (`riegel-core`): `Vault::history(entry) -> Vec<HistoryItem>` (op id, time, device id and name,
field names, the concurrent flag); `Vault::restore(entry, op)` (a new op, W1–W2, setting the fields
of `op` to its values); `Vault::deleted() -> Vec<…>` (deleted, not yet purged entries with their
deletion time); `Vault::undelete(entry)` (`_deleted` = false). Edits keep their current signatures
(`add`, `update`, …) and now append ops. Sync status gains the notices.

CLI: `riegel history <entry>` (time, device, field names; values only with `--reveal`, which asks
for the master password like `get`), `riegel restore <entry> --to <n>` (n = number in the history
list), `riegel deleted`, `riegel undelete <entry>`. Apps later.

## Threat model

| Attacker | Can | Cannot | Goal | Test |
| --- | --- | --- | --- | --- |
| Bucket provider | read ciphertexts, sizes ([4] in 4 KiB steps), device ids, epochs, timing; roll back, corrupt, delete, replay (G4: visible errors only) | read entries, keys or names; make a device accept anything; move the high-water mark; [4] make a device that synced ops lose them at the same epoch | G3, G4, H4 | `platform::sync::tests::a_hostile_bucket_causes_only_visible_harmless_failures`, `core::…::hostile_bucket_copies_are_refused_without_changes`, *`core::log::tests::a_rolled_back_copy_is_restored_and_reported`*, *`platform::sync::tests::a_rolled_back_copy_at_the_same_epoch_is_healed_by_the_next_sync`* |
| Network (TLS terminating proxy, `http` only on loopback) | as bucket provider, plus see pre-signed URLs | as above; pairing secret is never sent | G4 | as above |
| Someone who photographed a pairing QR (within 10 min) | upload a request first (DoS: N gets "already used"); fetch `.res` | join without the owner typing the code shown on the attacker's own screen; read `.res` (sealed to N); learn the vault key or S3 secret | G1 | `platform::pairing::tests::a_second_uploader_is_refused_and_an_offer_holder_gets_nothing_readable`, `…::three_wrong_codes_void_the_offer`, `…::an_expired_offer_is_refused_by_both_sides_and_the_bucket` |
| Removed device with S3 credentials, all public keys, all keys < removal epoch (and, before its removal, write access to the device list) | delete or corrupt the object (G5); make a stale device refuse sync with a forged removal (G5); deceive a device that has not seen the removal (G5); [4] through such a device, show forged values until it accepts the new epoch, then set aside (H6) | read anything written after the removal; get entries accepted directly, introduce a key, add/re-add or remove devices for any up-to-date device; swap another device's key (entries are immutable once known) | G2, G3, G5 | `core::…::a_removed_device_cannot_inject_rekey_or_readd_itself` (incl. the G5 boundary), `core::…::forged_membership_from_before_a_removal_does_not_cross_into_the_next_epoch`, `core::…::a_device_entry_can_not_be_changed_once_known`, `platform::…::forged_membership_does_not_survive_into_the_next_epoch`, `platform::sync::tests::a_removed_device_with_the_bucket_key_cannot_get_anything_accepted`, `…::removed_device_is_cut_off_and_the_others_continue`, *`core::log::tests::an_epoch_advance_keeps_the_copy_and_reissues_own_ops`*, *`platform::sync::tests::a_stale_device_drops_forged_ops_when_it_accepts_the_new_epoch`*, *`core::log::tests::a_forged_op_naming_this_device_is_not_own`* |
| [4] Current member (trusted until removed) | write any value, write ops naming another device, change an existing op (M1), drop ops from its upload | make devices that synced the ops lose them (M3) | H1 (recorded only), H4 | *`core::log::tests::a_malformed_op_refuses_the_copy`*, *`core::log::tests::a_rolled_back_copy_is_restored_and_reported`* |
| [4] Two honest devices editing offline | edit the same or different fields of one entry | lose either edit silently | H3 | *`core::log::tests::concurrent_edits_of_different_fields_both_apply`*, *`core::log::tests::the_loser_of_a_concurrent_edit_stays_in_history_flagged`*, *`core::log::tests::devices_with_the_same_ops_derive_the_same_state`* |
| [4] Retention and purge | drop old ops; purge a deleted entry after 90 days | change the state by pruning; diverge between pruned and unpruned copies; bring back an entry without its fields | H5 | *`core::log::tests::pruning_never_changes_the_state`*, *`core::log::tests::pruned_and_unpruned_copies_converge`*, *`core::log::tests::a_purge_is_absolute_in_any_order`*, *`core::log::tests::a_purge_drops_every_covered_op_and_stays_as_the_tombstone`* |
| [4] Old build after the upgrade | read the version 4 copy: refused ("newer version") | overwrite it (conditional writes) | G4 | *`platform::sync::tests::an_old_build_cannot_overwrite_a_version_4_copy`* |
| Stolen unlocked device | everything that device can do until it is removed: read the vault, pair, make a recovery kit | anything after its removal (as above) | G2 | as above |
| Stores bucket copies now, breaks P-256 later ("harvest now, decrypt later") | read every copy written while a member that is not removed had a P-256 key, and so the `sync_keys` history it holds | read a copy written after the last P-256 member was removed (re-keys, new kit) | G2 | `core::…::a_p256_device_is_rekeyed_and_its_old_key_opens_nothing_after` |
| Stale device (offline across rotations) | catch up through `proofs[v]` | — | G2 | `core::…::a_device_offline_across_rotations_catches_up`, `platform::…::a_device_offline_across_three_rotations_catches_up` |
| Holder of an old recovery kit (or a device removed after the kit was made) | recover as long as the kit is not removed; a removed device can replay a pre-removal copy or forge one for a kit made before its removal (the kit is a device frozen at its creation, G5) | use a removed kit (no wrap) | G2, G5 | `platform::pairing::tests::recovery_kit_round_trip_and_removal_invalidates_it` |

Notes:

- Repair at a jumped epoch can split devices that were legitimately ahead of the repairing
  device (e.g. after a rollback): those then report a damaged copy and must be paired again.
- Create-only `.req`: every conditional write of Riegel (sync and the `init` probe) already goes
  through a query-signed URL with the condition header signed, and `init` refuses a bucket that
  ignores it, so there is no plain-PUT fallback. That the pre-signed `.req` PUT is refused the
  second time is tested against RustFS
  (`platform::pairing::tests::a_second_uploader_is_refused_and_an_offer_holder_gets_nothing_readable`).
  Were it not enforced, a photographer could replace N's request after it was uploaded; the typed
  code still binds N's key and name, but someone who can also see N's screen could grind a key
  pair whose code collides (10⁶ tries).
- `.res` is not authenticated to E (HPKE base mode). Someone with the offer *and* bucket write
  access (a removed device that photographed the code) could write `.res` first and hand N a vault
  of its own, so that N's future entries go to the attacker. The anchor therefore travels in the
  offer, and N refuses a vault whose keys don't chain to it
  (`platform::pairing::tests::a_forged_response_cannot_hand_the_new_device_another_vault`).

## Accepted limits [4]

- A current member that writes rev 2⁴⁸ on a field freezes it: W2 refuses further edits plainly and
  advises recreating the entry.
- Concurrency flags are best effort (S3). A deleted entry hides edits made concurrently until it is
  undeleted.
- The purge follows one device's clock; a device whose clock runs ahead purges early for everyone.
- Purge tombstones stay forever (about 150 bytes each).
- A removed device can still move a stale device to a fake epoch (it knows that epoch's key, G5):
  the device must pair again, and what the fake copy pushed out of its log is in `set_aside` (H6).
