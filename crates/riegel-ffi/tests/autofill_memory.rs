//! Peak heap use of what the AutoFill extension does per request: unlock
//! with the stored key, then list the identities. Ignored by default; run
//! (release build, alone):
//! `cargo test -p riegel-ffi --release --test autofill_memory -- --ignored --nocapture`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use riegel_core::log::{Body, FieldValue, Op};
use riegel_core::passkey::{Algorithm, Passkey};
use riegel_platform::store::VaultStore;
use riegel_platform::vaults;
use serde_json::{Value, json};
use uuid::Uuid;

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: forwards to the system allocator; only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
            grew(new_size);
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn op(vault_id: Uuid, entry: Uuid, rev: u64, fields: Vec<(&str, Value)>) -> String {
    let body = Body {
        device: Uuid::new_v4(),
        time: 1_779_235_200 + rev,
        entry,
        fields: fields
            .into_iter()
            .map(|(k, value)| (k.to_owned(), FieldValue { rev, value }))
            .collect(),
    };
    Op::write(vault_id, body).unwrap().text.0.clone()
}

/// The documented worst case (docs/sync-protocol.md, "Limits"): about
/// 20 000 ops. 4 000 entries, each created with a passkey and changed four
/// times.
#[test]
#[ignore]
fn peak_allocation_of_unlock_and_identities() {
    let dir = tempfile::tempdir().unwrap();
    riegel_ffi::set_data_dir(dir.path().to_str().unwrap().to_owned()).unwrap();
    let store = VaultStore::at(vaults::default_path_for("Big").unwrap());
    let mut vault = store.create("pw").unwrap();
    vaults::add_existing_active("Big", store.path()).unwrap();
    let vault_id = vault.vault_id();
    let mut payload = serde_json::to_value(vault.shared_payload()).unwrap();
    let ops = payload
        .as_object_mut()
        .unwrap()
        .entry("ops")
        .or_insert(json!([]))
        .as_array_mut()
        .unwrap();
    for i in 0..4_000 {
        let entry = Uuid::new_v4();
        let passkey = Passkey::create(
            Algorithm::Es256,
            &format!("site{i}.example"),
            &[i as u8; 16],
            "me",
            "Me",
            1_779_235_200,
        );
        ops.push(json!(op(
            vault_id,
            entry,
            1,
            vec![
                ("name", json!(format!("Site {i}"))),
                ("url", json!(format!("https://site{i}.example/login"))),
                ("username", json!("someone@example.com")),
                ("password", json!("aB3$aB3$aB3$aB3$aB3$")),
                (
                    "notes",
                    json!(if i % 3 == 0 { "a note that someone wrote" } else { "" })
                ),
                ("otp", Value::Null),
                ("match_mode", json!("domain")),
                ("passkey", json!(passkey.to_text())),
            ],
        )));
        for rev in 2..=5 {
            ops.push(json!(op(
                vault_id,
                entry,
                rev,
                vec![("password", json!(format!("changed password {rev:>4}")))]
            )));
        }
    }
    let payload = serde_json::from_value(payload).unwrap();
    store.modify(&mut vault, |v| Ok(v.merge(&payload)?)).unwrap();
    let held = serde_json::to_value(vault.shared_payload()).unwrap()["ops"]
        .as_array()
        .unwrap()
        .len();
    let size = std::fs::metadata(store.path()).unwrap().len();
    let key = vault.key().to_vec();
    drop(vault);

    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let mib = |b: usize| b as f64 / (1024.0 * 1024.0);
    let t = std::time::Instant::now();
    let session = riegel_ffi::unlock_with_key("Big".into(), key).unwrap();
    let (unlocked, unlock_peak) = (t.elapsed(), PEAK.load(Ordering::Relaxed) - base);
    let ids = session.autofill_identities();
    let took = t.elapsed();
    let peak = PEAK.load(Ordering::Relaxed) - base;
    assert_eq!(ids.iter().filter(|i| i.passkey.is_some()).count(), 4_000);
    println!(
        "{held} ops, vault file {} KiB: unlock_with_key + autofill_identities peak {:.1} MiB above the start, \
         {took:?} (unlock alone {:.1} MiB, {unlocked:?})",
        size / 1024,
        mib(peak),
        mib(unlock_peak)
    );
}
