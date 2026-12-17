//! Helpers for the sync and pairing tests. S3 tests run against a real
//! endpoint only when `RIEGEL_TEST_S3_ENDPOINT` is set (e.g.
//! `http://localhost:9000`); bucket, region and keys default to a local
//! RustFS (`riegel`, `us-east-1`, `rustfsadmin`). Each test uses its own
//! random prefix and deletes its objects.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use riegel_core::{EntryInput, KdfParams, MatchMode, SyncConfig, Vault, VaultKey};
use tempfile::TempDir;
use uuid::Uuid;

use crate::pairing;
use crate::store::VaultStore;
use crate::sync::{self, Bucket, Cond, Got, Summary};

pub fn s3() -> Option<SyncConfig> {
    let Ok(endpoint) = std::env::var("RIEGEL_TEST_S3_ENDPOINT") else {
        eprintln!("skipped: RIEGEL_TEST_S3_ENDPOINT not set");
        return None;
    };
    let var = |name: &str, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
    Some(SyncConfig {
        endpoint,
        region: var("RIEGEL_TEST_S3_REGION", "us-east-1"),
        bucket: var("RIEGEL_TEST_S3_BUCKET", "riegel"),
        prefix: format!("test-{}/", Uuid::new_v4()),
        access_key_id: var("RIEGEL_TEST_S3_ACCESS_KEY_ID", "rustfsadmin"),
        secret_access_key: var("RIEGEL_TEST_S3_SECRET_ACCESS_KEY", "rustfsadmin"),
    })
}

/// Deletes the given objects when the test ends, pass or fail.
pub struct Cleanup(pub SyncConfig, pub Vec<String>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Ok(b) = Bucket::new(&self.0) {
            for o in &self.1 {
                let _ = b.delete(o);
            }
        }
    }
}

pub fn fast_kdf() -> KdfParams {
    KdfParams::with_costs(8, 1, 1)
}

/// One device: its own directory and vault file, master password "pw".
pub struct Device {
    pub _dir: TempDir,
    pub store: VaultStore,
}

impl Device {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.json"));
        Self { _dir: dir, store }
    }

    pub fn create(&self) -> Vault {
        self.store.create_with(|| Ok(Vault::create("pw", fast_kdf())?)).unwrap()
    }

    pub fn vault(&self) -> Vault {
        self.store.unlock_password("pw").unwrap()
    }

    pub fn key(&self) -> VaultKey {
        self.vault().key().clone()
    }

    pub fn sync(&self) -> anyhow::Result<Summary> {
        sync::sync(&self.store, &self.key())
    }

    pub fn add(&self, name: &str) -> Uuid {
        self.add_with_notes(name, "")
    }

    pub fn add_with_notes(&self, name: &str, notes: &str) -> Uuid {
        let mut input = EntryInput::default();
        input.name = name.into();
        input.username = "u".into();
        input.password = "p".into();
        input.notes = notes.into();
        input.match_mode = MatchMode::Domain;
        self.store.modify(&mut self.vault(), |v| Ok(v.add(input).id)).unwrap()
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.vault().entries().iter().map(|e| e.name.clone()).collect();
        names.sort();
        names
    }

    pub fn epoch(&self) -> u64 {
        self.vault().epoch()
    }

    pub fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.store.path()).unwrap()
    }

    pub fn device_id(&self) -> Uuid {
        self.vault().device_id().unwrap()
    }
}

/// The first device of a vault synced to `config`, with one entry "base".
pub fn founder(config: &SyncConfig) -> (Device, Cleanup) {
    let a = Device::new();
    let mut vault = a.create();
    let cleanup = Cleanup(config.clone(), vec![config.object_key(vault.vault_id())]);
    a.add("base");
    let summary = sync::init(&a.store, &mut vault, config.clone(), "Mac").unwrap();
    assert!(summary.pushed);
    (a, cleanup)
}

/// Pairs a new device from `approver` through the whole step API, as the
/// CLI does (with the code typed correctly).
pub fn pair(approver: &Device, name: &str) -> Device {
    let mut offer = pairing::create_offer(&approver.store, &approver.key()).unwrap();
    let join = pairing::submit_request(offer.text(), name).unwrap();
    let pending = pairing::fetch_request(&mut offer).unwrap().expect("request uploaded");
    assert_eq!(pending.name, name);
    pairing::approve(&approver.store, &approver.key(), &mut offer, join.code()).unwrap();
    let response = pairing::await_response(&join, Duration::from_millis(50)).unwrap();
    let n = Device::new();
    pairing::finish(&n.store, &join, &response, "pw", fast_kdf()).unwrap();
    pairing::acknowledge(&join, &response).unwrap();
    assert_eq!(
        pairing::await_pickup(&mut offer, Duration::from_millis(50)).unwrap(),
        pairing::Pickup::Joined
    );
    n
}

pub fn remote_object(config: &SyncConfig, vault_id: Uuid) -> Option<(Vec<u8>, String)> {
    match Bucket::new(config).unwrap().get(&config.object_key(vault_id)).unwrap() {
        Got::Object(body, etag) => Some((body, etag)),
        Got::Missing => None,
        Got::Forbidden => panic!("403"),
    }
}

/// Overwrites the object unconditionally, as anyone with the S3 key can.
pub fn put_raw(config: &SyncConfig, vault_id: Uuid, body: &[u8]) {
    assert!(
        Bucket::new(config)
            .unwrap()
            .put(&config.object_key(vault_id), body, None)
            .unwrap()
    );
}

pub fn delete_raw(config: &SyncConfig, vault_id: Uuid) {
    Bucket::new(config)
        .unwrap()
        .delete(&config.object_key(vault_id))
        .unwrap();
}

#[allow(dead_code)]
pub fn put_if(config: &SyncConfig, object: &str, body: &[u8], cond: Cond) -> bool {
    Bucket::new(config).unwrap().put(object, body, Some(&cond)).unwrap()
}

/// A local HTTP server answering each request with `respond(method)`
/// (a status line); 3xx answers redirect to itself. Returns its URL and
/// the methods it saw. Needs no S3.
pub fn fake_s3(respond: fn(&str) -> &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    fake_s3_with(move |m| (respond(m), Vec::new()))
}

/// Like [`fake_s3`], but `respond` also gives the body.
pub fn fake_s3_with(
    mut respond: impl FnMut(&str) -> (&'static str, Vec<u8>) + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    fake_s3_full(move |m, _| respond(m))
}

/// Like [`fake_s3_with`], but `respond` also gets the request body.
pub fn fake_s3_full(
    mut respond: impl FnMut(&str, Vec<u8>) -> (&'static str, Vec<u8>) + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    fake_s3_paths(move |m, _, body| respond(m, body))
}

/// A small S3 stand-in that keeps objects by path (GET, PUT, DELETE; no
/// conditions); `put_fails(path)` makes a PUT answer 500.
pub fn fake_store(put_fails: impl Fn(&str) -> bool + Send + 'static) -> (String, Arc<Mutex<Vec<String>>>) {
    let mut objects = std::collections::HashMap::<String, Vec<u8>>::new();
    fake_s3_paths(move |m, path, body| match m {
        "PUT" if put_fails(path) => ("500 Internal Server Error", Vec::new()),
        "PUT" => {
            objects.insert(path.to_string(), body);
            ("200 OK", Vec::new())
        }
        "GET" => match objects.get(path) {
            Some(b) => ("200 OK", b.clone()),
            None => ("404 Not Found", Vec::new()),
        },
        "DELETE" => {
            objects.remove(path);
            ("204 No Content", Vec::new())
        }
        _ => ("405 Method Not Allowed", Vec::new()),
    })
}

/// Like [`fake_s3_full`], with the request path (without the query).
pub fn fake_s3_paths(
    mut respond: impl FnMut(&str, &str, Vec<u8>) -> (&'static str, Vec<u8>) + Send + 'static,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (log, location) = (seen.clone(), format!("{url}/riegel/elsewhere"));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let method = line.split(' ').next().unwrap_or_default().to_string();
            let path = line
                .split(' ')
                .nth(1)
                .unwrap_or_default()
                .split('?')
                .next()
                .unwrap_or_default()
                .to_string();
            let mut len = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut request = vec![0; len];
            reader.read_exact(&mut request).unwrap();
            let (status, body) = respond(&method, &path, request);
            log.lock().unwrap().push(method);
            let redirect = if status.starts_with('3') {
                format!("Location: {location}\r\n")
            } else {
                String::new()
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\n{redirect}ETag: \"1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&body);
        }
    });
    (url, seen)
}

pub fn config_for(endpoint: String) -> SyncConfig {
    SyncConfig {
        endpoint,
        region: "us-east-1".into(),
        bucket: "riegel".into(),
        prefix: String::new(),
        access_key_id: "k".into(),
        secret_access_key: "s".into(),
    }
}
