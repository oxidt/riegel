//! Host tests of the FFI surface. The registry directory is process-wide,
//! so tests take turns. S3 tests run only with `RIEGEL_TEST_S3_ENDPOINT`
//! (see `riegel-platform`'s sync tests).

use super::*;
use riegel_core::{KdfParams, SyncConfig};
use riegel_platform::pairing;
use std::sync::MutexGuard;
use tempfile::TempDir;
use zeroize::Zeroizing;

static SERIAL: Mutex<()> = Mutex::new(());

/// A fresh data directory set with [`init`]; hold it for the whole test.
pub(super) struct Fresh {
    _serial: MutexGuard<'static, ()>,
    dir: TempDir,
}

pub(super) fn fresh() -> Fresh {
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    set_data_dir(dir.path().to_str().unwrap().to_owned()).unwrap();
    Fresh { _serial: serial, dir }
}

fn fields(name: &str) -> EntryFields {
    EntryFields {
        name: name.into(),
        url: Some("https://example.com".into()),
        username: "me".into(),
        password: "hunter2".into(),
        notes: String::new(),
        otp: None,
        match_mode: EntryMatch::Domain,
    }
}

/// A local vault named `name` with password "pw", as the desktop would make it.
fn local_vault(name: &str) -> VaultStore {
    let store = VaultStore::at(vaults::default_path_for(name).unwrap());
    store.create("pw").unwrap();
    vaults::add_existing_active(name, store.path()).unwrap();
    store
}

fn err<T>(r: Result<T>) -> RiegelError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

#[test]
fn starts_empty_and_rejects_bad_input() {
    let _f = fresh();
    assert!(
        list_vaults().unwrap().is_empty(),
        "the implicit default vault is hidden"
    );
    assert_eq!(active_vault().unwrap(), None);
    assert!(matches!(
        err(set_data_dir("relative/dir".into())),
        RiegelError::InvalidInput { .. }
    ));
    assert!(matches!(
        err(unlock_with_password("Personal".into(), "pw".into())),
        RiegelError::NotFound { .. }
    ));

    for garbage in ["", "hello", "riegel-pair-1.secret-garbage-123", "riegel-pair-1."] {
        let e = err(inspect_offer(garbage.into()));
        assert!(matches!(e, RiegelError::InvalidOffer { .. }), "{e}");
        assert!(!e.message().contains("secret-garbage"));
        let e = err(begin_join(garbage.into(), "Phone".into(), "pw".into()));
        assert!(matches!(e, RiegelError::InvalidOffer { .. }), "{e}");
    }
    assert!(list_vaults().unwrap().is_empty());
    let p = generate_password(24, true).unwrap();
    assert_eq!(p.len(), 24);
    assert_eq!(generate_password(0, false).unwrap().len(), 4);
}

#[test]
fn session_reads_and_changes_entries() {
    let _f = fresh();
    local_vault("Personal");
    assert!(matches!(
        err(unlock_with_password("Personal".into(), "nope".into())),
        RiegelError::WrongPassword { .. }
    ));
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    assert_eq!(s.name(), "Personal");

    let mut with_otp = fields("GitHub");
    with_otp.otp = Some("JBSWY3DPEHPK3PXP".into());
    let id = s.add(with_otp).unwrap();
    let plain = s.add(fields("Plain")).unwrap();
    let list = s.entries();
    assert_eq!(list.len(), 2);
    assert!(list[0].has_otp && !list[1].has_otp);
    assert_eq!(list[0].username, "me");

    let detail = s.entry(id.clone()).unwrap();
    assert_eq!(
        (detail.password.as_str(), detail.otp.as_deref()),
        ("hunter2", Some("JBSWY3DPEHPK3PXP"))
    );
    let code = s.otp_code(id.clone()).unwrap().unwrap();
    assert_eq!(code.code.len(), 6);
    assert!((1..=30).contains(&code.remaining_seconds) && code.period_seconds == 30);
    assert!(s.otp_code(plain.clone()).unwrap().is_none());

    let mut changed = fields("GitHub (work)");
    changed.url = Some("  ".into());
    changed.match_mode = EntryMatch::Exact;
    let revision = s.entry(id.clone()).unwrap().revision;
    s.update(id.clone(), revision, changed).unwrap();
    let detail = s.entry(id.clone()).unwrap();
    assert_ne!(detail.revision, revision);
    assert_eq!(
        (detail.name.as_str(), detail.url, detail.otp),
        ("GitHub (work)", None, None)
    );
    assert!(matches!(detail.match_mode, EntryMatch::Exact));

    let mut bad = fields("x");
    bad.otp = Some("not a secret!".into());
    assert!(matches!(err(s.add(bad)), RiegelError::InvalidInput { .. }));
    assert!(matches!(err(s.add(fields("  "))), RiegelError::InvalidInput { .. }));
    s.remove(plain.clone()).unwrap();
    assert!(matches!(err(s.entry(plain.clone())), RiegelError::NotFound { .. }));
    assert!(matches!(
        err(s.remove("not-an-id".into())),
        RiegelError::NotFound { .. }
    ));

    // Written through the store: a fresh unlock sees the same.
    let again = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    assert_eq!(again.entries().len(), 1);

    let status = s.sync_status();
    assert!(!status.configured && status.endpoint.is_none());
    assert!(matches!(err(s.sync()), RiegelError::SyncFailed { .. }));
}

#[test]
fn stored_key_unlocks_until_it_no_longer_fits() {
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let key = s.vault_key();
    assert_eq!(key.len(), KEY_LENGTH);
    s.add(fields("one")).unwrap();
    let by_key = unlock_with_key("Personal".into(), key.clone()).unwrap();
    assert_eq!(by_key.entries().len(), 1);

    assert!(matches!(
        err(unlock_with_key("Personal".into(), vec![1; 5])),
        RiegelError::StoredKeyInvalid { .. }
    ));
    // Rotated on this device by other means: the stored key is stale.
    let mut vault = store.unlock_password("pw").unwrap();
    store
        .modify(&mut vault, |v| Ok(v.rotate_key("pw", KdfParams::with_costs(8, 1, 1))?))
        .unwrap();
    let e = err(unlock_with_key("Personal".into(), key));
    assert!(matches!(e, RiegelError::StoredKeyInvalid { .. }), "{e}");
}

/// The Mac's AutoFill extension, with a stand-in for the Touch ID keystore.
#[cfg(target_os = "macos")]
#[test]
fn touch_id_key_opens_the_vault_or_says_why_not() {
    use riegel_platform::biometric::{Cancelled, NotEnrolled, Unavailable};
    let _f = fresh();
    let store = local_vault("Personal");
    let key = store.unlock_password("pw").unwrap().key().clone();
    let path = store.path().to_owned();

    let s = open_with_stored_key("Personal".into(), |p| {
        assert_eq!(p, path);
        Ok(key.clone())
    })
    .unwrap()
    .expect("a session");
    assert!(s.entries().is_empty());
    let missing = open_with_stored_key("Personal".into(), |_| Err(NotEnrolled("no key").into())).unwrap();
    assert!(missing.is_none());
    // Lid closed: an error saying so, not "no key" (which asks to turn Touch ID on).
    let e = err(open_with_stored_key("Personal".into(), |_| {
        Err(Unavailable("Touch ID is not available right now (lid closed, or no fingerprint set up)").into())
    }));
    assert!(e.message().contains("not available right now"), "{e}");
    let e = err(open_with_stored_key("Personal".into(), |_| {
        Err(Cancelled("User canceled".into()).into())
    }));
    assert!(matches!(e, RiegelError::Cancelled { .. }), "{e}");
    let e = err(open_with_stored_key("Personal".into(), |_| {
        Ok(Zeroizing::new([7; KEY_LENGTH]))
    }));
    assert!(matches!(e, RiegelError::StoredKeyInvalid { .. }), "{e}");
    assert!(e.message().contains("Touch ID"));
    let e = err(open_with_stored_key("Nope".into(), |_| unreachable!()));
    assert!(matches!(e, RiegelError::NotFound { .. }), "{e}");
    assert!(e.message().contains("on this Mac"));

    // The real keystore is never touched with RIEGEL_DEV_NO_HARDWARE (as in
    // scripts/check.sh): no key, nothing asked.
    if riegel_platform::hardware_unlock_disabled() {
        assert!(!has_biometric("Personal".into()).unwrap());
        assert!(unlock_with_biometric("Personal".into()).unwrap().is_none());
    }
}

#[test]
fn vaults_switch_and_remove_deletes_the_file() {
    let f = fresh();
    let personal = local_vault("Personal");
    let work = local_vault("Work");
    let names = |l: Vec<VaultInfo>| l.into_iter().map(|v| (v.name, v.active)).collect::<Vec<_>>();
    assert_eq!(
        names(list_vaults().unwrap()),
        [("Personal".into(), false), ("Work".into(), true)]
    );
    set_active_vault("Personal".into()).unwrap();
    assert_eq!(active_vault().unwrap().as_deref(), Some("Personal"));
    assert!(matches!(
        err(set_active_vault("Nope".into())),
        RiegelError::NotFound { .. }
    ));

    let open = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    open.add(fields("x")).unwrap();
    remove_vault("Personal".into()).unwrap();
    assert!(!personal.path().exists());
    // The empty lock file stays (unlinking it could split waiting lockers).
    assert!(riegel_core::side_file(personal.path(), "lock").exists());
    // A session that outlives the removal can't write the file back.
    assert!(open.add(fields("y")).is_err());
    assert!(open.sync().is_err());
    assert!(!personal.path().exists());
    assert_eq!(names(list_vaults().unwrap()), [("Work".into(), true)]);
    remove_vault("Work".into()).unwrap();
    assert!(!work.path().exists());
    assert!(list_vaults().unwrap().is_empty());
    assert!(!f.dir.path().join("vaults.json").exists());
}

fn s3() -> Option<SyncConfig> {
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

/// Deletes the remote object when the test ends.
struct Cleanup(SyncConfig, Uuid);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let c = &self.0;
        let Ok(bucket) = rusty_s3::Bucket::new(
            c.endpoint.parse().unwrap(),
            rusty_s3::UrlStyle::Path,
            c.bucket.clone(),
            c.region.clone(),
        ) else {
            return;
        };
        let creds = rusty_s3::Credentials::new(c.access_key_id.clone(), c.secret_access_key.clone());
        use rusty_s3::S3Action;
        let url = bucket
            .delete_object(Some(&creds), &c.object_key(self.1))
            .sign(std::time::Duration::from_secs(60));
        // Like production: never hand a plain-http (loopback) signed request
        // to an environment proxy.
        let proxy = if c.endpoint.starts_with("https://") {
            ureq::Proxy::try_from_env()
        } else {
            None
        };
        let agent: ureq::Agent = ureq::Agent::config_builder().proxy(proxy).build().into();
        let _ = agent.delete(url.as_str()).call();
    }
}

/// "The Mac": a synced vault outside the registry.
fn mac(config: SyncConfig, dir: &std::path::Path) -> (VaultStore, Cleanup) {
    let store = VaultStore::at(dir.join("mac.json"));
    let mut vault = store.create("mac-pw").unwrap();
    let cleanup = Cleanup(config.clone(), vault.vault_id());
    let mut input = EntryInput::default();
    input.name = "from mac".into();
    input.otp = Some("JBSWY3DPEHPK3PXP".into());
    store.modify(&mut vault, |v| Ok(v.add(input).id)).unwrap();
    sync::init(&store, &mut vault, config, "Mac").unwrap();
    (store, cleanup)
}

fn mac_names(store: &VaultStore) -> Vec<String> {
    let v = store.unlock_password("mac-pw").unwrap();
    let mut n: Vec<_> = v.entries().iter().map(|e| e.name.clone()).collect();
    n.sort();
    n
}

#[test]
fn old_join_strings_and_recovery_kits_get_their_own_message() {
    let _f = fresh();
    let e = err(inspect_offer("riegel-sync-1.eyJrZXkiOiJ4In0".into()));
    assert!(
        matches!(e, RiegelError::InvalidOffer { .. }) && e.message().contains("earlier version"),
        "{e}"
    );
    let e = err(inspect_offer("riegel-recovery-1.eyJ4IjoxfQ".into()));
    assert!(
        matches!(e, RiegelError::InvalidOffer { .. }) && e.message().contains("recovery kit"),
        "{e}"
    );
    let e = err(begin_join("riegel-sync-1.x".into(), "Phone".into(), "pw".into()));
    assert!(matches!(e, RiegelError::InvalidOffer { .. }), "{e}");
    assert!(list_vaults().unwrap().is_empty());
}

/// A local server standing in for the bucket: `respond(method, body)`.
fn fake_bucket(mut respond: impl FnMut(&str, Vec<u8>) -> (&'static str, Vec<u8>) + Send + 'static) -> String {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let method = line.split(' ').next().unwrap_or_default().to_string();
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
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let (status, answer) = respond(&method, body);
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nETag: \"1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            );
            let _ = stream.write_all(&answer);
        }
    });
    url
}

/// An offer for a bucket at `endpoint`, signed at `signed_at`.
fn offer_for(endpoint: &str, signed_at: u64) -> riegel_core::pairing::Offer {
    riegel_core::pairing::Offer {
        id: Uuid::new_v4(),
        secret: Zeroizing::new([3; 32]),
        vault_id: Uuid::new_v4(),
        epoch: 1,
        key_hash: [4; 32],
        signed_at,
        expires_in: riegel_core::pairing::OFFER_TTL_SECS,
        endpoint: endpoint.into(),
        region: "us-east-1".into(),
        bucket: "riegel".into(),
        prefix: String::new(),
        access_key_id: "k".into(),
        put_signature: [5; 32],
        get_signature: [6; 32],
    }
}

/// The join steps against a stand-in bucket: used code, expiry, a refusal,
/// cancelling.
#[test]
fn join_steps_report_each_outcome() {
    let _f = fresh();
    let now = riegel_core::now_ms() / 1000;
    // Expired.
    let old = offer_for("http://127.0.0.1:1", now - 3600).encode().unwrap();
    assert!(matches!(
        err(inspect_offer(old.to_string())),
        RiegelError::Expired { .. }
    ));
    assert!(matches!(
        err(begin_join(old.to_string(), "Phone".into(), "pw".into())),
        RiegelError::Expired { .. }
    ));
    // No password: refused before anything is sent.
    let url = fake_bucket(|_, _| ("412 Precondition Failed", Vec::new()));
    let used = offer_for(&url, now).encode().unwrap();
    assert!(inspect_offer(used.to_string()).unwrap().seconds_left > 500);
    assert!(matches!(
        err(begin_join(used.to_string(), "Phone".into(), String::new())),
        RiegelError::InvalidInput { .. }
    ));
    // Already used (the create-only PUT is refused).
    let e = err(begin_join(used.to_string(), "Phone".into(), "pw".into()));
    assert!(matches!(e, RiegelError::AlreadyUsed { .. }), "{e}");

    // Refused: the stand-in answers `.res` with a refusal sealed to the request's key.
    let offer = offer_for("http://placeholder", now);
    let decoded_secret = offer.clone();
    let request: std::sync::Arc<Mutex<Option<Vec<u8>>>> = Default::default();
    let seen = request.clone();
    let url = fake_bucket(move |m, body| match m {
        "PUT" => {
            *seen.lock().unwrap() = Some(body);
            ("200 OK", Vec::new())
        }
        "GET" => match seen.lock().unwrap().as_ref() {
            Some(body) => {
                let req = riegel_core::pairing::open_request(&decoded_secret, body).unwrap();
                (
                    "200 OK",
                    riegel_core::pairing::seal_refusal(decoded_secret.id, &req).unwrap(),
                )
            }
            None => ("404 Not Found", Vec::new()),
        },
        _ => ("204 No Content", Vec::new()),
    });
    let mut offer = offer;
    offer.endpoint = url;
    let attempt = begin_join(offer.encode().unwrap().to_string(), "Phone".into(), "pw".into()).unwrap();
    assert_eq!(attempt.code().len(), 6);
    let e = err(attempt.await_approval());
    assert!(matches!(e, RiegelError::Refused { .. }), "{e}");

    // Cancelled while waiting.
    let url = fake_bucket(|m, _| match m {
        "PUT" => ("200 OK", Vec::new()),
        _ => ("404 Not Found", Vec::new()),
    });
    let attempt = begin_join(
        offer_for(&url, now).encode().unwrap().to_string(),
        "Phone".into(),
        "pw".into(),
    )
    .unwrap();
    let waiting = attempt.clone();
    let handle = std::thread::spawn(move || waiting.await_approval().map(|_| ()));
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(attempt.cancel(), "nothing committed yet");
    let e = handle.join().unwrap().unwrap_err();
    assert!(matches!(e, RiegelError::Cancelled { .. }), "{e}");
    assert!(list_vaults().unwrap().is_empty(), "nothing created");

    // A second wait while the first creates the vault: told so, and the
    // first one stays committing (not cancellable, not reset).
    *attempt.state.lock().unwrap() = JoinState::Committing;
    let e = err(attempt.await_approval());
    assert!(matches!(e, RiegelError::InProgress { .. }), "{e}");
    assert!(*attempt.state.lock().unwrap() == JoinState::Committing);
    assert!(!attempt.cancel(), "still too late to cancel");
}

/// A phone joined through the FFI steps (the Mac side through the
/// platform API) syncs, and reports its removal plainly.
#[test]
fn a_paired_vault_syncs_and_reports_its_removal() {
    let Some(config) = s3() else { return };
    let f = fresh();
    let (mac, _cleanup) = mac(config, f.dir.path());
    let mac_key = mac.unlock_password("mac-pw").unwrap().key().clone();
    let mut offer = pairing::create_offer(&mac, &mac_key).unwrap();
    let info = inspect_offer(offer.text().to_string()).unwrap();
    assert!(info.seconds_left > 500);
    let attempt = begin_join(offer.text().to_string(), "iPhone".into(), "phone-pw".into()).unwrap();
    pairing::fetch_request(&mut offer).unwrap().unwrap();
    let device = pairing::approve(&mac, &mac_key, &mut offer, &attempt.code()).unwrap();
    let phone = attempt.await_approval().unwrap();
    assert!(!attempt.cancel(), "too late: the vault exists");
    assert_eq!(
        pairing::await_pickup(&mut offer, std::time::Duration::from_millis(50)).unwrap(),
        pairing::Pickup::Joined
    );
    assert_eq!(phone.entries().len(), 1);
    let status = phone.sync_status();
    assert!(status.configured);
    assert_eq!((status.device_name.as_deref(), status.epoch), (Some("iPhone"), 1));
    let devices = phone.devices();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.is_this_device && d.name == "iPhone"));
    phone.add(fields("from phone")).unwrap();
    assert!(phone.sync().unwrap().pushed);
    sync::sync(&mac, &mac_key).unwrap();
    assert_eq!(mac_names(&mac), ["from mac", "from phone"]);

    // Removed on the Mac: the phone refuses to sync, uploads nothing, keeps its data.
    sync::remove_device(&mac, &mac_key, device.id, false).unwrap();
    phone.add(fields("after removal")).unwrap();
    let e = err(phone.sync());
    assert!(matches!(e, RiegelError::CannotOpen { .. }), "{e}");
    assert!(e.message().contains("removed"), "{e}");
    assert_eq!(phone.entries().len(), 3, "the local change is kept");
    sync::sync(&mac, &mac_key).unwrap();
    assert_eq!(mac_names(&mac), ["from mac", "from phone"]);
}

#[test]
fn an_edit_of_a_stale_copy_is_refused() {
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id = s.add(fields("GitHub")).unwrap();
    let opened = s.entry(id.clone()).unwrap();
    // Changed meanwhile, as a sync would (through the store, not this session).
    let mut other = store.unlock_password("pw").unwrap();
    let uuid = id.parse().unwrap();
    store
        .modify(&mut other, |v| {
            let mut input = EntryInput::default();
            input.name = "GitHub".into();
            input.password = "newer".into();
            Ok(v.update(uuid, input)?)
        })
        .unwrap();
    let e = err(s.update(id.clone(), opened.revision, fields("GitHub")));
    assert!(matches!(e, RiegelError::ChangedElsewhere { .. }), "{e}");
    assert_eq!(s.entry(id.clone()).unwrap().password, "newer", "nothing overwritten");
    let fresh = s.entry(id.clone()).unwrap();
    s.update(id, fresh.revision, fields("GitHub")).unwrap();
}

#[test]
fn a_merged_change_with_the_same_change_time_still_counts_as_a_change() {
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id = s.add(fields("GitHub")).unwrap();
    let opened = s.entry(id.clone()).unwrap();
    // Another copy's edit of the entry, merged in as a sync would.
    let mut v = store.unlock_password("pw").unwrap();
    let uuid = id.parse().unwrap();
    let mut other = v.clone();
    let mut input = riegel_core::EntryInput::default();
    input.name = "zz other device".into();
    other.update(uuid, input).unwrap();
    let theirs = other.shared_payload();
    store.modify(&mut v, |v| Ok(v.merge(&theirs)?)).unwrap();
    assert_eq!(v.get(uuid).unwrap().name, "zz other device");

    let e = err(s.update(id.clone(), opened.revision, fields("GitHub (mine)")));
    assert!(matches!(e, RiegelError::ChangedElsewhere { .. }), "{e}");
    let fresh = s.entry(id.clone()).unwrap();
    assert_ne!(fresh.revision, opened.revision);
    assert_eq!(fresh.name, "zz other device");
    s.update(id, fresh.revision, fields("GitHub (mine)")).unwrap();
}

#[test]
fn damaged_copies_and_local_key_errors_get_no_destructive_advice() {
    use riegel_core::Rejected;
    let core = |r: Rejected| -> RiegelError { anyhow::Error::from(riegel_core::Error::from(r)).into() };
    let cases: Vec<(RiegelError, &str)> = vec![
        (anyhow::Error::from(sync::RemoteMissing).into(), "RemoteMissing"),
        (
            anyhow::Error::from(sync::RemoteTooLarge::default()).into(),
            "RemoteDamaged",
        ),
        (core(Rejected::NoWrap), "CannotOpen"),
        (core(Rejected::Removed), "Removed"),
        (core(Rejected::NeedsPairing), "NeedsPairing"),
        (core(Rejected::Rollback { remote: 1, local: 2 }), "Rollback"),
        (core(Rejected::Unverified), "RemoteDamaged"),
    ];
    for (e, want) in cases {
        let got = format!("{e:?}");
        assert!(got.starts_with(want), "{got} for {want}");
        let m = e.message().to_lowercase();
        assert!(!m.contains("delete") && !m.contains("remove the vault"), "{m}");
    }
    let e: RiegelError = core(Rejected::Removed);
    assert!(e.message().contains("entries are still here"));

    // Sync with a key that no longer opens the local file: not "wrong password".
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let mut v = store.unlock_password("pw").unwrap();
    store
        .modify(&mut v, |v| Ok(v.rotate_key("pw", KdfParams::with_costs(8, 1, 1))?))
        .unwrap();
    let e = err(s.sync());
    assert!(matches!(e, RiegelError::SyncFailed { .. }), "{e}");
}

/// A version 2 synced vault on the phone: never upgraded from here.
#[test]
fn a_version_2_synced_vault_is_not_upgraded_by_the_phone() {
    let _f = fresh();
    let store = VaultStore::at(vaults::default_path_for("Old").unwrap());
    std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
    std::fs::write(
        store.path(),
        include_str!("../../riegel-platform/tests/fixtures/v2-synced-a.json"),
    )
    .unwrap();
    vaults::add_existing_active("Old", store.path()).unwrap();
    let s = unlock_with_password("Old".into(), "master".into()).unwrap();
    let before = std::fs::read(store.path()).unwrap();
    let e = err(s.sync());
    assert!(
        matches!(e, RiegelError::SyncFailed { .. }) && e.message().contains("Mac first"),
        "{e}"
    );
    assert_eq!(std::fs::read(store.path()).unwrap(), before);
    assert_eq!(s.entries().len(), 2);
}

/// History in the apps: items without values, values on request, restore,
/// recently deleted, undelete, and the typed refusals.
#[test]
fn history_restore_and_recently_deleted() {
    let _f = fresh();
    local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id = s.add(fields("GitHub")).unwrap();
    let mut second = fields("GitHub");
    second.password = "second".into();
    let rev = s.entry(id.clone()).unwrap().revision;
    s.update(id.clone(), rev, second).unwrap();
    let h = s.history(id.clone()).unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!(
        h[0].fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["password"]
    );
    assert!(h[0].fields[0].secret && h[0].this_device && h[0].restorable);
    assert!(!h[0].created && h[1].created);
    // Only name, website, username and matching are plain; notes too are masked.
    let shown: Vec<_> = h[1]
        .fields
        .iter()
        .filter(|f| !f.secret)
        .map(|f| f.name.as_str())
        .collect();
    assert!(
        shown
            .iter()
            .all(|f| ["name", "url", "username", "match_mode"].contains(f)),
        "{shown:?}"
    );
    assert!(h[1].fields.iter().any(|f| f.name == "notes" && f.secret));
    assert!(h[1].fields.iter().any(|f| f.name == "password" && f.has_value));
    assert!(
        h[1].fields.iter().any(|f| f.name == "otp" && !f.has_value),
        "no code set: nothing to copy"
    );
    let first = h[1].op_id.clone();
    assert_eq!(
        s.history_value(id.clone(), first.clone(), "password".into())
            .unwrap()
            .as_deref(),
        Some("hunter2")
    );
    // A version that left the history (or never was) is a typed refusal.
    // A well-formed id (it decodes) of a version that isn't there, so the
    // lookup itself refuses.
    let gone = riegel_core::log::encode_id(&[7; 16]);
    assert!(riegel_core::log::decode_id(&gone).is_some());
    let e = err(s.history_value(id.clone(), gone.clone(), "password".into()));
    assert!(matches!(e, RiegelError::VersionUnavailable { .. }), "{e}");
    let e = err(s.restore(id.clone(), gone));
    assert!(matches!(e, RiegelError::VersionUnavailable { .. }), "{e}");
    // Restore the first version, by its id: a newer change listed above it
    // doesn't shift what is restored.
    let r = s.restore(id.clone(), first.clone()).unwrap();
    assert!(!r.is_new && r.entry_id == id);
    assert_eq!(s.entry(id.clone()).unwrap().password, "hunter2");
    // Delete → recently deleted → undelete.
    s.remove(id.clone()).unwrap();
    let d = s.deleted().unwrap();
    assert_eq!(d.len(), 1);
    assert!(d[0].days_left >= 89 && d[0].days_left <= 90);
    let e = err(s.restore(id.clone(), first));
    assert!(matches!(e, RiegelError::NothingToRestore { .. }), "{e}");
    s.undelete(id.clone()).unwrap();
    assert!(s.deleted().unwrap().is_empty());
    assert_eq!(s.entry(id.clone()).unwrap().name, "GitHub");
    assert!(s.set_aside().unwrap().is_empty());
    assert!(s.notices().is_empty());
}

/// Merges one op (as another copy would bring it) into the stored vault.
fn merge_op(store: &VaultStore, entry: Uuid, field: &str, rev: u64, value: serde_json::Value) {
    let mut v = store.unlock_password("pw").unwrap();
    let op = riegel_core::log::Op::write(
        v.vault_id(),
        riegel_core::log::Body {
            device: Uuid::new_v4(),
            time: riegel_core::now_ms() / 1000,
            entry,
            fields: [(field.to_owned(), riegel_core::log::FieldValue { rev, value })].into(),
        },
    )
    .unwrap();
    let mut json = serde_json::to_value(v.shared_payload()).unwrap();
    json["ops"].as_array_mut().unwrap().push(op.text.0.clone().into());
    let theirs: riegel_core::Payload = serde_json::from_value(json).unwrap();
    store.modify(&mut v, |v| Ok(v.merge(&theirs)?)).unwrap();
}

/// The typed refusals: a field at the rev limit, a purged entry; a purge
/// that came early sets the values aside, and restoring them makes a new entry.
#[test]
fn field_limit_purged_and_set_aside() {
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id = s.add(fields("GitHub")).unwrap();
    let uuid: Uuid = id.parse().unwrap();
    merge_op(&store, uuid, "password", riegel_core::log::MAX_REV, "frozen".into());
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let mut edit = fields("GitHub");
    edit.password = "new".into();
    let rev = s.entry(id.clone()).unwrap().revision;
    let e = err(s.update(id.clone(), rev, edit));
    assert!(matches!(e, RiegelError::FieldLimit { .. }), "{e}");
    // Restoring the first version would edit the password again: not offered.
    let created = s.history(id.clone()).unwrap().into_iter().find(|h| h.created).unwrap();
    assert!(!created.restorable);
    let e = err(s.restore(id.clone(), created.op_id));
    assert!(matches!(e, RiegelError::FieldLimit { .. }), "{e}");

    let other = s.add(fields("Old")).unwrap();
    s.remove(other.clone()).unwrap();
    merge_op(&store, other.parse().unwrap(), "_purge", 1, true.into());
    // This session still holds the vault from before the purge: the file
    // that is written decides.
    let e = err(s.undelete(other.clone()));
    assert!(matches!(e, RiegelError::Purged { .. }), "{e}");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    assert!(s.deleted().unwrap().is_empty());
    let e = err(s.undelete(other.clone()));
    assert!(matches!(e, RiegelError::Purged { .. }), "{e}");
    let aside = s.set_aside().unwrap();
    assert_eq!(aside.len(), 1, "an early purge sets the values aside");
    assert_eq!(aside[0].name, "Old");
    let h = s.history(other.clone()).unwrap();
    let v = h.iter().find(|i| i.set_aside && i.restorable).unwrap().op_id.clone();
    let r = s.restore(other.clone(), v).unwrap();
    assert!(r.is_new);
    assert_eq!(s.entry(r.entry_id).unwrap().name, "Old");
}

/// Notices stay until the one shown is acknowledged, with their kind.
#[test]
fn notices_stay_until_acknowledged_with_their_kind() {
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id: Uuid = s.add(fields("GitHub")).unwrap().parse().unwrap();
    let old = store.unlock_password("pw").unwrap().shared_payload();
    merge_op(&store, id, "notes", 1, "from another device".into());
    // A copy that lacks the synced change: restored, and reported.
    let mut v = store.unlock_password("pw").unwrap();
    store.modify(&mut v, |v| Ok(v.merge(&old)?)).unwrap();
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let n = s.notices();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].kind, NoticeKind::Restored);
    assert!(n[0].text.starts_with("The synced copy"));
    assert_eq!(s.notices().len(), 1, "reading doesn't consume");
    // Survives a relock (it is stored), until acknowledged.
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    assert!(s.acknowledge_notice(n[0].id.clone()).unwrap());
    assert!(s.notices().is_empty());
    assert!(!s.acknowledge_notice(n[0].id.clone()).unwrap(), "already dismissed");
    assert!(!s.acknowledge_notice("not an id".into()).unwrap());
    assert_ne!(n[0].id, n[0].text, "an id of its own, not the text");
}

#[test]
fn proxy_only_entries_are_not_passwords_for_autofill() {
    let _f = fresh();
    local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id = s.add(fields("Example")).unwrap();
    s.vault()
        .set_agent_access(id.parse().unwrap(), riegel_core::AgentAccess::ProxyOnly)
        .unwrap();
    let identity = s.autofill_identities().pop().unwrap();
    assert!(!identity.has_password && identity.host.is_none());
    assert!(s.matching_entries("example.com".into()).is_empty());
    assert!(s.password_for_autofill(id, "example.com".into()).is_err());
}

/// The AutoFill extension's calls: identities without secrets, a password
/// only for its site, passkeys created on the matching entry and used only
/// for their own site.
#[test]
fn autofill_hands_out_credentials_only_for_their_site() {
    let _f = fresh();
    local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let site = s.add(fields("Example")).unwrap();
    let mut no_password = fields("Bare");
    no_password.password = String::new();
    no_password.username = "other".into();
    s.add(no_password).unwrap();
    let hash = vec![7; 32];

    let reg = s
        .passkey_register(
            "example.com".into(),
            b"handle".to_vec(),
            "me".into(),
            "Me".into(),
            hash.clone(),
            true,
            Vec::new(),
            vec![-8, -7],
        )
        .unwrap();
    assert_eq!(reg.entry_id, site, "the entry for that site and username");
    assert_eq!(reg.credential_id.len(), 32);
    let other = s
        .passkey_register(
            "github.com".into(),
            b"h2".to_vec(),
            "octo".into(),
            "Octo".into(),
            hash.clone(),
            false,
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
    assert_ne!(other.entry_id, site, "a new entry");
    assert!(matches!(
        err(s.passkey_register(
            "example.com".into(),
            b"handle".to_vec(),
            "me".into(),
            "Me".into(),
            hash.clone(),
            true,
            vec![reg.credential_id.clone()],
            vec![-7],
        )),
        RiegelError::AlreadyExists { .. }
    ));
    assert!(matches!(
        err(s.passkey_register(
            "example.com".into(),
            b"x".to_vec(),
            "x".into(),
            "X".into(),
            hash.clone(),
            true,
            Vec::new(),
            vec![-257],
        )),
        RiegelError::InvalidInput { .. }
    ));

    let ids = s.autofill_identities();
    assert_eq!(ids.len(), 3);
    let example = ids.iter().find(|i| i.entry_id == site).unwrap();
    assert_eq!(example.host.as_deref(), Some("example.com"));
    let pk = example.passkey.as_ref().unwrap();
    assert_eq!(
        (
            pk.rp_id.as_str(),
            pk.user_name.as_str(),
            &pk.credential_id,
            &pk.user_handle[..]
        ),
        ("example.com", "me", &reg.credential_id, &b"handle"[..])
    );
    assert!(
        ids.iter()
            .any(|i| i.host.is_none() && i.passkey.is_none() && !i.has_password),
        "no password"
    );
    assert!(example.has_password);
    let github = ids.iter().find(|i| i.entry_id == other.entry_id).unwrap();
    assert!(github.host.is_none() && !github.has_password, "passkey only");
    let summary = s.entry(site.clone()).unwrap().passkey.unwrap();
    assert!(summary.usable && summary.rp_id == "example.com" && summary.user_name == "me");

    let c = s
        .password_for_autofill(site.clone(), "https://login.example.com/x".into())
        .unwrap();
    assert_eq!((c.username.as_str(), c.password.as_str()), ("me", "hunter2"));
    assert_eq!(
        s.password_for_autofill(site.clone(), "example.com".into())
            .unwrap()
            .password,
        "hunter2"
    );
    assert!(matches!(
        err(s.password_for_autofill(site.clone(), "https://example.org".into())),
        RiegelError::Refused { .. }
    ));

    s.vault()
        .set_agent_access(site.parse().unwrap(), riegel_core::AgentAccess::ProxyOnly)
        .unwrap();
    let proxy = s
        .autofill_identities()
        .into_iter()
        .find(|i| i.entry_id == site)
        .unwrap();
    assert!(proxy.passkey.is_some() && !proxy.has_password && proxy.host.is_none());
    let a = s
        .passkey_assertion(site.clone(), "example.com".into(), hash.clone(), true)
        .unwrap();
    assert_eq!(
        (a.credential_id, a.user_handle),
        (reg.credential_id, b"handle".to_vec())
    );
    assert_eq!(a.authenticator_data[32] & 0x04, 0x04, "UV as the caller says");
    let a = s
        .passkey_assertion(site.clone(), "example.com".into(), hash.clone(), false)
        .unwrap();
    assert_eq!(a.authenticator_data[32] & 0x04, 0);
    for rp in ["github.com", "login.example.com"] {
        assert!(matches!(
            err(s.passkey_assertion(site.clone(), rp.into(), hash.clone(), true)),
            RiegelError::Refused { .. }
        ));
    }
    assert!(matches!(
        err(s.passkey_assertion(site.clone(), "example.com".into(), vec![1; 5], true)),
        RiegelError::InvalidInput { .. }
    ));
    // A site that lists ML-DSA first gets an ML-DSA-65 passkey (stored as
    // version 2), and its signature is ML-DSA's; none Riegel makes: refused.
    let pq = s
        .passkey_register(
            "pq.example".into(),
            b"h3".to_vec(),
            "pq".into(),
            "PQ".into(),
            hash.clone(),
            true,
            Vec::new(),
            vec![-49, -7],
        )
        .unwrap();
    let stored = s
        .vault()
        .get(Uuid::parse_str(&pq.entry_id).unwrap())
        .unwrap()
        .passkey
        .clone()
        .unwrap();
    let stored: serde_json::Value = serde_json::from_str(&stored).unwrap();
    assert_eq!((stored["v"].as_u64(), stored["alg"].as_i64()), (Some(2), Some(-49)));
    let signed = s
        .passkey_assertion(pq.entry_id.clone(), "pq.example".into(), hash.clone(), true)
        .unwrap();
    assert_eq!(signed.signature.len(), 3309);
    assert!(matches!(
        err(s.passkey_register(
            "pq.example".into(),
            b"h4".to_vec(),
            "x".into(),
            "X".into(),
            hash.clone(),
            true,
            Vec::new(),
            vec![-8, -257],
        )),
        RiegelError::InvalidInput { .. }
    ));
}

/// The app's editor doesn't know passkeys: saving an edit keeps it as is,
/// and its history shows only the summary.
#[test]
fn editing_in_the_app_keeps_the_passkey() {
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let id = s.add(fields("Example")).unwrap();
    s.passkey_register(
        "example.com".into(),
        b"handle".to_vec(),
        "me".into(),
        "Me".into(),
        vec![0; 32],
        true,
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let uuid: Uuid = id.parse().unwrap();
    let stored = store.unlock_password("pw").unwrap().get(uuid).unwrap().passkey.clone();
    let revision = s.entry(id.clone()).unwrap().revision;
    let mut edit = fields("Renamed");
    edit.password = String::new();
    s.update(id.clone(), revision, edit).unwrap();
    let after = store.unlock_password("pw").unwrap().get(uuid).unwrap().clone();
    assert_eq!(after.passkey, stored);
    assert_eq!(after.name, "Renamed");

    let h = s.history(id.clone()).unwrap();
    let set = h.iter().find(|i| i.fields.iter().any(|f| f.name == "passkey")).unwrap();
    let field = set.fields.iter().find(|f| f.name == "passkey").unwrap();
    assert!(!field.secret && field.has_value);
    let shown = s
        .history_value(id, set.op_id.clone(), "passkey".into())
        .unwrap()
        .unwrap();
    assert!(shown.starts_with("Passkey for example.com, me, created "), "{shown}");
}

/// The AutoFill list: entries with a password for the site, same host
/// first. A passkey whose key doesn't decode is listed (keys aren't decoded
/// for lists) but refused with its own message when used; the entry menu
/// removes a passkey.
#[test]
fn autofill_lists_matches_and_refuses_a_damaged_passkey_only_when_used() {
    use riegel_core::log::{Body, FieldValue, Op};
    let _f = fresh();
    let store = local_vault("Personal");
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let parent = s.add(fields("Parent")).unwrap();
    let mut login = fields("Login");
    login.url = Some("https://login.example.com".into());
    let login = s.add(login).unwrap();
    let mut bare = fields("No password");
    bare.password = String::new();
    s.add(bare).unwrap();
    assert_eq!(
        s.matching_entries("https://login.example.com/x".into()),
        [login.clone(), parent.clone()]
    );
    assert_eq!(s.matching_entries("example.com".into()), std::slice::from_ref(&parent));
    assert!(s.matching_entries("https://example.org".into()).is_empty());

    let good = Passkey::create(
        passkey::Algorithm::Es256,
        "damaged.example",
        b"h",
        "me",
        "Me",
        1_779_235_200,
    )
    .to_text();
    let mut stored: serde_json::Value = serde_json::from_str(&good).unwrap();
    stored["private_key"] = "AAAA".into();
    let damaged = Uuid::new_v4();
    let mut vault = store.unlock_password("pw").unwrap();
    let mut payload = serde_json::to_value(vault.shared_payload()).unwrap();
    let op = Op::write(
        vault.vault_id(),
        Body {
            device: Uuid::new_v4(),
            time: 1_779_235_200,
            entry: damaged,
            fields: [
                ("name", serde_json::json!("Damaged")),
                ("passkey", serde_json::json!(stored.to_string())),
            ]
            .into_iter()
            .map(|(k, value)| (k.to_owned(), FieldValue { rev: 1, value }))
            .collect(),
        },
    )
    .unwrap();
    let ops = payload
        .as_object_mut()
        .unwrap()
        .entry("ops")
        .or_insert(serde_json::json!([]));
    ops.as_array_mut().unwrap().push(op.text.0.clone().into());
    let payload = serde_json::from_value(payload).unwrap();
    store.modify(&mut vault, |v| Ok(v.merge(&payload)?)).unwrap();
    let s = unlock_with_password("Personal".into(), "pw".into()).unwrap();
    let damaged = damaged.to_string();
    let listed = s.autofill_identities();
    let id = listed.iter().find(|i| i.entry_id == damaged).unwrap();
    assert_eq!(id.passkey.as_ref().unwrap().rp_id, "damaged.example");
    let e = err(s.passkey_assertion(damaged.clone(), "damaged.example".into(), vec![0; 32], true));
    assert!(matches!(e, RiegelError::Other { .. }), "{e}");
    assert!(e.message().contains("damaged"), "{e}");
    assert!(matches!(
        err(s.passkey_assertion(damaged.clone(), "other.example".into(), vec![0; 32], true)),
        RiegelError::Refused { .. }
    ));

    s.remove_passkey(damaged.clone()).unwrap();
    assert!(s.entry(damaged.clone()).unwrap().passkey.is_none());
    s.remove_passkey(damaged.clone()).unwrap();
    assert!(matches!(
        err(s.remove_passkey("not an id".into())),
        RiegelError::NotFound { .. }
    ));
}
