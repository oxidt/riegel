//! `riegel run` as a process: without Touch ID or a YubiKey it refuses, even where the
//! other commands would fall back to the master password.
// The env switches it uses exist only in debug builds.
#![cfg(all(unix, debug_assertions))]

use std::process::{Command, Stdio};

fn riegel(config: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_riegel"));
    cmd.env("RIEGEL_CONFIG_DIR", config)
        .env("RIEGEL_DEV_NO_HARDWARE", "1")
        .env("RIEGEL_PASSWORD", "pw")
        .env_remove("RIEGEL_VAULT")
        .stdin(Stdio::null());
    cmd
}

#[test]
fn without_biometrics_run_refuses_and_asks_for_no_password() {
    let dir = tempfile::tempdir().unwrap();
    assert!(riegel(dir.path()).arg("init").status().unwrap().success());
    let added = riegel(dir.path())
        .args(["add", "stripe-key", "-u", "me"])
        .status()
        .unwrap();
    assert!(added.success());

    let marker = dir.path().join("started");
    let out = riegel(dir.path())
        .args(["run", "--env", "K=stripe-key", "--", "touch"])
        .arg(&marker)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("riegel biometric enable --allow-password"), "{stderr}");
    assert!(stderr.contains("riegel yubikey add"), "{stderr}");
    assert!(!stderr.contains("Master password"), "no password prompt: {stderr}");
    assert!(!marker.exists());
}

#[test]
fn proxy_only_never_returns_the_token_through_the_cli() {
    use riegel_core::{AgentAccess, EntryInput};
    use riegel_platform::store::VaultStore;

    let dir = tempfile::tempdir().unwrap();
    let store = VaultStore::at(dir.path().join("vault.json"));
    let mut vault = store.create("pw").unwrap();
    store
        .modify(&mut vault, |v| {
            let mut entry = EntryInput::default();
            entry.name = "issues".into();
            entry.password = "github_pat_fixture".into();
            let id = v.add(entry).id;
            v.set_agent_access(id, AgentAccess::ProxyOnly)?;
            Ok(v.bind_github_issues(id, "acme/shop")?)
        })
        .unwrap();
    for args in [
        "get issues",
        "get issues --copy",
        "show issues --reveal",
        "history issues --reveal",
    ] {
        let out = riegel(dir.path())
            .env("RIEGEL_VAULT", store.path())
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("proxy-only entry"));
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("github_pat_fixture"));
        }
    }
    let out = riegel(dir.path())
        .env("RIEGEL_VAULT", store.path())
        .args(["request", "github", "issue", "get", "acme/shop", "42"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("github_pat_fixture"));
}

#[cfg(target_os = "macos")]
#[test]
fn request_without_a_verified_broker_never_unlocks_locally() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("vaults.json"), "invalid registry").unwrap();
    for args in [
        "request github issue get acme/shop 42",
        "capabilities --json",
        "session --for 15m cloudflare verify",
    ] {
        let args = args.split_whitespace();
        let overridden = riegel(dir.path()).args(args.clone()).output().unwrap();
        assert_eq!(overridden.status.code(), Some(125));
        assert!(String::from_utf8_lossy(&overridden.stderr).contains("RIEGEL_CONFIG_DIR"));
        let unbundled = riegel(dir.path())
            .env_remove("RIEGEL_CONFIG_DIR")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(unbundled.status.code(), Some(125));
        assert!(unbundled.stdout.is_empty());
        assert!(String::from_utf8_lossy(&unbundled.stderr).contains("no verified Riegel broker"));
    }
}
