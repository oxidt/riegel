//! Links between vaults are for the desktop app only: the CLI opens the
//! vault it names and never one it links, and its writes keep the links.
// The env switches it uses exist only in debug builds.
#![cfg(all(unix, debug_assertions))]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use riegel_platform::store::VaultStore;

fn riegel(config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_riegel"));
    cmd.env("RIEGEL_CONFIG_DIR", config)
        .env("RIEGEL_DEV_NO_HARDWARE", "1")
        .env("RIEGEL_PASSWORD", "pw")
        .env_remove("RIEGEL_VAULT")
        .stdin(Stdio::null());
    cmd
}

fn ok(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// The file of the vault called `name`, from `riegel vault list`.
fn path_of(config: &Path, name: &str) -> PathBuf {
    let list = ok(riegel(config).args(["vault", "list"]));
    let line = list
        .lines()
        .find(|l| l[2..].starts_with(&format!("{name}  ")))
        .unwrap_or_else(|| panic!("no vault {name} in {list}"));
    PathBuf::from(line[2 + name.len() + 2..].trim())
}

#[test]
fn the_cli_opens_only_its_own_vault_and_keeps_its_links() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path();
    ok(riegel(config).arg("init"));
    ok(riegel(config).args(["add", "personal-login", "-u", "me"]));
    let main = ok(riegel(config).args(["vault", "list"]))
        .lines()
        .find_map(|l| l.strip_prefix("* "))
        .and_then(|l| l.split("  ").next())
        .unwrap()
        .to_string();
    ok(riegel(config).args(["vault", "add", "Work"]));
    ok(riegel(config).args(["vault", "use", "Work"]));
    ok(riegel(config).arg("init"));
    ok(riegel(config).args(["add", "work-login", "-u", "me"]));
    ok(riegel(config).args(["vault", "use", &main]));

    let personal = VaultStore::at(path_of(config, &main));
    let work = path_of(config, "Work").canonicalize().unwrap();
    let key = VaultStore::at(work.clone())
        .unlock_password("pw")
        .unwrap()
        .key()
        .clone();
    let mut vault = personal.unlock_password("pw").unwrap();
    personal
        .modify(&mut vault, |v| {
            v.link(work.clone(), &key)?;
            Ok(v.keep_apart(&config.join("elsewhere.json"))?)
        })
        .unwrap();

    let list = ok(riegel(config).arg("list"));
    assert!(list.contains("personal-login"), "{list}");
    assert!(!list.contains("work-login"), "a linked vault was opened: {list}");

    ok(riegel(config).args(["add", "another", "-u", "me"]));
    let after = personal.unlock_password("pw").unwrap();
    assert_eq!(after.entries().len(), 2);
    let links: Vec<_> = after.links().iter().map(|l| l.path.clone()).collect();
    assert_eq!(links, [work], "a CLI write dropped the links");
    assert_eq!(
        after.kept_apart(),
        [config.join("elsewhere.json")],
        "a CLI write dropped the kept-apart mark"
    );
}

/// A vault registered through a symlink: `riegel add` writes the target and
/// keeps the link, waits for a lock held on the target (as the app holds it
/// for a linked vault, at the link's canonical path), and still finds the
/// YubiKey records next to the name it was registered under.
#[test]
fn a_symlinked_vault_is_written_through_and_locked_at_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path();
    std::fs::create_dir(config.join("real")).unwrap();
    let target = config.join("real/sym.json");
    let link = config.join("sym-link.json");
    ok(riegel(config).arg("init"));
    let main = ok(riegel(config).args(["vault", "list"]))
        .lines()
        .find_map(|l| l.strip_prefix("* "))
        .and_then(|l| l.split("  ").next())
        .unwrap()
        .to_string();
    ok(riegel(config).args(["vault", "add", "Sym", "--path"]).arg(&target));
    ok(riegel(config).args(["vault", "use", "Sym"]));
    ok(riegel(config).arg("init"));
    ok(riegel(config).args(["vault", "use", &main]));
    ok(riegel(config).args(["vault", "remove", "Sym"]));
    std::os::unix::fs::symlink("real/sym.json", &link).unwrap();
    ok(riegel(config).args(["vault", "add", "Sym", "--path"]).arg(&link));
    ok(riegel(config).args(["vault", "use", "Sym"]));
    std::fs::write(
        link.with_extension("yubikeys.json"),
        r#"{"salt":"","keys":[{"name":"blue","credential":"AA==","sealed":"x"}]}"#,
    )
    .unwrap();

    // Held where the app locks a linked vault: the CLI must wait for it.
    let held = riegel_core::VaultFile::lock(&target.canonicalize().unwrap()).unwrap();
    let mut add = riegel(config).args(["add", "one", "-u", "me"]).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(
        add.try_wait().unwrap().is_none(),
        "riegel add did not wait for the lock"
    );
    drop(held);
    assert!(add.wait().unwrap().success());

    assert!(
        std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(),
        "the symlink was replaced"
    );
    let list = ok(riegel(config).arg("list"));
    assert!(list.contains("one"), "{list}");
    let target_vault = VaultStore::at(target).unlock_password("pw").unwrap();
    assert_eq!(target_vault.entries().len(), 1, "the target was not written");
    assert!(ok(riegel(config).args(["yubikey", "list"])).contains("blue"));
}
