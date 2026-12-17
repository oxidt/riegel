//! The list of known vaults and which one is active. The active vault is what
//! the CLI and the browser extension use; the desktop app switches it.
//!
//! Stored in `<config dir>/vaults.json`. Without that file there is one
//! vault, "Personal", at the default path. A relative path in the file is
//! relative to the config dir (the iPhone app writes them that way: its
//! container moves when the app is reinstalled or updated).

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultRef {
    pub name: String,
    pub path: PathBuf,
}

/// How the desktop app draws a vault, as chosen there: ids of a symbol and a
/// colour. `None`, or an id the app doesn't know: its default (the name's
/// first letter, a colour from the name). Only this device, never synced.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Icon {
    #[serde(rename = "icon", default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// A registry entry: the vault and its icon, side by side in one object.
#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    #[serde(flatten)]
    vault: VaultRef,
    #[serde(flatten)]
    icon: Icon,
}

impl From<VaultRef> for Entry {
    fn from(vault: VaultRef) -> Self {
        Self {
            vault,
            icon: Icon::default(),
        }
    }
}

impl std::ops::Deref for Entry {
    type Target = VaultRef;
    fn deref(&self) -> &VaultRef {
        &self.vault
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Registry {
    active: String,
    vaults: Vec<Entry>,
    /// The vault the desktop app last unlocked directly: a hint for which
    /// unlock screen it shows first, nothing more (see [`opener`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opener: Option<String>,
}

/// Set by an embedding app (the iPhone app, through `riegel-ffi`) at start-up.
static CONFIG_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Makes [`config_dir`] return `dir` for the rest of the process, instead of
/// looking at the environment. Apps call it once at start-up; tests may
/// call it again to switch directories.
pub fn set_config_dir(dir: PathBuf) {
    *CONFIG_DIR.write().unwrap_or_else(|e| e.into_inner()) = Some(dir);
}

/// The directory set by [`set_config_dir`], else `$RIEGEL_CONFIG_DIR`, else
/// `<data dir>/riegel`. Default vaults live here too.
pub fn config_dir() -> Result<PathBuf> {
    if let Some(p) = CONFIG_DIR.read().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok(p);
    }
    if let Some(p) = std::env::var_os("RIEGEL_CONFIG_DIR") {
        // Absolute, so paths built from it are never resolved against it twice.
        return Ok(std::path::absolute(p)?);
    }
    Ok(dirs::data_dir().context("no data directory")?.join("riegel"))
}

fn registry_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("vaults.json"))
}

fn read() -> Result<Registry> {
    match std::fs::read(registry_path()?) {
        Ok(bytes) => {
            let reg: Registry = serde_json::from_slice(&bytes).context("reading vaults.json")?;
            if reg.vaults.is_empty() {
                bail!("vaults.json lists no vaults");
            }
            Ok(reg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let path = config_dir()?.join("vault.json");
            Ok(Registry {
                active: "Personal".into(),
                vaults: vec![Entry::from(VaultRef {
                    name: "Personal".into(),
                    path,
                })],
                opener: None,
            })
        }
        Err(e) => Err(e.into()),
    }
}

/// Exclusive cross-process lock for a read-modify-write of the registry
/// (`vaults.json.lock`, next to it), released on drop: every writer takes
/// it, so no process writes back a registry that misses another's change.
fn lock() -> Result<std::fs::File> {
    let dir = config_dir()?;
    std::fs::create_dir_all(&dir)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("vaults.json.lock"))?;
    file.lock()?;
    Ok(file)
}

/// Call under [`lock`]. An opener hint whose vault is no longer registered
/// is dropped, so a name registered again later never inherits it.
fn write(reg: &Registry) -> Result<()> {
    if let Some(o) = &reg.opener
        && !reg.vaults.iter().any(|v| v.name == *o)
    {
        let mut reg = reg.clone();
        reg.opener = None;
        return write(&reg);
    }
    let path = registry_path()?;
    let dir = path.parent().context("no config dir")?;
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut tmp, &serde_json::to_vec_pretty(reg)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| e.error)?;
    Ok(())
}

/// `path` as stored, made absolute against the config dir if it is relative.
fn resolve(path: &Path) -> Result<PathBuf> {
    Ok(if path.is_relative() {
        config_dir()?.join(path)
    } else {
        path.to_owned()
    })
}

fn resolved(v: &VaultRef) -> Result<VaultRef> {
    Ok(VaultRef {
        name: v.name.clone(),
        path: resolve(&v.path)?,
    })
}

pub fn list() -> Result<Vec<VaultRef>> {
    read()?.vaults.iter().map(|v| resolved(v)).collect()
}

pub fn active() -> Result<VaultRef> {
    let reg = read()?;
    let found = reg.vaults.iter().find(|v| v.name == reg.active).or(reg.vaults.first());
    resolved(found.expect("registry is never empty"))
}

pub fn set_active(name: &str) -> Result<()> {
    let _lock = lock()?;
    let mut reg = read()?;
    if !reg.vaults.iter().any(|v| v.name == name) {
        bail!("no vault named {name:?}");
    }
    reg.active = name.to_owned();
    write(&reg)
}

/// The vault the desktop app unlocked directly last (the one that opens the
/// vaults it links), for its unlock screen; else the active one. It grants
/// nothing: the CLI and the browser use [`active`].
pub fn opener() -> Result<VaultRef> {
    let reg = read()?;
    let found = reg
        .opener
        .as_deref()
        .and_then(|n| reg.vaults.iter().find(|v| v.name == n));
    // A regular file only: never a directory, or a FIFO that would block.
    match found.map(|v| resolved(v)).transpose()? {
        Some(v) if std::fs::metadata(&v.path).is_ok_and(|m| m.is_file()) => Ok(v),
        _ => active(),
    }
}

/// Every vault with its icon (see [`Icon`]).
pub fn icons() -> Result<Vec<(VaultRef, Icon)>> {
    read()?
        .vaults
        .iter()
        .map(|e| Ok((resolved(e)?, e.icon.clone())))
        .collect()
}

/// Sets the icon of the vault `name` (`Icon::default()`: back to its default).
pub fn set_icon(name: &str, icon: Icon) -> Result<()> {
    let _lock = lock()?;
    let mut reg = read()?;
    let entry = reg
        .vaults
        .iter_mut()
        .find(|v| v.name == name)
        .with_context(|| format!("no vault named {name:?}"))?;
    entry.icon = icon;
    write(&reg)
}

/// Makes `to` active again, but only while `now` still is (nothing else
/// changed the active vault meanwhile); whether it did.
pub fn set_active_if(now: &str, to: &str) -> Result<bool> {
    let _lock = lock()?;
    let mut reg = read()?;
    if reg.active != now || !reg.vaults.iter().any(|v| v.name == to) {
        return Ok(false);
    }
    reg.active = to.to_owned();
    write(&reg)?;
    Ok(true)
}

pub fn set_opener(name: &str) -> Result<()> {
    let _lock = lock()?;
    let mut reg = read()?;
    if reg.opener.as_deref() != Some(name) {
        reg.opener = Some(name.to_owned());
        write(&reg)?;
    }
    Ok(())
}

/// Refuses `path` as a vault when it is the registry itself: saving one
/// would overwrite the other.
pub fn refuse_registry_path(path: &Path) -> Result<()> {
    // Without a config dir there is no registry to collide with.
    let Ok(registry) = registry_path() else {
        return Ok(());
    };
    // Through symlinked directories too (e.g. /var and /private/var), also
    // ones that don't exist yet: the nearest existing ancestor resolved,
    // the rest appended.
    let real = |p: &Path| -> Option<PathBuf> {
        let p = std::path::absolute(p).ok()?;
        let mut missing = Vec::new();
        let mut at = p.as_path();
        loop {
            if let Ok(found) = at.canonicalize() {
                return Some(missing.iter().rev().fold(found, |path, part| path.join(part)));
            }
            missing.push(at.file_name()?);
            at = at.parent()?;
        }
    };
    let same = riegel_core::same_file(path, &registry)
        || matches!((real(path), real(&registry)), (Some(a), Some(b)) if riegel_core::same_file(&a, &b));
    if same {
        bail!("{} is the list of vaults itself; choose another file", path.display());
    }
    Ok(())
}

/// Adds a vault (file may not exist yet) without switching to it.
pub fn add(name: &str, path: &Path) -> Result<VaultRef> {
    let name = name.trim();
    if name.is_empty() {
        bail!("vault name must not be empty");
    }
    // As the registry will resolve it (relative: to the config dir).
    refuse_registry_path(&resolve(path)?)?;
    let _lock = lock()?;
    let mut reg = read()?;
    if reg.vaults.iter().any(|v| v.name.eq_ignore_ascii_case(name)) {
        bail!("a vault named {name:?} already exists");
    }
    if reg.vaults.iter().any(|v| resolve(&v.path).is_ok_and(|p| p == path)) {
        bail!("{} is already in the list", path.display());
    }
    let v = VaultRef {
        name: name.to_owned(),
        path: path.to_owned(),
    };
    reg.vaults.push(v.clone().into());
    write(&reg)?;
    Ok(v)
}

/// The registered name of the vault at `path` (also the implicit "Personal").
pub fn name_of(path: &Path) -> Option<String> {
    list().ok()?.into_iter().find(|v| v.path == path).map(|v| v.name)
}

/// Where a new vault called `name` goes by default: next to the others.
pub fn default_path_for(name: &str) -> Result<PathBuf> {
    let slug: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        bail!("vault name needs a letter or digit");
    }
    // `vaults.json` is the registry and `vault.json` the default vault: a
    // vault named "Vaults" or "Vault" must not land on either.
    let slug = match slug {
        "vaults" | "vault" => format!("{slug}-2"),
        s => s.to_string(),
    };
    Ok(config_dir()?.join(format!("{slug}.json")))
}

/// For apps that only show vaults whose file exists (the iPhone app): adds
/// `name` at `path` and makes it active. Registered vaults whose file does
/// not exist, like the implicit "Personal" placeholder, are dropped first, so
/// they never block a name.
pub fn add_existing_active(name: &str, path: &Path) -> Result<VaultRef> {
    let name = name.trim();
    if name.is_empty() {
        bail!("vault name must not be empty");
    }
    // Relative when inside the config dir, so the registry survives the
    // directory moving. Checked as the registry will resolve what it stores.
    let stored = path
        .strip_prefix(config_dir()?)
        .map_or_else(|_| path.to_owned(), Path::to_owned);
    refuse_registry_path(&resolve(&stored)?)?;
    let _lock = lock()?;
    let mut reg = read()?;
    reg.vaults
        .retain(|v| resolve(&v.path).is_ok_and(|p| p.exists() && p != path));
    if reg.vaults.iter().any(|v| v.name.eq_ignore_ascii_case(name)) {
        bail!("a vault named {name:?} already exists");
    }
    reg.vaults.push(Entry::from(VaultRef {
        name: name.to_owned(),
        path: stored,
    }));
    reg.active = name.to_owned();
    write(&reg)?;
    Ok(VaultRef {
        name: name.to_owned(),
        path: path.to_owned(),
    })
}

/// For apps that only show vaults whose file exists: forgets `name` even if
/// it is active (then the first remaining vault becomes active). Forgetting
/// the last one deletes `vaults.json`. The vault file is not touched.
pub fn forget(name: &str) -> Result<VaultRef> {
    let _lock = lock()?;
    let mut reg = read()?;
    let idx = reg
        .vaults
        .iter()
        .position(|v| v.name == name)
        .with_context(|| format!("no vault named {name:?}"))?;
    let gone = resolved(&reg.vaults.remove(idx))?;
    if reg.vaults.is_empty() {
        match std::fs::remove_file(registry_path()?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => return Ok(gone),
        }
    }
    if reg.active == name {
        reg.active = reg.vaults[0].name.clone();
    }
    write(&reg)?;
    Ok(gone)
}

/// Forgets a vault (the file stays). The active one can't be removed.
pub fn remove(name: &str) -> Result<()> {
    let _lock = lock()?;
    let mut reg = read()?;
    if reg.active == name {
        bail!("{name:?} is the active vault — switch to another one first");
    }
    let before = reg.vaults.len();
    reg.vaults.retain(|v| v.name != name);
    if reg.vaults.len() == before {
        bail!("no vault named {name:?}");
    }
    write(&reg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry is process-wide; tests that use it take turns.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The registry's own path is never a vault: not added, not created.
    #[test]
    fn the_registry_path_is_refused_as_a_vault() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        set_config_dir(dir.path().to_owned());
        let registry = dir.path().join("vaults.json");
        assert!(add("Work", &registry).is_err());
        assert!(add_existing_active("Work", &registry).is_err());
        // Also spelled through a symlinked directory.
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(dir.path(), &link).unwrap();
            assert!(add("Work", &link.join("vaults.json")).is_err());
        }
        assert!(crate::store::VaultStore::at(registry.clone()).create("pw").is_err());
        assert!(!registry.exists(), "nothing written there");
        assert!(add("Work", &dir.path().join("work.json")).is_ok());
    }

    /// Also when the config dir does not exist yet (behind a symlinked
    /// directory), and for a relative name, which the registry resolves
    /// against the config dir, not the working directory.
    #[test]
    fn the_registry_path_is_refused_before_the_config_dir_exists_and_relative() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("not-yet").join("riegel");
        set_config_dir(config.clone());
        assert!(add("Work", Path::new("vaults.json")).is_err(), "relative");
        assert!(add_existing_active("Work", Path::new("vaults.json")).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(dir.path(), &link).unwrap();
            let spelled = link.join("not-yet").join("riegel").join("vaults.json");
            assert!(add("Work", &spelled).is_err(), "via the symlink");
            assert!(crate::store::VaultStore::at(spelled).create("pw").is_err());
        }
        assert!(!config.exists(), "nothing written");
    }

    #[test]
    fn registry_round_trip() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: only this test reads RIEGEL_CONFIG_DIR.
        unsafe { std::env::set_var("RIEGEL_CONFIG_DIR", dir.path()) };
        *CONFIG_DIR.write().unwrap() = None;

        // No file yet: one implicit vault.
        assert_eq!(active().unwrap().name, "Personal");
        assert_eq!(active().unwrap().path, dir.path().join("vault.json"));

        let work = add("Work", &default_path_for("Work").unwrap()).unwrap();
        assert_eq!(work.path, dir.path().join("work.json"));
        // Never the registry or the default vault's file.
        assert_eq!(default_path_for("Vaults").unwrap(), dir.path().join("vaults-2.json"));
        assert_eq!(default_path_for(" vault ").unwrap(), dir.path().join("vault-2.json"));
        assert!(
            add("work", &dir.path().join("x.json")).is_err(),
            "names are unique, ignoring case"
        );
        assert_eq!(active().unwrap().name, "Personal", "adding doesn't switch");

        set_active("Work").unwrap();
        assert_eq!(active().unwrap(), work);
        assert!(remove("Work").is_err(), "can't remove the active vault");
        remove("Personal").unwrap();
        assert_eq!(list().unwrap(), [work]);
    }

    /// The opener is a hint for the app's unlock screen: kept through other
    /// changes, never the active vault, and gone or missing means active.
    #[test]
    fn the_opener_hint_is_kept_and_falls_back_to_active() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        set_config_dir(dir.path().to_owned());
        let personal = active().unwrap();
        let work = add("Work", &default_path_for("Work").unwrap()).unwrap();
        std::fs::write(&work.path, "{}").unwrap();
        assert_eq!(opener().unwrap(), personal, "none yet: the active one");

        set_opener("Work").unwrap();
        add("Home", &default_path_for("Home").unwrap()).unwrap();
        set_active("Home").unwrap();
        assert_eq!(opener().unwrap(), work, "kept through other writes");
        assert_eq!(active().unwrap().name, "Home", "the active vault is separate");

        std::fs::remove_file(&work.path).unwrap();
        assert_eq!(opener().unwrap().name, "Home", "its file gone: the active one");
        std::fs::create_dir(&work.path).unwrap();
        assert_eq!(opener().unwrap().name, "Home", "not a regular file: the active one");
        std::fs::remove_dir(&work.path).unwrap();
        std::fs::write(&work.path, "{}").unwrap();
        assert_eq!(opener().unwrap(), work);

        // Forgotten, then the name registered again elsewhere: no hint.
        remove("Work").unwrap();
        assert_eq!(opener().unwrap().name, "Home", "forgotten: the active one");
        let other = dir.path().join("other.json");
        std::fs::write(&other, "{}").unwrap();
        add("Work", &other).unwrap();
        assert_eq!(opener().unwrap().name, "Home", "the hint went with the registration");

        // Undo of a switch: only while nothing else changed the active vault.
        assert!(set_active_if("Home", "Personal").unwrap());
        assert!(!set_active_if("Home", "Work").unwrap());
        assert_eq!(active().unwrap().name, "Personal");
    }

    /// The icon sits next to the name in `vaults.json`, survives other
    /// writes, and is kept as written (the app decides what it knows).
    #[test]
    fn icons_round_trip_next_to_the_name() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        set_config_dir(dir.path().to_owned());
        add("Work", &dir.path().join("work.json")).unwrap();
        let chosen = Icon {
            symbol: Some("briefcase".into()),
            color: Some("from-a-newer-build".into()),
        };
        set_icon("Work", chosen.clone()).unwrap();
        set_active("Work").unwrap();
        add("Home", &dir.path().join("home.json")).unwrap();
        let all = icons().unwrap();
        assert_eq!(all[0].1, Icon::default(), "Personal: none chosen");
        assert_eq!(all[1], (list().unwrap()[1].clone(), chosen));

        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("vaults.json")).unwrap()).unwrap();
        let work = &json["vaults"][1];
        assert_eq!(
            (work["name"].as_str(), work["icon"].as_str()),
            (Some("Work"), Some("briefcase"))
        );
        assert!(json["vaults"][0].get("icon").is_none(), "no fields for the default");

        set_icon("Work", Icon::default()).unwrap();
        assert_eq!(icons().unwrap()[1].1, Icon::default());
        assert!(set_icon("Nope", Icon::default()).is_err());
    }

    /// Writers in parallel (as the app and the CLI can be): every change
    /// lands, none is written over by a stale copy.
    #[test]
    fn concurrent_registry_writers_lose_nothing() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        set_config_dir(dir.path().to_owned());
        add("Seed", &dir.path().join("seed.json")).unwrap();
        std::thread::scope(|s| {
            for t in 0..4 {
                let dir = dir.path().to_owned();
                s.spawn(move || {
                    for i in 0..10 {
                        let name = format!("v{t}-{i}");
                        add(&name, &dir.join(format!("{name}.json"))).unwrap();
                        set_opener(&name).unwrap();
                    }
                });
            }
        });
        assert_eq!(list().unwrap().len(), 2 + 40);
    }

    /// A relative config dir set by an app: the path inside it is stored
    /// relative, and the check sees the same path the registry will.
    #[test]
    fn the_registry_path_is_refused_with_a_relative_config_dir() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::Builder::new().prefix("riegel-rel-").tempdir_in(".").unwrap();
        let relative = PathBuf::from(dir.path().file_name().unwrap());
        set_config_dir(relative.clone());
        assert!(add_existing_active("Work", &relative.join("vaults.json")).is_err());
        assert!(!relative.join("vaults.json").exists());
    }

    #[test]
    fn relative_config_dir_from_the_environment() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::Builder::new().prefix("riegel-rel-").tempdir_in(".").unwrap();
        let relative = PathBuf::from(dir.path().file_name().unwrap());
        // SAFETY: only these serialized tests read RIEGEL_CONFIG_DIR.
        unsafe { std::env::set_var("RIEGEL_CONFIG_DIR", &relative) };
        *CONFIG_DIR.write().unwrap() = None;
        let abs = std::path::absolute(&relative).unwrap();
        assert_eq!(active().unwrap().path, abs.join("vault.json"));
        let work = add("Work", &default_path_for("Work").unwrap()).unwrap();
        assert_eq!(work.path, abs.join("work.json"));
        assert_eq!(list().unwrap()[1].path, abs.join("work.json"));
    }

    #[test]
    fn override_wins_and_existing_only_helpers() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        set_config_dir(dir.path().to_owned());
        assert_eq!(config_dir().unwrap(), dir.path());

        // The implicit "Personal" has no file: it doesn't block the name.
        let personal = default_path_for("Personal").unwrap();
        std::fs::write(&personal, b"{}").unwrap();
        add_existing_active("Personal", &personal).unwrap();
        assert_eq!(
            list().unwrap(),
            [VaultRef {
                name: "Personal".into(),
                path: personal.clone()
            }]
        );
        let work = default_path_for("Work").unwrap();
        assert!(
            add_existing_active("work", &work).is_ok(),
            "the new vault itself may not exist yet"
        );
        assert_eq!(active().unwrap().name, "work");
        std::fs::write(&work, b"{}").unwrap();
        assert!(add_existing_active("PERSONAL", &dir.path().join("x.json")).is_err());

        // Stored relative to the config dir: the whole directory can move.
        let raw = std::fs::read_to_string(dir.path().join("vaults.json")).unwrap();
        assert!(
            raw.contains("\"work.json\"") && !raw.contains(dir.path().to_str().unwrap()),
            "{raw}"
        );
        let moved = tempfile::tempdir().unwrap();
        for f in ["vaults.json", "personal.json", "work.json"] {
            std::fs::rename(dir.path().join(f), moved.path().join(f)).unwrap();
        }
        set_config_dir(moved.path().to_owned());
        assert_eq!(
            active().unwrap(),
            VaultRef {
                name: "work".into(),
                path: moved.path().join("work.json")
            }
        );
        assert_eq!(list().unwrap()[0].path, moved.path().join("personal.json"));
        let dir = moved;
        let work = dir.path().join("work.json");

        // Forgetting the active one switches; the last one resets the registry.
        forget("work").unwrap();
        assert_eq!(active().unwrap().name, "Personal");
        assert!(work.exists(), "files are left alone");
        forget("Personal").unwrap();
        assert!(!dir.path().join("vaults.json").exists());
        assert!(forget("nope").is_err());

        *CONFIG_DIR.write().unwrap() = None;
    }
}
