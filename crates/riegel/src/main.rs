mod caller;
mod host;
mod qr;
#[cfg(unix)]
mod request;
#[cfg(unix)]
mod run;

use riegel_platform::biometric;
use riegel_platform::install;
use riegel_platform::store::VaultStore;
use riegel_platform::sync;

use std::io::{IsTerminal, Read, Write};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use riegel_core::passkey::Summary;
use riegel_core::{EntryInput, KdfParams, MatchMode, Membership, Otp, SyncConfig, Vault, generate_password};
use riegel_platform::pairing;
use riegel_platform::{approval, clipboard, vaults, yubikey};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "riegel", about = "Riegel password manager")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vault
    Init,
    /// Add an entry
    Add {
        name: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long, short)]
        username: String,
        /// Match only this exact host, not its subdomains
        #[arg(long)]
        exact: bool,
        /// Generate a strong password instead of asking for one
        #[arg(long)]
        generate: bool,
        /// Also ask for a one-time code (2FA) setup key or otpauth:// link
        #[arg(long)]
        otp: bool,
    },
    /// List entries
    List,
    /// Show an entry (password only with --reveal). ENTRY is a name or id.
    Show {
        entry: String,
        #[arg(long)]
        reveal: bool,
    },
    /// Print one field of an entry, or copy it (cleared after 30 s)
    Get {
        entry: String,
        #[arg(long, value_enum, default_value_t = Field::Password)]
        field: Field,
        #[arg(long)]
        copy: bool,
    },
    /// List configured proxy command templates after approval. No provider is contacted.
    #[cfg(unix)]
    Capabilities {
        /// Print a JSON array of templates.
        #[arg(long)]
        json: bool,
    },
    /// Approve one exact read for repeated use. Send run on stdin to repeat, or EOF to close.
    #[cfg(unix)]
    Session {
        /// Maximum lifetime. The broker also expires sessions after five idle minutes.
        #[arg(long = "for", value_parser = ["15m", "1h"])]
        duration: String,
        #[command(subcommand)]
        operation: request::Provider,
    },
    /// Read approved JSON fields or a GitHub issue title through the signed Mac app.
    #[cfg(unix)]
    #[command(
        subcommand,
        after_help = "HTTP usage: riegel request HOST GET /exact/path\nExample: riegel request api.cloudflare.com GET /client/v4/zones"
    )]
    Request(request::Provider),
    /// Run COMMAND with approved fields. Choose Environment for each
    /// entry in the desktop app first. Each run needs Touch ID (or the Mac
    /// login password when allowed) or a YubiKey touch. The child gets a
    /// temporary HOME, PATH=/usr/bin:/bin and the named fields. Exact values
    /// are masked in stdout and stderr. Exit codes: the
    /// command's; 122 incomplete output; 123 lost track; 124 time is up;
    /// 125 refused (nothing given); 126 not
    /// approved; 127 the command could not start
    #[cfg(unix)]
    Run {
        /// How long the command may run: <n>s, <n>m or <n>h
        #[arg(long = "for", default_value = "10m", value_parser = run::parse_duration)]
        duration: std::time::Duration,
        /// NAME=ENTRY[:FIELD]: ENTRY is an entry's exact name, FIELD username,
        /// password (default) or otp. A name with a colon needs the field
        #[arg(long = "env", required = true, value_name = "NAME=ENTRY[:FIELD]", value_parser = run::parse_env)]
        env: Vec<run::Var>,
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Set an entry's one-time code (2FA) key; leave empty to remove it
    SetOtp { entry: String },
    /// Remove an entry (restorable with `riegel undelete` until it is purged)
    Rm { entry: String },
    /// An entry's changes, newest first: time, device, fields (values only with --reveal)
    History {
        entry: String,
        #[arg(long)]
        reveal: bool,
    },
    /// Set an entry's fields back to what change N of `riegel history` set
    Restore {
        entry: String,
        #[arg(long)]
        to: usize,
    },
    /// List deleted entries that can still be restored
    Deleted,
    /// Restore a deleted entry
    Undelete { entry: String },
    /// Manage an entry's passkey
    Passkey {
        #[command(subcommand)]
        action: PasskeyCmd,
    },
    /// Set whether an entry matches subdomains (`domain`) or only its host (`exact`)
    MatchMode {
        entry: String,
        #[arg(value_parser = ["domain", "exact"])]
        mode: String,
    },
    /// Change the master password
    Passwd,
    /// Replace this device's local vault key. Protects only what is written
    /// to this file from now on: an old copy of the file still opens with the
    /// old password, and for a synced vault it also holds this device's sync
    /// key and the bucket credentials, so after a leak of a synced vault
    /// remove this device from a trusted one (`riegel sync remove-device`)
    /// and pair it again. Purely local otherwise.
    RotateKey,
    /// Sync now through S3 (end-to-end encrypted), or manage sync
    Sync {
        #[command(subcommand)]
        action: Option<SyncCmd>,
    },
    /// Manage Touch ID / Windows Hello unlock
    #[command(alias = "touchid")]
    Biometric {
        #[command(subcommand)]
        action: BiometricCmd,
    },
    /// Unlock with a YubiKey (or any FIDO2 key) — just a touch
    Yubikey {
        #[command(subcommand)]
        action: YubikeyCmd,
    },
    /// List, switch, add or forget vaults (the browser uses the active one)
    Vault {
        #[command(subcommand)]
        action: Option<VaultCmd>,
    },
    /// Register the native messaging host with installed Chromium browsers
    InstallHost {
        #[arg(long, default_value = install::EXTENSION_ID)]
        extension_id: String,
    },
    /// Internal: clears the clipboard after `get --copy` once the CLI has exited.
    #[command(hide = true)]
    ClearClipboard,
}

#[derive(Subcommand)]
enum PasskeyCmd {
    /// Remove the passkey of ENTRY (a name or id); it stays in the history
    Rm { entry: String },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// List vaults; * marks the active one
    List,
    /// Switch the active vault
    Use { name: String },
    /// Add a vault: an existing file with --path, else a new one next to the others
    Add {
        name: String,
        #[arg(long)]
        path: Option<std::path::PathBuf>,
    },
    /// Forget a vault (its file is kept)
    Remove { name: String },
}

#[derive(Subcommand)]
enum SyncCmd {
    /// Set up sync to an S3 bucket, as this vault's first device (the secret key is prompted for)
    Init {
        /// e.g. https://s3.eu-central-1.amazonaws.com
        #[arg(long)]
        endpoint: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        bucket: Option<String>,
        /// Object key prefix, e.g. `riegel/` (default: none)
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long)]
        access_key_id: Option<String>,
        /// This device's name in the device list (default: the host name)
        #[arg(long)]
        device_name: Option<String>,
    },
    /// Show the sync settings (never the secret) and this device
    Status,
    /// Pair another device: shows a one-time pairing code (10 minutes), waits
    /// for the other device's request and asks for the 6 digits it shows
    Pair {
        /// Show the pairing code as a QR code (on the terminal's alternate screen)
        #[arg(long)]
        qr: bool,
    },
    /// Join a synced vault from a pairing code made with `riegel sync pair`
    /// on one of its devices (read from a hidden prompt or stdin)
    Join {
        /// This device's name in the device list (default: the host name)
        #[arg(long)]
        name: Option<String>,
    },
    /// List the vault's devices
    Devices {
        /// Also removed devices
        #[arg(long)]
        all: bool,
    },
    /// Remove a device: a new sync key that it never gets
    RemoveDevice {
        /// Name or id (as `riegel sync devices` shows it)
        device: String,
        /// Needed to remove this device itself; turns sync off here afterwards
        #[arg(long)]
        this_device: bool,
        /// Also remove the devices and recovery kits it added (otherwise they
        /// keep their access; without --yes you are asked)
        #[arg(long)]
        with_added: bool,
        /// Don't ask for confirmation (does not remove the devices it added)
        #[arg(long)]
        yes: bool,
    },
    /// Replace the shared sync key (a new epoch for every device)
    Rotate,
    /// Create a recovery kit: a device entry whose key exists only in the
    /// printed string. As sensitive as the vault itself
    RecoveryKit {
        /// Print the kit to stdout instead of showing it on the alternate screen
        #[arg(long)]
        print: bool,
    },
    /// Create this device's vault from a recovery kit (read from a hidden prompt or stdin)
    Recover {
        /// This device's name in the device list (default: the host name)
        #[arg(long)]
        name: Option<String>,
    },
    /// Replace a damaged, rolled back or missing synced copy with this device's vault
    Repair {
        /// Don't ask for the typed confirmation
        #[arg(long)]
        yes: bool,
    },
    /// Stop syncing this vault on this device (the remote copy stays)
    Off,
}

#[derive(Subcommand)]
enum YubikeyCmd {
    /// Register the plugged-in key (touch it twice)
    Add {
        /// Label to tell keys apart, e.g. "blue" or "backup"
        #[arg(default_value = "YubiKey")]
        name: String,
    },
    List,
    Remove {
        name: String,
    },
    /// Unlock with the key once to verify the setup
    Test,
}

#[derive(Clone, Copy, ValueEnum)]
enum Field {
    Username,
    Password,
    /// The current one-time code
    Otp,
}

impl Field {
    fn label(self) -> &'static str {
        match self {
            Field::Username => "username",
            Field::Password => "password",
            Field::Otp => "one-time code",
        }
    }
}

#[derive(Subcommand)]
enum BiometricCmd {
    Enable {
        /// macOS: the Mac login password works too, e.g. with the lid closed.
        /// Anyone who knows it can then open this vault on this Mac
        #[arg(long)]
        allow_password: bool,
    },
    Disable,
    /// Unlock biometrically once to verify the setup
    Test,
}

fn main() -> Result<()> {
    // Browsers launch the host with the caller origin as first argument.
    if std::env::args()
        .nth(1)
        .is_some_and(|a| a.starts_with("chrome-extension://"))
    {
        return host::run();
    }

    // No arguments (e.g. launched from Finder): open the vault manager.
    if std::env::args_os().len() == 1 {
        riegel_desktop::launch(
            #[cfg(target_os = "macos")]
            request::send,
        );
        return Ok(());
    }

    let cmd = Cli::parse().cmd;
    // Only the broker resolves the active vault for requests.
    #[cfg(unix)]
    {
        let finish = |name: &str, result: Result<(), (i32, &str)>| {
            if let Err((code, message)) = result {
                eprintln!("riegel {name}: {message}");
                std::process::exit(code);
            }
            Ok(())
        };
        match cmd {
            Cmd::Request(operation) => return finish("request", request::execute(operation).map(|s| println!("{s}"))),
            Cmd::Capabilities { json } => {
                return finish("capabilities", request::capabilities(json).map(|s| println!("{s}")));
            }
            Cmd::Session { duration, operation } => return finish("session", request::session(&duration, operation)),
            _ => {}
        }
    }

    let store = VaultStore::open()?;
    let path = store.path();
    match cmd {
        Cmd::Init => {
            // Checked again under the lock by `create`; this just avoids the prompts.
            if store.exists() {
                bail!("vault already exists at {}", path.display());
            }
            store.create(&new_password()?)?;
            println!("Created {}", path.display());
        }
        Cmd::Add {
            name,
            url,
            username,
            exact,
            generate,
            otp,
        } => {
            let mut vault = unlock(&store)?;
            let password = if generate {
                generate_password(20, true)?
            } else {
                prompt("Entry password: ")?
            };
            let input = EntryInput {
                name,
                url,
                username,
                password: password.to_string(),
                notes: String::new(),
                match_mode: if exact { MatchMode::Exact } else { MatchMode::Domain },
                otp: if otp {
                    Some(otp_prompt()?.to_string()).filter(|s| !s.is_empty())
                } else {
                    None
                },
            };
            let id = store.modify(&mut vault, |v| Ok(v.add(input).id))?;
            println!("{id}");
            if generate {
                eprintln!("Generated a 20-character password — `riegel get {id} --copy` to use it");
            }
            auto_sync(&store, &vault);
        }
        Cmd::List => {
            for e in unlock(&store)?.entries() {
                let exact = if e.match_mode == MatchMode::Exact {
                    " (exact)"
                } else {
                    ""
                };
                let passkey = if e.passkey.is_some() { " (passkey)" } else { "" };
                println!(
                    "{}  {}  {}  {}{exact}{passkey}",
                    e.id,
                    e.name,
                    e.username,
                    e.url.as_deref().unwrap_or("")
                );
            }
        }
        Cmd::Show { entry, reveal } => {
            let vault = if reveal {
                unlock_for(&store, &search_reason("show the password", &entry))?
            } else {
                unlock(&store)?
            };
            let e = vault.get(pick(&vault, &entry)?)?;
            if reveal {
                require_raw_access(&vault, e.id)?;
            }
            println!(
                "name:     {}\nurl:      {}\nusername: {}",
                e.name,
                e.url.as_deref().unwrap_or(""),
                e.username
            );
            if reveal {
                println!("password: {}", e.password);
            }
            if e.otp.is_some() {
                println!("2fa:      one-time code set (`riegel get {} --field otp`)", e.id);
            }
            if let Some(p) = &e.passkey {
                println!("passkey:  {}", Summary::of(p).text());
            }
        }
        Cmd::Get { entry, field, copy } => {
            let what = format!("{} the {}", if copy { "copy" } else { "read" }, field.label());
            let vault = unlock_for(&store, &search_reason(&what, &entry))?;
            let e = vault.get(pick(&vault, &entry)?)?;
            require_raw_access(&vault, e.id)?;
            let (what, value) = match field {
                Field::Username => ("username", Zeroizing::new(e.username.clone())),
                Field::Password => ("password", Zeroizing::new(e.password.clone())),
                Field::Otp => match &e.otp {
                    Some(secret) => ("one-time code", Zeroizing::new(Otp::parse(secret)?.now().code)),
                    None => ("one-time code", Zeroizing::new(String::new())),
                },
            };
            if value.is_empty() {
                bail!("{} has no {what} stored", e.name);
            }
            if copy {
                copy_secret(&value)?;
                eprintln!(
                    "Copied {what} for {} — clears in {} s",
                    e.name,
                    clipboard::CLEAR_AFTER.as_secs()
                );
            } else {
                println!("{}", *value);
            }
        }
        #[cfg(unix)]
        Cmd::Request(_) | Cmd::Capabilities { .. } | Cmd::Session { .. } => {
            unreachable!("handled before opening a vault")
        }
        #[cfg(unix)]
        Cmd::Run { duration, env, command } => {
            // Its registered name, else (`RIEGEL_VAULT`) its path is shown.
            let vault = vaults::name_of(path);
            let code = run::run(
                &store,
                vault.as_deref(),
                &env,
                &command,
                duration,
                &[&approval::approve_keychain, &approval::approve_yubikey],
            );
            std::process::exit(code);
        }
        Cmd::SetOtp { entry } => {
            let mut vault = unlock(&store)?;
            let id = pick(&vault, &entry)?;
            let secret = Some(otp_prompt()?.to_string()).filter(|s| !s.is_empty());
            let removed = secret.is_none();
            store.modify(&mut vault, |v| Ok(v.set_otp(id, secret)?))?;
            println!(
                "{}",
                if removed {
                    "One-time code removed"
                } else {
                    "One-time code set"
                }
            );
            auto_sync(&store, &vault);
        }
        Cmd::Rm { entry } => {
            let mut vault = unlock(&store)?;
            let id = pick(&vault, &entry)?;
            let removed = store.modify(&mut vault, |v| Ok(v.remove(id)?))?;
            println!("Removed {}", removed.name);
            auto_sync(&store, &vault);
        }
        Cmd::History { entry, reveal } => {
            let vault = if reveal {
                unlock_for(&store, &search_reason("show the past values", &entry))?
            } else {
                unlock(&store)?
            };
            let id = pick_any(&vault, &entry)?;
            if reveal {
                require_raw_access(&vault, id)?;
            }
            for (n, item) in vault.history(id)?.iter().enumerate() {
                let mut flags = Vec::new();
                if item.concurrent {
                    flags.push("concurrent");
                }
                if item.superseded && !item.concurrent {
                    flags.push("older");
                }
                if item.set_aside {
                    flags.push("set aside");
                }
                let flags = if flags.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", flags.join(", "))
                };
                println!(
                    "{:>3}  {}  {}  {}{flags}",
                    n + 1,
                    time(item.time),
                    device_label(&vault, item.device),
                    item.fields.join(", ")
                );
                if reveal {
                    for (k, v) in &item.values.0 {
                        println!("       {k}: {v}");
                    }
                }
            }
        }
        Cmd::Restore { entry, to } => {
            let mut vault = unlock(&store)?;
            let id = pick_any(&vault, &entry)?;
            let history = vault.history(id)?;
            let item = to
                .checked_sub(1)
                .and_then(|i| history.get(i))
                .with_context(|| format!("no change {to} in the history (1–{})", history.len()))?;
            let op = item.op;
            let target = store.modify(&mut vault, |v| Ok(v.restore(id, op)?))?;
            if target == id {
                println!("Restored change {to}");
            } else {
                println!(
                    "Change {to} restored as a new entry {target}: the original entry was purged and can't come back"
                );
            }
            auto_sync(&store, &vault);
        }
        Cmd::Deleted => {
            for d in unlock(&store)?.deleted()? {
                println!("{}  {}  deleted {}", d.entry.id, d.entry.name, time(d.deleted_at));
            }
        }
        Cmd::Undelete { entry } => {
            let mut vault = unlock(&store)?;
            let deleted = vault.deleted()?;
            let q = entry.to_lowercase();
            let found: Vec<_> = deleted
                .iter()
                .filter(|d| d.entry.id.to_string() == entry || d.entry.name.to_lowercase() == q)
                .collect();
            let id = match found.as_slice() {
                [] => bail!("no deleted entry matches {entry:?} (see `riegel deleted`)"),
                [d] => d.entry.id,
                _ => bail!(
                    "{} deleted entries match {entry:?}, use an id (see `riegel deleted`)",
                    found.len()
                ),
            };
            store.modify(&mut vault, |v| Ok(v.undelete(id)?))?;
            println!("Restored {}", vault.get(id)?.name);
            auto_sync(&store, &vault);
        }
        Cmd::Passkey {
            action: PasskeyCmd::Rm { entry },
        } => {
            let mut vault = unlock(&store)?;
            let e = vault.get(pick(&vault, &entry)?)?.clone();
            let Some(passkey) = &e.passkey else {
                bail!("{} has no passkey", e.name);
            };
            eprintln!("{}: {}", e.name, Summary::of(passkey).text());
            confirm("Remove it? It stays in the history. [y/N] ")?;
            store.modify(&mut vault, |v| Ok(v.remove_passkey(e.id)?))?;
            println!("Passkey removed from {}", e.name);
            auto_sync(&store, &vault);
        }
        Cmd::MatchMode { entry, mode } => {
            let mode = if mode == "exact" {
                MatchMode::Exact
            } else {
                MatchMode::Domain
            };
            let mut vault = unlock(&store)?;
            let id = pick(&vault, &entry)?;
            store.modify(&mut vault, |v| Ok(v.set_match_mode(id, mode)?))?;
            auto_sync(&store, &vault);
        }
        Cmd::Passwd => {
            let master = prompt("Master password: ")?;
            let new = new_password()?;
            modify(&store, &master, |v| Ok(v.change_password(&new, KdfParams::new())?))?;
            println!("Master password changed");
        }
        Cmd::RotateKey => {
            let master = prompt("Master password: ")?;
            modify(&store, &master, |v| Ok(v.rotate_key(&master, KdfParams::new())?))?;
            println!("Local vault key rotated (sync and other devices are not affected).");
            if store.unlock_password(&master).is_ok_and(|v| v.sync_config().is_some()) {
                println!(
                    "Note: an old copy of this file still opens with the old password and holds this device's \
                     sync key and the bucket credentials. If one leaked, remove this device on a trusted one \
                     (`riegel sync remove-device`), pair it again, and replace the bucket's access key."
                );
            }
            // The stored biometric/YubiKey keys are the old one and can't unlock anymore.
            match biometric::remove(path) {
                Ok(()) => println!("Biometric unlock was reset — run `riegel biometric enable` again."),
                Err(e) => eprintln!("warning: could not reset biometric unlock: {e:#}"),
            }
            if !yubikey::registered(path).is_empty() {
                match yubikey::clear(path) {
                    Ok(()) => println!("YubiKeys were removed — run `riegel yubikey add` again."),
                    Err(e) => eprintln!("warning: could not remove YubiKeys: {e:#}"),
                }
            }
        }
        Cmd::Sync { action: None } => {
            let mut vault = unlock(&store)?;
            let summary = sync::sync(&store, vault.key()).map_err(advise)?;
            let what = match (summary.pulled, summary.pushed) {
                (false, false) => "Up to date",
                (true, false) => "Pulled changes",
                (false, true) => "Pushed changes",
                (true, true) => "Pulled and pushed changes",
            };
            println!("{}{what}", vault_label(&store));
            // Shown once.
            for notice in store.modify(&mut vault, |v| Ok(v.take_notices()))? {
                println!("Note: {notice}");
            }
            // `modify` reloaded the vault as the sync left it.
            warn_old_keys(&vault);
        }
        Cmd::Sync { action: Some(action) } => sync_cmd(&store, action)?,
        Cmd::Biometric { action } => match action {
            BiometricCmd::Enable { allow_password } => {
                let vault = store.unlock_password(&prompt("Master password: ")?)?;
                biometric::store(path, vault.key(), allow_password)?;
                println!("Biometric unlock enabled");
                if allow_password {
                    eprintln!("warning: anyone who knows the Mac login password can now open this vault on this Mac.");
                }
            }
            BiometricCmd::Disable => {
                biometric::remove(path)?;
                println!("Biometric unlock disabled");
            }
            BiometricCmd::Test => {
                let reason = format!("{} to test biometric unlock", biometric::unlock_reason(path));
                let vault = store.unlock_biometric(&reason)?;
                println!("OK — {} entries", vault.entries().len());
            }
        },
        Cmd::Vault { action } => match action.unwrap_or(VaultCmd::List) {
            VaultCmd::List => {
                let active = vaults::active()?;
                for v in vaults::list()? {
                    let mark = if v == active { "*" } else { " " };
                    let missing = if v.path.exists() { "" } else { "  (not created yet)" };
                    println!("{mark} {}  {}{missing}", v.name, v.path.display());
                }
            }
            VaultCmd::Use { name } => {
                vaults::set_active(&name)?;
                println!("Switched to {name:?}");
            }
            VaultCmd::Add { name, path } => {
                let path = match path {
                    Some(p) => std::path::absolute(p)?,
                    None => vaults::default_path_for(&name)?,
                };
                let v = vaults::add(&name, &path)?;
                println!("Added {:?} at {}", v.name, v.path.display());
                if !v.path.exists() {
                    println!(
                        "Create it with `riegel vault use {0:?}` and `riegel init` (or `riegel sync join` / `recover`), or in the app.",
                        v.name
                    );
                }
            }
            VaultCmd::Remove { name } => {
                vaults::remove(&name)?;
                println!("Forgot {name:?} (the file is still there)");
            }
        },
        Cmd::Yubikey { action } => match action {
            YubikeyCmd::Add { name } => {
                if !yubikey::present() {
                    bail!("no YubiKey found — plug it in");
                }
                let vault = store.unlock_password(&prompt("Master password: ")?)?;
                eprintln!("Touch your YubiKey (twice)…");
                if let Err(e) = yubikey::add(path, vault.key(), &name, None) {
                    // Some keys with a FIDO PIN set won't create credentials without it.
                    if !format!("{e:#}").contains("PIN_REQUIRED") {
                        return Err(e);
                    }
                    eprintln!("This YubiKey wants its FIDO PIN to register (unlocking won't).");
                    let pin = prompt("YubiKey PIN (Enter to give up): ")?;
                    if pin.is_empty() {
                        bail!("YubiKey not added");
                    }
                    eprintln!("Touch your YubiKey (twice)…");
                    yubikey::add(path, vault.key(), &name, Some(&pin))?;
                }
                println!("YubiKey {name:?} added");
            }
            YubikeyCmd::List => {
                for name in yubikey::registered(path) {
                    println!("{name}");
                }
            }
            YubikeyCmd::Remove { name } => {
                yubikey::remove(path, &name)?;
                println!("YubiKey {name:?} removed");
            }
            YubikeyCmd::Test => {
                if yubikey::registered(path).is_empty() {
                    bail!("no YubiKey registered — run `riegel yubikey add`");
                }
                let reason = format!("{} to test YubiKey unlock", biometric::unlock_reason(path));
                let vault = open_with_yubikey(&store, &reason)?;
                println!("OK — {} entries", vault.entries().len());
            }
        },
        Cmd::InstallHost { extension_id } => {
            let written = install::install(&extension_id)?;
            if written.is_empty() {
                bail!("no supported browser found");
            }
            for p in written {
                println!("{}", p.display());
            }
        }
        Cmd::ClearClipboard => {
            let mut hash = [0u8; 32];
            std::io::stdin().read_exact(&mut hash)?;
            std::thread::sleep(clipboard::CLEAR_AFTER);
            clipboard::clear_if(|t| Sha256::digest(t).as_slice() == hash);
        }
    }
    Ok(())
}

fn sync_cmd(store: &VaultStore, action: SyncCmd) -> Result<()> {
    match action {
        SyncCmd::Init {
            endpoint,
            region,
            bucket,
            prefix,
            access_key_id,
            device_name,
        } => {
            let mut vault = unlock(store)?;
            if vault.sync_config().is_some() {
                bail!("sync is already set up — `riegel sync off` first to change it");
            }
            let config = SyncConfig {
                endpoint: arg_or_ask(endpoint, "S3 endpoint URL: ")?,
                region: arg_or_ask(region, "Region [us-east-1]: ")
                    .map(|r| if r.is_empty() { "us-east-1".into() } else { r })?,
                bucket: arg_or_ask(bucket, "Bucket: ")?,
                prefix: arg_or_ask(prefix, "Key prefix (optional): ")?,
                access_key_id: arg_or_ask(access_key_id, "Access key ID: ")?,
                secret_access_key: prompt("Secret access key: ")?.to_string(),
            };
            config.validate()?;
            eprintln!("Checking the bucket…");
            let name = device_name.unwrap_or_else(sync::default_device_name);
            sync::init(store, &mut vault, config, &name)?;
            println!("Sync enabled. To add another device: `riegel sync pair` here, then `riegel sync join` there.");
        }
        SyncCmd::Status => {
            let vault = unlock(store)?;
            match vault.sync_config() {
                None => println!("{}Sync is off", vault_label(store)),
                Some(c) => {
                    println!(
                        "{}endpoint: {}\nregion:   {}\nbucket:   {}\nprefix:   {}\nvault id: {}",
                        vault_name(store).map_or_else(String::new, |n| format!("vault:    {n}\n")),
                        c.endpoint,
                        c.region,
                        c.bucket,
                        c.prefix,
                        vault.vault_id()
                    );
                    match vault.membership() {
                        Membership::Member { device_id, epoch } => {
                            let name = vault
                                .devices()
                                .iter()
                                .find(|d| d.id == device_id)
                                .map(|d| d.name.as_str());
                            println!("device:   {} ({device_id})\nepoch:    {epoch}", name.unwrap_or("?"));
                        }
                        _ => println!("device:   none yet (synced with a version 2 key; the next sync upgrades it)"),
                    }
                    for notice in vault.notices() {
                        println!("note:     {notice}");
                    }
                }
            }
            // Also without sync: a purge can set changes aside too.
            if !vault.set_aside().is_empty() {
                println!(
                    "set aside: {} changes removed from the vault, restorable with `riegel history <entry>` and `riegel restore`:",
                    vault.set_aside().len()
                );
                for (id, name) in vault.set_aside_entries()? {
                    println!("  {id}  {name}");
                }
            }
        }
        SyncCmd::Pair { qr } => {
            if qr {
                qr::require_terminal()?;
            }
            let reason = match vaults::name_of(store.path()) {
                Some(name) if biometric::shown_exactly(&name) => {
                    format!("pair a new device with the vault {}", biometric::quoted(&name))
                }
                _ => "pair a new device with the vault".into(),
            };
            let vault = unlock_for(store, &reason)?;
            let key = vault.key().clone();
            eprintln!("Syncing first…");
            let mut offer = pairing::create_offer(store, &key).map_err(advise)?;
            let result = run_pairing(store, &key, &mut offer, qr);
            if result.is_err() {
                offer.cancel();
            }
            result?;
        }
        SyncCmd::Join { name } => {
            if store.exists() {
                bail!(
                    "{}a vault already exists at {} — move it away first, or join into a new vault: \
                     `riegel vault add <name>`, `riegel vault use <name>`, then `riegel sync join`",
                    vault_label(store),
                    store.path().display()
                );
            }
            let text = read_secret_line("Pairing code (riegel-pair-1.…): ")?;
            // Chosen before the request: once the approval is picked up, a
            // failed prompt would leave a device the vault can't reach.
            eprintln!("Choose a master password for this device.");
            let password = new_password()?;
            let name = name.unwrap_or_else(sync::default_device_name);
            let join = pairing::submit_request(&text, &name)?;
            let code = join.code();
            eprintln!(
                "Request sent as {name:?}. On the other device, type this code: {} {}",
                &code[..3],
                &code[3..]
            );
            eprintln!("Waiting for approval…");
            let response = pairing::await_response(&join, std::time::Duration::from_secs(2))?;
            eprintln!(
                "Approved{}.",
                response
                    .vault_name
                    .as_ref()
                    .map_or_else(String::new, |n| format!(" (vault {n:?})"))
            );
            let vault = pairing::finish(store, &join, &response, &password, KdfParams::new())?;
            if let Err(e) = pairing::acknowledge(&join, &response) {
                eprintln!("warning: joined, but the other device can't be told ({e:#}); it reports that after a while");
            }
            println!("{}Joined. Created {}", vault_label(store), store.path().display());
            auto_sync(store, &vault);
        }
        SyncCmd::Devices { all } => {
            let vault = unlock(store)?;
            if vault.devices().is_empty() {
                bail!("this vault has no devices yet (sync is off, or not upgraded yet: run `riegel sync`)");
            }
            let me = vault.device_id();
            for d in vault.devices().iter().filter(|d| all || !d.is_removed()) {
                let mark = if Some(d.id) == me { "  (this device)" } else { "" };
                let removed = d
                    .removed_at
                    .map_or_else(String::new, |t| format!("  removed {}", date(t)));
                let old_key = if d.is_removed() || d.is_post_quantum() {
                    ""
                } else {
                    "  (key not quantum-safe)"
                };
                println!(
                    "{}  {}  added {}{removed}{mark}{old_key}",
                    d.id,
                    d.name,
                    date(d.added_at)
                );
            }
        }
        SyncCmd::RemoveDevice {
            device,
            this_device,
            with_added,
            yes,
        } => {
            let vault = unlock(store)?;
            let found: Vec<_> = vault
                .devices()
                .iter()
                .filter(|d| !d.is_removed() && (d.id.to_string() == device || d.name.eq_ignore_ascii_case(&device)))
                .collect();
            let target = match found.as_slice() {
                [] => bail!("no device matches {device:?} (see `riegel sync devices`)"),
                [d] => (*d).clone(),
                many => bail!(
                    "{} devices are named {device:?}; use the id:\n{}",
                    many.len(),
                    many.iter()
                        .map(|d| format!("  {}  {}", d.id, d.name))
                        .collect::<Vec<_>>()
                        .join("\n")
                ),
            };
            let key = vault.key().clone();
            drop(vault);
            let removed = loop {
                eprintln!("Checking the latest device list…");
                let plan = sync::plan_removal(store, &key, target.id).map_err(advise)?;
                eprintln!(
                    "Removing {:?}: it can no longer read anything synced afterwards; every other device switches \
                     to a new key on its next sync.",
                    plan.target.name
                );
                // First what goes with it, then the full list of who keeps access.
                let mut also = with_added;
                if !plan.added.is_empty() {
                    eprintln!("Added through it (this is a hint: the device that adds an entry writes it):");
                    for d in &plan.added {
                        eprintln!("  {}  {}  added {}", d.id, d.name, date(d.added_at));
                    }
                    if !yes && !with_added {
                        eprint!("Remove these with it? [y/N] ");
                        let mut answer = String::new();
                        std::io::stdin().read_line(&mut answer)?;
                        also = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
                    }
                }
                eprintln!("These devices keep access:");
                let kept = plan.remaining.iter().chain(plan.added.iter().filter(|_| !also));
                for d in kept {
                    eprintln!("  {}  {}  added {}", d.id, d.name, date(d.added_at));
                }
                eprintln!("The removed device keeps the bucket's access key until you replace it at the provider.");
                if !yes {
                    confirm(if also {
                        "Remove them? [y/N] "
                    } else {
                        "Remove it? [y/N] "
                    })?;
                }
                match sync::execute_removal(store, &key, &plan, also, this_device) {
                    Err(e) if e.is::<sync::RemovalChanged>() && !yes => eprintln!("{e}"),
                    Err(e) => return Err(advise(e)),
                    Ok(removed) => break (removed, plan, also),
                }
            };
            let (removed, plan, also) = removed;
            for d in &removed {
                println!("Removed {:?}.", d.name);
            }
            if !also && !plan.added.is_empty() {
                println!(
                    "Kept {} device(s) added through it (see above); remove them with `riegel sync remove-device`.",
                    plan.added.len()
                );
            }
            if plan.this_device {
                println!("This was this device: sync is now off here. The vault stays on this device.");
            } else {
                println!(
                    "Note: it still has its old copy, and with the bucket's access key it can still delete or \
                     overwrite the synced copy. To cut it off completely, replace the bucket's access key and \
                     re-create any recovery kit made before this removal."
                );
            }
        }
        SyncCmd::Rotate => {
            let vault = unlock(store)?;
            let epoch = sync::rotate(store, vault.key(), &[]).map_err(advise)?;
            println!("New sync key (epoch {epoch}). The other devices switch to it on their next sync.");
        }
        SyncCmd::RecoveryKit { print } => {
            if !print {
                qr::require_terminal()?;
            }
            // Deliberately the master password: the kit opens the whole vault.
            let vault = store.unlock_password(&prompt("Master password: ")?)?;
            let kit = pairing::create_recovery_kit(store, vault.key()).map_err(advise)?;
            if print {
                eprintln!(
                    "warning: this recovery kit opens the whole vault (with the bucket's access key): keep it as safe \
                     as the vault. Remove it with `riegel sync remove-device \"Recovery kit\"`."
                );
                println!("{}", *kit);
            } else {
                qr::show_kit(&kit)?;
                println!("Recovery kit created. Remove it any time with `riegel sync remove-device \"Recovery kit\"`.");
            }
        }
        SyncCmd::Recover { name } => {
            if store.exists() {
                bail!(
                    "{}a vault already exists at {} — recover into a new vault: `riegel vault add <name>`, \
                     `riegel vault use <name>`, then `riegel sync recover`",
                    vault_label(store),
                    store.path().display()
                );
            }
            let kit = read_secret_line("Recovery kit (riegel-recovery-…): ")?;
            riegel_core::pairing::RecoveryKit::decode(&kit)?;
            eprintln!("Choose a master password for this device.");
            let password = new_password()?;
            let name = name.unwrap_or_else(sync::default_device_name);
            pairing::recover(store, &kit, &password, KdfParams::new(), &name).map_err(|e| {
                // No vault here yet: "this vault stays usable" would be wrong.
                if matches!(
                    sync::Problem::of(&e),
                    sync::Problem::CannotOpen | sync::Problem::Removed
                ) {
                    e.context(
                        "this recovery kit no longer opens the vault: it was removed, or the synced copy is damaged",
                    )
                } else {
                    advise(e)
                }
            })?;
            println!(
                "{}Recovered into {} as a new device {name:?}. The kit stays valid until you remove it.",
                vault_label(store),
                store.path().display()
            );
        }
        SyncCmd::Repair { yes } => {
            let vault = unlock(store)?;
            let key = vault.key().clone();
            drop(vault);
            let plan = sync::repair_check(store, &key).map_err(advise)?;
            let what = match plan.case {
                sync::RepairCase::Missing => "is missing",
                sync::RepairCase::Unreadable => {
                    "can't be read with this access key (missing, or no permission); repair only creates one, it \
                     never overwrites"
                }
                sync::RepairCase::Rollback => "is older than this device's (rolled back)",
                sync::RepairCase::Damaged => "is damaged or failed verification",
            };
            eprintln!(
                "The synced copy {what}. Repair replaces it with this device's vault under a new sync key.\n\
                 Other devices that are still in this device's list accept it on their next sync and merge \
                 their own entries into it; changes that only existed in the bad copy are lost. A device whose \
                 own copy is newer than this one's may then report a damaged copy and has to be paired again."
            );
            eprintln!("These devices get the new key:");
            for d in &plan.devices {
                eprintln!("  {}  added {}", d.name, date(d.added_at));
            }
            eprintln!(
                "If one of them was removed on another device and this device has not seen that yet (a damaged \
                 copy can hide it), it gets access again: then repair from a device that saw the removal."
            );
            if !yes {
                eprint!("Type \"repair\" to continue: ");
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                if answer.trim() != "repair" {
                    bail!("not repaired");
                }
            }
            let epoch = sync::repair(store, &key, &plan).map_err(|e| {
                if e.is::<sync::RepairChanged>() {
                    e.context("run `riegel sync repair` again to see what it would do now")
                } else {
                    e
                }
            })?;
            println!("Synced copy replaced (epoch {epoch}).");
        }
        SyncCmd::Off => {
            let mut vault = unlock(store)?;
            sync::disable(store, &mut vault)?;
            println!(
                "{}Sync is off. The remote copy was left in place; remove this device from the list on another \
                 device (`riegel sync remove-device`).",
                vault_label(store)
            );
        }
    }
    Ok(())
}

/// E's side of `riegel sync pair`: show the offer, wait for the request,
/// ask for the code (3 attempts), approve, wait for the pickup.
fn run_pairing(
    store: &VaultStore,
    key: &riegel_core::VaultKey,
    offer: &mut pairing::PairingOffer,
    qr: bool,
) -> Result<()> {
    let poll = std::time::Duration::from_secs(2);
    let request = if qr {
        let mut found = None;
        let text = zeroize::Zeroizing::new(offer.text().to_string());
        qr::show_until(&text, &mut || {
            found = pairing::fetch_request(offer)?;
            Ok(found.is_some())
        })?;
        match found {
            Some(r) => r,
            None => bail!("pairing cancelled"),
        }
    } else {
        eprintln!(
            "On the other device run `riegel sync join` and paste this pairing code (valid 10 minutes, once; it \
             contains no vault key or S3 secret):"
        );
        println!("{}", offer.text());
        eprintln!("Waiting for the other device…");
        loop {
            if let Some(r) = pairing::fetch_request(offer)? {
                break r;
            }
            std::thread::sleep(poll);
        }
    };
    eprintln!("Pairing request from {:?}.", request.name);
    loop {
        eprint!("Type the 6-digit code shown on {:?} (Enter to refuse): ", request.name);
        let mut typed = String::new();
        std::io::stdin().read_line(&mut typed)?;
        if typed.trim().is_empty() {
            offer.refuse()?;
            // Time for the other device to read the refusal before the cleanup.
            std::thread::sleep(std::time::Duration::from_secs(5));
            bail!("pairing refused");
        }
        match pairing::approve(store, key, offer, &typed) {
            Ok(device) => {
                eprintln!("Added {:?}. Waiting for it to finish…", device.name);
                break;
            }
            Err(e) if matches!(e.downcast_ref(), Some(pairing::PairingError::WrongCode { left }) if *left > 0) => {
                eprintln!("{e}");
            }
            Err(e) if matches!(e.downcast_ref(), Some(pairing::PairingError::WrongCode { left: 0 })) => {
                // The other device was told; give it time to read that.
                std::thread::sleep(std::time::Duration::from_secs(5));
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    match pairing::await_pickup(offer, poll)? {
        pairing::Pickup::Joined => println!("Paired."),
        pairing::Pickup::Unconfirmed => println!(
            "Approved, but whether it joined can't be confirmed (the bucket doesn't say); check `riegel sync devices` \
             and its sync on the other device."
        ),
        _ => println!(
            "Approved, but the other device did not pick up the answer in time; remove it again if it never shows up."
        ),
    }
    Ok(())
}

/// Adds what to do to sync errors that need a decision.
fn advise(e: anyhow::Error) -> anyhow::Error {
    use sync::Problem;
    let hint = match Problem::of(&e) {
        Problem::RemoteDamaged | Problem::Rollback | Problem::RemoteMissing | Problem::RemoteTooLarge => {
            "keep this vault. If you are sure this device has the good copy, `riegel sync repair` replaces the synced one"
        }
        Problem::NeedsPairing => {
            "on an up-to-date device run `riegel sync pair`, here `riegel sync join` into a new vault \
             (`riegel vault add`, `riegel vault use`); this vault stays usable meanwhile"
        }
        Problem::CannotOpen | Problem::Removed => {
            "this vault stays usable here; to sync again, pair this device anew from a device of the vault"
        }
        _ => return e,
    };
    e.context(hint)
}

/// Unix seconds → `2026-11-20 14:03` (UTC).
fn time(secs: u64) -> String {
    format!("{} {:02}:{:02}", date(secs * 1000), secs / 3600 % 24, secs / 60 % 60)
}

/// A device's name for the history: from the device list, else short id.
fn device_label(vault: &Vault, id: Uuid) -> String {
    if id.is_nil() {
        return "converted".into();
    }
    if id == vault.log_device() {
        return "this device".into();
    }
    vault
        .devices()
        .iter()
        .find(|d| d.id == id)
        .map_or_else(|| id.to_string()[..8].to_owned(), |d| d.name.clone())
}

/// An entry by name or id, also a deleted one or one that exists only in
/// the set-aside store.
fn pick_any(vault: &Vault, query: &str) -> Result<Uuid> {
    if let Ok(id) = pick(vault, query) {
        return Ok(id);
    }
    let q = query.to_lowercase();
    let mut found: Vec<Uuid> = vault
        .deleted()?
        .iter()
        .filter(|d| d.entry.id.to_string() == query || d.entry.name.to_lowercase() == q)
        .map(|d| d.entry.id)
        .collect();
    for (id, name) in vault.set_aside_entries()? {
        if (id.to_string() == query || name.to_lowercase() == q) && !found.contains(&id) {
            found.push(id);
        }
    }
    match found.as_slice() {
        [id] => Ok(*id),
        [] => bail!("no entry matches {query:?} (`riegel sync status` lists set-aside entries)"),
        _ => bail!("{} entries match {query:?}, use an id", found.len()),
    }
}

/// Unix ms → `2026-11-20`.
fn date(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A visible y/N question; anything but y/yes cancels.
fn confirm(question: &str) -> Result<()> {
    eprint!("{question}");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        bail!("cancelled");
    }
    Ok(())
}

/// After a change: sync if set up. Never fails the command.
fn auto_sync(store: &VaultStore, vault: &Vault) {
    if vault.sync_config().is_some()
        && let Err(e) = sync::sync(store, vault.key())
    {
        eprintln!("warning: {}sync failed: {e:#}", vault_label(store));
    }
}

/// `"Business: "` when several vaults are registered, so sync messages say
/// which vault they are about; else empty.
fn vault_label(store: &VaultStore) -> String {
    vault_name(store).map_or_else(String::new, |n| format!("{n}: "))
}

/// The registered name of `store`'s vault, only when there are several.
fn vault_name(store: &VaultStore) -> Option<String> {
    vaults::list().ok().filter(|l| l.len() > 1)?;
    vaults::name_of(store.path())
}

/// A pairing code or recovery kit, from a hidden prompt or piped stdin, never argv.
fn read_secret_line(label: &str) -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return Ok(Zeroizing::new(rpassword::prompt_password(label)?));
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

/// The flag's value, else a visible prompt (for non-secret settings).
fn arg_or_ask(value: Option<String>, label: &str) -> Result<String> {
    if let Some(v) = value {
        return Ok(v);
    }
    eprint!("{label}");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// `read the password of the entry matching "q"`: the search is resolved
/// after the unlock, so the sheet can't name an entry. A query the sheet
/// can't show exactly is left out: `read the password of an entry`.
fn search_reason(what: &str, query: &str) -> String {
    if biometric::shown_exactly(query) {
        format!("{what} of the entry matching {}", biometric::quoted(query))
    } else {
        format!("{what} of an entry")
    }
}

/// [`unlock_for`] with `unlock the vault "<name>"` on the Touch ID sheet.
fn unlock(store: &VaultStore) -> Result<Vault> {
    unlock_for(store, &biometric::unlock_reason(store.path()))
}

/// Touch ID / Windows Hello (`reason` on the sheet, see [`biometric::load`];
/// the Mac login password when the item allows it), then a plugged-in
/// YubiKey with `reason` in a window, else the master password.
fn unlock_for(store: &VaultStore, reason: &str) -> Result<Vault> {
    // Debug builds: scripted tests answer with RIEGEL_PASSWORD and must not
    // touch the Keychain or a plugged-in key.
    #[cfg(debug_assertions)]
    if std::env::var_os("RIEGEL_PASSWORD").is_some() {
        return store.unlock_password(&prompt("Master password: ")?);
    }
    // Not enabled, not usable now, cancelled or not set up for this vault:
    // fall back quietly.
    if approval::keychain_item(store.path())
        && let Ok(vault) = store.unlock_biometric(reason)
    {
        return Ok(vault);
    }
    if yubikey::available(store.path()) {
        match open_with_yubikey(store, reason) {
            Ok(vault) => return Ok(vault),
            Err(e) => eprintln!("{e:#}"),
        }
    }
    store.unlock_password(&prompt("Master password: ")?)
}

fn require_raw_access(vault: &Vault, id: Uuid) -> Result<()> {
    if vault.agent_access(id) == riegel_core::AgentAccess::ProxyOnly {
        bail!("proxy-only entry: use `riegel request` for approved operations");
    }
    Ok(())
}

/// A touch on a registered YubiKey, with `reason` in the approval window.
fn open_with_yubikey(store: &VaultStore, reason: &str) -> Result<Vault> {
    let key = approval::yubikey(store.path(), reason)?;
    Vault::unlock_with_key(&store.load()?, key)
        .context("YubiKey key does not match the vault — remove and re-add it with `riegel yubikey`")
}

/// Resolves a user-typed name or id to one entry, asking which one when
/// several match (only on a terminal; scripts get an error instead).
fn pick(vault: &Vault, query: &str) -> Result<Uuid> {
    let found = vault.find(query);
    let line = |e: &riegel_core::Entry| format!("{}  {}  {}", e.name, e.username, e.url.as_deref().unwrap_or(""));
    match found.as_slice() {
        [] => bail!("no entry matches {query:?}"),
        [e] => Ok(e.id),
        many if !std::io::stdin().is_terminal() => {
            let list: Vec<_> = many.iter().map(|e| format!("  {}  {}", e.id, line(e))).collect();
            bail!(
                "{} entries match {query:?}, use an id:\n{}",
                many.len(),
                list.join("\n")
            )
        }
        many => {
            for (i, e) in many.iter().enumerate() {
                eprintln!("{:>3}) {}", i + 1, line(e));
            }
            eprint!("Which one? ");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            let n: usize = answer.trim().parse().context("not a number")?;
            Ok(many.get(n.wrapping_sub(1)).context("no such choice")?.id)
        }
    }
}

/// Copies `value` and leaves a detached `riegel clear-clipboard` behind that
/// clears it after `CLEAR_AFTER`, unless something else was copied meanwhile.
/// The child only gets a hash, over stdin, so the secret never shows in `ps`.
fn copy_secret(value: &str) -> Result<()> {
    clipboard::set_secret(value)?;
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.arg("clear-clipboard")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // Own process group, so Ctrl-C in the shell doesn't kill the timer.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn().context("starting clipboard timer")?;
    child
        .stdin
        .take()
        .context("no stdin")?
        .write_all(&Sha256::digest(value))?;
    Ok(())
}

/// Unlock, then change and save under the vault lock. Prompt before calling,
/// so the lock isn't held while waiting for input.
fn modify<T>(store: &VaultStore, master: &str, f: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
    store.modify(&mut store.unlock_password(master)?, f)
}

/// Hidden, like a password: the setup key is as secret as one.
fn otp_prompt() -> Result<Zeroizing<String>> {
    let s = Zeroizing::new(
        prompt("One-time code setup key or otpauth:// link: ")?
            .trim()
            .to_string(),
    );
    if !s.is_empty() {
        Otp::parse(&s)?;
    }
    Ok(s)
}

fn new_password() -> Result<Zeroizing<String>> {
    let password = prompt("New master password: ")?;
    if *password != *prompt("Repeat: ")? {
        bail!("passwords do not match");
    }
    Ok(password)
}

fn prompt(label: &str) -> Result<Zeroizing<String>> {
    // Debug builds only: RIEGEL_PASSWORD answers every prompt, for scripted tests.
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("RIEGEL_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(label)?))
}

/// After a sync: the members whose key a quantum computer could break.
/// Devices replace theirs on their next sync with this version; recovery
/// kits only by being made again.
fn warn_old_keys(vault: &riegel_core::Vault) {
    let old: Vec<_> = vault
        .devices()
        .iter()
        .filter(|d| !d.is_removed() && !d.is_post_quantum())
        .collect();
    if old.is_empty() {
        return;
    }
    let names = old.iter().map(|d| d.name.as_str()).collect::<Vec<_>>().join(", ");
    eprintln!(
        "note: not quantum-safe yet: {names}. A device switches on its next sync with this version of Riegel (or remove it)."
    );
    if old.iter().any(|d| d.is_recovery_kit()) {
        eprintln!(
            "      For a recovery kit: make a new one (`riegel sync recovery-kit`), then remove the old one (`riegel sync remove-device`)."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_search_is_not_shown_as_an_entry() {
        assert_eq!(
            search_reason("read the password", "stripe"),
            r#"read the password of the entry matching "stripe""#
        );
        for query in ["str\"ipe", "stri\u{200b}pe", "stripe\n"] {
            assert_eq!(
                search_reason("read the password", query),
                "read the password of an entry"
            );
        }
    }
}
