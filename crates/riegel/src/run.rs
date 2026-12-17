//! `riegel run`: gives entries to one command as environment variables, so a
//! secret reaches a program without passing through whoever typed the
//! command (e.g. a coding agent's transcript). The approval says what goes
//! to what, from which vault, where and for how long: the Keychain item
//! (Touch ID, or the Mac login password when allowed), else a YubiKey touch
//! with a window; never the master password, which would wait on a prompt.
//!
//! The vault is locked while the approval shows, so what it names is what was
//! typed: each entry must be one entry's exact name, and the command and
//! directory must show unaltered, or nothing is asked.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use clap::ValueEnum;
use riegel_core::{Otp, Vault, VaultKey};
use riegel_platform::approval::{Check, MAX_REASON, approve_first as approve};
use riegel_platform::biometric;
#[cfg(test)]
use riegel_platform::biometric::{Cancelled, NotEnrolled, Unavailable};
use riegel_platform::store::VaultStore;
use zeroize::Zeroizing;

use crate::Field;

/// After SIGTERM at the time limit, how long the command's process group has
/// before SIGKILL (short in tests, which wait for it).
#[cfg(not(test))]
const GRACE: Duration = Duration::from_secs(5);
#[cfg(test)]
const GRACE: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(50);
/// Longest command shown in the approval; a longer one goes in a script.
const MAX_COMMAND: usize = 200;
/// Where `execvp` looks when `PATH` is not set.
const DEFAULT_PATH: &str = "/usr/bin:/bin";

/// One `--env NAME=ENTRY[:FIELD]`.
#[derive(Clone)]
pub struct Var {
    name: String,
    entry: String,
    field: Field,
}

pub fn parse_env(s: &str) -> Result<Var, String> {
    let (name, rest) = s.split_once('=').ok_or("expected NAME=ENTRY[:FIELD]")?;
    let valid = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.chars().next().is_some_and(|c| !c.is_ascii_digit());
    if !valid {
        return Err(format!("{name:?} is not a variable name (letters, digits and _)"));
    }
    if matches!(name, "HOME" | "PATH") {
        return Err(format!("{name} is reserved by riegel run"));
    }
    let (entry, field) = match rest.rsplit_once(':') {
        Some((entry, field)) => (
            entry,
            Field::from_str(field, false).map_err(|_| format!("unknown field {field:?}: username, password or otp"))?,
        ),
        None => (rest, Field::Password),
    };
    if entry.is_empty() {
        return Err("no entry name".into());
    }
    Ok(Var {
        name: name.into(),
        entry: entry.into(),
        field,
    })
}

/// `<n>s`, `<n>m` or `<n>h`, n > 0.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let err = || format!("{s:?} is not <n>s, <n>m or <n>h");
    let (n, unit) = if let Some(n) = s.strip_suffix('s') {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600)
    } else {
        return Err(err());
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err());
    }
    let secs = n
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .ok_or_else(err)?;
    if secs == 0 {
        return Err(err());
    }
    Ok(Duration::from_secs(secs))
}

/// `10 minutes`, `1 hour`, `90 seconds`.
fn spoken(d: Duration) -> String {
    let s = d.as_secs();
    let (n, unit) = if s.is_multiple_of(3600) {
        (s / 3600, "hour")
    } else if s.is_multiple_of(60) {
        (s / 60, "minute")
    } else {
        (s, "second")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// An argument as a shell would need it: as is when plain, else in single
/// quotes. Two different argument lists never render the same.
fn shell_word(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        arg.into()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

/// The program as `execvp` finds it: a name with a `/` as is (against `cwd`),
/// else the first file in `path` this user may execute.
fn resolve(program: &str, path: Option<&OsStr>, cwd: &Path) -> Option<PathBuf> {
    let executable = |p: &Path| {
        let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: a plain syscall on a NUL-terminated path.
        p.is_file() && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0
    };
    if program.contains('/') {
        let p = cwd.join(program);
        return executable(&p).then_some(p);
    }
    if program.is_empty() {
        return None;
    }
    std::env::split_paths(path.unwrap_or(DEFAULT_PATH.as_ref()))
        .map(|dir| cwd.join(dir).join(program))
        .find(|p| executable(p))
}

/// The approval's reason, from parts already checked with
/// [`biometric::shown_exactly`]: `give "a" password as A, "b" otp as B from
/// the vault "Personal" to "/usr/bin/env" in "/Users/me/shop". Command time limit: 10 minutes`.
fn reason(vars: &[Var], vault: &str, command: &str, dir: &str, duration: Duration) -> String {
    let given: Vec<String> = vars
        .iter()
        .map(|v| {
            let field = v.field.to_possible_value().expect("no skipped fields");
            format!("{} {} as {}", biometric::quoted(&v.entry), field.get_name(), v.name)
        })
        .collect();
    format!(
        "give {} from the vault {} to {} in {}. Command time limit: {}",
        given.join(", "),
        biometric::quoted(vault),
        biometric::quoted(command),
        biometric::quoted(dir),
        spoken(duration)
    )
}

/// Everything shown is checked before the sheet: the program to start and
/// the reason, or the exit code and why not. Names (entries, a registered
/// `vault` name) must be [`biometric::shown_exactly`]; the command, the
/// directory and an unregistered `vault_path` [`biometric::plain_ascii`].
fn prepare(
    vars: &[Var],
    vault: Option<&str>,
    vault_path: &Path,
    command: &[String],
    duration: Duration,
) -> Result<(PathBuf, String), (i32, String)> {
    let refuse = |m: String| Err((125, m));
    for (i, v) in vars.iter().enumerate() {
        if vars[..i].iter().any(|w| w.name == v.name) {
            return refuse(format!("--env {} given twice", v.name));
        }
        if !biometric::shown_exactly(&v.entry) {
            return refuse(format!(
                "{:?}: an entry name can only be shown in the approval with letters, digits and ASCII \
                 punctuation (no \")",
                v.entry
            ));
        }
    }
    let vault = match (vault, vault_path.to_str()) {
        (Some(name), _) if biometric::shown_exactly(name) => name,
        (None, Some(path)) if biometric::plain_ascii(path) => path,
        _ => {
            return refuse(format!(
                "the vault {:?} can't be shown in the approval",
                vault.map_or_else(|| vault_path.display().to_string(), str::to_owned)
            ));
        }
    };
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(e) => return refuse(format!("no working directory: {e}")),
    };
    let Some(program) = resolve(&command[0], std::env::var_os("PATH").as_deref(), &cwd) else {
        return Err((127, format!("{:?}: no such executable", command[0])));
    };
    let words: Option<Vec<String>> = std::iter::once(program.to_str())
        .chain(command[1..].iter().map(|a| Some(a.as_str())))
        .map(|a| a.map(shell_word))
        .collect();
    let rendered = words.map(|w| w.join(" "));
    match &rendered {
        Some(r) if r.chars().count() <= MAX_COMMAND && biometric::plain_ascii(r) => {}
        _ => {
            return refuse(format!(
                "the command can't be shown in the approval (longer than {MAX_COMMAND} characters, or \
                 anything but plain ASCII, or \"): put it in a script and run that"
            ));
        }
    }
    let dir = match cwd.to_str() {
        Some(dir) if biometric::plain_ascii(dir) => dir,
        _ => return refuse(format!("the directory {cwd:?} can't be shown in the approval")),
    };
    let reason = reason(vars, vault, &rendered.expect("checked"), dir, duration);
    if reason.chars().count() > MAX_REASON {
        return refuse(format!(
            "the approval would be longer than {MAX_REASON} characters: give fewer entries, or run it \
             from a script in a shorter directory"
        ));
    }
    Ok((program, reason))
}

/// One line on stderr; never fails, even with stderr closed.
fn say(message: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "riegel run: {message}");
}

/// Approves with the first of `checks` that can ask, then runs `command`
/// with the variables: the exit code for the process (messages go to
/// stderr). A check that can't ask ([`biometric::NotEnrolled`], [`biometric::Unavailable`]) passes
/// on to the next; any other answer is final. `vault` is the vault's
/// registered name; without one its path is shown.
pub fn run(
    store: &VaultStore,
    vault: Option<&str>,
    vars: &[Var],
    command: &[String],
    duration: Duration,
    checks: &[Check],
) -> i32 {
    let (program, reason) = match prepare(vars, vault, store.path(), command, duration) {
        Ok(p) => p,
        Err((code, message)) => {
            say(message);
            return code;
        }
    };
    let key = match approve(checks, store.path(), &reason) {
        Ok(key) => key,
        Err((code, message)) => {
            say(message);
            return code;
        }
    };
    let values = match release(store, key, vars) {
        Ok(values) => values,
        Err(e) => {
            say(format!("{e:#}"));
            return 125;
        }
    };
    // Without HOME some tools (including gh) look for config in the project.
    let home = match tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
    {
        Ok(dir) => dir,
        Err(e) => {
            say(format!("cannot create a temporary home: {e}"));
            return 127;
        }
    };
    // Exactly the program shown, also as its argv[0].
    let mut cmd = Command::new(&program);
    cmd.args(&command[1..])
        .process_group(0)
        .env_clear()
        .env("HOME", home.path())
        .env("PATH", DEFAULT_PATH)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in &values {
        cmd.env(name, value.as_str());
    }
    forward_signals();
    let child = cmd.spawn();
    drop(cmd);
    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            say(format!("cannot start {}: {e}", program.display()));
            return 127;
        }
    };
    // Drain both pipes while the main thread watches the process group.
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let secrets = Arc::new(values.into_iter().map(|(_, value)| value).collect::<Vec<_>>());
    let (done, results) = mpsc::channel();
    let out = done.clone();
    let masks = secrets.clone();
    std::thread::spawn(move || {
        let _ = out.send(mask(stdout, io::stdout(), &masks));
    });
    std::thread::spawn(move || {
        let _ = done.send(mask(stderr, io::stderr(), &secrets));
    });
    let mut code = wait(child, duration);
    // An escaped descendant can keep a pipe open after the group exits.
    for _ in 0..2 {
        match results.recv_timeout(GRACE) {
            Ok(Ok(())) => continue,
            Ok(Err(e)) => say(format!("could not forward command output: {e}")),
            Err(_) => say("command output did not close; output may be incomplete"),
        }
        if code == 0 {
            code = 122;
        }
    }
    code
}

/// Mask literal values even across reads and overlapping matches. Keep only
/// a possible prefix for the next read. Output can contain arbitrary bytes.
fn mask(mut input: impl Read, mut output: impl Write, secrets: &[Zeroizing<String>]) -> io::Result<()> {
    let longest = secrets.iter().map(|s| s.len()).max().unwrap_or(0);
    let mut buf = Zeroizing::new(vec![0u8; 8192 + longest]);
    let mut pending = 0;
    let mut covered = 0;
    loop {
        let n = match input.read(&mut buf[pending..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        let end = pending + n;
        let mut start = 0;
        let mut i = 0;
        while i < end {
            let rest = &buf[i..end];
            if n != 0
                && rest.len() < longest
                && secrets
                    .iter()
                    .any(|s| s.len() > rest.len() && s.as_bytes().starts_with(rest))
            {
                break;
            }
            for secret in secrets {
                if rest.starts_with(secret.as_bytes()) {
                    if covered == 0 {
                        output.write_all(&buf[start..i])?;
                        output.write_all(b"[REDACTED]")?;
                    }
                    covered = covered.max(secret.len());
                }
            }
            i += 1;
            if covered != 0 {
                covered -= 1;
                start = i;
            }
        }
        output.write_all(&buf[start..i])?;
        output.flush()?;
        if n == 0 {
            return Ok(());
        }
        buf.copy_within(i..end, 0);
        pending = end - i;
    }
}

/// Each variable's value, from the one entry whose name is exactly the one
/// typed (as on the sheet; never by id). The vault and key are dropped on return.
fn release(store: &VaultStore, key: VaultKey, vars: &[Var]) -> Result<Vec<(String, Zeroizing<String>)>> {
    let vault = Vault::unlock_with_key(&store.load()?, key).map_err(|_| {
        anyhow::anyhow!(
            "the approved key does not match the vault — re-run `riegel biometric enable`, or remove and re-add \
                 the YubiKey"
        )
    })?;
    let mut values = Vec::new();
    for v in vars {
        let found: Vec<_> = vault.entries().iter().filter(|e| e.name == v.entry).collect();
        let e = match found.as_slice() {
            [] => {
                // One name that differs only in case is named as a hint.
                let typed = v.entry.to_lowercase();
                let like: Vec<_> = vault
                    .entries()
                    .iter()
                    .filter(|e| e.name.to_lowercase() == typed)
                    .collect();
                match like.as_slice() {
                    [e] => bail!(
                        "no entry is named exactly {:?} (did you mean {:?}? case matters; ids are not used)",
                        v.entry,
                        e.name
                    ),
                    _ => bail!(
                        "no entry is named exactly {:?} (case matters; ids are not used)",
                        v.entry
                    ),
                }
            }
            [e] => e,
            many => bail!("{} entries are named {:?}; rename all but one", many.len(), v.entry),
        };
        if vault.agent_access(e.id) != riegel_core::AgentAccess::Environment {
            bail!("environment access is off for {:?} on this device", e.name);
        }
        let value = Zeroizing::new(match v.field {
            Field::Username => e.username.clone(),
            Field::Password => e.password.clone(),
            Field::Otp => match &e.otp {
                Some(secret) => Otp::parse(secret)?.now().code,
                None => String::new(),
            },
        });
        if value.is_empty() {
            bail!("{:?} has no {} stored", v.entry, v.field.label());
        }
        values.push((v.name.clone(), value));
    }
    Ok(values)
}

static PENDING: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: libc::c_int) {
    PENDING.store(sig, Ordering::Relaxed);
}

/// SIGINT, SIGTERM, SIGHUP and SIGQUIT are noted for [`wait`] to pass on,
/// instead of ending this process and leaving the command running. The
/// command starts with default handlers again (exec resets caught signals).
fn forward_signals() {
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic.
    unsafe {
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            libc::signal(sig, handler);
        }
    }
}

/// Whether the child `pid` has exited, without reaping it: until it is
/// reaped, its pid (the process group's id) can't be reused.
fn exited(pid: libc::pid_t) -> std::io::Result<bool> {
    loop {
        // SAFETY: a zeroed siginfo_t is valid; waitid fills it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: plain syscall with a valid out pointer.
        if unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) } == 0 {
            // SAFETY: set by waitid (0 when nothing has happened yet).
            return Ok(unsafe { info.si_pid() } != 0);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Signal `sig` to the process group `pid`: whether it reached a live
/// process. Only while its leader is unreaped, so the id can't be reused.
fn signal(pid: libc::pid_t, sig: libc::c_int) -> bool {
    // SAFETY: a plain syscall on the command's own process group.
    unsafe { libc::kill(-pid, sig) == 0 }
}

/// Ends the group and the command itself (also if it moved to another
/// group): SIGTERM, then SIGKILL after [`GRACE`] unless no live process is
/// left by then; the leader is reaped last. macOS answers a group of only
/// the exited leader with an error, so that ends the wait early; where a
/// zombie still counts (Linux), the full grace time is waited.
fn stop(child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
    let pid = child.id() as libc::pid_t;
    let send = |sig| {
        signal(pid, sig);
        // SAFETY: a plain syscall on our unreaped child.
        unsafe { libc::kill(pid, sig) };
    };
    let end = Instant::now() + GRACE;
    send(libc::SIGTERM);
    while Instant::now() < end {
        if exited(pid)? && !signal(pid, 0) {
            return child.wait();
        }
        std::thread::sleep(POLL);
    }
    send(libc::SIGKILL);
    child.wait()
}

/// Waits for the command, passing on signals to its process group. When it
/// exits, the rest of its group is stopped (the grant ends with it), and
/// its exit code returned. After `duration` the group is stopped: 124.
/// When it can't be watched any more: 123, and nothing is signalled.
fn wait(mut child: Child, duration: Duration) -> i32 {
    let pid = child.id() as libc::pid_t;
    let lost = |e: std::io::Error| {
        say(format!("lost track of the command, it may still be running: {e}"));
        123
    };
    // None: too far ahead to reach.
    let deadline = Instant::now().checked_add(duration);
    loop {
        // First: an exit seen after the limit is still over it.
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        match exited(pid) {
            Ok(true) => {
                return match stop(&mut child) {
                    Ok(status) => status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
                    Err(e) => lost(e),
                };
            }
            Ok(false) => {}
            Err(e) => return lost(e),
        }
        match PENDING.swap(0, Ordering::Relaxed) {
            0 => {}
            sig => {
                signal(pid, sig);
            }
        }
        let left = deadline.map_or(POLL, |d| d.saturating_duration_since(Instant::now()));
        std::thread::sleep(POLL.min(left));
    }
    if let Err(e) = stop(&mut child) {
        return lost(e);
    }
    say(format!("time is up ({}): the command was stopped", spoken(duration)));
    124
}

#[cfg(test)]
mod tests {
    use super::*;
    use riegel_core::{EntryInput, MatchMode};
    use std::cell::Cell;
    use uuid::Uuid;

    /// An entry whose name happens to look like an id.
    const UUID_NAME: &str = "0b6a4a3e-9c1d-4e7f-8a2b-3c4d5e6f7a8b";

    fn var(s: &str) -> Var {
        parse_env(s).unwrap()
    }

    fn sh(script: &str) -> Vec<String> {
        vec!["sh".into(), "-c".into(), script.into()]
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Tests that start commands or send signals run one at a time: the
    /// signal flag is shared by the process.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn alive(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 only checks.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Waits up to 3 s for `pid` to be gone (it is reaped by init).
    fn gone(pid: libc::pid_t) -> bool {
        let end = Instant::now() + secs(3);
        while alive(pid) && Instant::now() < end {
            std::thread::sleep(POLL);
        }
        !alive(pid)
    }

    fn read_pid(path: &Path) -> libc::pid_t {
        let end = Instant::now() + secs(3);
        loop {
            if let Ok(s) = std::fs::read_to_string(path)
                && let Ok(pid) = s.trim().parse()
            {
                return pid;
            }
            assert!(Instant::now() < end, "no pid written");
            std::thread::sleep(POLL);
        }
    }

    /// A vault with `stripe-key`, `stripe-key-test`, two entries named `dup`
    /// `no-user` (empty username) and [`UUID_NAME`]; master password "pw".
    fn vault(dir: &Path) -> (VaultStore, VaultKey, Uuid) {
        let store = VaultStore::at(dir.join("v.json"));
        let mut vault = store.create("pw").unwrap();
        let mut stripe = Uuid::nil();
        for (name, username, password) in [
            ("stripe-key", "me", "sk_live"),
            ("stripe-key-test", "me", "sk_test"),
            ("dup", "a", "1"),
            ("dup", "b", "2"),
            ("no-user", "", "p"),
            ("private", "owner", "not-for-agents"),
            ("proxy", "owner", "github_pat_fixture"),
            (UUID_NAME, "u", "by_name"),
        ] {
            let input = EntryInput {
                name: name.into(),
                url: None,
                username: username.into(),
                password: password.into(),
                notes: String::new(),
                match_mode: MatchMode::Domain,
                otp: None,
            };
            let id = store
                .modify(&mut vault, |v| {
                    let id = v.add(input).id;
                    if name == "proxy" {
                        v.set_agent_access(id, riegel_core::AgentAccess::ProxyOnly)?;
                        v.bind_github_issues(id, "acme/shop")?;
                    } else if name != "private" {
                        v.set_agent_access(id, riegel_core::AgentAccess::Environment)?;
                    }
                    Ok(id)
                })
                .unwrap();
            if name == "stripe-key" {
                stripe = id;
            }
        }
        (store, vault.key().clone(), stripe)
    }

    fn which(program: &str) -> String {
        let cwd = std::env::current_dir().unwrap();
        let p = resolve(program, std::env::var_os("PATH").as_deref(), &cwd).unwrap();
        p.to_str().unwrap().into()
    }

    #[test]
    fn parses_env() {
        let v = var("K=stripe-key");
        assert_eq!((v.name.as_str(), v.entry.as_str()), ("K", "stripe-key"));
        assert!(matches!(v.field, Field::Password));
        assert!(matches!(var("U=stripe-key:username").field, Field::Username));
        assert!(matches!(var("_C2=x:otp").field, Field::Otp));
        // A name with a colon needs the field.
        assert_eq!(var("K=a:b:password").entry, "a:b");
        for bad in [
            "K",
            "=x",
            "2K=x",
            "K-1=x",
            "K=",
            "K=:password",
            "K=x:pass",
            "K=a:b",
            "HOME=x",
            "PATH=x",
        ] {
            assert!(parse_env(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_duration() {
        assert_eq!(parse_duration("30s"), Ok(secs(30)));
        assert_eq!(parse_duration("10m"), Ok(secs(600)));
        assert_eq!(parse_duration("2h"), Ok(secs(7200)));
        for bad in [
            "",
            "10",
            "m",
            "0m",
            "-1m",
            "+1m",
            "1.5h",
            "10 m",
            "1d",
            "99999999999999999999h",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(spoken(secs(600)), "10 minutes");
        assert_eq!(spoken(secs(3600)), "1 hour");
        assert_eq!(spoken(secs(90)), "90 seconds");
    }

    #[test]
    fn reason_names_each_mapping_the_vault_command_and_directory() {
        assert_eq!(
            reason(
                &[var("STRIPE_KEY=stripe-key")],
                "Personal",
                "/opt/homebrew/bin/bun run deploy",
                "~/workspace/shop",
                secs(600)
            ),
            r#"give "stripe-key" password as STRIPE_KEY from the vault "Personal" to "/opt/homebrew/bin/bun run deploy" in "~/workspace/shop". Command time limit: 10 minutes"#
        );
        assert_eq!(
            reason(&[var("A=a"), var("B=b:otp")], "/tmp/v.json", "/bin/x", "/", secs(60)),
            r#"give "a" password as A, "b" otp as B from the vault "/tmp/v.json" to "/bin/x" in "/". Command time limit: 1 minute"#
        );
        let (_, shown) = prep(
            &[var("K=stripe-key")],
            "Work",
            &["sh".into(), "-c".into(), "echo $K".into()],
            secs(30),
        )
        .unwrap();
        assert_eq!(
            shown,
            format!(
                r#"give "stripe-key" password as K from the vault "Work" to "{} -c 'echo $K'" in "{}". Command time limit: 30 seconds"#,
                which("sh"),
                std::env::current_dir().unwrap().display()
            )
        );
        // Over the whole-sheet cap, though each part fits.
        let many: Vec<Var> = (0..20).map(|i| var(&format!("V{i}=entry-{i}"))).collect();
        let e = prep(&many, "Work", &sh(":"), secs(30)).unwrap_err();
        assert_eq!(e.0, 125);
        assert!(e.1.contains(&MAX_REASON.to_string()), "{}", e.1);
        // An unregistered vault: its path, plain ASCII only.
        let (_, shown) = prepare(&[var("K=k")], None, Path::new("/tmp/v.json"), &sh(":"), secs(1)).unwrap();
        assert!(shown.contains(r#"from the vault "/tmp/v.json""#), "{shown}");
        for path in ["/tmp/Zürich/v.json", "/tmp/\u{202e}v.json"] {
            let e = prepare(&[var("K=k")], None, Path::new(path), &sh(":"), secs(1)).unwrap_err();
            assert_eq!(e.0, 125, "{path}");
        }
        let not_utf8 = std::ffi::OsStr::from_bytes(b"/tmp/\xff.json");
        let e = prepare(&[var("K=k")], None, Path::new(not_utf8), &sh(":"), secs(1)).unwrap_err();
        assert_eq!(e.0, 125);
    }

    /// [`prepare`] for a registered vault named `vault`.
    fn prep(vars: &[Var], vault: &str, command: &[String], d: Duration) -> Result<(PathBuf, String), (i32, String)> {
        prepare(vars, Some(vault), Path::new("/unused"), command, d)
    }

    #[test]
    fn command_renders_unambiguously() {
        assert_eq!(shell_word("deploy"), "deploy");
        assert_eq!(shell_word("--env=a,b:c/d.e@f%g+h"), "--env=a,b:c/d.e@f%g+h");
        assert_eq!(shell_word(""), "''");
        assert_eq!(shell_word("a b"), "'a b'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
        assert_eq!(shell_word("~"), "'~'");
        let render = |argv: &[&str]| argv.iter().map(|a| shell_word(a)).collect::<Vec<_>>().join(" ");
        assert_ne!(render(&["a b"]), render(&["a", "b"]));
        assert_ne!(render(&["a", ""]), render(&["a"]));
        assert_ne!(render(&["'a'"]), render(&["a"]));
    }

    #[test]
    fn command_that_cant_be_shown_exactly_is_refused_before_the_sheet() {
        for argv in [
            sh(&"x".repeat(MAX_COMMAND)),
            sh("echo \"hi\""),
            sh("echo hi\nrm -rf x"),
            sh("echo \u{202e}x"),
            sh("echo \u{200b}x"),
            sh("echo \u{ad}x"),
            sh("echo \u{feff}x"),
            sh("echo e\u{34f}x"),
            sh("echo Zürich"),
            sh("echo \u{5d0}\u{5d1} x"),
        ] {
            let e = prep(&[var("K=k")], "Personal", &argv, secs(1)).unwrap_err();
            assert_eq!(e.0, 125, "{argv:?}");
            assert!(e.1.contains("script"), "{}", e.1);
        }
        let e = prep(&[var("K=k")], "Personal", &["no-such-program-riegel".into()], secs(1)).unwrap_err();
        assert_eq!(e.0, 127);
        assert_eq!(prep(&[var("K=k\"")], "Personal", &sh(":"), secs(1)).unwrap_err().0, 125);
        assert_eq!(prep(&[var("K=k")], "a\"b", &sh(":"), secs(1)).unwrap_err().0, 125);
        for hidden in [
            "stripe\u{200b}-key",
            "stripe\u{2060}key",
            "\u{feff}stripe",
            "stripe\u{34f}key",
            "e\u{301}",
            "key \u{5d0}",
            "→key",
        ] {
            let entry = var(&format!("K={hidden}"));
            assert_eq!(
                prep(&[entry], "Personal", &sh(":"), secs(1)).unwrap_err().0,
                125,
                "{hidden:?}"
            );
            assert_eq!(
                prep(&[var("K=k")], hidden, &sh(":"), secs(1)).unwrap_err().0,
                125,
                "{hidden:?}"
            );
        }
        // Letters beyond ASCII are fine in names.
        assert!(prep(&[var("K=Zürich-key")], "Büro", &sh(":"), secs(1)).is_ok());
        assert_eq!(
            prep(&[var("K=a"), var("K=b")], "Personal", &sh(":"), secs(1))
                .unwrap_err()
                .0,
            125
        );
    }

    #[test]
    fn resolves_the_program_like_execvp() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let tool = bin.join("tool");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let plain = bin.join("plain");
        std::fs::write(&plain, "").unwrap();
        // Executable by others only: not by this user, the owner.
        let others = bin.join("others");
        std::fs::write(&others, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&others, std::fs::Permissions::from_mode(0o601)).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths(["/nonexistent", bin.to_str().unwrap()]).unwrap();
        assert_eq!(resolve("tool", Some(&path), dir.path()), Some(tool.clone()));
        assert_eq!(resolve("plain", Some(&path), dir.path()), None, "not executable");
        assert_eq!(resolve("others", Some(&path), dir.path()), None, "not executable by us");
        assert_eq!(
            resolve("bin/tool", None, dir.path()),
            Some(tool.clone()),
            "relative path"
        );
        assert_eq!(resolve(tool.to_str().unwrap(), None, Path::new("/")), Some(tool));
        assert_eq!(resolve("tool", None, dir.path()), None);
        assert!(resolve("sh", None, dir.path()).is_some(), "default PATH");
        // A relative PATH entry counts from the working directory.
        assert_eq!(
            resolve("tool", Some(OsStr::new("bin")), dir.path()),
            Some(dir.path().join("bin/tool"))
        );
    }

    #[test]
    fn masks_overlapping_values_across_every_read_boundary() {
        let values = ["abc", "abcdef", "efgh", "β\n!"].map(|s| Zeroizing::new(s.to_owned()));
        let bytes = b"\xffabcdefgh-abc-\xce\xb2\n!-ab";
        for i in 0..=bytes.len() {
            let mut out = Vec::new();
            mask(bytes[..i].chain(&bytes[i..]), &mut out, &values).unwrap();
            assert_eq!(out, b"\xff[REDACTED]-[REDACTED]-[REDACTED]-ab");
        }
    }

    #[test]
    fn a_broken_output_pipe_cannot_report_success() {
        if std::env::var_os("RIEGEL_TEST_BROKEN_PIPE").is_none() {
            let (reader, writer) = io::pipe().unwrap();
            drop(reader);
            let out = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "run::tests::a_broken_output_pipe_cannot_report_success",
                    "--nocapture",
                ])
                .env("RIEGEL_TEST_BROKEN_PIPE", "1")
                .stderr(writer)
                .output()
                .unwrap();
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        assert_eq!(
            run(
                &store,
                None,
                &[var("K=stripe-key")],
                &sh("echo $K >&2"),
                secs(5),
                &[&check]
            ),
            122
        );
    }

    #[test]
    fn run_filters_both_streams_and_clears_the_parent_environment() {
        // Capture the real process streams without using a real vault or hardware.
        if std::env::var_os("RIEGEL_TEST_AMBIENT").is_none() {
            let out = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "run::tests::run_filters_both_streams_and_clears_the_parent_environment",
                    "--nocapture",
                ])
                .env("RIEGEL_TEST_AMBIENT", "unrelated")
                .output()
                .unwrap();
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("out=[REDACTED]!"));
            assert!(String::from_utf8_lossy(&out.stderr).contains("err=[REDACTED]!"));
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let command = sh(
            "printf 'out=%s!' $K; printf 'err=%s!' $U >&2; test -z $RIEGEL_TEST_AMBIENT && test -d $HOME && test $PATH = /usr/bin:/bin",
        );
        assert_eq!(
            run(
                &store,
                None,
                &[var("K=stripe-key"), var("U=stripe-key:username")],
                &command,
                secs(5),
                &[&check]
            ),
            0
        );
    }

    #[test]
    fn child_gets_the_values_and_its_exit_code_is_passed_on() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let code = run(
            &store,
            Some("Test"),
            &[var("K=stripe-key"), var("U=stripe-key:username")],
            &sh(&format!(
                "test $K = sk_live && test $U = me && test $0 = {} && exit 7",
                which("sh")
            )),
            secs(30),
            &[&check],
        );
        assert_eq!(code, 7, "argv[0] is the path shown");
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &sh("exit 0"),
                secs(30),
                &[&check]
            ),
            0
        );
    }

    /// Only one entry whose name differs only in case is offered as a hint.
    #[test]
    fn a_single_case_only_match_is_hinted() {
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let message = |entry: &str| {
            format!(
                "{:#}",
                release(&store, key.clone(), &[var(&format!("K={entry}"))]).unwrap_err()
            )
        };
        assert_eq!(
            message("STRIPE-KEY"),
            r#"no entry is named exactly "STRIPE-KEY" (did you mean "stripe-key"? case matters; ids are not used)"#
        );
        // Two entries named "dup": no hint. No near name at all: none either.
        for entry in ["DUP", "stripe", "unknown"] {
            let m = message(entry);
            assert!(!m.contains("did you mean"), "{m}");
            assert!(m.contains("case matters; ids are not used"), "{m}");
        }
    }

    #[test]
    fn only_one_literal_name_is_given() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, stripe) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let marker = dir.path().join("started");
        let touch = vec!["touch".into(), marker.to_str().unwrap().into()];
        for entry in [
            "STRIPE-KEY".to_string(),   // other case
            "stripe".to_string(),       // substring of two
            "stripe-key-t".to_string(), // substring of one
            stripe.to_string(),         // id
            "dup".to_string(),          // two entries
            "unknown".to_string(),      // none
            "private".to_string(),      // no agent access
            "private:username".to_string(),
            "proxy".to_string(),
            "no-user:username".to_string(), // empty field
            "stripe-key:otp".to_string(),   // no one-time code
        ] {
            let vars = [var("OK=stripe-key"), var(&format!("K={entry}"))];
            assert_eq!(
                run(&store, Some("Test"), &vars, &touch, secs(30), &[&check]),
                125,
                "{entry}"
            );
            assert!(!marker.exists(), "{entry}: command started");
        }
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &touch,
                secs(30),
                &[&check]
            ),
            0
        );
        assert!(marker.exists());
        // An id-shaped name is a name like any other.
        let by_name = sh("test $K = by_name");
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var(&format!("K={UUID_NAME}"))],
                &by_name,
                secs(30),
                &[&check]
            ),
            0
        );
    }

    #[test]
    fn time_limit_stops_the_whole_group() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let pidfile = dir.path().join("pid");
        // The leader dies on SIGTERM; a member that ignores it must get SIGKILL.
        let script = format!(
            "(trap '' TERM; exec sleep 30) & echo $! > '{}'; wait",
            pidfile.display()
        );
        let start = Instant::now();
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &sh(&script),
                Duration::from_millis(500),
                &[&check]
            ),
            124
        );
        assert!(start.elapsed() < secs(5));
        assert!(gone(read_pid(&pidfile)), "member killed after the grace time");
    }

    #[test]
    fn time_limit_stops_a_command_that_left_its_group() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        // Joins this test's group, ignores SIGTERM: only SIGKILL to its pid ends it.
        let perl = "setpgrp(0, getpgrp(getppid())) or die; $SIG{TERM} = 'IGNORE'; sleep 30";
        let argv = vec!["perl".into(), "-e".into(), perl.into()];
        let start = Instant::now();
        let code = run(
            &store,
            Some("Test"),
            &[var("K=stripe-key")],
            &argv,
            Duration::from_millis(500),
            &[&check],
        );
        assert_eq!(code, 124);
        assert!(start.elapsed() < secs(5), "{:?}", start.elapsed());
    }

    #[test]
    fn an_exit_after_the_limit_is_a_timeout() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        // Ends 50 ms after the limit, within one poll interval of it.
        let argv = vec!["sleep".into(), "1.05".into()];
        assert_eq!(
            run(&store, Some("Test"), &[var("K=stripe-key")], &argv, secs(1), &[&check]),
            124
        );
    }

    #[test]
    fn what_the_command_leaves_behind_is_stopped_with_it() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let pidfile = dir.path().join("pid");
        let script = format!("sleep 30 & echo $! > '{}'; exit 4", pidfile.display());
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &sh(&script),
                secs(30),
                &[&check]
            ),
            4
        );
        assert!(gone(read_pid(&pidfile)));
    }

    #[test]
    fn a_member_that_ignores_sigterm_is_killed_after_the_command_exits() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let pidfile = dir.path().join("pid");
        let script = format!(
            "(trap '' TERM; exec sleep 30) & echo $! > '{}'; exit 4",
            pidfile.display()
        );
        let start = Instant::now();
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &sh(&script),
                secs(30),
                &[&check]
            ),
            4
        );
        assert!(start.elapsed() >= GRACE, "waited the grace time for it");
        assert!(gone(read_pid(&pidfile)));
    }

    /// macOS reports a group of only the exited leader as empty (elsewhere a
    /// zombie may still count, and the grace time is waited).
    #[cfg(target_os = "macos")]
    #[test]
    fn a_command_alone_in_its_group_does_not_wait_the_grace_time() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        let start = Instant::now();
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &sh("exit 3"),
                secs(30),
                &[&check]
            ),
            3
        );
        assert!(start.elapsed() < GRACE, "{:?}", start.elapsed());
    }

    #[test]
    fn signals_are_passed_on() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, key, _) = vault(dir.path());
        let check = |_: &Path, _: &str| Ok(key.clone());
        // Installed before the signal is sent, so it can't end the test process.
        forward_signals();
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            let sender = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                // SAFETY: plain syscall; the handler is installed.
                unsafe { libc::kill(libc::getpid(), sig) };
            });
            let script = format!("trap 'exit {sig}' {sig}; while :; do sleep 0.05; done");
            assert_eq!(
                run(
                    &store,
                    Some("Test"),
                    &[var("K=stripe-key")],
                    &sh(&script),
                    secs(20),
                    &[&check]
                ),
                sig
            );
            sender.join().unwrap();
        }
    }

    #[test]
    fn a_child_it_can_not_watch_is_left_alone() {
        let _s = serial();
        let child = Command::new("true").spawn().unwrap();
        // Reaped behind its back: waitid can only fail now.
        let mut status = 0;
        // SAFETY: plain syscall on our own child.
        unsafe { libc::waitpid(child.id() as libc::pid_t, &mut status, 0) };
        assert_eq!(wait(child, secs(30)), 123);
    }

    #[test]
    fn not_approved_starts_nothing() {
        let _s = serial();
        let dir = tempfile::tempdir().unwrap();
        let (store, _, _) = vault(dir.path());
        let marker = dir.path().join("started");
        let touch = vec!["touch".into(), marker.to_str().unwrap().into()];
        let checks = Cell::new(0);
        let cancel = |_: &Path, _: &str| -> Result<VaultKey> {
            checks.set(checks.get() + 1);
            Err(Cancelled("cancelled".into()).into())
        };
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &touch,
                secs(30),
                &[&cancel]
            ),
            126
        );
        let fail = |_: &Path, _: &str| -> Result<VaultKey> { bail!("authentication failed") };
        assert_eq!(
            run(&store, Some("Test"), &[var("K=stripe-key")], &touch, secs(30), &[&fail]),
            126
        );
        let off = |_: &Path, _: &str| -> Result<VaultKey> { Err(NotEnrolled("not enabled").into()) };
        assert_eq!(
            run(&store, Some("Test"), &[var("K=stripe-key")], &touch, secs(30), &[&off]),
            125
        );
        let lid = |_: &Path, _: &str| -> Result<VaultKey> { Err(Unavailable("lid closed").into()) };
        assert_eq!(
            run(&store, Some("Test"), &[var("K=stripe-key")], &touch, secs(30), &[&lid]),
            125
        );
        let wrong = |_: &Path, _: &str| Ok(Zeroizing::new([7u8; riegel_core::KEY_LENGTH]));
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &touch,
                secs(30),
                &[&wrong]
            ),
            125
        );
        assert_eq!(
            run(
                &store,
                Some("Test"),
                &[var("K=stripe-key")],
                &touch,
                secs(30),
                &[&cancel, &wrong]
            ),
            126,
            "Cancel is final"
        );
        assert_eq!(checks.get(), 2, "one check each time, no other way in");
        assert!(!marker.exists());
    }

    /// Keychain first; a YubiKey only when the Keychain can't ask; any
    /// other answer ends it there.
    #[test]
    fn approval_order() {
        let key = || Zeroizing::new([1u8; riegel_core::KEY_LENGTH]);
        let asked = std::cell::RefCell::new(Vec::new());
        let answer = |name: &'static str, a: Answer| {
            let asked = &asked;
            move |_: &Path, reason: &str| -> Result<VaultKey> {
                assert_eq!(reason, "give it");
                asked.borrow_mut().push(name);
                a()
            }
        };
        let ok = || -> Result<VaultKey> { Ok(Zeroizing::new([1u8; riegel_core::KEY_LENGTH])) };
        let off = || -> Result<VaultKey> { Err(NotEnrolled("Touch ID is not turned on for this vault").into()) };
        let lid = || -> Result<VaultKey> { Err(Unavailable("Touch ID is not available right now").into()) };
        let unplugged = || -> Result<VaultKey> { Err(Unavailable("no YubiKey is plugged in").into()) };
        let cancel = || -> Result<VaultKey> { Err(Cancelled("cancelled".into()).into()) };
        let fail = || -> Result<VaultKey> { bail!("stored key could not be read") };
        type Answer = fn() -> Result<VaultKey>;
        type Case = (Answer, Answer, Result<(), i32>, &'static [&'static str]);
        let cases: [Case; 8] = [
            (ok, ok, Ok(()), &["keychain"]),
            (off, ok, Ok(()), &["keychain", "yubikey"]),
            (lid, ok, Ok(()), &["keychain", "yubikey"]),
            (cancel, ok, Err(126), &["keychain"]),
            (fail, ok, Err(126), &["keychain"]),
            (off, cancel, Err(126), &["keychain", "yubikey"]),
            (lid, fail, Err(126), &["keychain", "yubikey"]),
            (off, unplugged, Err(125), &["keychain", "yubikey"]),
        ];
        for (i, (keychain, yubikey, expected, order)) in cases.into_iter().enumerate() {
            asked.borrow_mut().clear();
            let (k, y) = (answer("keychain", keychain), answer("yubikey", yubikey));
            let got = approve(&[&k, &y], Path::new("/v.json"), "give it");
            assert_eq!(
                got.as_ref().map(|k| **k == *key()).map_err(|e| e.0),
                expected.map(|()| true),
                "case {i}"
            );
            assert_eq!(*asked.borrow(), order, "case {i}");
        }
        // Nothing can ask: what is missing, and the two ways to fix it.
        let (k, y) = (answer("keychain", lid), answer("yubikey", unplugged));
        let (code, message) = approve(&[&k, &y], Path::new("/v.json"), "give it").unwrap_err();
        assert_eq!(code, 125);
        for part in [
            "Touch ID is not available right now",
            "no YubiKey is plugged in",
            "`riegel yubikey add`",
            "`riegel biometric enable --allow-password`",
        ] {
            assert!(message.contains(part), "{message}");
        }
    }
}
