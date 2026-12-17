//! Debug builds only (the module is compiled out of release builds): run the
//! app against a sandbox and drive it from a script, to look at its states
//! without clicking through them. Set with `RIEGEL_CONFIG_DIR` pointing at a
//! temp dir and `RIEGEL_DEV_NO_HARDWARE=1` (no Touch ID, no YubiKey).
//!
//! - `RIEGEL_DEV_PASSWORD_FILE`: unlock the vault at launch with the password
//!   in this file (keep it in a private temp dir).
//! - `RIEGEL_DEV_WINDOW`: initial window size, e.g. `640x420`.
//! - `RIEGEL_DEV_SCRIPT`: a file of commands, one per line, run after launch:
//!   `sleep <ms>`, `wait <text>` (until the page shows it), `gone <text>`,
//!   `click <text>` (a button by its text, title or label), `fill <field> = <value>`
//!   (by id, placeholder or label; `<value>` may be `<file:PATH>` to read a secret
//!   from a file), `key <name>` (e.g. `Escape`), `dump <name>` (writes the page
//!   with its field values to `$RIEGEL_DEV_OUT/<name>.html`), `await <name>`
//!   (until `$RIEGEL_DEV_OUT/<name>.go` exists: the driving shell script's turn),
//!   `modal` (fails unless the open dialog holds the focus and every focusable
//!   element outside it is inert, so Tab can't leave it), `close` (closes the window
//!   like its close button: on macOS it only hides), `quit`. Lines starting with `#` are comments. A failing command ends the
//!   app with a message on stderr and in `$RIEGEL_DEV_OUT/error.txt`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use dioxus::prelude::*;
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(30);

/// The launch password, once per process (not again after locking).
pub fn take_password() -> Option<Zeroizing<String>> {
    static TAKEN: AtomicBool = AtomicBool::new(false);
    let path = std::env::var_os("RIEGEL_DEV_PASSWORD_FILE")?;
    if TAKEN.swap(true, Ordering::Relaxed) {
        return None;
    }
    match std::fs::read_to_string(&path) {
        Ok(pw) => Some(Zeroizing::new(pw.trim_end_matches(['\r', '\n']).to_owned())),
        Err(e) => {
            eprintln!("dev: RIEGEL_DEV_PASSWORD_FILE: {e}");
            None
        }
    }
}

/// `RIEGEL_DEV_WINDOW=640x420`
pub fn window_size() -> Option<(f64, f64)> {
    let v = std::env::var("RIEGEL_DEV_WINDOW").ok()?;
    let (w, h) = v.split_once('x')?;
    Some((w.trim().parse().ok()?, h.trim().parse().ok()?))
}

/// Starts the `RIEGEL_DEV_SCRIPT`, if set. Call once from the root component.
pub fn run_script() {
    let Some(path) = std::env::var_os("RIEGEL_DEV_SCRIPT") else {
        return;
    };
    spawn(async move {
        if let Err(e) = script(PathBuf::from(path)).await {
            eprintln!("dev: script failed: {e:#}");
            if let Ok(out) = out_dir() {
                let _ = std::fs::write(out.join("error.txt"), format!("{e:#}\n"));
            }
            std::process::exit(1);
        }
    });
}

fn out_dir() -> Result<PathBuf> {
    Ok(std::env::var_os("RIEGEL_DEV_OUT")
        .context("RIEGEL_DEV_OUT is not set")?
        .into())
}

async fn script(path: PathBuf) -> Result<()> {
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    eval(PRELUDE).await?;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
        let arg = arg.trim();
        // Never the value of a `fill`, here or in an error: it may be a secret.
        let shown = shown(line, cmd, arg);
        eprintln!("dev: {shown}");
        command(cmd, arg)
            .await
            .with_context(|| format!("line {}: {shown:?}", n + 1))?;
    }
    Ok(())
}

/// A script line for the log. Never the value of a `fill`, here or in an
/// error: it may be a secret. Only the field name, and only when the line
/// parsed; a malformed `fill` is shown as its command alone.
fn shown(line: &str, cmd: &str, arg: &str) -> String {
    if cmd != "fill" {
        return line.to_string();
    }
    match arg.split_once(" = ") {
        Some((field, _)) => format!("fill {}", field.trim()),
        None => "fill (malformed)".to_string(),
    }
}

async fn command(cmd: &str, arg: &str) -> Result<()> {
    match cmd {
        "sleep" => tokio::time::sleep(Duration::from_millis(arg.parse()?)).await,
        "wait" => until(&format!("__rd.has({})", js(arg)), arg).await?,
        "gone" => until(&format!("!__rd.has({})", js(arg)), arg).await?,
        // Not retried: a click that re-renders the page can end its eval
        // without a result, and a second click would act twice.
        "click" => match document::eval(&format!("return __rd.click({});", js(arg))).await {
            Ok(serde_json::Value::String(s)) if s == "ok" => {}
            Ok(other) => bail!("{other}"),
            Err(e) => eprintln!("dev: click ended without a result ({e:?}); taken as done"),
        },
        "fill" => {
            let (field, value) = arg.split_once(" = ").context("expected `fill <field> = <value>`")?;
            let value = match value.strip_prefix("<file:").and_then(|v| v.strip_suffix('>')) {
                Some(file) => Zeroizing::new(std::fs::read_to_string(file)?.trim_end_matches(['\r', '\n']).to_owned()),
                None => Zeroizing::new(value.to_owned()),
            };
            expect_ok(&format!("__rd.fill({}, {})", js(field.trim()), js(&value))).await?;
        }
        // Not retried either: a key that closes a dialog ends its eval
        // without a result, and a second one would close the next dialog.
        "key" => match document::eval(&format!("return __rd.key({});", js(arg))).await {
            Ok(serde_json::Value::String(s)) if s == "ok" => {}
            Ok(other) => bail!("{other}"),
            Err(e) => eprintln!("dev: key ended without a result ({e:?}); taken as done"),
        },
        "modal" => {
            // Focus moves in a tick after the dialog appears.
            if until("__rd.modal() === 'ok'", "the dialog to hold the focus")
                .await
                .is_err()
            {
                expect_ok("__rd.modal()").await?;
            }
        }
        "dump" => {
            let html: String = serde_json::from_value(eval("return __rd.dump();").await?)?;
            let path = out_dir()?.join(format!("{arg}.html"));
            write_private(&path, html.as_bytes())?;
        }
        "await" => {
            let go = out_dir()?.join(format!("{arg}.go"));
            let start = Instant::now();
            while !go.exists() {
                if start.elapsed() > Duration::from_secs(300) {
                    bail!("{} never appeared", go.display());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        "close" => dioxus::desktop::window().close(),
        "quit" => std::process::exit(0),
        _ => bail!("unknown command {cmd:?}"),
    }
    Ok(())
}

/// A JSON string literal: safe to splice into JavaScript.
fn js(s: &str) -> String {
    serde_json::to_string(s).expect("string serializes")
}

/// Retried a few times (all users are idempotent): an eval that races a
/// re-render now and then ends without a result ("Finished").
async fn eval(code: &str) -> Result<serde_json::Value> {
    let mut tries = 0;
    loop {
        match document::eval(code).await {
            Ok(v) => return Ok(v),
            Err(e) if tries < 3 => {
                tries += 1;
                eprintln!("dev: eval failed ({e:?}), retrying");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => bail!("eval failed: {e:?}"),
        }
    }
}

async fn expect_ok(expr: &str) -> Result<()> {
    match eval(&format!("return {expr};")).await? {
        serde_json::Value::String(s) if s == "ok" => Ok(()),
        other => bail!("{other}"),
    }
}

async fn until(expr: &str, what: &str) -> Result<()> {
    let start = Instant::now();
    loop {
        if eval(&format!("return {expr};")).await? == serde_json::Value::Bool(true) {
            return Ok(());
        }
        if start.elapsed() > TIMEOUT {
            bail!("timed out waiting for {what:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .with_context(|| format!("writing {}", path.display()))
}

/// Page helpers the commands call.
const PRELUDE: &str = r#"
window.__rd = {
  visible(e) { return !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length); },
  text(e) { return (e.innerText || "").trim().replace(/\s+/g, " "); },
  has(t) { return document.body.innerText.includes(t); },
  find(t) {
    const buttons = [...document.querySelectorAll("button, a, [role=button]")].filter(e => this.visible(e));
    const others = [...document.querySelectorAll("label, summary, li, span, p, div")].filter(e => this.visible(e));
    const named = e => e.title === t || e.getAttribute("aria-label") === t;
    return buttons.find(e => this.text(e) === t) || buttons.find(named) || buttons.find(e => this.text(e).includes(t))
      || others.find(e => this.text(e) === t) || others.find(named);
  },
  click(t) {
    const e = this.find(t);
    if (!e) return "no element " + JSON.stringify(t);
    if (e.disabled) return "disabled: " + JSON.stringify(t);
    e.click();
    return "ok";
  },
  input(n) {
    const fields = [...document.querySelectorAll("input, textarea, select")].filter(e => this.visible(e));
    const byLabel = [...document.querySelectorAll("label")].find(l => this.text(l) === n);
    const labelled = byLabel && (byLabel.htmlFor ? document.getElementById(byLabel.htmlFor) : byLabel.querySelector("input, textarea, select"));
    return fields.find(e => e.id === n) || fields.find(e => e.placeholder === n)
      || fields.find(e => e.getAttribute("aria-label") === n) || labelled;
  },
  fill(n, v) {
    const e = this.input(n);
    if (!e) return "no field " + JSON.stringify(n);
    e.focus();
    e.value = v;
    e.dispatchEvent(new Event("input", { bubbles: true }));
    return "ok";
  },
  modal() {
    const d = [...document.querySelectorAll("[role=dialog]")].pop();
    if (!d) return "no dialog";
    if (!d.contains(document.activeElement)) return "focus outside the dialog: " + (document.activeElement && document.activeElement.tagName);
    // What Tab can reach: not inert, not disabled, not tabindex=-1, and not a
    // dialog that holds this one (an ancestor can't be made inert).
    const focusable = [...document.querySelectorAll("button, a[href], input, select, textarea, [tabindex]")]
      .filter(e => !d.contains(e) && !e.contains(d) && !e.closest("[inert]") && !e.disabled
        && e.getAttribute("tabindex") !== "-1");
    if (focusable.length) return focusable.length + " focusable element(s) behind the dialog, e.g. " + this.text(focusable[0]);
    return "ok";
  },
  key(k) {
    const t = document.activeElement || document.body;
    t.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true }));
    return "ok";
  },
  dump() {
    const live = [...document.querySelectorAll("input, textarea, select")];
    const copy = document.documentElement.cloneNode(true);
    const dead = [...copy.querySelectorAll("input, textarea, select")];
    live.forEach((e, i) => {
      const d = dead[i];
      if (e.type === "checkbox" || e.type === "radio") { if (e.checked) d.setAttribute("checked", ""); else d.removeAttribute("checked"); }
      else if (e.tagName === "TEXTAREA") d.textContent = e.value;
      else d.setAttribute("value", e.value);
    });
    copy.querySelectorAll("script").forEach(s => s.remove());
    // A render shows the settled page, not the first frame of an animation.
    const still = document.createElement("style");
    still.textContent = "*, *::before, *::after { animation: none !important; transition: none !important; }";
    copy.querySelector("head").appendChild(still);
    return "<!doctype html><!--riegel-window " + innerWidth + "x" + innerHeight + "-->" + copy.outerHTML;
  },
};
return true;
"#;

#[cfg(test)]
mod tests {
    #[test]
    fn a_fill_line_is_never_logged_with_its_value() {
        assert_eq!(super::shown("fill pw = hunter2", "fill", "pw = hunter2"), "fill pw");
        for malformed in ["pw=hunter2", "hunter2", "pw =hunter2"] {
            let shown = super::shown(&format!("fill {malformed}"), "fill", malformed);
            assert!(!shown.contains("hunter2"), "{shown}");
        }
        assert_eq!(super::shown("click Save", "click", "Save"), "click Save");
    }
}
