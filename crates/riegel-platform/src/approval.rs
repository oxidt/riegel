//! Approval with a YubiKey touch, while a window says what is approved:
//! `Riegel is trying to <reason>.`, `Touch your YubiKey to approve.` and
//! Cancel (Escape too). macOS: an always-on-top window shown by the calling
//! process itself (main thread only), without a Dock icon. Elsewhere, or off
//! the main thread, a line on stderr instead.
//!
//! The window is an ordinary app window, not a system sheet: it tells the
//! owner what an agent asked for, it is no defence against a program running
//! as the owner (which can talk to the key itself).

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use riegel_core::VaultKey;

use crate::biometric::{self, Cancelled, NotEnrolled, Unavailable};
use crate::yubikey::{self, Abort};

const POLL: Duration = Duration::from_millis(20);

/// Longest whole reason in the approval.
pub const MAX_REASON: usize = 400;

/// One way to approve for the vault at the path, showing the reason: its
/// key, or why not ([`NotEnrolled`] / [`Unavailable`] when it can't ask).
pub type Check<'a> = &'a dyn Fn(&Path, &str) -> Result<VaultKey>;

pub fn approve_keychain(path: &Path, reason: &str) -> Result<VaultKey> {
    if !keychain_item(path) {
        return Err(biometric::NotEnrolled("Touch ID is not turned on for this vault").into());
    }
    biometric::load(path, reason)
}

pub fn approve_yubikey(path: &Path, reason: &str) -> Result<VaultKey> {
    if yubikey::registered(path).is_empty() {
        return Err(biometric::NotEnrolled("no YubiKey is registered for this vault").into());
    }
    if !yubikey::present() {
        return Err(biometric::Unavailable("no YubiKey is plugged in").into());
    }
    yubikey(path, reason)
}

/// Whether to read the vault's keystore item: on macOS whenever it has one
/// (an item that allows the Mac login password works without a usable
/// sensor), elsewhere when a sensor is usable.
pub fn keychain_item(vault: &Path) -> bool {
    #[cfg(target_os = "macos")]
    return biometric::has(vault);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = vault;
        biometric::name().is_some()
    }
}

/// The key from the first of `checks` that can ask, or the exit code and why not.
pub fn approve_first(checks: &[Check], vault: &Path, reason: &str) -> Result<VaultKey, (i32, String)> {
    let mut missing = Vec::new();
    for check in checks {
        match check(vault, reason) {
            Ok(key) => return Ok(key),
            Err(e) if e.chain().any(|c| c.is::<Unavailable>() || c.is::<NotEnrolled>()) => missing.push(e.to_string()),
            Err(e) if e.chain().any(|c| c.is::<Cancelled>()) => return Err((126, "not approved".into())),
            Err(e) => return Err((126, format!("not approved ({e:#})"))),
        }
    }
    Err((
        125,
        format!(
            "nothing can approve this ({}). Register a YubiKey with `riegel yubikey add` (and plug it in), or allow \
             the Mac login password with `riegel biometric enable --allow-password`",
            missing.join("; ")
        ),
    ))
}

/// The window's first line.
pub fn sentence(reason: &str) -> String {
    format!("Riegel is trying to {reason}.")
}

/// What is on screen while the key waits for a touch.
trait Prompt {
    /// Handles what happened on screen since the last call: whether Cancel
    /// was pressed.
    fn cancelled(&mut self) -> bool;
}

/// Waits for a touch on a registered key of `vault`, with the window
/// showing `reason`: the vault key, or [`Cancelled`]. macOS: the key is
/// asked only while the window is on screen, so off the main thread (where
/// no window can be shown) and when it does not come up, it is an error.
pub fn yubikey(vault: &Path, reason: &str) -> Result<VaultKey> {
    let vault = vault.to_owned();
    let touch = move |abort: &Abort| yubikey::load_abortable(&vault, abort);
    #[cfg(target_os = "macos")]
    {
        let Some(mtm) = objc2::MainThreadMarker::new() else {
            anyhow::bail!("the YubiKey approval window can only be shown from the main thread");
        };
        let mut window = window::Window::show(mtm, &sentence(reason))?;
        approve(&mut window, touch)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        eprintln!("Touch your YubiKey…");
        approve(&mut NoWindow, touch)
    }
}

#[cfg(not(target_os = "macos"))]
struct NoWindow;

#[cfg(not(target_os = "macos"))]
impl Prompt for NoWindow {
    fn cancelled(&mut self) -> bool {
        false
    }
}

/// Runs `touch` on another thread once the prompt shows, until it answers
/// or Cancel is pressed. After Cancel the request is aborted and whatever
/// it still returns is dropped; it is waited for, so nothing is left
/// talking to the key.
fn approve(
    prompt: &mut dyn Prompt,
    touch: impl FnOnce(&Abort) -> Result<VaultKey> + Send + 'static,
) -> Result<VaultKey> {
    if prompt.cancelled() {
        return Err(Cancelled("not approved".into()).into());
    }
    let abort = Abort::default();
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn({
        let abort = abort.clone();
        move || {
            let _ = tx.send(touch(&abort));
        }
    });
    // Cancel is looked at first, so a touch in the same moment loses.
    let result = loop {
        if prompt.cancelled() {
            abort.abort();
            break Err(Cancelled("not approved".into()).into());
        }
        match rx.recv_timeout(POLL) {
            // A Cancel still queued on screen wins over a touch that came
            // in while waiting.
            Ok(Ok(_)) if prompt.cancelled() => break Err(Cancelled("not approved".into()).into()),
            Ok(r) => break r,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break Err(anyhow!("the YubiKey check stopped")),
        }
    };
    drop(rx);
    let _ = thread.join();
    result
}

#[cfg(target_os = "macos")]
mod window {
    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2_app_kit::{
        NSAlert, NSApplication, NSApplicationActivationPolicy, NSFloatingWindowLevel, NSModalResponseContinue,
        NSModalSession,
    };
    use objc2_foundation::{NSString, ns_string};

    pub struct Window {
        app: Retained<NSApplication>,
        alert: Retained<NSAlert>,
        session: NSModalSession,
        cancelled: bool,
    }

    impl Window {
        /// On screen, frontmost and key, or [`crate::biometric::Unavailable`]
        /// when it does not get there within a second.
        pub fn show(mtm: MainThreadMarker, sentence: &str) -> anyhow::Result<Self> {
            let app = NSApplication::sharedApplication(mtm);
            // No Dock icon, no menu bar; can still be frontmost.
            app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
            static LAUNCHED: std::sync::Once = std::sync::Once::new();
            LAUNCHED.call_once(|| app.finishLaunching());
            let alert = NSAlert::new(mtm);
            alert.setMessageText(&NSString::from_str(sentence));
            alert.setInformativeText(ns_string!("Touch your YubiKey to approve."));
            let cancel = alert.addButtonWithTitle(ns_string!("Cancel"));
            cancel.setKeyEquivalent(ns_string!("\u{1b}"));
            alert.layout();
            let window = alert.window();
            window.setLevel(NSFloatingWindowLevel);
            #[allow(deprecated)] // `activate` alone does not come forward from a background process
            app.activateIgnoringOtherApps(true);
            let session = app.beginModalSessionForWindow(&window);
            window.makeKeyAndOrderFront(None);
            window.orderFrontRegardless();
            let mut this = Self {
                app,
                alert,
                session,
                cancelled: false,
            };
            // Activation is asynchronous: handle events until it is key (1 s at most).
            for _ in 0..50 {
                let window = this.alert.window();
                if super::Prompt::cancelled(&mut this) || (window.isVisible() && window.isKeyWindow()) {
                    return Ok(this);
                }
                std::thread::sleep(super::POLL);
            }
            // Dropping it closes what did come up.
            Err(crate::biometric::Unavailable("the YubiKey approval window could not be brought to the front").into())
        }
    }

    impl super::Prompt for Window {
        fn cancelled(&mut self) -> bool {
            // SAFETY: the session is open until drop.
            self.cancelled |= unsafe { self.app.runModalSession(self.session) } != NSModalResponseContinue;
            self.cancelled
        }
    }

    impl Drop for Window {
        fn drop(&mut self) {
            // SAFETY: the session began in `show` and ends once.
            unsafe { self.app.endModalSession(self.session) };
            self.alert.window().orderOut(None);
            // Back to the app that was in front before.
            self.app.hide(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;
    use zeroize::Zeroizing;

    fn key() -> VaultKey {
        Zeroizing::new([7; riegel_core::KEY_LENGTH])
    }

    /// Presses Cancel on the `at`-th look.
    struct Fake {
        looks: usize,
        at: usize,
    }

    impl Prompt for Fake {
        fn cancelled(&mut self) -> bool {
            self.looks += 1;
            self.looks >= self.at
        }
    }

    #[test]
    fn the_window_shows_the_reason_string() {
        let reason = r#"unlock the vault "Personal""#;
        assert_eq!(sentence(reason), r#"Riegel is trying to unlock the vault "Personal"."#);
    }

    #[test]
    fn a_touch_gives_the_key() {
        let mut prompt = Fake {
            looks: 0,
            at: usize::MAX,
        };
        let got = approve(&mut prompt, |_| {
            std::thread::sleep(Duration::from_millis(50));
            Ok(key())
        })
        .unwrap();
        assert_eq!(*got, *key());
    }

    #[test]
    fn cancel_while_the_window_comes_up_asks_the_key_nothing() {
        let mut prompt = Fake { looks: 0, at: 1 };
        let e = approve(&mut prompt, |_| panic!("asked the key")).unwrap_err();
        assert!(e.is::<Cancelled>(), "{e:#}");
    }

    /// Cancel was pressed while the loop waited for the key, and the touch
    /// came in during the same wait: Cancel still wins.
    #[test]
    fn a_cancel_queued_during_the_wait_beats_the_touch() {
        struct Queued(Arc<AtomicBool>);
        impl Prompt for Queued {
            fn cancelled(&mut self) -> bool {
                self.0.load(Ordering::SeqCst)
            }
        }
        let pressed = Arc::new(AtomicBool::new(false));
        let mut prompt = Queued(pressed.clone());
        let e = approve(&mut prompt, move |_| {
            std::thread::sleep(Duration::from_millis(50));
            // Shows only once the window's events are handled again.
            pressed.store(true, Ordering::SeqCst);
            Ok(key())
        })
        .unwrap_err();
        assert!(e.is::<Cancelled>(), "{e:#}");
    }

    /// macOS: no window off the main thread, so the key is never asked.
    #[cfg(target_os = "macos")]
    #[test]
    fn off_the_main_thread_it_refuses_before_the_key() {
        if objc2::MainThreadMarker::new().is_some() {
            return; // would show a window
        }
        let e = yubikey(Path::new("/nonexistent/v.json"), "unlock the vault").unwrap_err();
        assert!(format!("{e:#}").contains("main thread"), "{e:#}");
    }

    #[test]
    fn a_touch_after_cancel_releases_nothing() {
        let aborted = Arc::new(AtomicBool::new(false));
        let touched = Arc::new(AtomicUsize::new(0));
        let mut prompt = Fake { looks: 0, at: 2 };
        let start = Instant::now();
        let result = approve(&mut prompt, {
            let (aborted, touched) = (aborted.clone(), touched.clone());
            move |abort| {
                // A key that ignores the abort and is touched late anyway.
                while start.elapsed() < Duration::from_millis(300) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                aborted.store(abort.aborted(), Ordering::SeqCst);
                touched.fetch_add(1, Ordering::SeqCst);
                Ok(key())
            }
        });
        let e = result.unwrap_err();
        assert!(e.is::<Cancelled>(), "{e:#}");
        assert_eq!(touched.load(Ordering::SeqCst), 1, "waited for the touch thread");
        assert!(aborted.load(Ordering::SeqCst), "the request was aborted");
    }
}
