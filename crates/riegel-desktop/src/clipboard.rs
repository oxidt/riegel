//! Copies secrets to the clipboard and clears them again. The timer is a
//! plain thread: switching entries or locking can't cancel it, and it also
//! runs while the window is hidden, when Dioxus polls no task.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(test))]
use riegel_platform::clipboard::clear_if;
use riegel_platform::clipboard::{CLEAR_AFTER, set_secret};
use zeroize::Zeroizing;

/// The last value we put on the clipboard, so we only ever clear our own,
/// with a number per copy, so a timer knows whether a later copy (even of
/// the same value) restarted the clock.
static OWNED: Mutex<Option<(u64, Zeroizing<String>)>> = Mutex::new(None);
static COPIES: AtomicU64 = AtomicU64::new(0);

pub fn copy(value: String) -> anyhow::Result<()> {
    let value = Zeroizing::new(value);
    let mut slot = OWNED.lock().expect("clipboard mutex");
    set_secret(&value)?;
    let copy = COPIES.fetch_add(1, Ordering::Relaxed);
    *slot = Some((copy, value));
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        clear_copy(Some(copy));
    });
    Ok(())
}

/// Clears the clipboard if it still holds the value we copied.
pub fn clear() {
    clear_copy(None);
}

fn clear_copy(timer: Option<u64>) {
    let mut slot = OWNED.lock().expect("clipboard mutex");
    if let Some((id, owned)) = slot.as_ref()
        && timer.is_none_or(|copy| copy == *id)
    {
        clear_if(|t| t == owned.as_str());
        *slot = None;
    }
}

#[cfg(test)]
static TEST_CLIPBOARD: Mutex<String> = Mutex::new(String::new());

#[cfg(test)]
fn clear_if(ours: impl FnOnce(&str) -> bool) {
    let mut clipboard = TEST_CLIPBOARD.lock().unwrap();
    if ours(&clipboard) {
        clipboard.clear();
    }
}

#[test]
fn lock_clears_our_copy_only_and_old_timers_leave_new_copies_alone() {
    let copied = || {
        *OWNED.lock().unwrap() = Some((2, Zeroizing::new("example".to_string())));
        *TEST_CLIPBOARD.lock().unwrap() = "example".to_string();
    };
    copied();
    clear_copy(Some(1));
    assert_eq!(&*TEST_CLIPBOARD.lock().unwrap(), "example");
    clear();
    assert!(TEST_CLIPBOARD.lock().unwrap().is_empty());
    assert!(OWNED.lock().unwrap().is_none());

    copied();
    *TEST_CLIPBOARD.lock().unwrap() = "user text".to_string();
    clear();
    assert_eq!(&*TEST_CLIPBOARD.lock().unwrap(), "user text");
    assert!(OWNED.lock().unwrap().is_none());
}
