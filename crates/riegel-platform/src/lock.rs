//! A lock can only close sessions. Every process keeps its own vault keys.
//! The shared marker contains a random generation, never a key or vault name.
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use uuid::Uuid;

pub const IDLE_LOCK: Duration = Duration::from_secs(5 * 60);
pub const POLL: Duration = Duration::from_millis(500);
static SYSTEM: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Generation(Uuid, u64);

impl Generation {
    pub fn current() -> Result<Self> {
        Self::read(&crate::vaults::config_dir()?)
    }

    fn read(dir: &Path) -> Result<Self> {
        let mut bytes = [0; 16];
        match std::fs::File::open(dir.join(".lock-all")) {
            Ok(mut file) => file.read_exact(&mut bytes)?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(Self(Uuid::from_bytes(bytes), SYSTEM.load(Ordering::Acquire)))
    }

    pub fn changed(self) -> bool {
        Self::current().ok() != Some(self)
    }
}

pub fn broadcast() -> Result<()> {
    publish(&crate::vaults::config_dir()?)
}

fn publish(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(Uuid::new_v4().as_bytes())?;
    file.persist(dir.join(".lock-all"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub mod mac {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{NonNull, null};

    use core_foundation::base::TCFType;
    use core_foundation::runloop::{CFRunLoop, CFRunLoopRunResult, kCFRunLoopDefaultMode};
    use core_foundation::string::CFString;
    use core_foundation_sys::dictionary::CFDictionaryRef;
    use core_foundation_sys::notification_center::*;
    use objc2_app_kit::{NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification};
    use objc2_foundation::NSNotification;

    extern "C" fn screen_locked(
        _: CFNotificationCenterRef,
        _: *mut c_void,
        _: CFNotificationName,
        _: *const c_void,
        _: CFDictionaryRef,
    ) {
        SYSTEM.fetch_add(1, Ordering::Release);
    }

    /// Register once on the main thread in the desktop app and in each
    /// browser host. The centers retain the observers for the process lifetime.
    pub fn observe() {
        let center = NSWorkspace::sharedWorkspace().notificationCenter();
        let callback = block2::RcBlock::new(|_: NonNull<NSNotification>| {
            SYSTEM.fetch_add(1, Ordering::Release);
        });
        // SAFETY: the block captures nothing, accepts posts on any thread,
        // and the distributed observer context is a process-lifetime address.
        unsafe {
            for name in [
                NSWorkspaceWillSleepNotification,
                NSWorkspaceSessionDidResignActiveNotification,
            ] {
                let _ = center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &callback);
            }
            CFNotificationCenterAddObserver(
                CFNotificationCenterGetDistributedCenter(),
                std::ptr::addr_of!(SYSTEM).cast(),
                screen_locked,
                CFString::new("com.apple.screenIsLocked").as_concrete_TypeRef(),
                null(),
                CFNotificationSuspensionBehaviorDeliverImmediately,
            );
        }
    }

    /// Drain ready events after blocking work. A busy run loop must not hold
    /// an approval open indefinitely. Return false if events may still be queued.
    pub fn poll() -> bool {
        objc2::rc::autoreleasepool(|_| {
            for _ in 0..32 {
                // SAFETY: the default mode is a process-lifetime system constant.
                match unsafe { CFRunLoop::run_in_mode(kCFRunLoopDefaultMode, Duration::ZERO, true) } {
                    CFRunLoopRunResult::HandledSource => continue,
                    CFRunLoopRunResult::Stopped => return false,
                    CFRunLoopRunResult::Finished | CFRunLoopRunResult::TimedOut => return true,
                }
            }
            false
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_lock_replaces_the_generation_for_this_profile_only() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let start = Generation::read(dir.path()).unwrap();
        publish(dir.path()).unwrap();
        let first = Generation::read(dir.path()).unwrap();
        assert!(first != start);
        assert!(first == Generation::read(dir.path()).unwrap());
        publish(dir.path()).unwrap();
        assert!(first != Generation::read(dir.path()).unwrap());
        assert!(start == Generation::read(other.path()).unwrap());
    }
}
