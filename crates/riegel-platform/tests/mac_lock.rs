#![cfg(target_os = "macos")]

use objc2_app_kit::{NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification};
use riegel_platform::lock::{Generation, mac};

#[test]
fn workspace_sleep_and_switch_notifications_invalidate_sessions() {
    let dir = tempfile::tempdir().unwrap();
    riegel_platform::vaults::set_config_dir(dir.path().to_owned());
    mac::observe();
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: local notification center only, with the documented workspace
    // notification names and no object. This doesn't put the test Mac to sleep.
    unsafe {
        for event in [
            NSWorkspaceWillSleepNotification,
            NSWorkspaceSessionDidResignActiveNotification,
        ] {
            let before = Generation::current().unwrap();
            center.postNotificationName_object(event, None);
            assert!(before.changed());
        }
    }
}
