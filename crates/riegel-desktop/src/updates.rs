//! Sparkle runs only in the desktop app. Development bundles have no feed
//! and the CLI and native host never load the framework.
use objc2::msg_send;
use objc2::rc::{Allocated, Retained};
use objc2::runtime::AnyObject;
use objc2_foundation::{NSBundle, ns_string};

#[derive(Clone)]
pub struct Controller(Retained<AnyObject>);

pub fn configured() -> bool {
    NSBundle::mainBundle()
        .objectForInfoDictionaryKey(ns_string!("SUFeedURL"))
        .is_some()
}

pub fn start() -> Option<Controller> {
    if !configured() {
        return None;
    }
    let controller = load();
    if controller.is_none() {
        rfd::MessageDialog::new()
            .set_title("Riegel updates unavailable")
            .set_description("Could not load the bundled updater. Reinstall Riegel to restore automatic updates.")
            .show();
    }
    controller
}

fn load() -> Option<Controller> {
    let dir = NSBundle::mainBundle().privateFrameworksURL()?;
    let url = dir.URLByAppendingPathComponent(ns_string!("Sparkle.framework"))?;
    let bundle = NSBundle::bundleWithURL(&url)?;
    // SAFETY: Only the signed framework inside the app is loaded. These
    // selectors and types match Sparkle 2's SPUStandardUpdaterController.h.
    // The desktop root and menu callbacks both run on the main thread.
    unsafe {
        bundle.loadAndReturnError().ok()?;
        let class = bundle.classNamed(ns_string!("SPUStandardUpdaterController"))?;
        let allocated: Allocated<AnyObject> = msg_send![class, alloc];
        let none: Option<&AnyObject> = None;
        let controller = msg_send![allocated, initWithUpdaterDelegate: none, userDriverDelegate: none];
        Some(Controller(controller))
    }
}

impl Controller {
    pub fn check(&self) {
        // SAFETY: the controller is retained for the lifetime of the app.
        unsafe {
            let _: () = msg_send![&*self.0, checkForUpdates: None::<&AnyObject>];
        }
    }
}
