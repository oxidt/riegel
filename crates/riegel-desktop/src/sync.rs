//! Background sync while unlocked, for each open vault on its own: once
//! after unlock, again after each edit and on "Sync now". Its outcome is the
//! sync status the vault view shows for that vault.

use dioxus::prelude::*;
use jiff::Timestamp;
use riegel_core::Vault;
use riegel_platform::store::VaultStore;
use riegel_platform::sync::{self, Problem};

use crate::Open;

/// Ask for a sync with [`SyncTrigger::request`]. One per open vault, provided
/// as context by the vault view.
#[derive(Clone, Copy, PartialEq)]
pub struct SyncTrigger(Signal<u64>);

impl SyncTrigger {
    pub fn new_in(scope: ScopeId) -> Self {
        Self(Signal::new_in_scope(0, scope))
    }

    pub fn request(mut self) {
        *self.0.write() += 1;
    }
}

/// How syncing goes in this session (since unlock). The last sync time is
/// not stored anywhere: it starts unknown at every unlock.
#[derive(Clone, PartialEq)]
pub enum SyncState {
    /// Sync is set up, but no sync finished yet in this session.
    NotYet,
    Syncing {
        last: Option<Timestamp>,
    },
    Synced {
        at: Timestamp,
    },
    Failed {
        problem: Problem,
        /// The whole error chain, for the details view. Never contains secrets.
        detail: String,
        last: Option<Timestamp>,
    },
}

impl SyncState {
    pub fn last(&self) -> Option<Timestamp> {
        match self {
            Self::NotYet => None,
            Self::Syncing { last } | Self::Failed { last, .. } => *last,
            Self::Synced { at } => Some(*at),
        }
    }

    pub fn failed(e: &anyhow::Error, last: Option<Timestamp>) -> Self {
        Self::Failed {
            problem: Problem::of(e),
            detail: format!("{e:#}"),
            last,
        }
    }
}

/// The sync status of one open vault, provided as context by the vault view.
#[derive(Clone, Copy, PartialEq)]
pub struct SyncStatus {
    pub state: Signal<SyncState>,
    /// Bumped by every run; only the latest one reports.
    run: Signal<u64>,
}

impl SyncStatus {
    pub fn new_in(scope: ScopeId) -> Self {
        Self {
            state: Signal::new_in_scope(SyncState::NotYet, scope),
            run: Signal::new_in_scope(0, scope),
        }
    }
}

/// `14:32`, in local time.
pub fn clock(t: Timestamp) -> String {
    t.to_zoned_datetime(jiff::tz::TimeZone::system())
        .strftime("%H:%M")
        .to_string()
}

/// Syncs `open` on mount (right after unlock, or after it was linked) and on
/// every request, if sync is set up. Renders nothing. Unmounted when its
/// vault closes, which cancels a pending result.
#[component]
pub fn Syncer(open: Open) -> Element {
    // The browser can save a login while the desktop window is hidden.
    // Read the latest local file on return, even for vaults without sync.
    use dioxus::desktop::tao::event::{Event, WindowEvent};
    dioxus::desktop::use_wry_event_handler(move |event, _| {
        if let Event::WindowEvent {
            event: WindowEvent::Focused(true),
            ..
        } = event
        {
            let Some(key) = open.session.peek().as_ref().map(|v| v.key().clone()) else {
                return;
            };
            let store = crate::store(open.current);
            if let Ok(file) = store.load()
                && let Ok(vault) = Vault::unlock_with_key(&file, key.clone())
            {
                crate::refresh(open.session, &key, vault);
            }
        }
    });
    use_effect(move || {
        (open.trigger.0)();
        run(open);
    });
    rsx! {}
}

fn run(open: Open) {
    let Open {
        mut session,
        current,
        sync: mut status,
        ..
    } = open;
    let Some(key) = session
        .peek()
        .as_ref()
        .filter(|v| v.sync_config().is_some())
        .map(|v| v.key().clone())
    else {
        return;
    };
    // Captured once, with the key: never the active vault at some later point.
    let path = current.peek().path.clone();
    // Still the same vault (path and key) on screen?
    let expected = key.clone();
    let same_vault =
        move || current.peek().path == path && session.peek().as_ref().is_some_and(|v| *v.key() == expected);
    let store = crate::store(current);
    let generation = *status.run.peek() + 1;
    status.run.set(generation);
    let last = status.state.peek().last();
    status.state.set(SyncState::Syncing { last });
    spawn(async move {
        let reload = (VaultStore::at(store.path().to_owned()), key.clone());
        let synced = tokio::task::spawn_blocking(move || sync::sync(&store, &key)).await;
        if !same_vault() {
            return;
        }
        // Always reload, also after a failure: the sync may have merged
        // pulled changes before its upload failed, and another process (the
        // browser host) may have pulled. Read now, after the sync, so the
        // session never goes back behind an edit saved meanwhile (edits are
        // written to disk first).
        let (store, key) = reload;
        let reloaded = match store.load().and_then(|f| Ok(Vault::unlock_with_key(&f, key)?)) {
            Ok(fresh) => {
                session.set(Some(fresh));
                Ok(())
            }
            Err(e) => Err(e),
        };
        // A newer run is under way: it reports.
        if *status.run.peek() != generation {
            return;
        }
        let outcome = match (synced, reloaded) {
            (Ok(Ok(_)), Ok(_)) => Ok(()),
            (Ok(Err(e)), _) | (Ok(Ok(_)), Err(e)) => Err(e),
            (Err(e), _) => Err(anyhow::anyhow!("the sync stopped unexpectedly: {e}")),
        };
        status.state.set(match outcome {
            Ok(()) => SyncState::Synced { at: Timestamp::now() },
            Err(e) => SyncState::failed(&e, last),
        });
    });
}
