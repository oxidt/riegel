import Foundation
import Observation
import SwiftUI

/// Why sync stopped, where the app shows more than a message. None of them
/// is a reason to delete the vault: that is only ever the user's explicit choice.
enum SyncProblem: Equatable {
    /// Removed from the vault on another device (or can't tell: no key for this iPhone).
    case removed(certain: Bool)
    /// The vault moved to per-device keys elsewhere: connect this iPhone again.
    case needsPairing
    /// Anything else (offline, damaged copy, …): try again later.
    case other
}

enum SyncState: Equatable {
    case idle(lastSynced: Date?)
    case syncing
    case failed(message: String, problem: SyncProblem)
    /// The user chose to keep the vault offline after a removal.
    case offline
}

/// App state. Every bridge call runs off the main thread.
///
/// Anything that awaits and then writes state re-checks that it still
/// belongs to the current vault and session: `epoch` changes on every lock,
/// switch and removal, so a late result of an earlier attempt is dropped.
@MainActor
@Observable
final class AppModel {
    enum Screen: Equatable {
        case starting, connect, locked, unlocked
    }

    /// Lock after this long in the background.
    static let autoLockAfter: TimeInterval = 60

    private(set) var screen: Screen = .starting
    private(set) var vaults: [VaultInfo] = []
    private(set) var session: Session?
    /// The vault `session` belongs to.
    private(set) var sessionVault: String?
    private(set) var entries: [EntrySummary] = []
    /// Bumped whenever `entries` is reloaded (after a save or a sync), also
    /// when only secrets changed, so open screens re-read their entry.
    private(set) var revision = 0
    private(set) var syncState: SyncState = .idle(lastSynced: nil)
    /// What syncs reported (changes restored or set aside), until dismissed.
    private(set) var notices: [Notice] = []
    /// Entries with set-aside changes on this iPhone (the menu shows them).
    private(set) var setAsideCount = 0
    private(set) var faceIDEnabled = false
    /// Ask for Face ID without a tap: only at launch and on returning to the
    /// foreground, never right after a manual lock or a vault switch.
    var autoFaceIDPending = false
    /// Shown as an alert (start-up failed, Face ID could not be changed, …).
    var startupError: String?
    /// The setup sheet (Face ID, then AutoFill), see `offerSetup`.
    var setupShown = false
    /// Vaults whose removal is under way: they can't be unlocked meanwhile.
    private var removing: Set<String> = []
    private var epoch = 0
    private var backgroundedAt: Date?
    private var syncAgain = false

    var activeVault: String? { vaults.first(where: \.active)?.name ?? vaults.first?.name }

    /// Unit tests run inside the app: they set their own data directory.
    static var isUnitTesting: Bool {
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    }

    init(bootstrap: Bool = !AppModel.isUnitTesting) {
        if bootstrap {
            Task { await start() }
        }
    }

    func start() async {
        do {
            // Before a UI-test reset, which then also clears what came over.
            try Storage.moveFromAppContainer()
            if AppEnvironment.resetForUITests {
                // Only the UI tests' own directory and Keychain service.
                try? FileManager.default.removeItem(at: Storage.dataDirectory())
                try? await offMain { try FaceIDKeys.removeAll() }
                OfflineVaults.clearForUITests()
                SetupHint.clearForUITests()
            }
            let dir = try Storage.dataDirectory().path
            try await offMain { try setDataDir(configDir: dir) }
            try await refreshVaults()
            screen = vaults.isEmpty ? .connect : .locked
            autoFaceIDPending = true
        } catch {
            startupError = error.userMessage
            screen = .connect
        }
    }

    func refreshVaults() async throws {
        let list = try await offMain { try listVaults() }
        vaults = list
        guard let name = activeVault else {
            faceIDEnabled = false
            return
        }
        let has = await Task.detached { FaceIDKeys.has(vault: name) }.value
        if activeVault == name { faceIDEnabled = has }
    }

    // MARK: Unlocking

    static let removingMessage = "This vault is being removed from this iPhone."

    func unlock(password: String) async throws {
        guard let name = activeVault else { return }
        if removing.contains(name) { throw RiegelError.Other(message: Self.removingMessage) }
        let attempt = epoch
        let session = try await offMain { try unlockWithPassword(name: name, password: password) }
        await didUnlock(session, vault: name, attempt: attempt)
    }

    /// Asks for Face ID. Returns a message when the password is needed instead.
    func unlockWithFaceID() async -> String? {
        guard let name = activeVault else { return nil }
        if removing.contains(name) { return Self.removingMessage }
        let attempt = epoch
        let current = { self.epoch == attempt && self.activeVault == name }
        do {
            switch try await offMain({ try FaceIDKeys.load(vault: name) }) {
            case .cancelled:
                return nil
            case .missing:
                await AutoFillIdentities.update(nil, vault: name)
                guard current() else { return nil }
                faceIDEnabled = false
                return "Face ID was turned off for this vault (for example after a change in Face ID). Unlock with the master password and turn it on again."
            case .key(let key, let oldGroup):
                let session = try await offMain { try unlockWithKey(name: name, key: key) }
                if let oldGroup {
                    // Saved by an earlier version: now where AutoFill reads it
                    // too. If that fails, it stays where it was.
                    try? await offMain { try FaceIDKeys.move(key, vault: name, from: oldGroup) }
                }
                await didUnlock(session, vault: name, attempt: attempt)
                return nil
            }
        } catch let error as RiegelError {
            if case .StoredKeyInvalid = error {
                // The item of `name`, whatever is active now.
                do {
                    try await offMain { try FaceIDKeys.remove(vault: name) }
                } catch {
                    return error.userMessage
                }
                await AutoFillIdentities.update(nil, vault: name)
                if current() { faceIDEnabled = false }
            }
            return current() ? error.message : nil
        } catch {
            return current() ? error.userMessage : nil
        }
    }

    /// After connecting: the joined vault is active; open it.
    func didConnect(_ session: Session, vault: String) async {
        lock()
        await didUnlock(session, vault: vault, attempt: epoch, connected: true)
    }

    /// Shows the vault and syncs it, unless the user locked, switched or
    /// removed something since `attempt` began.
    private func didUnlock(_ session: Session, vault: String, attempt: Int, connected: Bool = false) async {
        try? await refreshVaults()
        guard epoch == attempt, activeVault == vault, !removing.contains(vault) else { return }
        self.session = session
        sessionVault = vault
        // Kept offline after a removal: stays so until the user resumes.
        syncState = OfflineVaults.contains(vault) ? .offline : .idle(lastSynced: nil)
        screen = .unlocked
        await reloadEntries()
        Task { await sync() }
        await offerSetup(session, vault: vault, afterConnect: connected)
    }

    /// Opens the setup sheet when it has a step: after connecting, and once
    /// per device after an unlock while AutoFill is off.
    private func offerSetup(_ session: Session, vault: String, afterConnect: Bool) async {
        let faceIDOn = await Task.detached { FaceIDKeys.has(vault: vault, sharedOnly: true) }.value
        let autoFillOn = await AutoFillProvider.isOn()
        guard self.session === session else { return }
        let setup = Setup(
            faceIDAvailable: FaceIDKeys.isAvailable, faceIDOn: faceIDOn, autoFillOn: autoFillOn,
            systemPrompt: AutoFillProvider.canAsk)
        guard setup.opens(afterConnect: afterConnect, hintShown: SetupHint.shown) else { return }
        if !afterConnect { SetupHint.shown = true }
        setupShown = true
    }

    func lock() {
        epoch += 1
        session = nil
        sessionVault = nil
        entries = []
        notices = []
        setAsideCount = 0
        syncState = .idle(lastSynced: nil)
        autoFaceIDPending = false
        setupShown = false
        screen = vaults.isEmpty ? .connect : .locked
    }

    /// Stores or removes the key of the unlocked vault. Throws when the
    /// Keychain refuses; Face ID then shows its real state.
    func setFaceID(_ on: Bool) async throws {
        guard let session, let name = sessionVault else { return }
        if on {
            let key = try await offMain { session.vaultKey() }
            try await offMain { try FaceIDKeys.save(key, vault: name) }
        } else {
            try await offMain { try FaceIDKeys.remove(vault: name) }
        }
        if activeVault == name { faceIDEnabled = on }
        // AutoFill serves only vaults with Face ID.
        await AutoFillIdentities.refresh(session, vault: name)
    }

    /// A vault about to be joined must not inherit a key a removed or
    /// reinstalled vault of the same name left in the Keychain.
    func forgetFaceID(vault: String) async throws {
        try await offMain { try FaceIDKeys.remove(vault: vault) }
        await AutoFillIdentities.update(nil, vault: vault)
        if activeVault == vault { faceIDEnabled = false }
    }

    // MARK: Vaults

    func switchVault(to name: String) async throws {
        lock()
        let attempt = epoch
        try await offMain { try setActiveVault(name: name) }
        try await refreshVaults()
        if epoch == attempt { screen = .locked }
    }

    /// Deletes the vault from this iPhone (the synced copy stays).
    func removeVault(_ name: String) async throws {
        // Marked before the first await: the removal may wait for a running
        // sync, and the vault must not be unlocked again meanwhile.
        removing.insert(name)
        defer { removing.remove(name) }
        if name == activeVault || name == sessionVault { lock() }
        let attempt = epoch
        try await offMain { try Riegel.removeVault(name: name) }
        // Only once it is gone: a failed removal keeps the vault, and with
        // it the choice to keep it offline.
        OfflineVaults.set(name, false)
        var keychainError: Error?
        do {
            try await offMain { try FaceIDKeys.remove(vault: name) }
        } catch {
            keychainError = error
        }
        await AutoFillIdentities.update(nil, vault: name)
        try await refreshVaults()
        if sessionVault == name {
            // Defensive: never show a removed vault's entries under
            // another vault's name.
            lock()
        } else if epoch == attempt {
            screen = vaults.isEmpty ? .connect : (session == nil ? .locked : .unlocked)
        }
        if let keychainError { throw keychainError }
    }

    // MARK: Entries

    /// After unlock, every change and every sync: also what AutoFill offers.
    func reloadEntries() async {
        guard let session, let vault = sessionVault else { return }
        let list = (try? await offMain { session.entries() }) ?? []
        let aside = (try? await offMain { try session.setAside().count }) ?? 0
        let pending = (try? await offMain { session.notices() }) ?? []
        guard self.session === session else { return }
        entries = list.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        setAsideCount = aside
        notices = pending
        revision += 1
        await AutoFillIdentities.refresh(session, vault: vault)
    }

    // MARK: History

    func history(of id: String) async throws -> [HistoryItem] {
        guard let session else { return [] }
        return try await offMain { try session.history(entryId: id) }
    }

    /// A value of an older version: secret, only on an explicit reveal or copy.
    func historyValue(of id: String, version: String, field: String) async throws -> String? {
        guard let session else { return nil }
        return try await offMain { try session.historyValue(entryId: id, opId: version, field: field) }
    }

    /// Writes an older version again (a purged entry's values become a new entry).
    func restore(_ id: String, version: String) async throws -> RestoreResult {
        guard let session else { throw RiegelError.Other(message: "The vault is locked.") }
        let result = try await offMain { try session.restore(entryId: id, opId: version) }
        await reloadEntries()
        if self.session === session { Task { await sync() } }
        return result
    }

    func recentlyDeleted() async throws -> [DeletedEntry] {
        guard let session else { return [] }
        return try await offMain { try session.deleted() }
    }

    func undelete(_ id: String) async throws {
        guard let session else { return }
        try await offMain { try session.undelete(entryId: id) }
        await reloadEntries()
        if self.session === session { Task { await sync() } }
    }

    func setAside() async throws -> [SetAsideEntry] {
        guard let session else { return [] }
        return try await offMain { try session.setAside() }
    }

    /// Acknowledges the notice shown (stored, so it stays gone); the next
    /// one, if any, shows then.
    func dismissNotice(_ notice: Notice) async {
        guard let session else { return }
        let id = notice.id
        // False means already dismissed; either way the list is re-read.
        _ = try? await offMain { try session.acknowledgeNotice(id: id) }
        let pending = (try? await offMain { session.notices() }) ?? []
        // Locked or switched meanwhile: these belong to another session.
        guard self.session === session else { return }
        notices = pending
    }

    /// Adds (`id == nil`) or updates an entry, then syncs. An update is
    /// refused when the entry changed since `revision` was read. A failed
    /// sync keeps the change and only shows in the sync status.
    @discardableResult
    func save(_ fields: EntryFields, id: String?, revision: UInt64 = 0) async throws -> String {
        guard let session else { throw RiegelError.Other(message: "The vault is locked.") }
        let saved = try await offMain {
            if let id {
                try session.update(id: id, revision: revision, fields: fields)
                return id
            }
            return try session.add(fields: fields)
        }
        await reloadEntries()
        if self.session === session { Task { await sync() } }
        return saved
    }

    func delete(id: String) async throws {
        guard let session else { return }
        try await offMain { try session.remove(id: id) }
        await reloadEntries()
        if self.session === session { Task { await sync() } }
    }

    func removePasskey(of id: String) async throws {
        guard let session else { return }
        try await offMain { try session.removePasskey(entryId: id) }
        await reloadEntries()
        if self.session === session { Task { await sync() } }
    }

    // MARK: Sync

    /// After a removal: stop syncing this vault for this session, keep it as is.
    func keepOffline() {
        syncState = .offline
        if let vault = sessionVault { OfflineVaults.set(vault, true) }
    }

    /// Syncs again after `keepOffline`.
    func resumeSync() async {
        if let vault = sessionVault { OfflineVaults.set(vault, false) }
        syncState = .idle(lastSynced: nil)
        await sync()
    }

    func sync() async {
        guard let session else { return }
        if syncState == .offline { return }
        if syncState == .syncing {
            syncAgain = true
            return
        }
        syncState = .syncing
        let task = BackgroundTask(name: "Riegel sync")
        defer { task.end() }
        repeat {
            syncAgain = false
            let result: SyncState
            do {
                _ = try await offMain { try session.sync() }
                result = .idle(lastSynced: Date())
            } catch let error as RiegelError {
                switch error {
                case .Removed: result = .failed(message: error.message, problem: .removed(certain: true))
                case .CannotOpen: result = .failed(message: error.message, problem: .removed(certain: false))
                case .NeedsPairing: result = .failed(message: error.message, problem: .needsPairing)
                default: result = .failed(message: error.message, problem: .other)
                }
            } catch {
                result = .failed(message: error.userMessage, problem: .other)
            }
            // Locked or switched meanwhile: this result is about another session.
            guard self.session === session else { return }
            await reloadEntries()
            guard self.session === session else { return }
            if !syncAgain {
                syncState = result
            }
        } while syncAgain
    }

    // MARK: Lifecycle

    func scenePhaseChanged(to phase: ScenePhase) {
        switch phase {
        case .background:
            backgroundedAt = Date()
        case .active:
            if let since = backgroundedAt {
                if session == nil {
                    autoFaceIDPending = true
                } else if Date().timeIntervalSince(since) > Self.autoLockAfter {
                    lock()
                    autoFaceIDPending = true
                } else {
                    Task { await sync() }
                }
            }
            backgroundedAt = nil
        default:
            break
        }
    }
}

/// Vaults the user chose to keep offline after this iPhone was removed:
/// remembered across launches, until "sync again" or the vault is deleted.
/// Only names, no secrets.
enum OfflineVaults {
    private static var key: String { AppEnvironment.isUITesting ? "offlineVaults-uitests" : "offlineVaults" }

    static func contains(_ vault: String) -> Bool {
        (UserDefaults.standard.stringArray(forKey: key) ?? []).contains(vault)
    }

    static func clearForUITests() {
        if AppEnvironment.isUITesting { UserDefaults.standard.removeObject(forKey: key) }
    }

    static func set(_ vault: String, _ offline: Bool) {
        var names = Set(UserDefaults.standard.stringArray(forKey: key) ?? [])
        if offline { names.insert(vault) } else { names.remove(vault) }
        UserDefaults.standard.set(Array(names).sorted(), forKey: key)
    }
}
