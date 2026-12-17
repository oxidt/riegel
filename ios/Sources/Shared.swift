import Foundation

// Compiled into the app and the AutoFill extension (see project.yml).

/// UI-test switches. Debug builds only: a release build ignores the launch
/// arguments entirely, so nothing on a device can trigger them. The AutoFill
/// extension never gets these arguments.
enum AppEnvironment {
    #if DEBUG
    /// `-uiTesting`: own data directory and Keychain service, so UI tests
    /// never see or touch the app's real vaults and Face ID keys.
    static let isUITesting = ProcessInfo.processInfo.arguments.contains("-uiTesting")
    /// `-uiTesting -reset`: start the UI tests from a clean slate.
    static let resetForUITests = isUITesting && ProcessInfo.processInfo.arguments.contains("-reset")
    #else
    static let isUITesting = false
    static let resetForUITests = false
    #endif
}

/// The one place that decides where vault files and `vaults.json` live: the
/// App Group container, which the app and the AutoFill extension share,
/// with complete file protection. Nothing else knows the path.
enum Storage {
    static let appGroup = "group.com.oxidt.riegel"

    struct NoGroupContainer: LocalizedError {
        var errorDescription: String? { "Riegel’s shared storage is not available (App Group \(Storage.appGroup))." }
    }

    static func dataDirectory() throws -> URL {
        #if os(macOS)
        // The Mac's AutoFill extension: the Mac app's own directory (Rust's
        // default config dir), reached through a sandbox exception. The
        // sandbox points HOME into the extension's container, so the path
        // starts at the user's real home.
        return URL(fileURLWithPath: String(cString: getpwuid(getuid()).pointee.pw_dir), isDirectory: true)
            .appendingPathComponent("Library/Application Support/riegel", isDirectory: true)
        #else
        guard let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup) else {
            throw NoGroupContainer()
        }
        let dir = directory(in: group, uiTesting: AppEnvironment.isUITesting)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // Files created inside (Rust writes a temp file and renames it) inherit this class.
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: dir.path)
        return dir
        #endif
    }

    /// The data directory inside `base`: UI tests have their own.
    static func directory(in base: URL, uiTesting: Bool) -> URL {
        base.appendingPathComponent(uiTesting ? "Riegel-UITests" : "Riegel", isDirectory: true)
    }

    /// App only, at start-up before anything opens a vault: moves what
    /// earlier versions kept in the app's own Application Support.
    static func moveFromAppContainer() throws {
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        try move(
            from: directory(in: support, uiTesting: AppEnvironment.isUITesting), to: dataDirectory())
    }

    /// Moves every file of `old` into `new` (vault files, their lock files,
    /// `vaults.json` last), one rename each, so an interrupted move leaves
    /// each file whole in one place and the next launch finishes it. A file
    /// that already exists in `new` is never overwritten: its old copy stays
    /// where it is. `old` is removed once empty. `protect` (tests: the
    /// simulator has no data protection to read back) runs on `new` and on
    /// every moved file.
    static func move(from old: URL, to new: URL, protect: (URL) throws -> Void = protectCompletely) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: old.path) else { return }
        try fm.createDirectory(at: new, withIntermediateDirectories: true)
        try protect(new)
        let names = try fm.contentsOfDirectory(atPath: old.path)
            .sorted { ($0 == "vaults.json" ? 1 : 0, $0) < ($1 == "vaults.json" ? 1 : 0, $1) }
        for name in names {
            let target = new.appendingPathComponent(name)
            if fm.fileExists(atPath: target.path) { continue }
            try fm.moveItem(at: old.appendingPathComponent(name), to: target)
            try protect(target)
        }
        if try fm.contentsOfDirectory(atPath: old.path).isEmpty {
            try fm.removeItem(at: old)
        }
    }

    static func protectCompletely(_ url: URL) throws {
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
    }
}

/// Runs a blocking bridge call off the main thread.
func offMain<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(priority: .userInitiated, operation: work).value
}

extension RiegelError {
    /// Written for the user by the Rust side; never contains secrets.
    var message: String {
        switch self {
        case .WrongPassword(let message), .StoredKeyInvalid(let message), .InvalidOffer(let message),
             .Expired(let message), .AlreadyUsed(let message), .Cancelled(let message), .InProgress(let message),
             .Refused(let message),
             .Removed(let message), .NeedsPairing(let message), .CannotOpen(let message), .Rollback(let message),
             .RemoteMissing(let message), .RemoteDamaged(let message), .Offline(let message),
             .AccessDenied(let message), .NewerVersion(let message), .ChangedElsewhere(let message),
             .NotFound(let message), .AlreadyExists(let message), .InvalidInput(let message),
             .NothingToRestore(let message), .FieldLimit(let message), .Purged(let message), .VersionUnavailable(let message),
             .SyncFailed(let message), .Other(let message):
            return message
        }
    }
}

extension Error {
    var userMessage: String {
        (self as? RiegelError)?.message ?? localizedDescription
    }
}
