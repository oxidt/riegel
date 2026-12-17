import Foundation
import LocalAuthentication
import Security

/// Vault keys behind Face ID: one Keychain item per vault, on this device
/// only, readable only after a match with the currently enrolled faces.
/// Every call blocks (and `load` shows Face ID): call off the main thread.
///
/// Items live in the App Group's access group, so the AutoFill extension
/// reads them too. Earlier versions saved them in the app's own group; the
/// app moves such an item at its next Face ID unlock (reading it needs Face
/// ID), and the extension can't use that vault until then.
enum FaceIDKeys {
    private static let service =
        AppEnvironment.isUITesting ? "com.oxidt.riegel.vault-key.uitests" : "com.oxidt.riegel.vault-key"
    static let sharedGroup = Storage.appGroup

    enum Loaded: Sendable {
        /// `oldGroup`: still in the app's own access group (to be moved).
        case key(Data, oldGroup: String?)
        /// The user cancelled or Face ID failed.
        case cancelled
        /// No item (never enabled, or invalidated by a change of enrolled faces).
        case missing
    }

    struct Failure: LocalizedError {
        let status: OSStatus
        var action = "set up"
        var errorDescription: String? {
            "The Face ID key could not be \(action) (\(SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"))."
        }
    }

    static var isAvailable: Bool {
        var error: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    }

    private static func base(_ vault: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vault,
        ]
    }

    static func save(_ key: Data, vault: String) throws {
        try remove(vault: vault)
        try addShared(key, vault: vault)
    }

    /// Re-saves a key `load` found in `oldGroup` into the shared group, then
    /// deletes the old item: there is always at least one copy.
    static func move(_ key: Data, vault: String, from oldGroup: String) throws {
        var shared = base(vault)
        shared[kSecAttrAccessGroup as String] = sharedGroup
        try check(SecItemDelete(shared as CFDictionary))
        try addShared(key, vault: vault)
        var old = base(vault)
        old[kSecAttrAccessGroup as String] = oldGroup
        try check(SecItemDelete(old as CFDictionary))
    }

    private static func addShared(_ key: Data, vault: String) throws {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &error)
        else {
            throw Failure(status: errSecParam)
        }
        var query = base(vault)
        query[kSecAttrAccessGroup as String] = sharedGroup
        query[kSecValueData as String] = key
        query[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure(status: status) }
    }

    /// `context`: one that already matched a face reads without asking
    /// again (the extension opens several vaults with one Face ID).
    static func load(vault: String, context: LAContext? = nil) throws -> Loaded {
        let context = context ?? LAContext()
        if context.localizedReason.isEmpty { context.localizedReason = "Unlock “\(vault)”" }
        var query = base(vault)
        query[kSecReturnData as String] = true
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            guard let item = out as? [String: Any], let data = item[kSecValueData as String] as? Data else {
                return .missing
            }
            let group = item[kSecAttrAccessGroup as String] as? String
            return .key(data, oldGroup: group == sharedGroup ? nil : group)
        case errSecItemNotFound:
            return .missing
        case errSecUserCanceled, errSecAuthFailed:
            return .cancelled
        default:
            throw Failure(status: status)
        }
    }

    /// Whether an item exists, without asking for Face ID. `sharedOnly`:
    /// one the AutoFill extension can read (not one still to be moved).
    static func has(vault: String, sharedOnly: Bool = false) -> Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var query = base(vault)
        if sharedOnly { query[kSecAttrAccessGroup as String] = sharedGroup }
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// Gone afterwards, or throws: only success and "not found" count.
    static func remove(vault: String) throws {
        try check(SecItemDelete(base(vault) as CFDictionary))
    }

    static func removeAll() throws {
        try check(SecItemDelete(
            [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary))
    }

    private static func check(_ status: OSStatus) throws {
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Failure(status: status, action: "removed")
        }
    }
}
