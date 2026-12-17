import AuthenticationServices
import Foundation

// Compiled into the app and the AutoFill extension (see project.yml).

/// What the system offers in the AutoFill suggestions: per vault with a Face
/// ID key the extension can read, never for others (they can't be filled).
///
/// The system store can only be replaced as a whole on iOS 17.0 (reading it
/// back needs 17.4), and a locked vault's entries can't be read. So every
/// vault's identities are also kept in a file next to the vaults (no
/// secrets: sites, usernames, passkey ids), and the store gets their union:
/// updating one vault never drops another vault's identities.
enum AutoFillIdentities {
    /// One identity as the system gets it.
    enum Saved: Codable, Equatable, Sendable {
        case password(entry: String, host: String, user: String)
        case passkey(entry: String, rpID: String, user: String, credentialID: Data, userHandle: Data)
    }

    /// Passwords only for entries with a website and a password; passkeys
    /// only those this version can use.
    static func build(_ identities: [AutofillIdentity]) -> [Saved] {
        identities.flatMap { i -> [Saved] in
            var out: [Saved] = []
            if let host = i.host, i.hasPassword {
                out.append(.password(entry: i.entryId, host: host, user: i.username))
            }
            if let p = i.passkey {
                out.append(.passkey(
                    entry: i.entryId, rpID: p.rpId, user: p.userName, credentialID: p.credentialId,
                    userHandle: p.userHandle))
            }
            return out
        }
    }

    /// `recordIdentifier` of an identity: the entry id (a UUID, no colon),
    /// a colon, the vault name.
    static func recordIdentifier(vault: String, entry: String) -> String { "\(entry):\(vault)" }

    static func parse(recordIdentifier: String) -> (vault: String, entry: String)? {
        guard let colon = recordIdentifier.firstIndex(of: ":") else { return nil }
        let entry = String(recordIdentifier[..<colon])
        let vault = String(recordIdentifier[recordIdentifier.index(after: colon)...])
        guard UUID(uuidString: entry) != nil, !vault.isEmpty else { return nil }
        return (vault, entry)
    }

    static func system(_ saved: Saved, vault: String) -> any ASCredentialIdentity {
        switch saved {
        case let .password(entry, host, user):
            ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain), user: user,
                recordIdentifier: recordIdentifier(vault: vault, entry: entry))
        case let .passkey(entry, rpID, user, credentialID, userHandle):
            ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: rpID, userName: user, credentialID: credentialID, userHandle: userHandle,
                recordIdentifier: recordIdentifier(vault: vault, entry: entry))
        }
    }

    /// The file in `dir` (the data directory). Its name can't be a vault's
    /// (`<slug>.json`) or one of their side files.
    static func file(in dir: URL) -> URL { dir.appendingPathComponent("autofill.identities") }

    /// Every vault's identities, as last saved; empty when there are none.
    static func load(from file: URL) -> [String: [Saved]] {
        guard let data = try? Data(contentsOf: file) else { return [:] }
        return (try? JSONDecoder().decode([String: [Saved]].self, from: data)) ?? [:]
    }

    /// Sets (`nil`: removes) `vault`'s identities in `file`; returns all.
    @discardableResult
    static func set(_ identities: [Saved]?, vault: String, in file: URL) throws -> [String: [Saved]] {
        var all = load(from: file)
        all[vault] = identities
        // The Mac's vault files have no protection class either; there,
        // "complete" fails while the screen is locked.
        #if os(macOS)
        try JSONEncoder().encode(all).write(to: file, options: .atomic)
        #else
        try JSONEncoder().encode(all).write(to: file, options: [.atomic, .completeFileProtection])
        #endif
        return all
    }

    /// Saves `vault`'s identities and gives the system the union. Failures
    /// only cost suggestions: the next refresh tries again. On the main
    /// actor, the file is read and written without a suspension in between,
    /// so updates in this process never undo each other.
    @MainActor
    static func update(_ identities: [Saved]?, vault: String) async {
        guard let dir = try? Storage.dataDirectory(),
              let all = try? set(identities, vault: vault, in: file(in: dir))
        else { return }
        await push(all)
    }

    /// The vault's identities from its open session, or none when the
    /// extension can't read its Face ID key.
    @MainActor
    static func refresh(_ session: Session, vault: String) async {
        let identities = build((try? await offMain { session.autofillIdentities() }) ?? [])
        // Checked right before the write (no suspension in between): Face ID
        // turned off or the vault removed meanwhile wins.
        await update(hasKey(vault: vault) ? identities : nil, vault: vault)
    }

    /// Whether the extension can read `vault`'s key, without asking: the
    /// iPhone's Face ID key in the shared group, or on the Mac the Touch ID
    /// key the Riegel app saved (read by Rust).
    static func hasKey(vault: String) -> Bool {
        #if os(macOS)
        (try? hasBiometric(name: vault)) ?? false
        #else
        FaceIDKeys.has(vault: vault, sharedOnly: true)
        #endif
    }

    /// Replaces the system's identities with `all` (UI tests never touch it).
    static func push(_ all: [String: [Saved]]) async {
        guard !AppEnvironment.isUITesting else { return }
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        let identities = all.flatMap { vault, list in list.map { system($0, vault: vault) } }
        _ = try? await store.replaceCredentialIdentities(identities)
    }
}

/// One entry in the AutoFill extension's list.
struct AutoFillRow: Identifiable, Equatable, Sendable {
    let vault: String
    let entry: EntrySummary
    /// The service identifier it matched (`nil`: listed for the search).
    let service: String?
    var id: String { "\(vault):\(entry.id)" }
}

/// What the AutoFill list shows for one vault, from plain values.
enum AutoFillList {
    /// `matching`: per service identifier (most specific first) the ids
    /// Rust matched. Passkeys only of `passkey`'s site (and its allowed
    /// credentials, if any); the search only entries with a password.
    static func rows(
        vault: String, entries: [EntrySummary], identities: [AutofillIdentity],
        matching: [(service: String, ids: [String])], passkey: (rpID: String, allowed: [Data])?
    ) -> (passkeys: [AutoFillRow], matching: [AutoFillRow], all: [AutoFillRow]) {
        let byID = Dictionary(entries.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var matched: [AutoFillRow] = []
        for (service, ids) in matching {
            for id in ids where !matched.contains(where: { $0.entry.id == id }) {
                if let e = byID[id] { matched.append(AutoFillRow(vault: vault, entry: e, service: service)) }
            }
        }
        let all = identities.filter(\.hasPassword).compactMap { i in
            byID[i.entryId].map { AutoFillRow(vault: vault, entry: $0, service: nil) }
        }
        let passkeys = passkey.map { request in
            identities.compactMap { i -> AutoFillRow? in
                guard let p = i.passkey, p.rpId == request.rpID,
                      request.allowed.isEmpty || request.allowed.contains(p.credentialId), let e = byID[i.entryId]
                else { return nil }
                return AutoFillRow(vault: vault, entry: e, service: nil)
            }
        } ?? []
        return (passkeys, matched, all)
    }

    /// The service a tapped row's password is released for (Rust checks it
    /// again); `nil`: a search result that doesn't match, the user's
    /// deliberate pick.
    static func service(for row: AutoFillRow, matching: [AutoFillRow]) -> String? {
        row.service ?? matching.first { $0.id == row.id }?.service
    }
}

/// Where the AutoFill extension saves a new passkey.
enum RegistrationTarget: Equatable {
    case vault(String)
    /// Several Face ID vaults and the active one isn't among them: the user picks.
    case pick([String])
    /// No vault the extension can open.
    case none

    /// The active vault if it has a Face ID key, else the only such vault,
    /// else a choice among them.
    static func choose(active: String?, faceIDVaults: [String]) -> Self {
        if let active, faceIDVaults.contains(active) { return .vault(active) }
        switch faceIDVaults.count {
        case 0: return .none
        case 1: return .vault(faceIDVaults[0])
        default: return .pick(faceIDVaults)
        }
    }
}
