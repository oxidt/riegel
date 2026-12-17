import AuthenticationServices
import LocalAuthentication
import Observation

/// One AutoFill request, from Face ID to the credential handed to the
/// system. Unlocks only with the Face ID keys the app saved (never the
/// master password, no key derivation). Fills never touch the network.
@MainActor
@Observable
final class AutoFillModel {
    enum Screen: Equatable {
        case working
        /// No vault this extension can open.
        case needsApp
        case list
        case register
        case failed(String)
    }

    typealias Row = AutoFillRow

    private(set) var screen = Screen.working
    /// Signing in with a passkey of this request (passkey requests only).
    private(set) var passkeyRows: [Row] = []
    private(set) var matchingRows: [Row] = []
    /// Every entry with a password, for the search.
    private(set) var allRows: [Row] = []
    private(set) var vaultCount = 0
    /// The passkey to register: site, user name, and where it can go.
    private(set) var registration: (rpID: String, user: String, vaults: [String])?
    var registrationVault = ""

    private let context: ASCredentialProviderExtensionContext
    private var sessions: [String: Session] = [:]
    private var passkeyParameters: ASPasskeyCredentialRequestParameters?
    private var registrationRequest: ASPasskeyCredentialRequest?
    private var syncDone = false

    init(context: ASCredentialProviderExtensionContext) {
        self.context = context
    }

    func cancel(_ code: ASExtensionError.Code) {
        context.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    // MARK: Opening vaults

    private enum Opened: Sendable {
        case sessions([String: Session])
        case cancelled
    }

    /// The vaults whose Face ID key this extension can read.
    private nonisolated static func faceIDVaults() throws -> (names: [String], active: String?) {
        try setDataDir(configDir: Storage.dataDirectory().path)
        let names = try listVaults().map(\.name).filter { AutoFillIdentities.hasKey(vault: $0) }
        return (names, try activeVault())
    }

    /// One Face ID for all of `names`: the matched context reads every key.
    /// A vault whose key is gone or stale is left out. On the Mac, Rust
    /// reads each Touch ID key: one Touch ID per vault.
    private nonisolated static func open(_ names: [String]) throws -> Opened {
        #if os(macOS)
        var sessions: [String: Session] = [:]
        for name in names {
            do {
                if let session = try unlockWithBiometric(name: name) { sessions[name] = session }
            } catch RiegelError.Cancelled {
                return .cancelled
            } catch RiegelError.StoredKeyInvalid {
                continue
            }
        }
        return .sessions(sessions)
        #else
        let context = LAContext()
        context.localizedReason = names.count == 1 ? "Unlock “\(names[0])”" : "Unlock Riegel"
        var sessions: [String: Session] = [:]
        for name in names {
            switch try FaceIDKeys.load(vault: name, context: context) {
            case .cancelled: return .cancelled
            case .missing: continue
            case .key(let key, _):
                do {
                    sessions[name] = try unlockWithKey(name: name, key: key)
                } catch RiegelError.StoredKeyInvalid {
                    continue
                }
            }
        }
        return .sessions(sessions)
        #endif
    }

    /// Face ID, then the sessions; `nil` when the request ended here.
    private func openVaults(_ names: [String]) async -> [String: Session]? {
        guard !names.isEmpty else {
            screen = .needsApp
            return nil
        }
        do {
            switch try await offMain({ try Self.open(names) }) {
            case .cancelled:
                cancel(.userCanceled)
                return nil
            case .sessions(let sessions) where sessions.isEmpty:
                screen = .needsApp
                return nil
            case .sessions(let sessions):
                self.sessions = sessions
                #if os(macOS)
                // The Mac app doesn't keep the suggestions: the extension
                // does, after each unlock (before the request ends).
                for (vault, session) in sessions { await AutoFillIdentities.refresh(session, vault: vault) }
                #endif
                return sessions
            }
        } catch {
            screen = .failed(error.userMessage)
            return nil
        }
    }

    // MARK: The list

    func showList(for services: [ASCredentialServiceIdentifier], passkey: ASPasskeyCredentialRequestParameters?) {
        passkeyParameters = passkey
        Task {
            guard let names = try? await offMain({ try Self.faceIDVaults().names }),
                  let sessions = await openVaults(names)
            else {
                if case .working = screen { screen = .needsApp }
                return
            }
            let identifiers = services.map(\.identifier)
            let request = passkey.map { ($0.relyingPartyIdentifier, $0.allowedCredentials) }
            let built = (try? await offMain {
                sessions.sorted { $0.key < $1.key }.map { vault, session in
                    AutoFillList.rows(
                        vault: vault, entries: session.entries(), identities: session.autofillIdentities(),
                        matching: identifiers.map { ($0, session.matchingEntries(serviceIdentifier: $0)) },
                        passkey: request)
                }
            }) ?? []
            passkeyRows = built.flatMap(\.passkeys)
            matchingRows = built.flatMap(\.matching)
            allRows = built.flatMap(\.all).sorted {
                $0.entry.name.localizedStandardCompare($1.entry.name) == .orderedAscending
            }
            vaultCount = sessions.count
            screen = .list
        }
    }

    /// A tap in the list. A row from the search that doesn't match the site
    /// is the user's deliberate choice: filled as picked.
    func fill(_ row: Row) {
        guard let session = sessions[row.vault] else { return }
        let id = row.entry.id
        let service = AutoFillList.service(for: row, matching: matchingRows)
        Task {
            do {
                let credential = try await offMain { () -> PasswordCredential in
                    if let service { return try session.passwordForAutofill(entryId: id, serviceIdentifier: service) }
                    let e = try session.entry(id: id)
                    return PasswordCredential(username: e.username, password: e.password)
                }
                context.completeRequest(
                    withSelectedCredential: ASPasswordCredential(user: credential.username, password: credential.password))
            } catch {
                screen = .failed(error.userMessage)
            }
        }
    }

    /// A passkey tap: Face ID matched for this request when the list opened.
    func signIn(_ row: Row) {
        guard let session = sessions[row.vault], let p = passkeyParameters else { return }
        Task { await assert(session: session, entry: row.entry.id, rpID: p.relyingPartyIdentifier, hash: p.clientDataHash) }
    }

    private func assert(session: Session, entry: String, rpID: String, hash: Data) async {
        do {
            // User verified: Face ID matched for this very request.
            let a = try await offMain {
                try session.passkeyAssertion(entryId: entry, rpId: rpID, clientDataHash: hash, userVerified: true)
            }
            context.completeAssertionRequest(
                using: ASPasskeyAssertionCredential(
                    userHandle: a.userHandle, relyingParty: rpID, signature: a.signature, clientDataHash: hash,
                    authenticatorData: a.authenticatorData, credentialID: a.credentialId), completionHandler: nil)
        } catch {
            screen = .failed(error.userMessage)
        }
    }

    // MARK: A suggestion the user tapped

    func provide(_ request: any ASCredentialRequest) {
        guard let record = request.credentialIdentity.recordIdentifier.flatMap(AutoFillIdentities.parse) else {
            cancel(.credentialIdentityNotFound)
            return
        }
        Task {
            // A suggestion can be the first request of this process: Rust
            // needs the data directory before it opens anything.
            let has = await Task.detached {
                (try? setDataDir(configDir: Storage.dataDirectory().path)) != nil
                    && AutoFillIdentities.hasKey(vault: record.vault)
            }.value
            guard has, let session = await openVaults([record.vault])?[record.vault] else {
                if !has { screen = .needsApp }
                return
            }
            if let passkey = request as? ASPasskeyCredentialRequest,
               let identity = passkey.credentialIdentity as? ASPasskeyCredentialIdentity {
                await assert(
                    session: session, entry: record.entry, rpID: identity.relyingPartyIdentifier,
                    hash: passkey.clientDataHash)
                return
            }
            guard let identity = request.credentialIdentity as? ASPasswordCredentialIdentity else {
                cancel(.credentialIdentityNotFound)
                return
            }
            let service = identity.serviceIdentifier.identifier
            do {
                let c = try await offMain {
                    try session.passwordForAutofill(entryId: record.entry, serviceIdentifier: service)
                }
                context.completeRequest(withSelectedCredential: ASPasswordCredential(user: c.username, password: c.password))
            } catch {
                // Changed or removed since the suggestion was saved.
                cancel(.credentialIdentityNotFound)
            }
        }
    }

    // MARK: A new passkey

    func prepareRegistration(_ request: any ASCredentialRequest) {
        guard let request = request as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            cancel(.failed)
            return
        }
        registrationRequest = request
        Task {
            guard let found = try? await offMain({ try Self.faceIDVaults() }) else {
                screen = .needsApp
                return
            }
            switch RegistrationTarget.choose(active: found.active, faceIDVaults: found.names) {
            case .none:
                screen = .needsApp
            case .vault(let name):
                registrationVault = name
                registration = (identity.relyingPartyIdentifier, identity.userName, [name])
                screen = .register
            case .pick(let names):
                registrationVault = names[0]
                registration = (identity.relyingPartyIdentifier, identity.userName, names)
                screen = .register
            }
        }
    }

    func register() {
        guard let request = registrationRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else { return }
        let vault = registrationVault
        screen = .working
        // The site's existing passkeys reach the extension from iOS 18 (macOS 15) on.
        let exclude: [Data] =
            if #available(iOS 18.0, macOS 15.0, *) { request.excludedCredentials?.map(\.credentialID) ?? [] } else { [] }
        let algorithms = request.supportedAlgorithms.map { Int64($0.rawValue) }
        let (rpID, user, handle, hash) = (
            identity.relyingPartyIdentifier, identity.userName, identity.userHandle, request.clientDataHash
        )
        Task {
            guard let session = await openVaults([vault])?[vault] else { return }
            do {
                // User verified: Face ID matched for this very request. The
                // system passes no display name; the user name stands in.
                let r = try await offMain {
                    try session.passkeyRegister(
                        rpId: rpID, userHandle: handle, userName: user, userDisplayName: user, clientDataHash: hash,
                        userVerified: true, exclude: exclude, supportedAlgorithms: algorithms)
                }
                await afterRegistration(session, vault: vault)
                context.completeRegistrationRequest(
                    using: ASPasskeyRegistrationCredential(
                        relyingParty: rpID, clientDataHash: hash, credentialID: r.credentialId,
                        attestationObject: r.attestationObject), completionHandler: nil)
            } catch RiegelError.AlreadyExists {
                if #available(iOS 18.0, macOS 15.0, *) {
                    cancel(.matchedExcludedCredential)
                } else {
                    cancel(.failed)
                }
            } catch RiegelError.InvalidInput {
                // No algorithm Riegel can create.
                cancel(.failed)
            } catch {
                screen = .failed(error.userMessage)
            }
        }
    }

    /// The new passkey in the suggestions, and one sync of at most about 5
    /// seconds so it reaches the other devices; a failed or slow sync is
    /// left to the app, which syncs when it next comes to the foreground.
    private func afterRegistration(_ session: Session, vault: String) async {
        syncDone = false
        Task.detached { [weak self] in
            _ = try? session.sync()
            await MainActor.run { self?.syncDone = true }
        }
        await AutoFillIdentities.refresh(session, vault: vault)
        let deadline = Date().addingTimeInterval(5)
        while !syncDone, Date() < deadline {
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    // MARK: Settings

    /// Turned on in Settings: the system emptied the suggestions when it was
    /// off; give back what the app saved.
    func configure() {
        Task {
            if let dir = try? Storage.dataDirectory() {
                await AutoFillIdentities.push(AutoFillIdentities.load(from: AutoFillIdentities.file(in: dir)))
            }
            context.completeExtensionConfigurationRequest()
        }
    }
}
