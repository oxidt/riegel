import Combine
import SwiftUI
import UIKit

/// Connect this iPhone to a synced vault: scan or paste the pairing code
/// made on the Mac ("Connect a device"), name this iPhone and choose its
/// master password, then show the six digits to type on the Mac and wait
/// for its approval. Nothing is sent before the password is chosen.
struct ConnectView: View {
    /// Called after connecting or on Cancel; nil on first run (no Cancel).
    let onDone: (() -> Void)?
    @Environment(AppModel.self) private var model

    private enum Step {
        case source, details, waiting(JoinAttempt)
    }

    @State private var step: Step = .source
    @State private var offer = ""
    @State private var deviceName = UIDevice.current.name
    @State private var password = ""
    @State private var repeated = ""
    @State private var scanning = false
    @State private var busy = false
    @State private var error: String?
    /// A failure while waiting that can be retried with the same request.
    @State private var waitError: String?

    private var mismatch: Bool { !repeated.isEmpty && password != repeated }
    private var canSend: Bool {
        !deviceName.trimmingCharacters(in: .whitespaces).isEmpty && !password.isEmpty && password == repeated && !busy
    }

    var body: some View {
        NavigationStack {
            Group {
                switch step {
                case .source: Form { source }
                case .details: Form { details }
                case .waiting(let attempt):
                    CodeView(
                        attempt: attempt, error: waitError,
                        retry: waitError == nil ? nil : { Task { await wait(attempt) } },
                        cancel: { cancel(attempt) })
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                // Leaving the screen always ends the wait (unless the vault
                // is already being created).
                if case .waiting(let attempt) = step { _ = attempt.cancel() }
            }
            .toolbar {
                if let onDone, case .source = step {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", action: onDone).disabled(busy)
                    }
                }
            }
            .sheet(isPresented: $scanning) {
                QRScanner { scanned in
                    scanning = false
                    offer = scanned
                    Task { await inspect() }
                }
            }
            .interactiveDismissDisabled(busy || isWaiting)
        }
    }

    private var isWaiting: Bool {
        if case .waiting = step { true } else { false }
    }

    private var title: String {
        switch step {
        case .source: "Connect to Your Vault"
        case .details: "Set Up This iPhone"
        case .waiting: "Confirm on Your Mac"
        }
    }

    @ViewBuilder private var source: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Text("On your Mac, open the vault and choose **Connect a device**, or run")
                Text("riegel sync pair --qr")
                    .font(.callout.monospaced())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                    .textSelection(.enabled)
                Text("and scan the code it shows. It is valid for 10 minutes.")
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.vertical, 4)
            Button {
                scanning = true
            } label: {
                Label("Scan QR Code", systemImage: "qrcode.viewfinder")
            }
            .accessibilityIdentifier("scanCode")
        }
        Section {
            SecureField("Pairing code", text: $offer)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityIdentifier("pairingCode")
            PasteButton(payloadType: String.self) { strings in
                offer = strings.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            }
            .accessibilityIdentifier("pastePairingCode")
            Button("Continue") { Task { await inspect() } }
                .disabled(offer.isEmpty || busy)
                .accessibilityIdentifier("continue")
        } header: {
            Text("Or paste the pairing code")
        } footer: {
            if let error {
                Text(error).foregroundStyle(.red).accessibilityIdentifier("connectError")
            } else {
                Text("The code contains no password or key of your vault; your Mac still asks you to confirm.")
            }
        }
    }

    @ViewBuilder private var details: some View {
        Section {
            TextField("Name of this iPhone", text: $deviceName)
                .textInputAutocapitalization(.words)
                .accessibilityIdentifier("deviceName")
        } header: {
            Text("This iPhone")
        } footer: {
            Text("Shown on your Mac when it asks you to confirm, and in the vault’s device list.")
        }
        Section {
            // Two secure fields make iOS offer "Use Strong Password?" from
            // iCloud Passwords even with `.password`; the master password of
            // this vault must not be generated or stored there. `.oneTimeCode`
            // is the content type that switches that heuristic off.
            SecureField("Master password", text: $password)
                .textContentType(.oneTimeCode)
                .accessibilityIdentifier("password")
            SecureField("Repeat master password", text: $repeated)
                .textContentType(.oneTimeCode)
                .accessibilityIdentifier("passwordRepeat")
        } header: {
            Text("Master password for this iPhone")
        } footer: {
            if mismatch {
                Text("The passwords don’t match.").foregroundStyle(.red)
            } else {
                Text("Unlocks the vault on this iPhone when Face ID is unavailable. It can differ from your Mac’s.")
            }
        }
        Section {
            Button {
                Task { await send() }
            } label: {
                if busy {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("Sending request…")
                    }
                } else {
                    Text("Send Request")
                }
            }
            .disabled(!canSend)
            .accessibilityIdentifier("sendRequest")
        } footer: {
            if let error { Text(error).foregroundStyle(.red).accessibilityIdentifier("connectError") }
        }
        Section {
            Button("Use a Different Code") {
                step = .source
                offer = ""
                error = nil
            }
            .disabled(busy)
            .accessibilityIdentifier("differentCode")
        }
    }

    private func inspect() async {
        error = nil
        let text = offer.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try await offMain { try inspectOffer(text: text) }
            step = .details
        } catch {
            self.error = error.userMessage
        }
    }

    private func send() async {
        busy = true
        error = nil
        let (text, name, master) = (offer.trimmingCharacters(in: .whitespacesAndNewlines), deviceName, password)
        do {
            let attempt = try await offMain {
                try beginJoin(offer: text, deviceName: name, masterPassword: master)
            }
            offer = ""
            password = ""
            repeated = ""
            step = .waiting(attempt)
            busy = false
            await wait(attempt)
        } catch {
            self.error = error.userMessage
            busy = false
        }
    }

    private func wait(_ attempt: JoinAttempt) async {
        waitError = nil
        do {
            let (session, vault) = try await offMain {
                let session = try attempt.awaitApproval()
                return (session, session.name())
            }
            // Keychain items survive a reinstall and a removed vault: a Face
            // ID key left under this name must never be offered for the new
            // vault (it would not open it anyway: the local key is new).
            try? await model.forgetFaceID(vault: vault)
            // Opens the vault; the setup sheet (Face ID, AutoFill) follows.
            await model.didConnect(session, vault: vault)
            onDone?()
        } catch let failure as RiegelError {
            switch failure {
            case .Cancelled, .InProgress:
                // Cancelled, or another wait is creating the vault and
                // reports the outcome.
                return
            case .Expired, .Refused, .AlreadyUsed, .InvalidOffer:
                step = .source
                error = failure.message
            default:
                // Network trouble and the like: keep this request (and its
                // key) and let the user try again until the code expires.
                waitError = failure.message
            }
        } catch {
            waitError = error.userMessage
        }
    }

    private func cancel(_ attempt: JoinAttempt) {
        // Too late when the vault is already being created: the wait then
        // ends with it, as approved on the Mac.
        guard attempt.cancel() else { return }
        step = .source
        error = nil
        waitError = nil
    }
}

/// The six digits to type on the Mac, a countdown and Cancel. The code is
/// only drawn here: never logged.
private struct CodeView: View {
    let attempt: JoinAttempt
    let error: String?
    let retry: (() -> Void)?
    let cancel: () -> Void
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    private var code: String {
        let c = attempt.code()
        return c.count == 6 ? "\(c.prefix(3)) \(c.suffix(3))" : c
    }

    private var secondsLeft: Int {
        max(0, Int(Double(attempt.expiresAt()) - now.timeIntervalSince1970))
    }

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            Text("Type this code on your Mac")
                .font(.title3.weight(.semibold))
            Text(code)
                .font(.system(size: 52, weight: .semibold, design: .monospaced))
                .accessibilityIdentifier("confirmationCode")
                .privacySensitive()
            Text("Valid for \(secondsLeft / 60):\(String(format: "%02d", secondsLeft % 60))")
                .font(.callout.monospacedDigit())
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("codeCountdown")
            if let error {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("waitError")
                if let retry {
                    Button("Try Again", action: retry)
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("retryJoin")
                }
            } else {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("Waiting for your Mac… Keep Riegel open.")
                }
                .font(.footnote)
                .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Cancel", role: .cancel, action: cancel)
                .accessibilityIdentifier("cancelJoin")
        }
        .padding()
        .onReceive(timer) { now = $0 }
    }
}
