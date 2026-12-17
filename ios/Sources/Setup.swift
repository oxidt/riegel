import AuthenticationServices
import Foundation

/// One screen of the setup sheet.
enum SetupStep: Equatable {
    case faceID
    /// `systemPrompt`: iOS asks itself (iOS 18 and later); else the button
    /// opens Settings and the state is read again on return.
    case autoFill(systemPrompt: Bool)
}

/// What the setup sheet (Face ID, then AutoFill) shows, from plain values;
/// the views only forward.
struct Setup: Equatable {
    var faceIDAvailable: Bool
    /// The vault has a Face ID key AutoFill can read.
    var faceIDOn: Bool
    /// Riegel is turned on as AutoFill provider.
    var autoFillOn: Bool
    var systemPrompt: Bool

    /// The step still to do; nil: nothing left, the vault shows. AutoFill
    /// serves only vaults with Face ID, so its step comes only after that.
    var next: SetupStep? {
        if !faceIDOn { return faceIDAvailable ? .faceID : nil }
        return autoFillOn ? nil : .autoFill(systemPrompt: systemPrompt)
    }

    /// After connecting, whenever there is a step. After an unlock only
    /// while AutoFill is off, and only once per device (`hintShown`).
    func opens(afterConnect: Bool, hintShown: Bool) -> Bool {
        guard next != nil else { return false }
        return afterConnect || (!autoFillOn && !hintShown)
    }
}

/// Whether the setup sheet already came up by itself after an unlock (or
/// showed its AutoFill step): it never does again on its own. Per device,
/// no secrets.
enum SetupHint {
    private static var key: String { AppEnvironment.isUITesting ? "setupHintShown-uitests" : "setupHintShown" }

    static var shown: Bool {
        get { UserDefaults.standard.bool(forKey: key) }
        set { UserDefaults.standard.set(newValue, forKey: key) }
    }

    static func clearForUITests() {
        if AppEnvironment.isUITesting { UserDefaults.standard.removeObject(forKey: key) }
    }
}

/// Riegel as AutoFill provider. iOS never turns it on without the user:
/// at best it asks (iOS 18), else the user switches it on in Settings.
/// UI tests see it off and get no system prompt (it can't be driven).
enum AutoFillProvider {
    static var canAsk: Bool {
        if #available(iOS 18.0, *) { true } else { false }
    }

    static func isOn() async -> Bool {
        guard !AppEnvironment.isUITesting else { return false }
        return await ASCredentialIdentityStore.shared.state().isEnabled
    }

    /// `ask`: the system prompt (iOS 18; it takes one request per 10
    /// seconds), else Settings. The answer only counts as read back with `isOn`.
    static func turnOn(ask: Bool) async {
        guard !AppEnvironment.isUITesting else { return }
        if ask, #available(iOS 18.0, *) {
            _ = await ASSettingsHelper.requestToTurnOnCredentialProviderExtension()
            // The system starts with no suggestions; give it what the app
            // saved. The extension gets its configuration call for Settings;
            // after the prompt that is not documented.
            if await isOn(), let dir = try? Storage.dataDirectory() {
                await AutoFillIdentities.push(AutoFillIdentities.load(from: AutoFillIdentities.file(in: dir)))
            }
        } else {
            try? await ASSettingsHelper.openCredentialProviderAppSettings()
        }
    }
}
