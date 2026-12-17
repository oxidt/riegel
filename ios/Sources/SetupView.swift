import SwiftUI

/// After connecting a vault (and once after an unlock): Face ID, then
/// AutoFill, one screen each, every one skippable. What shows is `Setup`'s
/// call; this only reads the state and runs the buttons.
struct SetupView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var setup: Setup?
    /// Turn On AutoFill was tapped: a state still off is said so.
    @State private var asked = false
    @State private var busy = false
    @State private var error: String?

    private var vault: String { model.sessionVault ?? "" }

    var body: some View {
        NavigationStack {
            Group {
                switch setup?.next {
                case .faceID:
                    page(
                        icon: "faceid", title: "Face ID",
                        message: "Open “\(vault)” with a glance instead of the master password. AutoFill in Safari and other apps needs it too.",
                        note: error, button: "Unlock with Face ID", id: "turnOnFaceID"
                    ) { await turnOnFaceID() }
                case .autoFill(let systemPrompt):
                    page(
                        icon: "key.viewfinder", title: "AutoFill",
                        message: "Fill passwords and passkeys from “\(vault)” in Safari and other apps, unlocked with Face ID.",
                        note: asked
                            ? "AutoFill is still off. Turn on Riegel under AutoFill & Passwords in Settings."
                            : systemPrompt ? nil : "Opens Settings: turn on Riegel under AutoFill & Passwords.",
                        button: asked ? "Open AutoFill Settings" : "Turn On AutoFill", id: "turnOnAutoFill"
                    ) { await turnOnAutoFill(ask: systemPrompt && !asked) }
                    // Shown once: it never comes back by itself.
                    .onAppear { SetupHint.shown = true }
                case nil:
                    ProgressView()
                }
            }
            .navigationBarTitleDisplayMode(.inline)
        }
        // Again on returning from Settings.
        .task(id: scenePhase) {
            if scenePhase == .active { await load() }
        }
        .onChange(of: setup) {
            if let setup, setup.next == nil { dismiss() }
        }
    }

    private func page(
        icon: String, title: String, message: String, note: String?, button: String, id: String,
        action: @escaping () async -> Void
    ) -> some View {
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: icon)
                .font(.system(size: 56))
                .foregroundStyle(.tint)
                .accessibilityHidden(true)
            Text(title).font(.title2.bold())
            Text(message)
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            if let note {
                Text(note)
                    .font(.footnote)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(error != nil ? Color.red : Color.secondary)
                    .accessibilityIdentifier("setupNote")
            }
            Spacer()
            Button {
                Task {
                    busy = true
                    await action()
                    busy = false
                }
            } label: {
                Text(button).frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(busy)
            .accessibilityIdentifier(id)
            Button("Not Now") { dismiss() }
                .disabled(busy)
                .accessibilityIdentifier("setupNotNow")
        }
        .padding()
    }

    private func load() async {
        guard let name = model.sessionVault else { return dismiss() }
        let faceIDOn = await Task.detached { FaceIDKeys.has(vault: name, sharedOnly: true) }.value
        let autoFillOn = await AutoFillProvider.isOn()
        setup = Setup(
            faceIDAvailable: FaceIDKeys.isAvailable, faceIDOn: faceIDOn, autoFillOn: autoFillOn,
            systemPrompt: AutoFillProvider.canAsk)
    }

    private func turnOnFaceID() async {
        error = nil
        do {
            try await model.setFaceID(true)
        } catch {
            self.error = error.userMessage
        }
        await load()
    }

    /// The step ends only when the state reads on; else it says still off.
    private func turnOnAutoFill(ask: Bool) async {
        await AutoFillProvider.turnOn(ask: ask)
        asked = true
        await load()
    }
}
