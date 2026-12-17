import SwiftUI

struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var error: String?
    @State private var busy = false
    @FocusState private var focused: Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 10) {
                        Image(systemName: "lock.fill")
                            .font(.system(size: 44))
                            .foregroundStyle(.tint)
                            .accessibilityHidden(true)
                        Text(model.activeVault ?? "Riegel")
                            .font(.title2.bold())
                            .multilineTextAlignment(.center)
                        Text("Locked").foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .accessibilityElement(children: .combine)
                }
                .listRowBackground(Color.clear)

                Section {
                    SecureField("Master password", text: $password)
                        .focused($focused)
                        .submitLabel(.go)
                        .onSubmit { Task { await unlock() } }
                        .accessibilityIdentifier("unlockPassword")
                    Button {
                        Task { await unlock() }
                    } label: {
                        if busy {
                            HStack(spacing: 8) {
                                ProgressView()
                                Text("Unlocking…")
                            }
                        } else {
                            Text("Unlock")
                        }
                    }
                    .disabled(password.isEmpty || busy)
                    .accessibilityIdentifier("unlock")
                } footer: {
                    if let error { Text(error).foregroundStyle(.red) }
                }

                if model.faceIDEnabled {
                    Section {
                        Button {
                            Task { await faceID() }
                        } label: {
                            Label("Unlock with Face ID", systemImage: "faceid")
                        }
                        .disabled(busy)
                        .accessibilityIdentifier("unlockFaceID")
                    }
                }
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) { VaultMenu() }
            }
            .onChange(of: model.activeVault) {
                error = nil
                password = ""
            }
            // Only at launch and on returning to the foreground; after a
            // manual lock or a switch, Face ID waits for a tap.
            .task(id: model.autoFaceIDPending) {
                guard model.autoFaceIDPending else { return }
                model.autoFaceIDPending = false
                if model.faceIDEnabled { await faceID() }
            }
        }
    }

    private func unlock() async {
        guard !password.isEmpty, !busy else { return }
        busy = true
        error = nil
        do {
            try await model.unlock(password: password)
            password = ""
        } catch {
            self.error = error.userMessage
        }
        busy = false
    }

    private func faceID() async {
        busy = true
        error = await model.unlockWithFaceID()
        busy = false
        if error != nil { focused = true }
    }
}
