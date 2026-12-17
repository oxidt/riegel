import SwiftUI

#if os(macOS)
private let biometry = (name: "Touch ID", image: "touchid")
#else
private let biometry = (name: "Face ID", image: "faceid")
#endif

struct AutoFillView: View {
    @Environment(AutoFillModel.self) private var model
    @State private var query = ""

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Riegel")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { model.cancel(.userCanceled) }
                    }
                }
        }
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .working:
            ProgressView()
        case .needsApp:
            #if os(macOS)
            ContentUnavailableView(
                "Touch ID Needed", systemImage: biometry.image,
                description: Text("Open Riegel and turn on Touch ID for this vault. AutoFill unlocks with Touch ID only."))
            #else
            ContentUnavailableView(
                "Face ID Needed", systemImage: biometry.image,
                description: Text("Open Riegel and turn on Face ID for your vault (vault menu → Turn On Face ID). AutoFill unlocks with Face ID only."))
            #endif
        case .failed(let message):
            ContentUnavailableView("Something Went Wrong", systemImage: "exclamationmark.triangle", description: Text(message))
        case .list:
            list
        case .register:
            register
        }
    }

    private var list: some View {
        let q = query.trimmingCharacters(in: .whitespaces)
        let found = model.allRows.filter {
            q.isEmpty || $0.entry.name.localizedCaseInsensitiveContains(q)
                || $0.entry.username.localizedCaseInsensitiveContains(q)
                || ($0.entry.url?.localizedCaseInsensitiveContains(q) ?? false)
        }
        return List {
            if !model.passkeyRows.isEmpty {
                Section("Passkeys") {
                    ForEach(model.passkeyRows) { row in
                        Button { model.signIn(row) } label: { label(row, icon: "person.badge.key") }
                    }
                }
            }
            if !model.matchingRows.isEmpty && q.isEmpty {
                Section("For This Website") {
                    ForEach(model.matchingRows) { row in
                        Button { model.fill(row) } label: { label(row, icon: "key") }
                    }
                }
            }
            Section(q.isEmpty ? "All Passwords" : "Results") {
                ForEach(found) { row in
                    Button { model.fill(row) } label: { label(row, icon: "key") }
                }
            }
        }
        .searchable(text: $query)
    }

    private func label(_ row: AutoFillModel.Row, icon: String) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(row.entry.name).foregroundStyle(.primary)
                Text([row.entry.username, model.vaultCount > 1 ? row.vault : nil]
                    .compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " · "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        } icon: {
            Image(systemName: icon)
        }
    }

    @ViewBuilder private var register: some View {
        @Bindable var model = model
        if let r = model.registration {
            Form {
                Section {
                    Text("Save a passkey for \(r.rpID) as \(r.user) in \(model.registrationVault)?")
                    if r.vaults.count > 1 {
                        Picker("Vault", selection: $model.registrationVault) {
                            ForEach(r.vaults, id: \.self) { Text($0) }
                        }
                    }
                } footer: {
                    Text("\(biometry.name) confirms it. The passkey syncs with your vault.")
                }
            }
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { model.register() }
                }
            }
        }
    }
}
