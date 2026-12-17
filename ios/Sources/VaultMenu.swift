import AuthenticationServices
import SwiftUI

/// Vault switcher, "connect another vault", Face ID and removing the vault.
struct VaultMenu: View {
    @Environment(AppModel.self) private var model
    @State private var connecting = false
    @State private var showingDevices = false
    @State private var showingDeleted = false
    @State private var showingSetAside = false
    @State private var showingAutoFill = false
    @State private var confirmRemove = false
    @State private var error: String?

    var body: some View {
        Menu {
            if model.vaults.count > 1 {
                Section("Vaults") {
                    ForEach(model.vaults, id: \.name) { vault in
                        Button {
                            Task { await run { try await model.switchVault(to: vault.name) } }
                        } label: {
                            if vault.name == model.activeVault {
                                Label(vault.name, systemImage: "checkmark")
                            } else {
                                Text(vault.name)
                            }
                        }
                    }
                }
            }
            Button {
                connecting = true
            } label: {
                Label("Connect Another Vault…", systemImage: "plus.rectangle.on.folder")
            }
            if model.session != nil {
                Button {
                    showingDevices = true
                } label: {
                    Label("Devices", systemImage: "laptopcomputer.and.iphone")
                }
                .accessibilityIdentifier("devices")
                Button {
                    showingDeleted = true
                } label: {
                    Label("Recently Deleted", systemImage: "trash")
                }
                .accessibilityIdentifier("recentlyDeleted")
                if model.setAsideCount > 0 {
                    Button {
                        showingSetAside = true
                    } label: {
                        Label("Set Aside (\(model.setAsideCount))", systemImage: "tray.full")
                    }
                    .accessibilityIdentifier("setAside")
                }
            }
            if model.session != nil, FaceIDKeys.isAvailable {
                Button {
                    let on = !model.faceIDEnabled
                    Task { await run { try await model.setFaceID(on) } }
                } label: {
                    Label(model.faceIDEnabled ? "Turn Off Face ID" : "Turn On Face ID", systemImage: "faceid")
                }
            }
            Button {
                showingAutoFill = true
            } label: {
                Label("AutoFill…", systemImage: "key.viewfinder")
            }
            .accessibilityIdentifier("autoFill")
            if model.activeVault != nil {
                Button(role: .destructive) {
                    confirmRemove = true
                } label: {
                    Label("Remove from This iPhone…", systemImage: "trash")
                }
            }
        } label: {
            Label("Vaults", systemImage: model.vaults.count > 1 ? "rectangle.stack" : "ellipsis.circle")
        }
        .accessibilityIdentifier("vaultMenu")
        .sheet(isPresented: $connecting) {
            ConnectView(onDone: { connecting = false })
        }
        .sheet(isPresented: $showingDevices) {
            DevicesView()
        }
        .sheet(isPresented: $showingDeleted) {
            RecentlyDeletedView()
        }
        .sheet(isPresented: $showingSetAside) {
            SetAsideView()
        }
        .sheet(isPresented: $showingAutoFill) {
            AutoFillSettingsView()
        }
        .confirmationDialog(
            "Remove “\(model.activeVault ?? "")” from this iPhone?",
            isPresented: $confirmRemove, titleVisibility: .visible
        ) {
            Button("Remove Vault", role: .destructive) {
                guard let name = model.activeVault else { return }
                Task { await run { try await model.removeVault(name) } }
            }
        } message: {
            Text("Deletes the vault file on this iPhone, including changes that never synced. The synced copy and your other devices are not affected; this iPhone stays in the device list until it is removed on your Mac.")
        }
        .alert("Something went wrong", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(error ?? "")
        }
    }

    private func run(_ action: () async throws -> Void) async {
        do {
            try await action()
        } catch {
            self.error = error.userMessage
        }
    }
}

/// Whether Riegel fills passwords and passkeys in other apps, and for which
/// vaults (AutoFill unlocks with Face ID only).
struct AutoFillSettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var enabled: Bool?
    @State private var available: Set<String> = []
    @State private var busy = false
    @State private var error: String?

    /// The unlocked vault, when AutoFill can't serve it yet and Face ID can
    /// be turned on here.
    private var needsFaceID: String? {
        guard model.session != nil, FaceIDKeys.isAvailable, let name = model.sessionVault,
              enabled != nil, !available.contains(name) else { return nil }
        return name
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Riegel AutoFill", value: enabled.map { $0 ? "On" : "Off" } ?? "…")
                        .accessibilityIdentifier("autoFillState")
                    if enabled == false, AutoFillProvider.canAsk {
                        Button("Turn On AutoFill") {
                            Task { await run { await AutoFillProvider.turnOn(ask: true) } }
                        }
                        .disabled(busy)
                        .accessibilityIdentifier("turnOnAutoFill")
                    }
                    Button("Open AutoFill Settings") {
                        ASSettingsHelper.openCredentialProviderAppSettings()
                    }
                } footer: {
                    Text("Turn on Riegel under AutoFill & Passwords in Settings.")
                }
                if let name = needsFaceID {
                    Section {
                        Button("Turn On Face ID for “\(name)”") {
                            Task { await run { try await model.setFaceID(true) } }
                        }
                        .disabled(busy)
                        .accessibilityIdentifier("autoFillTurnOnFaceID")
                    } footer: {
                        if let error {
                            Text(error).foregroundStyle(.red)
                        } else {
                            Text("AutoFill needs Face ID for “\(name)”: it unlocks the vault with Face ID only.")
                        }
                    }
                }
                Section {
                    ForEach(model.vaults, id: \.name) { vault in
                        LabeledContent(vault.name, value: available.contains(vault.name) ? "Available" : "Needs Face ID")
                    }
                } header: {
                    Text("Vaults")
                } footer: {
                    Text("AutoFill unlocks with Face ID only: turn it on in a vault’s menu to use that vault.")
                }
            }
            .navigationTitle("AutoFill")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            // Again on returning from Settings.
            .task(id: scenePhase) { await load() }
        }
    }

    /// Then reads the state again: only that counts.
    private func run(_ action: () async throws -> Void) async {
        busy = true
        error = nil
        do {
            try await action()
        } catch {
            self.error = error.userMessage
        }
        await load()
        busy = false
    }

    private func load() async {
        enabled = await AutoFillProvider.isOn()
        let names = model.vaults.map(\.name)
        available = await Task.detached {
            Set(names.filter { FaceIDKeys.has(vault: $0, sharedOnly: true) })
        }.value
    }
}

/// The devices of the synced vault, read-only (removing one is done on the
/// Mac), and where this iPhone stands.
struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var devices: [DeviceInfo] = []
    @State private var status: SyncStatus?
    @State private var showRemoved = false

    var body: some View {
        NavigationStack {
            List {
                if let status {
                    Section("This iPhone") {
                        LabeledContent("Name", value: status.deviceName ?? "—")
                        LabeledContent("Sync key", value: status.epoch == 0 ? "—" : "#\(status.epoch)")
                        LabeledContent("Status", value: statusText)
                    }
                }
                Section {
                    ForEach(devices.filter { showRemoved || !$0.removed }, id: \.id) { d in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(d.name)
                                if d.isThisDevice { Text("This iPhone").font(.caption).foregroundStyle(.secondary) }
                                if d.isRecoveryKit { Text("Recovery kit").font(.caption).foregroundStyle(.orange) }
                                if d.removed { Text("Removed").font(.caption).foregroundStyle(.red) }
                                if !d.removed && !d.postQuantum { Text("Key not quantum-safe").font(.caption).foregroundStyle(.orange) }
                            }
                            Text("Added \(Date(timeIntervalSince1970: Double(d.addedAtMs) / 1000).formatted(date: .abbreviated, time: .omitted))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("device-\(d.name)")
                    }
                    Toggle("Show removed devices", isOn: $showRemoved)
                        .accessibilityIdentifier("showRemovedDevices")
                } header: {
                    Text("Devices")
                } footer: {
                    Text("Devices are added and removed on your Mac.")
                }
            }
            .navigationTitle("Devices")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("devicesDone")
                }
            }
            // Again after every sync (and save): the list may have changed.
            .task(id: model.revision) { await load() }
        }
    }

    private var statusText: String {
        switch model.syncState {
        case .idle(let date): date.map { "Synced at \($0.formatted(date: .omitted, time: .shortened))" } ?? "Not synced yet"
        case .syncing: "Syncing…"
        case .offline: "Kept offline"
        case .failed(_, .removed(certain: true)): "Removed from sync"
        case .failed(_, .removed(certain: false)): "Can’t open the synced vault"
        case .failed(_, .needsPairing): "Needs to be connected again"
        case .failed: "Sync failed"
        }
    }

    private func load() async {
        guard let session = model.session else { return }
        let (list, st) = (try? await offMain { (session.devices(), session.syncStatus()) }) ?? ([], nil)
        devices = list
        status = st
    }
}
