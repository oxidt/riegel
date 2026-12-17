import SwiftUI

/// The entry list of the unlocked vault.
struct VaultView: View {
    @Environment(AppModel.self) private var model
    @State private var search = ""
    @State private var adding = false

    private var filtered: [EntrySummary] {
        let query = search.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return model.entries }
        return model.entries.filter { e in
            [e.name, e.username, e.url ?? ""].contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    var body: some View {
        NavigationStack {
            List(filtered, id: \.id) { entry in
                NavigationLink(value: entry.id) {
                    EntryRow(entry: entry)
                }
            }
            .overlay {
                if model.entries.isEmpty {
                    ContentUnavailableView {
                        Label("No Entries", systemImage: "key")
                    } description: {
                        Text("Add one with +, or pull down to sync entries from your other devices.")
                    }
                } else if filtered.isEmpty {
                    ContentUnavailableView.search(text: search)
                }
            }
            .searchable(text: $search, prompt: "Search")
            .refreshable { await model.sync() }
            .navigationTitle(model.session?.name() ?? "")
            .navigationDestination(for: String.self) { id in
                EntryDetailView(id: id)
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        model.lock()
                    } label: {
                        Label("Lock", systemImage: "lock")
                    }
                    .accessibilityIdentifier("lock")
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    VaultMenu()
                    Button {
                        adding = true
                    } label: {
                        Label("Add Entry", systemImage: "plus")
                    }
                    .accessibilityIdentifier("addEntry")
                }
            }
            .safeAreaInset(edge: .top, spacing: 0) {
                SyncProblemBanner()
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                SyncStatusBar()
            }
            .sheet(isPresented: $adding) {
                EntryEditView(mode: .add)
            }
        }
    }
}

struct EntryRow: View {
    let entry: EntrySummary

    private var subtitle: String {
        [entry.username, entry.host ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(entry.name)
                .font(.body)
            if !subtitle.isEmpty {
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}

/// Shown above the list when this iPhone is no longer part of the synced
/// vault (removed, or no key for it) or must be connected again. The vault
/// stays usable; deleting it is only ever an explicit, confirmed choice.
struct SyncProblemBanner: View {
    @Environment(AppModel.self) private var model
    @State private var confirmDelete = false

    var body: some View {
        if case .failed(let message, let problem) = model.syncState, problem != .other {
            VStack(alignment: .leading, spacing: 8) {
                Text(title(problem)).font(.subheadline.weight(.semibold))
                Text(detail(problem, message)).font(.footnote).foregroundStyle(.secondary)
                HStack {
                    Button("Keep Offline") { model.keepOffline() }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("keepOffline")
                    Spacer()
                    Button("Delete from iPhone…", role: .destructive) { confirmDelete = true }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("deleteAfterRemoval")
                }
                .font(.footnote)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.12))
            // `.contain` first: an identifier on a plain container is passed
            // on to its children and would replace the buttons' own ones.
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("syncProblemBanner")
            .confirmationDialog(
                "Delete “\(model.activeVault ?? "")” from this iPhone?",
                isPresented: $confirmDelete, titleVisibility: .visible
            ) {
                Button("Delete Vault", role: .destructive) {
                    guard let name = model.activeVault else { return }
                    Task {
                        do {
                            try await model.removeVault(name)
                        } catch {
                            model.startupError = error.userMessage
                        }
                    }
                }
                .accessibilityIdentifier("confirmDeleteAfterRemoval")
            } message: {
                Text("The entries on this iPhone are deleted, including changes that never synced. Your other devices are not affected.")
            }
        }
    }

    /// One more line, not the title again.
    private func detail(_ problem: SyncProblem, _ message: String) -> String {
        switch problem {
        case .removed(certain: true): "Nothing was uploaded. To sync it again, connect this iPhone anew from your Mac."
        case .removed(certain: false): "It may have been removed from sync on your Mac, or the synced copy is damaged. Nothing was uploaded."
        case .needsPairing: "Your Mac upgraded the vault to per-device keys. Connect this iPhone again with a new code from the Mac."
        case .other: message
        }
    }

    private func title(_ problem: SyncProblem) -> String {
        switch problem {
        case .removed(certain: true): "This iPhone was removed from sync. Your entries are still here."
        case .removed(certain: false): "This iPhone can’t open the synced vault. Your entries are still here."
        case .needsPairing: "Connect this iPhone again. Your entries are still here."
        case .other: ""
        }
    }
}

/// Last synced / syncing / failed, at the bottom of the list.
struct SyncStatusBar: View {
    @Environment(AppModel.self) private var model
    @State private var showDetails = false

    var body: some View {
        if !model.notices.isEmpty {
            // Takes the status line's place until dismissed.
            NoticeLine()
                .font(.footnote)
                .padding(.horizontal)
                .padding(.vertical, 10)
                .background(.bar)
        } else {
            status
        }
    }

    private var status: some View {
        Group {
            switch model.syncState {
            case .syncing:
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Syncing…")
                }
            case .idle(let date):
                Label {
                    if let date {
                        Text("Synced at \(date.formatted(date: .omitted, time: .shortened))")
                    } else {
                        Text("Not synced yet")
                    }
                } icon: {
                    Image(systemName: date == nil ? "icloud" : "checkmark.icloud")
                }
            case .offline:
                Button {
                    Task { await model.resumeSync() }
                } label: {
                    Label("Offline — sync again", systemImage: "icloud.slash")
                }
                .accessibilityIdentifier("syncOffline")
            case .failed(_, let problem) where problem != .other:
                // The banner above says what happened; no second alarm here.
                Label("Not syncing", systemImage: "icloud.slash")
                    .accessibilityIdentifier("notSyncing")
            case .failed:
                Button {
                    showDetails = true
                } label: {
                    Label("Sync failed — details", systemImage: "exclamationmark.icloud")
                        .foregroundStyle(.red)
                }
                .accessibilityIdentifier("syncFailed")
            }
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .background(.bar)
        .accessibilityElement(children: .combine)
        .alert("Sync failed", isPresented: $showDetails) {
            Button("Try Again") { Task { await model.sync() } }
            Button("OK", role: .cancel) {}
        } message: {
            if case .failed(let message, _) = model.syncState {
                Text(message + "\n\nYour changes on this iPhone are kept.")
            }
        }
    }
}
