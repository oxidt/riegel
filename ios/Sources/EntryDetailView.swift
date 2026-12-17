import SwiftUI

struct EntryDetailView: View {
    let id: String
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var entry: EntryDetail?
    @State private var error: String?
    @State private var revealed = false
    @State private var otp: OtpCode?
    @State private var editing = false
    @State private var copied: String?
    @State private var showHistory = false
    @State private var confirmRemovePasskey = false
    @State private var removeError: String?

    var body: some View {
        Form {
            if let entry {
                fields(entry)
            } else if let error {
                ContentUnavailableView("Entry Unavailable", systemImage: "exclamationmark.triangle", description: Text(error))
            } else {
                ProgressView().frame(maxWidth: .infinity)
            }
        }
        .navigationTitle(entry?.name ?? "")
        .navigationBarTitleDisplayMode(.inline)
        // Always the same toolbar items, only enabled or not: rebuilding them
        // when a sync reloads the entry would close an open menu.
        .toolbar {
            Button("Edit") { editing = true }
                .disabled(entry == nil)
                .accessibilityIdentifier("editEntry")
            // Not daily use: behind the entry's menu.
            Menu {
                    Button {
                        showHistory = true
                    } label: {
                        Label("History…", systemImage: "clock.arrow.circlepath")
                    }
                    .accessibilityIdentifier("history")
                    if entry?.passkey != nil {
                        Button(role: .destructive) {
                            confirmRemovePasskey = true
                        } label: {
                            Label("Remove Passkey…", systemImage: "person.badge.key")
                        }
                        .accessibilityIdentifier("removePasskey")
                    }
                } label: {
                    Label("More", systemImage: "ellipsis.circle")
                }
                .disabled(entry == nil)
                .accessibilityIdentifier("entryMenu")
        }
        .navigationDestination(isPresented: $showHistory) {
            HistoryView(entryId: id)
        }
        .confirmationDialog("Remove this passkey?", isPresented: $confirmRemovePasskey, titleVisibility: .visible) {
            Button("Remove Passkey", role: .destructive) {
                Task {
                    do {
                        try await model.removePasskey(of: id)
                    } catch {
                        removeError = error.userMessage
                    }
                }
            }
        } message: {
            Text("You can no longer sign in with it from Riegel; it stays in the history.")
        }
        .alert("Something went wrong", isPresented: Binding(get: { removeError != nil }, set: { if !$0 { removeError = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(removeError ?? "")
        }
        .sheet(isPresented: $editing, onDismiss: { Task { await load() } }) {
            if let entry {
                EntryEditView(mode: .edit(entry), onDeleted: { dismiss() })
            }
        }
        .overlay(alignment: .bottom) {
            if let copied {
                Text(copied)
                    .font(.footnote.weight(.medium))
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(.regularMaterial, in: Capsule())
                    .padding(.bottom, 16)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .accessibilityAddTraits(.updatesFrequently)
            }
        }
        .animation(.default, value: copied)
        .task { await load() }
        .task(id: entry?.otp) { await tickOTP() }
        // A sync or save may have changed it, secrets included, or removed it.
        .onChange(of: model.revision) { Task { await load() } }
    }

    @ViewBuilder private func fields(_ entry: EntryDetail) -> some View {
        Section {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Username").font(.caption).foregroundStyle(.secondary)
                    Text(entry.username.isEmpty ? "—" : entry.username)
                        .textSelection(.enabled)
                        .accessibilityLabel(entry.username.isEmpty ? "Not set" : entry.username)
                }
                .accessibilityElement(children: .combine)
                Spacer()
                copyButton("Copy username", value: entry.username, what: "Username")
            }
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Password").font(.caption).foregroundStyle(.secondary)
                    Text(entry.password.isEmpty ? "—" : revealed ? entry.password : String(repeating: "•", count: 10))
                        .font(.body.monospaced())
                        .accessibilityLabel(entry.password.isEmpty ? "Not set" : revealed ? entry.password : "Hidden")
                }
                .accessibilityElement(children: .combine)
                Spacer()
                Button {
                    revealed.toggle()
                } label: {
                    Image(systemName: revealed ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(revealed ? "Hide password" : "Show password")
                copyButton("Copy password", value: entry.password, what: "Password")
            }
        }
        if entry.otp != nil {
            Section("One-time code") {
                HStack {
                    if let otp {
                        Text(grouped(otp.code))
                            .font(.title2.monospacedDigit())
                            .accessibilityLabel(otp.code.map(String.init).joined(separator: " "))
                        Spacer()
                        Text("\(otp.remainingSeconds) s")
                            .font(.callout.monospacedDigit())
                            .foregroundStyle(otp.remainingSeconds <= 5 ? .orange : .secondary)
                            .accessibilityLabel("\(otp.remainingSeconds) seconds left")
                        copyButton("Copy one-time code", value: otp.code, what: "One-time code")
                    } else {
                        ProgressView()
                    }
                }
            }
        }
        if let passkey = entry.passkey {
            Section("Passkey") {
                VStack(alignment: .leading, spacing: 2) {
                    if passkey.usable {
                        Text("\(passkey.rpId) · \(passkey.userName)")
                        Text("Created \(Date(timeIntervalSince1970: Double(passkey.createdAt)).formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("From a newer version of Riegel; kept, not used here")
                            .foregroundStyle(.secondary)
                    }
                }
                .accessibilityElement(children: .combine)
            }
        }
        if let raw = entry.url, !raw.isEmpty {
            Section("Website") {
                if let url = openableURL(raw) {
                    Link(destination: url) {
                        Label(url.host ?? raw, systemImage: "safari")
                    }
                } else {
                    Text(raw)
                }
            }
        }
        if !entry.notes.isEmpty {
            Section("Notes") {
                Text(entry.notes).textSelection(.enabled)
            }
        }
    }

    private func copyButton(_ label: String, value: String, what: String) -> some View {
        Button {
            Clipboard.copySecret(value)
            copied = "\(what) copied — clears in \(Int(Clipboard.clearAfter)) s"
            Task {
                try? await Task.sleep(for: .seconds(2))
                copied = nil
            }
        } label: {
            Image(systemName: "doc.on.doc")
        }
        .buttonStyle(.borderless)
        .disabled(value.isEmpty)
        .accessibilityLabel(label)
    }

    private func grouped(_ code: String) -> String {
        guard code.count == 6 || code.count == 8 else { return code }
        let mid = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<mid]) \(code[mid...])"
    }

    private func load() async {
        guard let session = model.session else { return }
        let id = self.id
        do {
            let loaded = try await offMain { try session.entry(id: id) }
            // Unchanged by the sync or save: leave the view (and an open
            // menu) alone.
            if loaded != entry { entry = loaded }
        } catch {
            entry = nil
            self.error = error.userMessage
        }
    }

    private func tickOTP() async {
        guard entry?.otp != nil, let session = model.session else {
            otp = nil
            return
        }
        let id = self.id
        while !Task.isCancelled {
            otp = try? await offMain { try session.otpCode(id: id) }
            try? await Task.sleep(for: .seconds(1))
        }
    }
}


/// Field names as the user knows them.
func fieldTitle(_ name: String) -> String {
    switch name {
    case "name": "Name"
    case "url": "Website"
    case "username": "Username"
    case "password": "Password"
    case "notes": "Notes"
    case "otp": "One-time code"
    case "match_mode": "Matching"
    default: name
    }
}

/// "Password changed", "Username and website changed", "Created".
func changeSummary(_ item: HistoryItem) -> String {
    let names = item.fields.map { fieldTitle($0.name) }
    if item.created { return "Created" }
    if names.isEmpty { return "Deleted or restored" }
    if names.count >= 5 { return "Many fields changed" }
    if names.count == 1 { return "\(names[0]) changed" }
    return names.dropLast().joined(separator: ", ") + " and " + names.last!.lowercased() + " changed"
}

/// An entry's changes, newest first.
struct HistoryView: View {
    let entryId: String
    @Environment(AppModel.self) private var model
    @State private var items: [HistoryItem] = []
    @State private var error: String?

    var body: some View {
        List {
            // Keyed by the version, not its place: a sync may add one above.
            ForEach(items, id: \.opId) { item in
                NavigationLink {
                    HistoryVersionView(entryId: entryId, item: item, summary: changeSummary(item))
                } label: {
                    HistoryRow(item: item, summary: changeSummary(item))
                }
                .accessibilityIdentifier("history-\(item.index)")
            }
            if let error {
                Text(error).foregroundStyle(.secondary)
            }
        }
        .overlay {
            if items.isEmpty && error == nil {
                ProgressView()
            }
        }
        .navigationTitle("History")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: model.revision) { await load() }
    }

    private func load() async {
        do {
            items = try await model.history(of: entryId)
        } catch {
            self.error = error.userMessage
        }
    }
}

struct HistoryRow: View {
    let item: HistoryItem
    let summary: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(summary)
            Text("\(Date(timeIntervalSince1970: TimeInterval(item.time)).formatted(.relative(presentation: .named))) · \(item.thisDevice ? "This iPhone" : item.deviceName)")
                .font(.caption)
                .foregroundStyle(.secondary)
            if item.concurrent {
                Text("Also changed at the same time on another device; that change was kept")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            if item.setAside {
                Text("Set aside on this iPhone")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// One version: its values (secrets hidden until revealed) and restore.
struct HistoryVersionView: View {
    let entryId: String
    let item: HistoryItem
    let summary: String
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var values: [String: String] = [:]
    @State private var revealed: Set<String> = []
    @State private var confirmRestore = false
    @State private var restoredNew = false
    @State private var copied: String?
    @State private var error: String?

    var body: some View {
        Form {
            Section {
                ForEach(item.fields, id: \.name) { field in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(fieldTitle(field.name)).font(.caption).foregroundStyle(.secondary)
                            Text(display(field))
                                .font(field.secret ? .body.monospaced() : .body)
                                // Says what is shown: "Not set" for the dash.
                                .accessibilityLabel(!field.hasValue ? "Not set" : field.secret && !revealed.contains(field.name) ? "Hidden" : display(field))
                        }
                        .accessibilityElement(children: .combine)
                        Spacer()
                        if field.secret && field.hasValue {
                            Button {
                                Task { await reveal(field.name) }
                            } label: {
                                Image(systemName: revealed.contains(field.name) ? "eye.slash" : "eye")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel(revealed.contains(field.name) ? "Hide \(fieldTitle(field.name))" : "Show \(fieldTitle(field.name))")
                            Button {
                                Task { await copy(field.name) }
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Copy \(fieldTitle(field.name))")
                        }
                    }
                }
            } header: {
                Text(summary)
            } footer: {
                Text("\(Date(timeIntervalSince1970: TimeInterval(item.time)).formatted(date: .abbreviated, time: .shortened)) · \(item.thisDevice ? "This iPhone" : item.deviceName)")
            }
            if item.restorable {
                Section {
                    Button("Restore This Version") { confirmRestore = true }
                        .accessibilityIdentifier("restoreVersion")
                }
            }
            if let error {
                Section { Text(error).foregroundStyle(.red) }
            }
        }
        .navigationTitle("Version")
        .navigationBarTitleDisplayMode(.inline)
        .overlay(alignment: .bottom) {
            if let copied {
                Text(copied)
                    .font(.footnote.weight(.medium))
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(.regularMaterial, in: Capsule())
                    .padding(.bottom, 16)
            }
        }
        .task { await loadPlain() }
        // Leaving the screen hides what was revealed.
        .onDisappear { revealed = []; values = values.filter { k, _ in !isSecret(k) } }
        .confirmationDialog("Restore this version?", isPresented: $confirmRestore, titleVisibility: .visible) {
            Button("Restore") { Task { await restore() } }
                .accessibilityIdentifier("confirmRestore")
        } message: {
            Text("The fields of this version become the current values. The change you replace stays in the history.")
        }
        .alert("Restored as a new entry", isPresented: $restoredNew) {
            Button("OK") { dismiss() }
        } message: {
            Text("The original entry was deleted for good, so these values are in a new entry.")
        }
    }

    private func isSecret(_ name: String) -> Bool {
        item.fields.first { $0.name == name }?.secret ?? false
    }

    private func display(_ field: HistoryField) -> String {
        if !field.hasValue { return "—" }
        if field.secret && !revealed.contains(field.name) { return String(repeating: "•", count: 10) }
        guard let value = values[field.name], !value.isEmpty else { return "—" }
        if field.name == "match_mode" {
            switch value {
            case "domain": return "This site and its subdomains"
            case "exact": return "This site only"
            default: return "\(value) (from a newer version; matches nothing here)"
            }
        }
        return value
    }

    /// Non-secret values right away; secrets only on reveal or copy.
    private func loadPlain() async {
        for field in item.fields where !field.secret {
            do {
                values[field.name] = try await model.historyValue(of: entryId, version: item.opId, field: field.name) ?? ""
            } catch {
                gone(error)
            }
        }
    }

    /// The version left the history (a sync dropped it): back to the list.
    private func gone(_ error: Error) {
        if let e = error as? RiegelError, case .VersionUnavailable = e {
            dismiss()
        } else {
            self.error = error.userMessage
        }
    }

    private func reveal(_ name: String) async {
        if revealed.contains(name) {
            revealed.remove(name)
            return
        }
        do {
            values[name] = try await model.historyValue(of: entryId, version: item.opId, field: name) ?? ""
            revealed.insert(name)
        } catch {
            gone(error)
        }
    }

    private func copy(_ name: String) async {
        let value: String
        do {
            guard let v = try await model.historyValue(of: entryId, version: item.opId, field: name), !v.isEmpty else { return }
            value = v
        } catch {
            gone(error)
            return
        }
        Clipboard.copySecret(value)
        copied = "\(fieldTitle(name)) copied — clears in \(Int(Clipboard.clearAfter)) s"
        try? await Task.sleep(for: .seconds(2))
        copied = nil
    }

    private func restore() async {
        do {
            let result = try await model.restore(entryId, version: item.opId)
            if result.isNew {
                restoredNew = true
            } else {
                dismiss()
            }
        } catch {
            gone(error)
        }
    }
}

/// Deleted entries that can still be restored (90 days).
struct RecentlyDeletedView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var items: [DeletedEntry] = []
    @State private var loaded = false
    @State private var error: String?

    var body: some View {
        NavigationStack {
            List {
                ForEach(items, id: \.id) { d in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(d.name.isEmpty ? "Unnamed" : d.name)
                            Text(d.daysLeft == 1 ? "1 day left" : "\(d.daysLeft) days left")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .accessibilityElement(children: .combine)
                        Spacer()
                        Button("Restore") { Task { await undelete(d.id) } }
                            .buttonStyle(.bordered)
                            .accessibilityIdentifier("undelete-\(d.name)")
                    }
                }
                if let error {
                    Text(error).foregroundStyle(.red)
                }
            }
            .overlay {
                if loaded && items.isEmpty {
                    ContentUnavailableView(
                        "No Recently Deleted Entries", systemImage: "trash",
                        description: Text("Deleted entries stay here for 90 days.")
                    )
                }
            }
            .navigationTitle("Recently Deleted")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("recentlyDeletedDone")
                }
            }
            .task(id: model.revision) { await load() }
        }
    }

    private func load() async {
        items = (try? await model.recentlyDeleted()) ?? []
        loaded = true
    }

    private func undelete(_ id: String) async {
        do {
            try await model.undelete(id)
        } catch {
            self.error = error.userMessage
        }
    }
}

/// Changes a sync or a purge removed from the vault, kept on this iPhone.
struct SetAsideView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var items: [SetAsideEntry] = []

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(items, id: \.id) { e in
                        NavigationLink {
                            HistoryView(entryId: e.id)
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(e.name.isEmpty ? "Unnamed" : e.name)
                                Text("Kept until \(Date(timeIntervalSince1970: TimeInterval(e.expiresAt)).formatted(date: .abbreviated, time: .omitted))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                } footer: {
                    Text("Changes a sync removed from this vault (for example values a removed device had changed) are kept here for 90 days. Open one and restore a version to use it again.")
                }
            }
            .navigationTitle("Set Aside")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .task(id: model.revision) { items = (try? await model.setAside()) ?? [] }
        }
    }
}

/// The latest thing a sync reported, as one line in the sync status bar,
/// with "Show" where there is something to show.
struct NoticeLine: View {
    @Environment(AppModel.self) private var model
    @State private var showSetAside = false

    var body: some View {
        // The oldest first; acknowledging it shows the next.
        if let notice = model.notices.first {
            HStack(spacing: 8) {
                Text(notice.text)
                    .lineLimit(2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if notice.kind == .setAside {
                    Button("Show") { showSetAside = true }
                        .accessibilityIdentifier("noticeShow")
                }
                Button {
                    Task { await model.dismissNotice(notice) }
                } label: {
                    Image(systemName: "xmark")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Dismiss")
                .accessibilityIdentifier("noticeDismiss")
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("notice")
            // Seen once shown: acknowledged when the sheet closes.
            .sheet(isPresented: $showSetAside, onDismiss: { Task { await model.dismissNotice(notice) } }) {
                SetAsideView()
            }
        }
    }
}
