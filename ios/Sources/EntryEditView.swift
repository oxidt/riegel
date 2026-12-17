import SwiftUI

struct EntryEditView: View {
    enum Mode {
        case add
        case edit(EntryDetail)
    }

    let mode: Mode
    var onDeleted: (() -> Void)?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var url: String
    @State private var username: String
    @State private var password: String
    @State private var notes: String
    @State private var otp: String
    @State private var exact: Bool
    @State private var showPassword = false
    @State private var length = 20
    @State private var symbols = true
    @State private var saving = false
    @State private var error: String?
    @State private var confirmDelete = false
    /// The entry and version this form was opened with, fixed until it
    /// closes: the parent may rebuild the sheet with a newer entry after a
    /// sync, but `@State` keeps the old field values, so saving must name
    /// the old version and be refused if the entry changed meanwhile.
    @State private var editingID: String?
    @State private var editingRevision: UInt64

    init(mode: Mode, onDeleted: (() -> Void)? = nil) {
        self.mode = mode
        self.onDeleted = onDeleted
        var e: EntryDetail?
        if case .edit(let entry) = mode { e = entry }
        _editingID = State(initialValue: e?.id)
        _editingRevision = State(initialValue: e?.revision ?? 0)
        _name = State(initialValue: e?.name ?? "")
        _url = State(initialValue: e?.url ?? "")
        _username = State(initialValue: e?.username ?? "")
        _password = State(initialValue: e?.password ?? "")
        _notes = State(initialValue: e?.notes ?? "")
        _otp = State(initialValue: e?.otp ?? "")
        _exact = State(initialValue: e?.matchMode == .exact)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Name", text: $name)
                        .accessibilityIdentifier("entryName")
                    TextField("Website", text: $url)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("entryURL")
                }
                Section("Login") {
                    TextField("Username", text: $username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("entryUsername")
                    HStack {
                        Group {
                            if showPassword {
                                TextField("Password", text: $password)
                                    .font(.body.monospaced())
                            } else {
                                SecureField("Password", text: $password)
                            }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        // Keeps iOS from offering iCloud "Use Strong Password?" here.
                        .textContentType(.oneTimeCode)
                        .accessibilityIdentifier("entryPassword")
                        Button {
                            showPassword.toggle()
                        } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(showPassword ? "Hide password" : "Show password")
                    }
                    Button("Generate Password") { Task { await generate() } }
                        .accessibilityIdentifier("generatePassword")
                }
                Section {
                    Stepper("Length: \(length)", value: $length, in: 8...64)
                    Toggle("Symbols", isOn: $symbols)
                } header: {
                    Text("Generator")
                }
                Section {
                    SecureField("Setup key or otpauth:// link", text: $otp)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("entryOTP")
                } header: {
                    Text("One-time code (2FA)")
                } footer: {
                    Text("Leave empty if the site has no two-factor codes.")
                }
                Section {
                    Picker("Fill on", selection: $exact) {
                        Text("Site and its subdomains").tag(false)
                        Text("This exact site only").tag(true)
                    }
                } header: {
                    Text("Matching")
                } footer: {
                    Text("Used by the browser extension on your computer.")
                }
                Section("Notes") {
                    TextField("Notes", text: $notes, axis: .vertical)
                        .lineLimit(3...12)
                        .accessibilityIdentifier("entryNotes")
                }
                if editingID != nil {
                    Section {
                        Button("Delete Entry", role: .destructive) { confirmDelete = true }
                            .accessibilityIdentifier("deleteEntry")
                    }
                }
            }
            .navigationTitle(editingID == nil ? "New Entry" : "Edit Entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.disabled(saving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { Task { await save() } }
                        .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || saving)
                        .accessibilityIdentifier("saveEntry")
                }
            }
            .alert("Couldn’t Save", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(error ?? "")
            }
            .confirmationDialog("Delete “\(name)”?", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("Delete Entry", role: .destructive) { Task { await delete() } }
            } message: {
                Text("It is also deleted on your other devices when they sync.")
            }
            .interactiveDismissDisabled(saving)
        }
    }

    private func generate() async {
        let (length, symbols) = (UInt32(self.length), self.symbols)
        do {
            password = try await offMain { try generatePassword(length: length, symbols: symbols) }
            showPassword = true
        } catch {
            self.error = error.userMessage
        }
    }

    private func save() async {
        saving = true
        defer { saving = false }
        let blank = { (s: String) -> String? in
            let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty ? nil : t
        }
        let fields = EntryFields(
            name: name, url: blank(url), username: username, password: password, notes: notes,
            otp: blank(otp), matchMode: exact ? .exact : .domain)
        do {
            try await model.save(fields, id: editingID, revision: editingRevision)
            dismiss()
        } catch {
            self.error = error.userMessage
        }
    }

    private func delete() async {
        guard let id = editingID else { return }
        saving = true
        defer { saving = false }
        do {
            try await model.delete(id: id)
            dismiss()
            onDeleted?()
        } catch {
            self.error = error.userMessage
        }
    }
}
