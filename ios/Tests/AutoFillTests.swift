import XCTest
@testable import Riegel

/// The decisions behind the AutoFill extension and the shared storage, as
/// plain values (the extension's view controller only forwards to them).
final class AutoFillTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    private func write(_ text: String, _ url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }

    private func read(_ url: URL) throws -> String { try String(contentsOf: url, encoding: .utf8) }

    func testTheStorageMoveBringsEveryFileAndCanBeRepeated() throws {
        let old = dir.appendingPathComponent("old/Riegel"), new = dir.appendingPathComponent("group/Riegel")
        for name in ["personal.json", "personal.lock", "personal.sync-lock", "vaults.json"] {
            try write("content of \(name)", old.appendingPathComponent(name))
        }
        // The simulator reads no protection class back: record the calls.
        var protected: [String] = []
        try Storage.move(from: old, to: new) { url in
            protected.append(url.lastPathComponent)
            try Storage.protectCompletely(url)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path), "removed once empty")
        for name in ["personal.json", "personal.lock", "personal.sync-lock", "vaults.json"] {
            XCTAssertEqual(try read(new.appendingPathComponent(name)), "content of \(name)")
        }
        XCTAssertEqual(protected, ["Riegel", "personal.json", "personal.lock", "personal.sync-lock", "vaults.json"],
                       "the directory, then every file, the list last")
        // Again (the next launch): nothing to do, nothing lost.
        try Storage.move(from: old, to: new)
        XCTAssertEqual(try read(new.appendingPathComponent("personal.json")), "content of personal.json")
    }

    func testAnInterruptedMoveIsFinishedWithoutOverwritingAnything() throws {
        let old = dir.appendingPathComponent("old"), new = dir.appendingPathComponent("new")
        // Interrupted earlier: one vault already moved, the other and the list not yet.
        try write("work", new.appendingPathComponent("work.json"))
        try write("personal", old.appendingPathComponent("personal.json"))
        try write("list", old.appendingPathComponent("vaults.json"))
        // A file in both places (never expected): the new one wins, the old one stays.
        try write("old copy", old.appendingPathComponent("notes.json"))
        try write("new copy", new.appendingPathComponent("notes.json"))
        try Storage.move(from: old, to: new)
        XCTAssertEqual(try read(new.appendingPathComponent("work.json")), "work")
        XCTAssertEqual(try read(new.appendingPathComponent("personal.json")), "personal")
        XCTAssertEqual(try read(new.appendingPathComponent("vaults.json")), "list")
        XCTAssertEqual(try read(new.appendingPathComponent("notes.json")), "new copy")
        XCTAssertEqual(try read(old.appendingPathComponent("notes.json")), "old copy", "kept, not deleted")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: old.path), ["notes.json"])
        try Storage.move(from: dir.appendingPathComponent("missing"), to: new)
    }

    func testUITestsKeepTheirOwnDirectoryInTheGroupContainer() throws {
        let base = URL(fileURLWithPath: "/base")
        XCTAssertEqual(Storage.directory(in: base, uiTesting: false).path, "/base/Riegel")
        XCTAssertEqual(Storage.directory(in: base, uiTesting: true).path, "/base/Riegel-UITests")
        let group = try XCTUnwrap(
            FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Storage.appGroup),
            "the App Group entitlement is missing")
        XCTAssertEqual(try Storage.dataDirectory().standardizedFileURL, Storage.directory(in: group, uiTesting: false).standardizedFileURL)
    }

    private func identity(
        _ id: String, host: String?, hasPassword: Bool, passkey: PasskeyIdentity? = nil
    ) -> AutofillIdentity {
        AutofillIdentity(entryId: id, host: host, username: "me", hasPassword: hasPassword, passkey: passkey)
    }

    func testIdentitiesOfferPasswordsAndPasskeysButNoPasskeyOnlyEntryAsAPassword() {
        let pk = PasskeyIdentity(rpId: "example.com", userName: "me@example.com", credentialId: Data([1, 2]), userHandle: Data([3]))
        let both = UUID().uuidString, passkeyOnly = UUID().uuidString, noSite = UUID().uuidString
        let built = AutoFillIdentities.build([
            identity(both, host: "example.com", hasPassword: true, passkey: pk),
            identity(passkeyOnly, host: nil, hasPassword: false, passkey: pk),
            identity(noSite, host: nil, hasPassword: true),
        ])
        XCTAssertEqual(built, [
            .password(entry: both, host: "example.com", user: "me"),
            .passkey(entry: both, rpID: "example.com", user: "me@example.com", credentialID: Data([1, 2]), userHandle: Data([3])),
            .passkey(entry: passkeyOnly, rpID: "example.com", user: "me@example.com", credentialID: Data([1, 2]), userHandle: Data([3])),
        ])
    }

    func testRecordIdentifiersCarryVaultAndEntryBothWays() {
        let entry = UUID().uuidString.lowercased()
        for vault in ["Personal", "Work: shared", "Ünïcødé 🔐", "a:b:c"] {
            let record = AutoFillIdentities.recordIdentifier(vault: vault, entry: entry)
            let back = AutoFillIdentities.parse(recordIdentifier: record)
            XCTAssertEqual(back?.vault, vault)
            XCTAssertEqual(back?.entry, entry)
        }
        XCTAssertNil(AutoFillIdentities.parse(recordIdentifier: "no colon"))
        XCTAssertNil(AutoFillIdentities.parse(recordIdentifier: "not-a-uuid:Personal"))
        XCTAssertNil(AutoFillIdentities.parse(recordIdentifier: "\(entry):"))
    }

    func testUpdatingOneVaultKeepsTheOtherVaultsIdentities() throws {
        let file = AutoFillIdentities.file(in: dir)
        let a = [AutoFillIdentities.Saved.password(entry: UUID().uuidString, host: "a.com", user: "me")]
        let b = [AutoFillIdentities.Saved.password(entry: UUID().uuidString, host: "b.com", user: "me")]
        try AutoFillIdentities.set(a, vault: "A", in: file)
        try AutoFillIdentities.set(b, vault: "B", in: file)
        let a2 = [AutoFillIdentities.Saved.password(entry: UUID().uuidString, host: "a2.com", user: "you")]
        XCTAssertEqual(try AutoFillIdentities.set(a2, vault: "A", in: file), ["A": a2, "B": b])
        // Face ID off or the vault removed: only its own go.
        XCTAssertEqual(try AutoFillIdentities.set(nil, vault: "B", in: file), ["A": a2])
        XCTAssertEqual(AutoFillIdentities.load(from: file), ["A": a2])
        XCTAssertEqual(AutoFillIdentities.load(from: dir.appendingPathComponent("missing")), [:])
    }

    func testTheListShowsMatchesFirstAndOnlyEntriesWithAPasswordInTheSearch() {
        func entry(_ name: String) -> EntrySummary {
            EntrySummary(id: UUID().uuidString, name: name, username: "me", url: nil, hasOtp: false, passkey: nil)
        }
        let (login, site, other, passkeyOnly) = (entry("Login"), entry("Site"), entry("Other"), entry("Passkey only"))
        let pk = { (rp: String, id: UInt8) in PasskeyIdentity(rpId: rp, userName: "me", credentialId: Data([id]), userHandle: Data()) }
        let identities = [
            identity(login.id, host: "login.example.com", hasPassword: true),
            identity(site.id, host: "example.com", hasPassword: true, passkey: pk("example.com", 1)),
            identity(other.id, host: "other.com", hasPassword: true, passkey: pk("other.com", 2)),
            identity(passkeyOnly.id, host: nil, hasPassword: false, passkey: pk("example.com", 3)),
        ]
        let rows = AutoFillList.rows(
            vault: "Personal", entries: [login, site, other, passkeyOnly], identities: identities,
            matching: [("https://login.example.com/x", [login.id, site.id]), ("example.com", [site.id])],
            passkey: (rpID: "example.com", allowed: [Data([3])]))
        XCTAssertEqual(rows.matching.map(\.entry.name), ["Login", "Site"])
        XCTAssertEqual(rows.matching.map(\.service), ["https://login.example.com/x", "https://login.example.com/x"])
        XCTAssertEqual(rows.all.map(\.entry.name), ["Login", "Site", "Other"], "no passkey-only entry")
        XCTAssertEqual(rows.passkeys.map(\.entry.name), ["Passkey only"], "only the allowed credential")
        XCTAssertEqual(
            AutoFillList.rows(
                vault: "Personal", entries: [site, passkeyOnly], identities: identities, matching: [],
                passkey: (rpID: "example.com", allowed: [])
            ).passkeys.map(\.entry.name), ["Site", "Passkey only"])

        // Released for the site it matched, also when tapped in the search;
        // anything else is a deliberate pick.
        let searchedLogin = rows.all[0], searchedOther = rows.all[2]
        XCTAssertEqual(AutoFillList.service(for: searchedLogin, matching: rows.matching), "https://login.example.com/x")
        XCTAssertNil(AutoFillList.service(for: searchedOther, matching: rows.matching))
    }

    /// An item an earlier version saved in the app's own access group: found,
    /// reported as such, and moved into the shared group (a plain item here;
    /// the real one needs Face ID to read).
    func testAKeyInTheOldAccessGroupIsFoundAndMovedToTheSharedOne() throws {
        let vault = "migration-\(UUID().uuidString)"
        defer { try? FaceIDKeys.remove(vault: vault) }
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.oxidt.riegel.vault-key",
            kSecAttrAccount as String: vault,
            kSecValueData as String: Data([7, 7, 7]),
        ]
        XCTAssertEqual(SecItemAdd(add as CFDictionary, nil), errSecSuccess)
        XCTAssertTrue(FaceIDKeys.has(vault: vault))
        XCTAssertFalse(FaceIDKeys.has(vault: vault, sharedOnly: true), "AutoFill can't use it yet")
        guard case .key(let key, let oldGroup?) = try FaceIDKeys.load(vault: vault) else {
            return XCTFail("not reported as an old item")
        }
        XCTAssertNotEqual(oldGroup, FaceIDKeys.sharedGroup)
        try FaceIDKeys.move(key, vault: vault, from: oldGroup)
        XCTAssertTrue(FaceIDKeys.has(vault: vault, sharedOnly: true))
        var old = add
        old.removeValue(forKey: kSecValueData as String)
        old[kSecAttrAccessGroup as String] = oldGroup
        XCTAssertEqual(SecItemCopyMatching(old as CFDictionary, nil), errSecItemNotFound, "the old item is gone")
    }

    func testANewPasskeyGoesToTheActiveFaceIDVaultElseTheOnlyOneElseTheUserPicks() {
        XCTAssertEqual(RegistrationTarget.choose(active: "Work", faceIDVaults: ["Personal", "Work"]), .vault("Work"))
        XCTAssertEqual(RegistrationTarget.choose(active: "Work", faceIDVaults: ["Personal"]), .vault("Personal"))
        XCTAssertEqual(RegistrationTarget.choose(active: nil, faceIDVaults: ["Personal"]), .vault("Personal"))
        XCTAssertEqual(
            RegistrationTarget.choose(active: "Old", faceIDVaults: ["Personal", "Work"]), .pick(["Personal", "Work"]))
        XCTAssertEqual(RegistrationTarget.choose(active: "Work", faceIDVaults: []), RegistrationTarget.none)
    }
}
