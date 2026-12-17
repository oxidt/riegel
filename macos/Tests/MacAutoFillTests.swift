import XCTest

/// What the Mac's AutoFill extension does differently from the iPhone's.
/// Never touches the real vaults or the Keychain: Rust gets a temp data
/// directory, and a vault without a Touch ID key is never asked about.
final class MacAutoFillTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    /// The Rust app's directory under the real home, also when a sandbox
    /// moves HOME into a container; nothing is created there.
    func testTheDataDirectoryIsTheMacAppsOwn() throws {
        let home = String(cString: getpwuid(getuid()).pointee.pw_dir)
        XCTAssertEqual(
            try Storage.dataDirectory().path, home + "/Library/Application Support/riegel",
            "the path in macos/AutoFill/RiegelAutoFill.entitlements")
    }

    /// The suggestions file is written without a protection class, which
    /// would fail while the screen is locked.
    func testIdentitiesAreSavedNextToTheVaults() throws {
        let file = AutoFillIdentities.file(in: dir)
        let saved = [AutoFillIdentities.Saved.password(entry: UUID().uuidString, host: "example.com", user: "me")]
        try AutoFillIdentities.set(saved, vault: "Personal", in: file)
        XCTAssertEqual(AutoFillIdentities.load(from: file)["Personal"], saved)
    }

    /// No vault (or no key for it): no Touch ID key, nothing asked.
    func testAVaultWithoutATouchIDKeyIsLeftOut() throws {
        try setDataDir(configDir: dir.path)
        XCTAssertFalse(AutoFillIdentities.hasKey(vault: "Personal"))
        XCTAssertThrowsError(try unlockWithBiometric(name: "Personal")) { error in
            guard case RiegelError.NotFound(let message) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(message.contains("on this Mac"), message)
        }
    }
}
