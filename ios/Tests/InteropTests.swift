import XCTest
@testable import Riegel

/// The Mac CLI and the iPhone bridge on one synced vault (local RustFS).
/// Driven by `ios/scripts/test-sim.sh`: it runs `riegel sync pair` on the
/// Mac, hands over the pairing code as a file and reads the six digits this
/// test writes to another file (only the paths are in the environment:
/// `TEST_RUNNER_RIEGEL_OFFER_FILE`, `TEST_RUNNER_RIEGEL_CODE_FILE`).
/// Skipped when run on its own.
final class InteropTests: XCTestCase {
    static let phonePassword = "phone-master-password"

    private func setUp(phase: String) throws -> (offerFile: URL, codeFile: URL) {
        let env = ProcessInfo.processInfo.environment
        guard env["RIEGEL_INTEROP_PHASE"] == phase, let dir = env["RIEGEL_PHONE_DIR"] else {
            throw XCTSkip("run ios/scripts/test-sim.sh")
        }
        try setDataDir(configDir: dir)
        return (
            URL(fileURLWithPath: env["RIEGEL_OFFER_FILE"] ?? "/nonexistent"),
            URL(fileURLWithPath: env["RIEGEL_CODE_FILE"] ?? "/nonexistent")
        )
    }

    private func fields(_ name: String, username: String = "phone-user", otp: String? = nil) -> EntryFields {
        EntryFields(
            name: name, url: "https://example.org", username: username, password: "from-the-phone",
            notes: "added on the iPhone", otp: otp, matchMode: .domain)
    }

    func testPhase1PairReadEditSync() throws {
        let env = try setUp(phase: "1")
        let offer = try String(contentsOf: env.offerFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertGreaterThan(try inspectOffer(text: offer).secondsLeft, 0)
        let attempt = try beginJoin(offer: offer, deviceName: "Interop iPhone", masterPassword: Self.phonePassword)
        XCTAssertEqual(attempt.code().count, 6)
        // The Mac side types it: test-sim.sh feeds this file to `riegel sync pair`.
        try (attempt.code() + "\n").write(to: env.codeFile, atomically: true, encoding: .utf8)
        let session = try attempt.awaitApproval()
        XCTAssertEqual(try activeVault(), "Personal", "named as on the Mac")
        let status = session.syncStatus()
        XCTAssertTrue(status.configured)
        XCTAssertEqual(status.deviceName, "Interop iPhone")
        XCTAssertTrue(session.devices().contains { $0.isThisDevice && !$0.removed })
        let entries = session.entries()
        XCTAssertEqual(Set(entries.map(\.name)), ["GitHub", "Mail"])
        let github = try XCTUnwrap(entries.first { $0.name == "GitHub" })
        XCTAssertTrue(github.hasOtp)
        let code = try XCTUnwrap(session.otpCode(id: github.id))
        XCTAssertEqual(code.code.count, 6)
        XCTAssertTrue(code.code.allSatisfy(\.isNumber))
        XCTAssertTrue((1...30).contains(code.remainingSeconds))
        XCTAssertEqual(try session.entry(id: github.id).username, "octocat")

        // This iPhone's own master password; the stored-key path (Face ID).
        XCTAssertThrowsError(try unlockWithPassword(name: "Personal", password: "wrong")) { error in
            guard case RiegelError.WrongPassword = error else { return XCTFail("unexpected \(error)") }
        }
        let key = session.vaultKey()
        XCTAssertEqual(key.count, 32)
        XCTAssertEqual(try unlockWithKey(name: "Personal", key: key).entries().count, 2)
        XCTAssertThrowsError(try unlockWithKey(name: "Personal", key: Data(repeating: 1, count: 32))) { error in
            guard case RiegelError.StoredKeyInvalid = error else { return XCTFail("unexpected \(error)") }
        }

        // Add one, edit one, sync: the Mac checks for both afterwards.
        _ = try session.add(fields: fields("Added on iPhone", otp: "JBSWY3DPEHPK3PXP"))
        var edited = try session.entry(id: github.id)
        edited.username = "edited-on-iphone"
        try session.update(id: github.id, revision: edited.revision, fields: EntryFields(
            name: edited.name, url: edited.url, username: edited.username, password: edited.password,
            notes: edited.notes, otp: edited.otp, matchMode: edited.matchMode))
        let summary = try session.sync()
        XCTAssertTrue(summary.pushed)
        XCTAssertEqual(session.entries().count, 3)
    }

    func testPhase2RemovedOnMacStopsSync() throws {
        _ = try setUp(phase: "2")
        let session = try unlockWithPassword(name: "Personal", password: Self.phonePassword)
        let before = session.entries().count
        _ = try session.add(fields: fields("After removal"))
        XCTAssertThrowsError(try session.sync()) { error in
            // The removal rotated the key without this iPhone: no wrap for it.
            guard case RiegelError.CannotOpen(let message) = error else { return XCTFail("unexpected \(error)") }
            XCTAssertTrue(message.contains("removed"), message)
        }
        XCTAssertEqual(session.entries().count, before + 1, "the local change is kept")
        XCTAssertNotNil(try activeVault(), "the vault is still here")
    }
}
