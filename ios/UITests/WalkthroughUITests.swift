import UIKit
import XCTest

/// Clicks through the app against vaults prepared on the Mac by
/// `ios/scripts/test-sim.sh` and saves screenshots. Pairing codes come in as
/// files, and the six digits the app shows go back as files, whose paths are
/// in the environment; `riegel sync pair` on the Mac reads them. Skipped when
/// run on its own.
final class WalkthroughUITests: XCTestCase {
    private let env = ProcessInfo.processInfo.environment
    private let password = "ui-test-master"
    private var app: XCUIApplication!

    override func setUp() {
        continueAfterFailure = false
        XCUIDevice.shared.appearance = .light
    }

    private func file(_ variable: String) throws -> String {
        guard let path = env[variable] else { throw XCTSkip("run ios/scripts/test-sim.sh") }
        return path
    }

    private func offer(_ variable: String) throws -> String {
        try String(contentsOfFile: try file(variable), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func shot(_ name: String) {
        let screenshot = XCUIScreen.main.screenshot()
        if let dir = env["SCREENSHOT_DIR"] {
            try? screenshot.pngRepresentation.write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(name).png"))
        }
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    /// Light and dark.
    private func shots(_ name: String) {
        shot("\(name)-light")
        XCUIDevice.shared.appearance = .dark
        sleep(1)
        shot("\(name)-dark")
        XCUIDevice.shared.appearance = .light
        sleep(1)
    }

    private func wait(_ element: XCUIElement, _ timeout: TimeInterval = 20, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: timeout), "missing \(element)", file: file, line: line)
    }

    /// Types and checks the result: right after a screen change the first
    /// keystrokes can land before the field keeps focus, so it retries.
    private func type(_ text: String, into field: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        wait(field, file: file, line: line)
        for _ in 0..<3 {
            let before = (field.value as? String).map { $0 == field.placeholderValue ? 0 : $0.count } ?? 0
            field.tap()
            field.typeText(text)
            let after = (field.value as? String)?.count ?? 0
            if after >= before + text.count { return }
            field.tap()
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: after))
        }
        XCTFail("could not type into \(field)", file: file, line: line)
    }

    private func replace(_ field: XCUIElement, with text: String) {
        wait(field)
        field.tap()
        if let current = field.value as? String, !current.isEmpty {
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count))
        }
        field.typeText(text)
    }

    /// Face ID in the simulator: test-sim.sh enrolls a face; this makes the
    /// next (or the pending) Face ID check succeed.
    private func faceIDMatches() {
        _ = notifyPost("com.apple.BiometricKit_Sim.pearl.match")
    }

    /// The connect flow by paste (the system Paste button; the code is
    /// never typed, so it can't show up in the test log): this iPhone's name
    /// and password, then the six digits go to `codeFile` for the Mac. Ends
    /// on the list. Answers the setup sheet's Face ID step with Not Now;
    /// returns whether it came.
    @discardableResult
    private func connect(_ offer: String, codeFile: String, shotName: String) -> Bool {
        wait(app.secureTextFields["pairingCode"])
        UIPasteboard.general.string = offer
        app.buttons["Paste"].firstMatch.tap()
        UIPasteboard.general.string = ""
        app.buttons["continue"].tap()
        replace(app.textFields["deviceName"], with: "UI iPhone")
        type(password, into: app.secureTextFields["password"])
        type(password, into: app.secureTextFields["passwordRepeat"])
        app.swipeUp()
        shot("02-connect-details-\(shotName)")
        app.buttons["sendRequest"].tap()
        let code = app.staticTexts["confirmationCode"]
        wait(code, 30)
        shot("02-connect-code-\(shotName)")
        let digits = code.label.filter(\.isNumber)
        XCTAssertEqual(digits.count, 6)
        try? (digits + "\n").write(toFile: codeFile, atomically: true, encoding: .utf8)
        // The list may show behind the sheet before it opens: wait for the step.
        let faceIDStep = app.buttons["turnOnFaceID"]
        let offered = faceIDStep.waitForExistence(timeout: 60)
        if offered {
            // Settled: a tap while the sheet still slides in is lost.
            sleep(1)
            shot("02-connect-faceid-offer")
            app.buttons["setupNotNow"].tap()
            XCTAssertTrue(faceIDStep.waitForNonExistence(timeout: 10))
        }
        wait(app.buttons["addEntry"], 60)
        return offered
    }

    private func waitForSync() {
        let synced = NSPredicate(format: "label BEGINSWITH 'Synced'")
        let status = app.staticTexts.containing(synced).firstMatch
        wait(status, 30)
    }

    func testPhase1Walkthrough() throws {
        guard env["RIEGEL_UI_PHASE"] == "1" else { throw XCTSkip("run ios/scripts/test-sim.sh") }
        let personal = try offer("RIEGEL_UI_OFFER_FILE")
        let empty = try offer("RIEGEL_UI_OFFER_EMPTY_FILE")
        let personalCode = try file("RIEGEL_UI_CODE_FILE")
        let emptyCode = try file("RIEGEL_UI_CODE_EMPTY_FILE")
        app = XCUIApplication()
        app.launchArguments = ["-uiTesting", "-reset"]
        app.launch()

        // Connect.
        wait(app.secureTextFields["pairingCode"])
        shot("01-connect")
        type("riegel-sync-1.x", into: app.secureTextFields["pairingCode"])
        app.buttons["continue"].tap()
        wait(app.staticTexts["connectError"])
        XCTAssertTrue(app.staticTexts["connectError"].label.contains("earlier version"))
        shot("01-connect-old-code")
        replace(app.secureTextFields["pairingCode"], with: "")
        // Face ID: Not Now here; the setup comes once more after an unlock.
        let faceID = connect(personal, codeFile: personalCode, shotName: "personal")
        XCTAssertTrue(faceID, "no Face ID step: test-sim.sh enrolls a face in the simulator")

        // List.
        wait(app.staticTexts["GitHub"])
        waitForSync()
        shots("03-list")

        // Detail.
        app.staticTexts["GitHub"].tap()
        wait(app.buttons["Copy password"])
        sleep(1)
        shots("04-detail")
        app.buttons["Show password"].tap()
        app.buttons["Copy one-time code"].tap()
        shot("04-detail-revealed-copied")

        // Edit.
        app.buttons["editEntry"].tap()
        wait(app.textFields["entryUsername"])
        shot("05-edit")
        replace(app.textFields["entryUsername"], with: "edited-in-ui")
        app.buttons["saveEntry"].tap()
        wait(app.staticTexts["edited-in-ui"])

        // Edit again; the history shows both changes; restore the first.
        app.buttons["editEntry"].tap()
        wait(app.textFields["entryUsername"])
        replace(app.textFields["entryUsername"], with: "edited-twice")
        app.buttons["saveEntry"].tap()
        wait(app.staticTexts["edited-twice"])
        app.buttons["entryMenu"].tap()
        let historyItem = app.buttons["history"].firstMatch
        wait(historyItem)
        historyItem.tap()
        let older = app.descendants(matching: .any).matching(identifier: "history-1").firstMatch
        wait(older)
        XCTAssertTrue(app.descendants(matching: .any).matching(identifier: "history-0").firstMatch.exists)
        shot("16-history")
        older.tap()
        wait(app.buttons["restoreVersion"])
        shot("17-history-version")
        app.buttons["restoreVersion"].tap()
        let confirmRestore = app.buttons["confirmRestore"].firstMatch
        wait(confirmRestore)
        shot("18-history-restore-confirm")
        confirmRestore.tap()
        wait(app.navigationBars["History"])
        app.navigationBars.buttons.firstMatch.tap()
        wait(app.staticTexts["edited-in-ui"])
        XCTAssertFalse(app.staticTexts["edited-twice"].exists, "the first change is back")
        app.navigationBars.buttons.firstMatch.tap()

        // Add.
        wait(app.buttons["addEntry"])
        app.buttons["addEntry"].tap()
        type("Bank", into: app.textFields["entryName"])
        type("bank.example.com", into: app.textFields["entryURL"])
        type("customer-42", into: app.textFields["entryUsername"])
        app.buttons["generatePassword"].tap()
        shot("06-new-entry")
        app.buttons["saveEntry"].tap()
        wait(app.staticTexts["Bank"])
        waitForSync()
        shot("07-list-after-add")

        // Delete.
        app.staticTexts["Bank"].tap()
        wait(app.buttons["editEntry"])
        app.buttons["editEntry"].tap()
        app.swipeUp()
        app.buttons["deleteEntry"].tap()
        let confirm = app.buttons["Delete Entry"].firstMatch
        wait(confirm)
        shot("08-delete-confirm")
        confirm.tap()
        wait(app.buttons["addEntry"])
        XCTAssertTrue(app.staticTexts["Bank"].waitForNonExistence(timeout: 10))

        // Recently Deleted: restore it.
        app.buttons["vaultMenu"].tap()
        app.buttons["recentlyDeleted"].tap()
        let undelete = app.buttons["undelete-Bank"].firstMatch
        wait(undelete)
        shot("19-recently-deleted")
        undelete.tap()
        XCTAssertTrue(undelete.waitForNonExistence(timeout: 10))
        app.buttons["recentlyDeletedDone"].tap()
        wait(app.staticTexts["Bank"])

        // Search with no match.
        let search = app.searchFields.firstMatch
        wait(search)
        search.tap()
        search.typeText("zzz")
        shot("09-search-empty")
        search.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 3))
        let close = app.buttons.matching(NSPredicate(format: "label ==[c] 'close' OR label == 'Cancel'")).firstMatch
        wait(close)
        close.tap()

        // A second, empty vault through the vault menu.
        app.buttons["vaultMenu"].tap()
        app.buttons["Connect Another Vault…"].tap()
        connect(empty, codeFile: emptyCode, shotName: "empty")
        waitForSync()
        shots("10-empty-vault")
        // AutoFill…: off (UI tests never ask the system), and this vault
        // still needs Face ID, offered right there.
        app.buttons["vaultMenu"].tap()
        app.buttons["autoFill"].tap()
        wait(app.buttons["autoFillTurnOnFaceID"])
        XCTAssertTrue(app.buttons["turnOnAutoFill"].exists)
        sleep(1)
        shot("20-autofill-settings")
        app.buttons["Done"].tap()
        app.buttons["vaultMenu"].tap()
        wait(app.buttons["Personal"])
        shot("11-vault-switcher")
        app.buttons["Personal"].tap()

        // Switching locks; unlock with the password.
        wait(app.secureTextFields["unlockPassword"])
        shots("12-unlock")
        type("wrong", into: app.secureTextFields["unlockPassword"])
        app.buttons["unlock"].tap()
        wait(app.staticTexts["Wrong master password."])
        shot("12-unlock-wrong")
        replace(app.secureTextFields["unlockPassword"], with: password)
        app.buttons["unlock"].tap()
        if faceID {
            // Once after an unlock: Face ID (skipped when connecting), then
            // AutoFill. The system prompt can't be driven: under -uiTesting
            // the button only reads the state again, which stays off.
            wait(app.buttons["turnOnFaceID"])
            sleep(1)
            app.buttons["turnOnFaceID"].tap()
            let autoFill = app.buttons["turnOnAutoFill"]
            wait(autoFill)
            shots("12-unlock-autofill-offer")
            autoFill.tap()
            wait(app.staticTexts["setupNote"])
            XCTAssertTrue(app.staticTexts["setupNote"].label.contains("still off"))
            shot("12-unlock-autofill-still-off")
            app.buttons["setupNotNow"].tap()
            XCTAssertTrue(autoFill.waitForNonExistence(timeout: 10))
        }
        wait(app.staticTexts["GitHub"])

        // Lock: a manual lock never asks for Face ID by itself. A pending
        // Face ID check would succeed on this match and reopen the vault.
        app.buttons["lock"].tap()
        wait(app.secureTextFields["unlockPassword"])
        sleep(2)
        faceIDMatches()
        sleep(2)
        XCTAssertTrue(app.secureTextFields["unlockPassword"].exists, "reopened without a tap")
        XCTAssertFalse(app.buttons["addEntry"].exists, "reopened without a tap")
        if faceID {
            shot("12-unlock-faceid")
            app.buttons["unlockFaceID"].tap()
            sleep(1)
            faceIDMatches()
            wait(app.staticTexts["GitHub"])
            XCTAssertFalse(app.buttons["setupNotNow"].waitForExistence(timeout: 3), "the setup came back")
            app.buttons["lock"].tap()
            wait(app.secureTextFields["unlockPassword"])
        }
    }

    /// After the Mac removed this iPhone: the banner, nothing is lost, and
    /// deleting is only an explicit choice.
    func testPhase2RemovedOnMac() throws {
        guard env["RIEGEL_UI_PHASE"] == "2" else { throw XCTSkip("run ios/scripts/test-sim.sh") }
        app = XCUIApplication()
        app.launchArguments = ["-uiTesting"]
        app.launch()
        // At launch Face ID is asked for by itself (phase 1 turned it on).
        // While its sheet is up the app is inactive, so the privacy cover
        // hides the unlock screen: match, then expect the vault.
        sleep(3)
        faceIDMatches()
        wait(app.staticTexts["GitHub"])
        let banner = app.otherElements["syncProblemBanner"].firstMatch
        wait(app.buttons["keepOffline"], 30)
        shots("13-removed-banner")
        _ = banner
        app.buttons["vaultMenu"].tap()
        app.buttons["devices"].tap()
        wait(app.navigationBars["Devices"])
        shot("14-devices")
        app.buttons["devicesDone"].tap()
        app.buttons["keepOffline"].tap()
        wait(app.buttons["syncOffline"])
        XCTAssertTrue(app.staticTexts["GitHub"].exists, "the entries are still here")
        shot("15-kept-offline")
    }
}

@_silgen_name("notify_post")
private func notifyPost(_ name: UnsafePointer<CChar>) -> UInt32
