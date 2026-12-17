import XCTest
@testable import Riegel

/// Which setup step shows (Face ID, then AutoFill) and when the sheet opens
/// by itself, as plain values.
final class SetupTests: XCTestCase {
    private func setup(available: Bool = true, faceID: Bool = false, autoFill: Bool = false, prompt: Bool = true) -> Setup {
        Setup(faceIDAvailable: available, faceIDOn: faceID, autoFillOn: autoFill, systemPrompt: prompt)
    }

    func testFaceIDComesFirstWhetherOrNotAutoFillIsOn() {
        XCTAssertEqual(setup().next, .faceID)
        XCTAssertEqual(setup(autoFill: true).next, .faceID)
    }

    func testWithoutFaceIDOnThisDeviceThereIsNothingToSetUp() {
        XCTAssertNil(setup(available: false).next, "AutoFill can't serve a vault without Face ID")
        XCTAssertFalse(setup(available: false).opens(afterConnect: true, hintShown: false))
    }

    func testAutoFillComesOnceFaceIDIsOnAndAsksTheSystemWhereItCan() {
        XCTAssertEqual(setup(faceID: true).next, .autoFill(systemPrompt: true))
        XCTAssertEqual(setup(faceID: true, prompt: false).next, .autoFill(systemPrompt: false))
        // A key that is there although Face ID is unavailable now still serves AutoFill.
        XCTAssertEqual(setup(available: false, faceID: true).next, .autoFill(systemPrompt: true))
    }

    func testNothingIsLeftWhenFaceIDAndAutoFillAreOn() {
        XCTAssertNil(setup(faceID: true, autoFill: true).next)
        XCTAssertFalse(setup(faceID: true, autoFill: true).opens(afterConnect: true, hintShown: false))
    }

    func testAfterConnectingTheSheetOpensForAnyStepEvenAfterTheHint() {
        XCTAssertTrue(setup().opens(afterConnect: true, hintShown: true))
        XCTAssertTrue(setup(autoFill: true).opens(afterConnect: true, hintShown: true), "Face ID alone")
        XCTAssertTrue(setup(faceID: true).opens(afterConnect: true, hintShown: true))
    }

    func testAfterAnUnlockTheSheetOpensOnlyOnceAndOnlyWhileAutoFillIsOff() {
        XCTAssertTrue(setup().opens(afterConnect: false, hintShown: false), "Face ID first, then AutoFill")
        XCTAssertTrue(setup(faceID: true).opens(afterConnect: false, hintShown: false))
        XCTAssertFalse(setup(faceID: true).opens(afterConnect: false, hintShown: true), "never again on its own")
        XCTAssertFalse(setup(autoFill: true).opens(afterConnect: false, hintShown: false),
                       "AutoFill already on: no hint for Face ID alone")
    }
}
