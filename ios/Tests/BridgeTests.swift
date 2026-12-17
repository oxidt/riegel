import XCTest
@testable import Riegel

/// Real Rust code through the generated bindings, on the simulator. Needs no
/// local S3; the HTTPS test needs internet access.
final class BridgeTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try setDataDir(configDir: dir.path)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    func testStartsEmptyAndRejectsGarbagePairingCodes() throws {
        XCTAssertEqual(try listVaults().count, 0)
        XCTAssertNil(try activeVault())
        for garbage in ["", "hello", "riegel-pair-1.secret-garbage-123", "riegel-pair-1."] {
            XCTAssertThrowsError(try inspectOffer(text: garbage)) { error in
                guard case RiegelError.InvalidOffer(let message) = error else {
                    return XCTFail("unexpected \(error)")
                }
                XCTAssertFalse(message.contains("secret-garbage"), "the input is echoed")
            }
            XCTAssertThrowsError(try beginJoin(offer: garbage, deviceName: "Phone", masterPassword: "pw")) { error in
                guard case RiegelError.InvalidOffer = error else { return XCTFail("unexpected \(error)") }
            }
        }
        // An old join string and a recovery kit get their own message.
        XCTAssertThrowsError(try inspectOffer(text: makeOldJoinString())) { error in
            guard case RiegelError.InvalidOffer(let message) = error else { return XCTFail("unexpected \(error)") }
            XCTAssertTrue(message.contains("earlier version"), message)
        }
        XCTAssertThrowsError(try inspectOffer(text: "riegel-recovery-1.eyJ4IjoxfQ")) { error in
            guard case RiegelError.InvalidOffer(let message) = error else { return XCTFail("unexpected \(error)") }
            XCTAssertTrue(message.contains("recovery kit"), message)
        }
        XCTAssertThrowsError(try unlockWithPassword(name: "Personal", password: "pw")) { error in
            guard case RiegelError.NotFound = error else { return XCTFail("unexpected \(error)") }
        }
        XCTAssertEqual(try listVaults().count, 0, "a failed join leaves nothing behind")
    }

    func testGeneratorExpiryAndPlainHTTPRefusedForNonLoopback() throws {
        XCTAssertEqual(try generatePassword(length: 24, symbols: false).count, 24)
        XCTAssertThrowsError(try inspectOffer(text: makeOffer(endpoint: "http://s3.example.com"))) { error in
            guard case RiegelError.InvalidOffer(let message) = error else { return XCTFail("unexpected \(error)") }
            XCTAssertTrue(message.contains("https"), message)
        }
        let old = makeOffer(endpoint: "https://s3.example.com", signedAt: Date().addingTimeInterval(-3600))
        XCTAssertThrowsError(try inspectOffer(text: old)) { error in
            guard case RiegelError.Expired = error else { return XCTFail("unexpected \(error)") }
        }
        let fresh = try inspectOffer(text: makeOffer(endpoint: "https://s3.example.com"))
        XCTAssertGreaterThan(fresh.secondsLeft, 500)
    }

    /// Rust's TLS stack (rustls + ring, bundled Mozilla roots) on iOS: a real
    /// public S3 endpoint answers over HTTPS, a self-signed one is refused.
    func testHTTPSVerifiesCertificates() throws {
        let aws = makeOffer(endpoint: "https://s3.us-east-1.amazonaws.com", bucket: "riegel-tls-check-\(UUID().uuidString.lowercased())")
        XCTAssertThrowsError(try beginJoin(offer: aws, deviceName: "TLS", masterPassword: "pw")) { error in
            // An HTTP status (refused signature, no such bucket) means the TLS
            // handshake and certificate check succeeded.
            switch error {
            case RiegelError.AccessDenied: break
            case RiegelError.Other(let message): XCTAssertTrue(message.contains("returned HTTP"), message)
            default: XCTFail("unexpected \(error)")
            }
        }
        let selfSigned = makeOffer(endpoint: "https://self-signed.badssl.com")
        XCTAssertThrowsError(try beginJoin(offer: selfSigned, deviceName: "TLS", masterPassword: "pw")) { error in
            guard case RiegelError.Offline = error else { return XCTFail("unexpected \(error)") }
        }
    }

    func testScannerHandsOverEveryRiegelCode() {
        XCTAssertTrue(ScannedCode.isRiegel(makeOffer(endpoint: "https://s3.example.com")))
        XCTAssertTrue(ScannedCode.isRiegel(makeOldJoinString()), "gets its own message")
        XCTAssertTrue(ScannedCode.isRiegel("riegel-recovery-1.eyJ4IjoxfQ"), "gets its own message")
        XCTAssertFalse(ScannedCode.isRiegel("https://example.com"))
        XCTAssertFalse(ScannedCode.isRiegel("riegel-pair-1." + String(repeating: "A", count: 9000)))
    }

    func testFaceIDKeychainQueriesWithoutAnItem() throws {
        // The Face ID item needs enrolled biometrics, which the simulator
        // can't provide here; this only checks the plumbing around it.
        try FaceIDKeys.remove(vault: "test-vault")
        XCTAssertFalse(FaceIDKeys.has(vault: "test-vault"))
        if case .key = try FaceIDKeys.load(vault: "test-vault") { XCTFail("found a key that was never stored") }
    }
}

/// A join string of an earlier version, with fake credentials.
func makeOldJoinString() -> String {
    let json: [String: Any] = [
        "key": Data(repeating: 7, count: 32).base64EncodedString(),
        "vault_id": UUID().uuidString.lowercased(),
        "sync": [
            "endpoint": "https://s3.example.com", "region": "us-east-1", "bucket": "riegel", "prefix": "",
            "access_key_id": "AKIDEXAMPLE", "secret_access_key": "not-a-real-secret",
        ],
    ]
    return "riegel-sync-1." + base64url(try! JSONSerialization.data(withJSONObject: json))
}

/// A pairing code in the binary form `riegel_core::pairing::Offer` encodes,
/// with fake signatures; nothing behind it accepts it.
func makeOffer(endpoint: String, bucket: String = "riegel", signedAt: Date = Date()) -> String {
    var bin = Data([1])
    func uuid() -> Data { withUnsafeBytes(of: UUID().uuid) { Data($0) } }
    func be<T: FixedWidthInteger>(_ v: T) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
    bin += uuid()                                   // offer id
    bin += Data(repeating: 3, count: 32)            // one-time secret
    bin += uuid()                                   // vault id
    bin += be(UInt64(1))                            // epoch
    bin += Data(repeating: 4, count: 32)            // key hash
    bin += be(UInt64(signedAt.timeIntervalSince1970))
    bin += be(UInt32(600))
    bin += Data(repeating: 5, count: 64)            // two signatures
    for s in [endpoint, "us-east-1", bucket, "", "AKIDEXAMPLE"] {
        let utf8 = Data(s.utf8)
        bin += be(UInt16(utf8.count)) + utf8
    }
    return "riegel-pair-1." + base64url(bin)
}

func base64url(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}
