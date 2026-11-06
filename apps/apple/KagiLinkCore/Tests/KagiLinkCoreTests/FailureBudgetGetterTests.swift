// kl_receiver_failures (ABI v3, D030) through the Swift wrapper. Synthetic data only.
import XCTest
import KagiLinkC
@testable import KagiLinkCore

private let rxID = Array("s-rx-device".utf8)
private let txID = Array("s-tx-device".utf8)
private let purpose = Array("synthetic-login".utf8)
private let claims = Array("claims".utf8)

final class FailureBudgetGetterTests: XCTestCase {
    func testABIVersionIsThree() { XCTAssertEqual(KagiLink.abiVersion, 3) }

    func testBudgetFollowsD026AndSurvivesDestruction() throws {
        let rx = try Receiver(deviceID: rxID, claims: claims)
        XCTAssertEqual(try rx.failures().used, 0)
        XCTAssertEqual(try rx.failures().max, 3)

        // Attempts that never reach M3 cost nothing.
        _ = try rx.beginAttempt()
        XCTAssertThrowsError(try rx.handleM2([0x00, 0x01]))
        XCTAssertEqual(try rx.failures().used, 0)

        // An open attempt that already sent M3 counts (failures_including_open).
        let code = try rx.code().copyBytes()
        let m1 = try rx.beginAttempt()
        let tx = try Sender(code: code, m1: m1, deviceID: txID, purpose: purpose, claims: claims)
        _ = try rx.handleM2(tx.m2)
        XCTAssertEqual(try rx.failures().used, 1)

        // A bogus M4 turns it into a real failure (still 1, not 2).
        var bogus = [UInt8](repeating: 0, count: 33); bogus[0] = 0x14
        XCTAssertThrowsError(try rx.finish(m4: bogus))
        XCTAssertEqual(try rx.failures().used, 1)

        for expected in 2...3 {
            let m1b = try rx.beginAttempt()
            let s = try Sender(code: code, m1: m1b, deviceID: txID, purpose: purpose, claims: claims)
            _ = try rx.handleM2(s.m2)
            XCTAssertThrowsError(try rx.finish(m4: bogus))
            XCTAssertEqual(try rx.failures().used, expected)
        }
        // Destroyed: code() fails, but the final count is still readable, and reading changes nothing.
        XCTAssertThrowsError(try rx.code())
        XCTAssertEqual(try rx.failures().used, 3)
        XCTAssertEqual(try rx.failures().used, 3)
    }

    func testSuccessKeepsCountAndStaleHandleFails() throws {
        let rx = try Receiver(deviceID: rxID, claims: claims)
        let code = try rx.code().copyBytes()
        let m1 = try rx.beginAttempt()
        let tx = try Sender(code: code, m1: m1, deviceID: txID, purpose: purpose, claims: claims)
        let m3 = try rx.handleM2(tx.m2)
        let (m4, _) = try tx.finish(m3: m3)
        _ = try rx.finish(m4: m4)
        XCTAssertEqual(try rx.failures().used, 0)   // success: code consumed, budget not used
        XCTAssertEqual(try rx.failures().max, 3)

        // Stale / garbage handles fail closed with the existing error.
        let (st, h) = Native.receiverNew(deviceID: rxID, claims: claims)
        XCTAssertEqual(st, .ok)
        let handle = try XCTUnwrap(h)
        Native.receiverFree(handle)
        XCTAssertEqual(Native.receiverFailures(handle).0, .null)
        XCTAssertEqual(Native.receiverFailures(OpaquePointer(bitPattern: 0xdead_beef)!).0, .null)
    }
}
