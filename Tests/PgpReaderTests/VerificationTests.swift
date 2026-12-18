#if canImport(CryptoKit) && canImport(Security) && canImport(CommonCrypto)
import Foundation
import XCTest
@testable import PgpReader

final class VerificationTests: XCTestCase {
    private func data(_ name: String) throws -> Data { try PgpReaderTests.data(name) }
    private func certificate(_ name: String) throws -> PgpCertificate { try PgpReaderTests.certificate(name) }

    func testBinaryAndTextSignatures() throws {
        let document = try data("doc.txt")
        var changed = document
        changed[0] = UInt8(ascii: "J")

        for key in PgpReaderTests.keys {
            let certificate = try certificate("\(key.name)-key.asc")
            for file in ["\(key.name)-binary.sig", "\(key.name)-text.asc"] {
                let signature = try PgpSignature(data: data(file))
                let signingKey = try XCTUnwrap(certificate.signingKey(for: signature), file)
                XCTAssertTrue(try signature.verify(document: document, with: signingKey), file)
                XCTAssertFalse(try signature.verify(document: changed, with: signingKey), file)
            }
        }
    }

    func testTextSignatureIgnoresLineEndings() throws {
        let signature = try PgpSignature(data: data("rsa-text.asc"))
        let key = try certificate("rsa-key.asc").primaryKey
        let crlf = PgpSignature.canonicalText(try data("doc.txt"))
        XCTAssertTrue(try signature.verify(document: crlf, with: key))
        // A binary signature covers the bytes as they are.
        let binary = try PgpSignature(data: data("rsa-binary.sig"))
        XCTAssertFalse(try binary.verify(document: crlf, with: key))
    }

    func testHashAlgorithms() throws {
        let document = try data("doc.txt")
        let rsa = try certificate("rsa-key.asc").primaryKey
        for (file, hash) in [("rsa-sha1.sig", PgpHashAlgorithm.sha1), ("rsa-sha224.sig", .sha224), ("rsa-sha512.sig", .sha512)] {
            let signature = try PgpSignature(data: data(file))
            XCTAssertEqual(signature.hashAlgorithm, hash)
            XCTAssertTrue(try signature.verify(document: document, with: rsa), file)
        }
        // ECDSA with a hash longer than the curve.
        let p256 = try PgpSignature(data: data("p256-sha512.sig"))
        XCTAssertEqual(p256.hashAlgorithm, .sha512)
        XCTAssertTrue(try p256.verify(document: document, with: certificate("p256-key.asc").primaryKey))
    }

    func testCleartextSignatures() throws {
        for name in PgpReaderTests.keys.map(\.name) + ["subkey"] {
            let message = try PgpCleartextMessage(text: data("\(name)-clear.asc"))
            let signature = try XCTUnwrap(message.signatures.first)
            let key = try XCTUnwrap(try certificate("\(name)-key.asc").signingKey(for: signature), name)
            XCTAssertTrue(try message.verify(signature, with: key), name)

            var changed = try data("\(name)-clear.asc")
            let range = try XCTUnwrap(changed.range(of: Data("invoice".utf8)))
            changed.replaceSubrange(range, with: Data("receipt".utf8))
            let changedMessage = try PgpCleartextMessage(text: changed)
            XCTAssertFalse(try changedMessage.verify(signature, with: key), name)
        }
    }

    func testSubkeySignature() throws {
        let certificate = try certificate("subkey-key.asc")
        let signature = try PgpSignature(data: data("subkey-binary.sig"))
        let key = try XCTUnwrap(certificate.signingKey(for: signature))
        XCTAssertEqual(key, certificate.subkeys.first?.key)
        XCTAssertTrue(try signature.verify(document: data("doc.txt"), with: key))

        // A subkey without its primary key binding signature isn't accepted as a signing key.
        let subkey = try XCTUnwrap(certificate.subkeys.first)
        let binding = try XCTUnwrap(subkey.signatures.first)
        let stripped = try PgpSignature(packet: PgpPacket(tag: .signature, body: Self.withoutEmbeddedSignature(binding)))
        XCTAssertTrue(stripped.embeddedSignatures.isEmpty)
        let unbound = PgpCertificate(primaryKey: certificate.primaryKey, directSignatures: [], userIDs: certificate.userIDs,
                                     subkeys: [PgpSubkey(key: subkey.key, signatures: [stripped])])
        XCTAssertNil(unbound.signingKey(for: signature))
    }

    /// A copy of a version 4 signature's packet body with an empty unhashed area, where GnuPG puts the embedded
    /// signature.
    private static func withoutEmbeddedSignature(_ signature: PgpSignature) throws -> Data {
        XCTAssertFalse(signature.hashedSubpackets.contains { $0.type == .embeddedSignature })
        var body = signature.hashedPart
        body.append(contentsOf: [0, 0])
        body.append(signature.hashPrefix)
        for value in signature.values {
            let bits = value.count * 8 - (value.first.map { $0.leadingZeroBitCount } ?? 0)
            body.append(contentsOf: [UInt8(bits >> 8), UInt8(bits & 0xFF)])
            body.append(value)
        }
        return body
    }

    func testSelfCertifiedUserIDs() throws {
        for key in PgpReaderTests.keys {
            XCTAssertEqual(try certificate("\(key.name)-key.asc").selfCertifiedUserIDs.map(\.userID), [key.userID])
        }

        // A user ID added to a key without the key's certification isn't self-certified.
        let certificate = try certificate("rsa-key.asc")
        let forged = PgpUserID(data: Data("Mallory <mallory@example.org>".utf8), signatures: certificate.userIDs[0].signatures)
        let changed = PgpCertificate(primaryKey: certificate.primaryKey, directSignatures: [], userIDs: [forged], subkeys: [])
        XCTAssertEqual(changed.selfCertifiedUserIDs, [])
    }

    func testRFC9580Vectors() throws {
        let v4Key = try certificate("rfc9580-v4-key.asc").primaryKey
        let v4 = try PgpSignature(data: data("rfc9580-v4-signature.asc"))
        XCTAssertTrue(try v4.verify(document: Data("OpenPGP".utf8), with: v4Key))
        XCTAssertFalse(try v4.verify(document: Data("OpenPGQ".utf8), with: v4Key))

        let v6Certificate = try certificate("rfc9580-v6-key.asc")
        let message = try PgpCleartextMessage(text: data("rfc9580-v6-cleartext.asc"))
        let v6 = try XCTUnwrap(message.signatures.first)
        let v6Key = try XCTUnwrap(v6Certificate.signingKey(for: v6))
        XCTAssertTrue(try message.verify(v6, with: v6Key))
        XCTAssertEqual(try PgpSignature.digest([v6.signedData(document: message.signedText)], algorithm: .sha512).hex.lowercased(), """
        69365bf44a97af1f0844f1f6ab83fdf6b36f26692efaa621a8aac91c4e29ea07\
        e894cabc6e2f20eedfce6c03b89141a2cc7cbe245e6e7a5654addbec5000b89b
        """)

        // The direct key self-signature verifies over the key ([RFC 9580] A.3.1).
        let direct = try XCTUnwrap(v6Certificate.directSignatures.first)
        XCTAssertTrue(try direct.verify(hashing: [v6Certificate.primaryKey.hashedForm], with: v6Certificate.primaryKey))
    }

    func testKeyMismatch() throws {
        let signature = try PgpSignature(data: data("rsa-binary.sig"))
        let ed25519 = try certificate("ed25519-key.asc").primaryKey
        XCTAssertThrowsError(try signature.verify(document: data("doc.txt"), with: ed25519)) {
            XCTAssertEqual($0 as? PgpVerificationError, .keyDoesNotMatch)
        }
        // The right algorithm with someone else's key doesn't verify.
        let p256 = try PgpSignature(data: data("p256-binary.sig"))
        XCTAssertFalse(try p256.verify(document: data("doc.txt"), with: certificate("p384-key.asc").primaryKey))
        XCTAssertNil(try certificate("p384-key.asc").signingKey(for: p256))

        // A version 6 signature needs a version 6 key.
        let v6 = try XCTUnwrap(try PgpCleartextMessage(text: data("rfc9580-v6-cleartext.asc")).signatures.first)
        XCTAssertThrowsError(try v6.verify(document: Data(), with: ed25519)) {
            XCTAssertEqual($0 as? PgpVerificationError, .keyDoesNotMatch)
        }
    }

    func testCertificationIsNotADocumentSignature() throws {
        let certification = try XCTUnwrap(try certificate("rsa-key.asc").userIDs.first?.signatures.first)
        XCTAssertThrowsError(try certification.verify(document: Data(), with: certificate("rsa-key.asc").primaryKey)) {
            XCTAssertEqual($0 as? PgpVerificationError, .notADocumentSignature)
        }
    }

    /// Hashing and verifying a large document. Set PGP_BENCHMARK to run it, and build in release:
    /// PGP_BENCHMARK=1 swift test -c release --filter VerificationTests/testSpeed
    func testSpeed() throws {
        try XCTSkipIf(ProcessInfo.processInfo.environment["PGP_BENCHMARK"] == nil, "Set PGP_BENCHMARK to run")
        let line = Data("The quick brown fox jumps over the lazy dog, and the lazy dog doesn't move.\n".utf8)
        var document = Data(capacity: 100_000_000)
        while document.count < 100_000_000 {
            document.append(line)
        }
        let signature = try PgpSignature(data: data("ed25519-text.asc"))
        let key = try certificate("ed25519-key.asc").primaryKey
        let start = Date()
        XCTAssertFalse(try signature.verify(document: document, with: key))
        print("Verified a text signature over \(document.count / 1_000_000) MB in \(String(format: "%.2f", Date().timeIntervalSince(start))) seconds")
    }
}
#endif
