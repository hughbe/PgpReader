import Foundation
import XCTest
@testable import PgpReader

/// The keys and signatures in Resources were made by GnuPG 2.5 with throwaway keys, except the rfc9580 files, which are
/// the test vectors in [RFC 9580] Appendix A. doc.txt is the signed document: it has a line with trailing spaces, and a
/// line that starts with a dash.
final class PgpReaderTests: XCTestCase {
    static func data(_ name: String) throws -> Data {
        // Looks up the folder, not the file: a lookup in a subfolder crashes in Foundation on Linux with Swift 5.9.
        let url = try XCTUnwrap(Bundle.module.url(forResource: "Resources", withExtension: nil)).appendingPathComponent("\(name)")
        return try Data(contentsOf: url)
    }

    static func certificate(_ name: String) throws -> PgpCertificate {
        let certificates = try PgpCertificate.certificates(in: data(name))
        XCTAssertEqual(certificates.count, 1)
        return try XCTUnwrap(certificates.first)
    }

    static let keys: [(name: String, fingerprint: String, algorithm: PgpPublicKeyAlgorithm, userID: String)] = [
        ("rsa", "10331FB0EBE69B7D06B46EEA8DC1C5C8B07D5C22", .rsa, "Rosa Rivera <rosa@example.org>"),
        ("ed25519", "F3A967BCF170833A096DD40175EB5E068AD2CDE5", .eddsaLegacy, "Eddie Edwards <eddie@example.org>"),
        ("p256", "23B494741456A5684A4800F2149EEB285A195FD7", .ecdsa, "Pat Park <p256@example.org>"),
        ("p384", "90FA2980B3C16F0986BFEFE50112A44BBD19799D", .ecdsa, "Quinn Quarles <p384@example.org>"),
        ("p521", "46D38C22D4A3B4541AF8FD441F4C156AC0BD0571", .ecdsa, "Uma Underwood <p521@example.org>"),
    ]

    // MARK: - Armour

    func testArmor() throws {
        let armor = try PgpArmor(text: Self.data("rsa-key.asc"))
        XCTAssertEqual(armor.label, "PGP PUBLIC KEY BLOCK")
        XCTAssertEqual(armor.checksumMatches, true)
        XCTAssertEqual(armor.data, try Self.data("rsa-key.gpg"))
        XCTAssertEqual(armor.range.lowerBound, 0)
    }

    func testArmorHeadersAndChecksum() throws {
        let text = """
        Some text before.
        -----BEGIN PGP SIGNATURE-----
        Comment: A comment
        Version: Test

        AQID
        =AAAA
        -----END PGP SIGNATURE-----
        Some text after.
        """
        let armor = try PgpArmor(text: Data(text.utf8))
        XCTAssertEqual(armor.headers, [PgpArmorHeader(name: "Comment", value: "A comment"), PgpArmorHeader(name: "Version", value: "Test")])
        XCTAssertEqual(armor.data, Data([1, 2, 3]))
        // The checksum is wrong, but the data is still read.
        XCTAssertEqual(armor.checksumMatches, false)
        XCTAssertEqual(String(decoding: Data(text.utf8)[armor.range], as: UTF8.self).components(separatedBy: "\n").last, "-----END PGP SIGNATURE-----")
        // The CRC-24/OPENPGP check value.
        XCTAssertEqual(PgpArmor.crc24(Data("123456789".utf8)), 0x21CF02)
    }

    func testArmorWithoutBlankLineOrChecksum() throws {
        let armor = try PgpArmor(text: Data("-----BEGIN PGP MESSAGE-----\r\nAQID\r\n-----END PGP MESSAGE-----\r\n".utf8))
        XCTAssertEqual(armor.label, "PGP MESSAGE")
        XCTAssertEqual(armor.data, Data([1, 2, 3]))
        XCTAssertNil(armor.checksumMatches)
    }

    func testArmorErrors() {
        XCTAssertThrowsError(try PgpArmor(text: Data("No armour here".utf8))) { XCTAssertEqual($0 as? PgpError, .noArmor) }
        XCTAssertThrowsError(try PgpArmor(text: Data("-----BEGIN PGP MESSAGE-----\n\nAQID\n".utf8))) { XCTAssertEqual($0 as? PgpError, .noArmor) }
    }

    // MARK: - Packets

    func testPacketHeaders() throws {
        // A legacy header with a one-byte length, an OpenPGP header with a two-byte length, and one with partial lengths:
        // 2 bytes, then 1 more.
        let twoByte = [UInt8](repeating: 7, count: 200)
        var data = Data([0x88, 0x02, 0xAA, 0xBB])
        data += Data([0xCD, 0xC0, 0x08]) + Data(twoByte)
        data += Data([0xCB, 0xE1, 0x01, 0x02, 0x01, 0x03])
        let packets = try PgpPacket.packets(in: data)
        XCTAssertEqual(packets.map(\.tag), [.signature, .userID, .literalData])
        XCTAssertEqual(packets[0].body, Data([0xAA, 0xBB]))
        XCTAssertEqual(packets[1].body, Data(twoByte))
        XCTAssertEqual(packets[2].body, Data([1, 2, 3]))

        XCTAssertThrowsError(try PgpPacket.packets(in: Data([0x88, 0x05, 0x01]))) { XCTAssertEqual($0 as? PgpError, .truncated) }
        XCTAssertThrowsError(try PgpPacket.packets(in: Data([0x08]))) { XCTAssertNotNil($0 as? PgpError) }
    }

    // MARK: - Keys

    func testKeys() throws {
        for key in Self.keys {
            let certificate = try Self.certificate("\(key.name)-key.asc")
            XCTAssertEqual(certificate.primaryKey.fingerprint.hex, key.fingerprint, key.name)
            XCTAssertEqual(certificate.primaryKey.keyID.hex, String(key.fingerprint.suffix(16)), key.name)
            XCTAssertEqual(certificate.primaryKey.algorithm, key.algorithm, key.name)
            XCTAssertEqual(certificate.primaryKey.version, 4)
            XCTAssertEqual(certificate.userIDs.map(\.userID), [key.userID], key.name)
            XCTAssertEqual(certificate.userIDs.first?.signatures.first?.type, .positiveCertification)
            // The binary export reads the same.
            XCTAssertEqual(try Self.certificate("\(key.name)-key.gpg"), certificate)
        }

        let rsa = try Self.certificate("rsa-key.asc").primaryKey
        guard case let .rsa(modulus, exponent) = rsa.material else {
            return XCTFail("Not RSA")
        }
        XCTAssertEqual(modulus.count, 256)
        XCTAssertEqual(exponent, Data([0x01, 0x00, 0x01]))
        XCTAssertEqual(rsa.formattedFingerprint, "1033 1FB0 EBE6 9B7D 06B4 6EEA 8DC1 C5C8 B07D 5C22")

        let curves = try ["p256", "p384", "p521", "ed25519"].map { name -> PgpCurve? in
            switch try Self.certificate("\(name)-key.asc").primaryKey.material {
            case let .ecdsa(curve, _), let .eddsaLegacy(curve, _): return curve
            default: return nil
            }
        }
        XCTAssertEqual(curves, [.p256, .p384, .p521, .ed25519Legacy])
    }

    func testSubkeys() throws {
        let certificate = try Self.certificate("subkey-key.asc")
        XCTAssertEqual(certificate.primaryKey.fingerprint.hex, "D867CF4CCA10A810CBD7B84A47D56A0D23A6FF27")
        XCTAssertEqual(certificate.subkeys.map(\.key.fingerprint.hex), ["56CB22D20501C6E64D276E5C23C9ABD274849A0B"])
        XCTAssertEqual(certificate.subkeys.first?.signatures.map(\.type), [.subkeyBinding])
        XCTAssertEqual(certificate.subkeys.first?.signatures.first?.embeddedSignatures.map(\.type), [.primaryKeyBinding])

        let signature = try PgpSignature(data: Self.data("subkey-binary.sig"))
        XCTAssertEqual(certificate.key(for: signature)?.fingerprint, certificate.subkeys.first?.key.fingerprint)
    }

    func testRFC9580Keys() throws {
        let v4 = try Self.certificate("rfc9580-v4-key.asc")
        XCTAssertEqual(v4.primaryKey.fingerprint.hex, "C959BDBAFA32A2F89A153B678CFDE12197965A9A")
        XCTAssertEqual(v4.primaryKey.creationTime, Date(timeIntervalSince1970: 1408458507))
        guard case let .eddsaLegacy(curve, point) = v4.primaryKey.material else {
            return XCTFail("Not EdDSALegacy")
        }
        XCTAssertEqual(curve, .ed25519Legacy)
        XCTAssertEqual(point.hex, "403F098994BDD916ED4053197934E4A87C80733A1280D62F8010992E43EE3B2406")

        let v6 = try Self.certificate("rfc9580-v6-key.asc")
        XCTAssertEqual(v6.primaryKey.version, 6)
        XCTAssertEqual(v6.primaryKey.algorithm, .ed25519)
        XCTAssertEqual(v6.primaryKey.fingerprint.hex, "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9")
        XCTAssertEqual(v6.primaryKey.keyID.hex, "CB186C4F0609A697")
        XCTAssertEqual(v6.subkeys.map(\.key.fingerprint.hex), ["12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885"])
        XCTAssertEqual(v6.subkeys.first?.key.algorithm, .x25519)
        XCTAssertEqual(v6.directSignatures.map(\.type), [.directKey])
        XCTAssertEqual(v6.directSignatures.first?.version, 6)
        XCTAssertTrue(v6.userIDs.isEmpty)
    }

    func testUserIDParts() {
        func parts(_ text: String) -> [String?] {
            let userID = PgpUserID(data: Data(text.utf8), signatures: [])
            return [userID.name, userID.emailAddress]
        }
        XCTAssertEqual(parts("Alice Example <alice@example.org>"), ["Alice Example", "alice@example.org"])
        XCTAssertEqual(parts("Alice Example (work) <alice@example.org>"), ["Alice Example", "alice@example.org"])
        XCTAssertEqual(parts("<alice@example.org>"), [nil, "alice@example.org"])
        XCTAssertEqual(parts("alice@example.org"), [nil, "alice@example.org"])
        XCTAssertEqual(parts("Alice Example"), ["Alice Example", nil])
    }

    // MARK: - Signatures

    func testSignatureFields() throws {
        let signature = try PgpSignature(data: Self.data("ed25519-binary.sig"))
        XCTAssertEqual(signature.version, 4)
        XCTAssertEqual(signature.type, .binary)
        XCTAssertEqual(signature.publicKeyAlgorithm, .eddsaLegacy)
        XCTAssertEqual(signature.hashAlgorithm, .sha512)
        XCTAssertEqual(signature.issuerFingerprint?.hex, "F3A967BCF170833A096DD40175EB5E068AD2CDE5")
        XCTAssertEqual(signature.issuerKeyID?.hex, "75EB5E068AD2CDE5")
        XCTAssertEqual(signature.signersUserID, "eddie@example.org")
        XCTAssertNotNil(signature.creationTime)
        XCTAssertEqual(signature.hashPrefix.count, 2)
        XCTAssertTrue(signature.salt.isEmpty)
        XCTAssertEqual(signature.values.count, 2)
        // GnuPG writes the issuer's key ID outside the hashed area.
        XCTAssertEqual(signature.unhashedSubpackets.map(\.type), [.issuerKeyID])

        let text = try PgpSignature(data: Self.data("rsa-text.asc"))
        XCTAssertEqual(text.type, .text)
        XCTAssertEqual(text.publicKeyAlgorithm, .rsa)
    }

    func testRFC9580SignedData() throws {
        // [RFC 9580] A.2: the data hashed for a version 4 signature over "OpenPGP".
        let v4 = try PgpSignature(data: Self.data("rfc9580-v4-signature.asc"))
        XCTAssertEqual(v4.signedData(document: Data("OpenPGP".utf8)).hex, "4F70656E504750040016080006050255F95F9504FF0000000C")
        XCTAssertEqual(v4.creationTime, Date(timeIntervalSince1970: 0x55F95F95))
        XCTAssertEqual(v4.issuerKeyID?.hex, "8CFDE12197965A9A")

        // [RFC 9580] A.6: the salt, the canonical text and the trailer of a version 6 signature.
        let message = try PgpCleartextMessage(text: Self.data("rfc9580-v6-cleartext.asc"))
        let v6 = try XCTUnwrap(message.signatures.first)
        XCTAssertEqual(v6.version, 6)
        XCTAssertEqual(v6.type, .text)
        XCTAssertEqual(v6.salt.hex, "76495F50218890F7F5E2EE3C1822514F70500F551D86E5C921E404E34A53FBAC")
        XCTAssertEqual(v6.issuerFingerprint?.hex, "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9")
        XCTAssertEqual(v6.issuerKeyID?.hex, "CB186C4F0609A697")
        XCTAssertEqual(v6.signedData(document: message.signedText).hex, """
        76495F50218890F7F5E2EE3C1822514F70500F551D86E5C921E404E34A53FBAC\
        57686174207765206E6565642066726F6D207468652067726F636572792073746F72653A0D0A0D0A2D20746F66750D0A2D20766567657461\
        626C65730D0A2D206E6F6F646C65730D0A\
        06011B0A0000002905826398A3632221\
        06CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC906FF00000031
        """)
    }

    func testCanonicalText() {
        XCTAssertEqual(PgpSignature.canonicalText(Data("a\nb\r\nc\rd\n".utf8)), Data("a\r\nb\r\nc\rd\r\n".utf8))
        let unchanged = Data("a\r\nb".utf8)
        XCTAssertEqual(PgpSignature.canonicalText(unchanged), unchanged)
    }

    func testUnsupportedSignatureVersionIsSkipped() throws {
        // A version 3 signature packet.
        let packet = Data([0x88, 0x03, 0x03, 0x05, 0x00])
        XCTAssertEqual(try PgpSignature.signatures(in: packet), [])
        XCTAssertThrowsError(try PgpSignature(packet: PgpPacket(tag: .signature, body: Data([0x03, 0x05, 0x00])))) {
            XCTAssertEqual($0 as? PgpError, .unsupportedVersion(3))
        }
    }

    // MARK: - Cleartext signed messages

    func testCleartextMessage() throws {
        let data = try Self.data("ed25519-clear.asc")
        let message = try PgpCleartextMessage(text: data)
        XCTAssertEqual(message.hashAlgorithms, ["SHA512"])
        // Dash-escaping is undone, and the text keeps its trailing spaces.
        XCTAssertEqual(message.text, "Hello Rosa,\nThe invoice is attached.   \n\n- Pat")
        // The signed text has no trailing spaces, CR LF line endings and no line ending at the end.
        XCTAssertEqual(message.signedText, Data("Hello Rosa,\r\nThe invoice is attached.\r\n\r\n- Pat".utf8))
        XCTAssertEqual(message.signatures.count, 1)
        XCTAssertEqual(message.range, 0..<data.count - 1)
        XCTAssertTrue(PgpCleartextMessage.isSigned(data))
        XCTAssertFalse(PgpCleartextMessage.isSigned(try Self.data("doc.txt")))
    }

    func testCleartextMessageWithOtherHeader() {
        let text = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\nComment: Not allowed\n\nText\n-----BEGIN PGP SIGNATURE-----\n\nAQID\n-----END PGP SIGNATURE-----\n"
        XCTAssertThrowsError(try PgpCleartextMessage(text: Data(text.utf8))) {
            XCTAssertEqual($0 as? PgpError, .unexpectedArmorHeader("Comment: Not allowed"))
        }
    }

    // MARK: - Fingerprint hashes

    func testSHA() {
        XCTAssertEqual(Data(SHA.sha1(Array("abc".utf8))).hex, "A9993E364706816ABA3E25717850C26C9CD0D89D")
        XCTAssertEqual(Data(SHA.sha256(Array("abc".utf8))).hex, "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
        XCTAssertEqual(Data(SHA.sha256([])).hex, "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
        // 56 bytes, which needs a second block for the length.
        let long = Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8)
        XCTAssertEqual(Data(SHA.sha1(long)).hex, "84983E441C3BD26EBAAE4AA1F95129E5E54670F1")
        XCTAssertEqual(Data(SHA.sha256(long)).hex, "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1")
    }
}
