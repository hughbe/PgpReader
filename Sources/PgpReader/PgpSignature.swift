import Foundation

/// [RFC 9580] 5.2.1 A signature type ID: what a signature is over.
public struct PgpSignatureType: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    /// The document's bytes as they are.
    public static let binary = PgpSignatureType(rawValue: 0x00)
    /// The document's text, with its line endings converted to CR LF.
    public static let text = PgpSignatureType(rawValue: 0x01)
    public static let standalone = PgpSignatureType(rawValue: 0x02)
    public static let genericCertification = PgpSignatureType(rawValue: 0x10)
    public static let personaCertification = PgpSignatureType(rawValue: 0x11)
    public static let casualCertification = PgpSignatureType(rawValue: 0x12)
    public static let positiveCertification = PgpSignatureType(rawValue: 0x13)
    public static let subkeyBinding = PgpSignatureType(rawValue: 0x18)
    public static let primaryKeyBinding = PgpSignatureType(rawValue: 0x19)
    public static let directKey = PgpSignatureType(rawValue: 0x1F)
    public static let keyRevocation = PgpSignatureType(rawValue: 0x20)
    public static let subkeyRevocation = PgpSignatureType(rawValue: 0x28)
    public static let certificationRevocation = PgpSignatureType(rawValue: 0x30)
    public static let timestamp = PgpSignatureType(rawValue: 0x40)
    public static let thirdPartyConfirmation = PgpSignatureType(rawValue: 0x50)

    /// Whether this is a certification of a user ID (types 0x10 to 0x13).
    public var isCertification: Bool { (0x10...0x13).contains(rawValue) }

    public var description: String {
        switch self {
        case .binary: return "Binary document"
        case .text: return "Text document"
        case .standalone: return "Standalone"
        case .genericCertification: return "Generic certification"
        case .personaCertification: return "Persona certification"
        case .casualCertification: return "Casual certification"
        case .positiveCertification: return "Positive certification"
        case .subkeyBinding: return "Subkey binding"
        case .primaryKeyBinding: return "Primary key binding"
        case .directKey: return "Direct key"
        case .keyRevocation: return "Key revocation"
        case .subkeyRevocation: return "Subkey revocation"
        case .certificationRevocation: return "Certification revocation"
        case .timestamp: return "Timestamp"
        case .thirdPartyConfirmation: return "Third-party confirmation"
        default: return String(format: "Signature type 0x%02X", rawValue)
        }
    }
}

/// [RFC 9580] 5.2 A version 4 or version 6 signature packet.
public struct PgpSignature: Hashable, Sendable {
    public let version: UInt8
    public let type: PgpSignatureType
    public let publicKeyAlgorithm: PgpPublicKeyAlgorithm
    public let hashAlgorithm: PgpHashAlgorithm
    /// The subpackets the signature covers. Only these say anything the signer vouches for.
    public let hashedSubpackets: [PgpSubpacket]
    /// The subpackets outside the signed data, such as the issuer's key ID that GnuPG writes. Anyone can change them.
    public let unhashedSubpackets: [PgpSubpacket]
    /// The first two bytes of the hash the signature was made over. A reader can compare them before verifying.
    public let hashPrefix: Data
    /// A version 6 signature's salt, which is hashed before the data. Empty for a version 4 signature.
    public let salt: Data
    /// The algorithm-specific signature: for RSA, one number; for DSA, ECDSA and EdDSALegacy, the numbers r and s; for
    /// Ed25519 and Ed448, the signature's bytes. Numbers are big-endian without leading zero bytes.
    public let values: [Data]
    /// The packet body from the version through the hashed subpackets, which the hash trailer repeats.
    let hashedPart: Data

    /// Reads a signature packet.
    public init(packet: PgpPacket) throws {
        guard packet.tag == .signature else {
            throw PgpError.missingPacket(.signature)
        }
        let bytes = [UInt8](packet.body)
        var reader = ByteReader(bytes)
        version = try reader.readUInt8()
        guard version == 4 || version == 6 else {
            throw PgpError.unsupportedVersion(version)
        }
        type = PgpSignatureType(rawValue: try reader.readUInt8())
        publicKeyAlgorithm = PgpPublicKeyAlgorithm(rawValue: try reader.readUInt8())
        hashAlgorithm = PgpHashAlgorithm(rawValue: try reader.readUInt8())

        // Version 6 gives the subpacket areas' lengths in four bytes, version 4 in two.
        let hashedLength = version == 6 ? Int(try reader.readUInt32()) : Int(try reader.readUInt16())
        let hashedRange = try reader.readRange(hashedLength)
        hashedPart = Data(bytes[0..<hashedRange.upperBound])
        hashedSubpackets = try PgpSubpacket.subpackets(in: bytes, range: hashedRange)
        let unhashedLength = version == 6 ? Int(try reader.readUInt32()) : Int(try reader.readUInt16())
        unhashedSubpackets = try PgpSubpacket.subpackets(in: bytes, range: try reader.readRange(unhashedLength))

        hashPrefix = try reader.readData(2)
        if version == 6 {
            salt = try reader.readData(Int(try reader.readUInt8()))
        } else {
            salt = Data()
        }

        switch publicKeyAlgorithm {
        case .rsa, .rsaSignOnly, .rsaEncryptOnly:
            values = [try reader.readMPI()]
        case .dsa, .ecdsa, .eddsaLegacy:
            values = [try reader.readMPI(), try reader.readMPI()]
        case .ed25519:
            values = [try reader.readData(64)]
        case .ed448:
            values = [try reader.readData(114)]
        default:
            values = [reader.readRest()]
        }
    }

    /// Reads the first signature in binary or ASCII-armoured data.
    public init(data: Data) throws {
        guard let signature = try PgpSignature.signatures(in: data).first else {
            throw PgpError.missingPacket(.signature)
        }
        self = signature
    }

    /// Reads every version 4 and version 6 signature in binary or ASCII-armoured data, such as an
    /// `application/pgp-signature` part. Signatures of other versions are skipped.
    public static func signatures(in data: Data) throws -> [PgpSignature] {
        return try PgpArmor.binary(data).flatMap { bytes in
            try PgpPacket.packets(in: bytes).filter { $0.tag == .signature }.compactMap { packet in
                do {
                    return try PgpSignature(packet: packet)
                } catch PgpError.unsupportedVersion {
                    return nil
                }
            }
        }
    }

    // MARK: - Subpackets

    /// The first hashed subpacket of a type.
    public func hashedSubpacket(_ type: PgpSubpacketType) -> PgpSubpacket? {
        return hashedSubpackets.first { $0.type == type }
    }

    /// When the signature was made, from its hashed Signature Creation Time subpacket.
    public var creationTime: Date? {
        return hashedSubpacket(.signatureCreationTime).flatMap(PgpSignature.time)
    }

    /// How long after its creation the signature expires, from its hashed Signature Expiration Time subpacket. Nil if it
    /// doesn't expire.
    public var expirationInterval: TimeInterval? {
        return hashedSubpacket(.signatureExpirationTime).flatMap(PgpSignature.uint32).flatMap { $0 == 0 ? nil : TimeInterval($0) }
    }

    /// For a self-signature, how long after the key's creation the key expires. Nil if it doesn't expire.
    public var keyExpirationInterval: TimeInterval? {
        return hashedSubpacket(.keyExpirationTime).flatMap(PgpSignature.uint32).flatMap { $0 == 0 ? nil : TimeInterval($0) }
    }

    /// The fingerprint of the key that made the signature, from an Issuer Fingerprint subpacket in either area. Only a
    /// verified signature shows that this key made it.
    public var issuerFingerprint: Data? {
        let subpacket = (hashedSubpackets + unhashedSubpackets).first { $0.type == .issuerFingerprint && $0.body.count > 1 }
        return subpacket.map { Data($0.body.dropFirst()) }
    }

    /// The key ID of the key that made the signature: from an Issuer Key ID subpacket in either area, or else from the
    /// issuer's fingerprint.
    public var issuerKeyID: Data? {
        if let subpacket = (hashedSubpackets + unhashedSubpackets).first(where: { $0.type == .issuerKeyID && $0.body.count == 8 }) {
            return subpacket.body
        }
        return issuerFingerprint.flatMap(PgpPublicKey.keyID(fingerprint:))
    }

    /// The user ID the signer says made the signature, from its hashed Signer's User ID subpacket.
    public var signersUserID: String? {
        return hashedSubpacket(.signersUserID).map { String(decoding: $0.body, as: UTF8.self) }
    }

    /// Whether a self-signature marks its user ID as the key's primary one.
    public var isPrimaryUserID: Bool {
        return hashedSubpacket(.primaryUserID)?.body.first.map { $0 != 0 } ?? false
    }

    /// The Key Flags subpacket's first byte: 0x01 certifies, 0x02 signs, 0x04 and 0x08 encrypt. Nil if the signature has
    /// none.
    public var keyFlags: UInt8? {
        return hashedSubpacket(.keyFlags)?.body.first
    }

    /// Signatures in Embedded Signature subpackets in either area, such as the primary key binding signature a signing
    /// subkey's binding signature carries.
    public var embeddedSignatures: [PgpSignature] {
        return (hashedSubpackets + unhashedSubpackets).filter { $0.type == .embeddedSignature }.compactMap { subpacket in
            try? PgpSignature(packet: PgpPacket(tag: .signature, body: subpacket.body))
        }
    }

    private static func uint32(_ subpacket: PgpSubpacket) -> UInt32? {
        guard subpacket.body.count == 4 else {
            return nil
        }
        return subpacket.body.reduce(0) { $0 << 8 | UInt32($1) }
    }

    private static func time(_ subpacket: PgpSubpacket) -> Date? {
        return uint32(subpacket).map { Date(timeIntervalSince1970: TimeInterval($0)) }
    }

    // MARK: - Signed data

    /// [RFC 9580] 5.2.4 The trailer hashed after the data: the hashed part of the packet, the version again, 0xFF, and
    /// the hashed part's length.
    public var trailer: Data {
        var trailer = hashedPart
        trailer.append(contentsOf: [version, 0xFF])
        trailer.append(contentsOf: bigEndian(UInt32(truncatingIfNeeded: hashedPart.count)))
        return trailer
    }

    /// The document as this signature's type hashes it: a text signature's document has its line endings converted to
    /// CR LF, and any other is hashed as it is.
    public func canonicalDocument(_ document: Data) -> Data {
        return type == .text ? PgpSignature.canonicalText(document) : document
    }

    /// Every byte the signature's hash covers for a document signature: the salt, the canonical document and the
    /// trailer.
    public func signedData(document: Data) -> Data {
        var data = salt
        data.append(canonicalDocument(document))
        data.append(trailer)
        return data
    }

    /// Converts each line ending to CR LF: a LF on its own gets a CR before it. A CR on its own is left as it is.
    public static func canonicalText(_ text: Data) -> Data {
        return text.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) -> Data in
            let bytes = buffer.bindMemory(to: UInt8.self)
            var lineFeeds = 0
            var previous: UInt8 = 0
            for byte in bytes {
                if byte == 0x0A && previous != 0x0D {
                    lineFeeds += 1
                }
                previous = byte
            }
            guard lineFeeds > 0 else {
                return text
            }

            var result = [UInt8](repeating: 0, count: bytes.count + lineFeeds)
            var index = 0
            previous = 0
            for byte in bytes {
                if byte == 0x0A && previous != 0x0D {
                    result[index] = 0x0D
                    index += 1
                }
                result[index] = byte
                index += 1
                previous = byte
            }
            return Data(result)
        }
    }
}
