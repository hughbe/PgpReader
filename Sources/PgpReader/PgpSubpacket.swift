import Foundation

/// [RFC 9580] 5.2.3.7 A signature subpacket type ID.
public struct PgpSubpacketType: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let signatureCreationTime = PgpSubpacketType(rawValue: 2)
    public static let signatureExpirationTime = PgpSubpacketType(rawValue: 3)
    public static let exportableCertification = PgpSubpacketType(rawValue: 4)
    public static let trustSignature = PgpSubpacketType(rawValue: 5)
    public static let regularExpression = PgpSubpacketType(rawValue: 6)
    public static let revocable = PgpSubpacketType(rawValue: 7)
    public static let keyExpirationTime = PgpSubpacketType(rawValue: 9)
    public static let preferredSymmetricCiphers = PgpSubpacketType(rawValue: 11)
    public static let revocationKey = PgpSubpacketType(rawValue: 12)
    public static let issuerKeyID = PgpSubpacketType(rawValue: 16)
    public static let notationData = PgpSubpacketType(rawValue: 20)
    public static let preferredHashAlgorithms = PgpSubpacketType(rawValue: 21)
    public static let preferredCompressionAlgorithms = PgpSubpacketType(rawValue: 22)
    public static let keyServerPreferences = PgpSubpacketType(rawValue: 23)
    public static let preferredKeyServer = PgpSubpacketType(rawValue: 24)
    public static let primaryUserID = PgpSubpacketType(rawValue: 25)
    public static let policyURI = PgpSubpacketType(rawValue: 26)
    public static let keyFlags = PgpSubpacketType(rawValue: 27)
    public static let signersUserID = PgpSubpacketType(rawValue: 28)
    public static let reasonForRevocation = PgpSubpacketType(rawValue: 29)
    public static let features = PgpSubpacketType(rawValue: 30)
    public static let signatureTarget = PgpSubpacketType(rawValue: 31)
    public static let embeddedSignature = PgpSubpacketType(rawValue: 32)
    public static let issuerFingerprint = PgpSubpacketType(rawValue: 33)
    public static let intendedRecipientFingerprint = PgpSubpacketType(rawValue: 35)
    public static let preferredAEADCiphersuites = PgpSubpacketType(rawValue: 39)

    public var description: String {
        switch self {
        case .signatureCreationTime: return "Signature Creation Time"
        case .signatureExpirationTime: return "Signature Expiration Time"
        case .exportableCertification: return "Exportable Certification"
        case .trustSignature: return "Trust Signature"
        case .regularExpression: return "Regular Expression"
        case .revocable: return "Revocable"
        case .keyExpirationTime: return "Key Expiration Time"
        case .preferredSymmetricCiphers: return "Preferred Symmetric Ciphers"
        case .revocationKey: return "Revocation Key"
        case .issuerKeyID: return "Issuer Key ID"
        case .notationData: return "Notation Data"
        case .preferredHashAlgorithms: return "Preferred Hash Algorithms"
        case .preferredCompressionAlgorithms: return "Preferred Compression Algorithms"
        case .keyServerPreferences: return "Key Server Preferences"
        case .preferredKeyServer: return "Preferred Key Server"
        case .primaryUserID: return "Primary User ID"
        case .policyURI: return "Policy URI"
        case .keyFlags: return "Key Flags"
        case .signersUserID: return "Signer's User ID"
        case .reasonForRevocation: return "Reason for Revocation"
        case .features: return "Features"
        case .signatureTarget: return "Signature Target"
        case .embeddedSignature: return "Embedded Signature"
        case .issuerFingerprint: return "Issuer Fingerprint"
        case .intendedRecipientFingerprint: return "Intended Recipient Fingerprint"
        case .preferredAEADCiphersuites: return "Preferred AEAD Ciphersuites"
        default: return "Subpacket type \(rawValue)"
        }
    }
}

/// [RFC 9580] 5.2.3.7 One signature subpacket.
public struct PgpSubpacket: Hashable, Sendable {
    public let type: PgpSubpacketType
    /// Whether the signer marked the subpacket as critical: a reader that doesn't know the type must not accept the
    /// signature.
    public let isCritical: Bool
    public let body: Data

    /// Reads the subpackets in one subpacket area.
    static func subpackets(in bytes: [UInt8], range: Range<Int>) throws -> [PgpSubpacket] {
        var reader = ByteReader(bytes, range: range)
        var subpackets: [PgpSubpacket] = []
        while !reader.isAtEnd {
            let first = Int(try reader.readUInt8())
            let length: Int
            switch first {
            case 0..<192: length = first
            case 192..<255: length = (first - 192) << 8 + Int(try reader.readUInt8()) + 192
            default: length = Int(try reader.readUInt32())
            }
            // The length counts the type byte.
            guard length >= 1 else {
                throw PgpError.malformed("A signature subpacket has no type.")
            }
            let typeByte = try reader.readUInt8()
            subpackets.append(PgpSubpacket(type: PgpSubpacketType(rawValue: typeByte & 0x7F), isCritical: typeByte & 0x80 != 0,
                                           body: try reader.readData(length - 1)))
        }
        return subpackets
    }
}
