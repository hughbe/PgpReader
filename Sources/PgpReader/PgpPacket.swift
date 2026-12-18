import Foundation

/// [RFC 9580] 5 A packet type ID.
public struct PgpPacketTag: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let publicKeyEncryptedSessionKey = PgpPacketTag(rawValue: 1)
    public static let signature = PgpPacketTag(rawValue: 2)
    public static let symmetricKeyEncryptedSessionKey = PgpPacketTag(rawValue: 3)
    public static let onePassSignature = PgpPacketTag(rawValue: 4)
    public static let secretKey = PgpPacketTag(rawValue: 5)
    public static let publicKey = PgpPacketTag(rawValue: 6)
    public static let secretSubkey = PgpPacketTag(rawValue: 7)
    public static let compressedData = PgpPacketTag(rawValue: 8)
    public static let symmetricallyEncryptedData = PgpPacketTag(rawValue: 9)
    public static let marker = PgpPacketTag(rawValue: 10)
    public static let literalData = PgpPacketTag(rawValue: 11)
    public static let trust = PgpPacketTag(rawValue: 12)
    public static let userID = PgpPacketTag(rawValue: 13)
    public static let publicSubkey = PgpPacketTag(rawValue: 14)
    public static let userAttribute = PgpPacketTag(rawValue: 17)
    public static let symmetricallyEncryptedIntegrityProtectedData = PgpPacketTag(rawValue: 18)
    public static let padding = PgpPacketTag(rawValue: 21)

    public var description: String {
        switch self {
        case .publicKeyEncryptedSessionKey: return "Public-Key Encrypted Session Key"
        case .signature: return "Signature"
        case .symmetricKeyEncryptedSessionKey: return "Symmetric-Key Encrypted Session Key"
        case .onePassSignature: return "One-Pass Signature"
        case .secretKey: return "Secret Key"
        case .publicKey: return "Public Key"
        case .secretSubkey: return "Secret Subkey"
        case .compressedData: return "Compressed Data"
        case .symmetricallyEncryptedData: return "Symmetrically Encrypted Data"
        case .marker: return "Marker"
        case .literalData: return "Literal Data"
        case .trust: return "Trust"
        case .userID: return "User ID"
        case .publicSubkey: return "Public Subkey"
        case .userAttribute: return "User Attribute"
        case .symmetricallyEncryptedIntegrityProtectedData: return "Symmetrically Encrypted and Integrity Protected Data"
        case .padding: return "Padding"
        default: return "Packet type \(rawValue)"
        }
    }
}

/// [RFC 9580] 4 One OpenPGP packet: its type and its body, without the packet header.
public struct PgpPacket: Hashable, Sendable {
    public let tag: PgpPacketTag
    public let body: Data

    public init(tag: PgpPacketTag, body: Data) {
        self.tag = tag
        self.body = body
    }

    /// Reads every packet in binary OpenPGP data. Both the packet header formats of [RFC 9580] 4.2 are read, and a body in
    /// partial lengths is joined into one.
    public static func packets(in data: Data) throws -> [PgpPacket] {
        return try packets(in: [UInt8](data))
    }

    static func packets(in bytes: [UInt8]) throws -> [PgpPacket] {
        var reader = ByteReader(bytes)
        var packets: [PgpPacket] = []
        while !reader.isAtEnd {
            packets.append(try read(&reader))
        }
        return packets
    }

    private static func read(_ reader: inout ByteReader) throws -> PgpPacket {
        let header = try reader.readUInt8()
        guard header & 0x80 != 0 else {
            throw PgpError.malformed("A packet header doesn't have its first bit set.")
        }

        if header & 0x40 == 0 {
            // [RFC 9580] 4.2.2 Legacy format: the type is in bits 5 to 2, and bits 1 and 0 give the length's size.
            let tag = PgpPacketTag(rawValue: (header >> 2) & 0x0F)
            let length: Int
            switch header & 0x03 {
            case 0: length = Int(try reader.readUInt8())
            case 1: length = Int(try reader.readUInt16())
            case 2: length = Int(try reader.readUInt32())
            default: length = reader.remaining
            }
            return PgpPacket(tag: tag, body: try reader.readData(length))
        }

        // [RFC 9580] 4.2.1 OpenPGP format.
        let tag = PgpPacketTag(rawValue: header & 0x3F)
        var body = Data()
        while true {
            let first = Int(try reader.readUInt8())
            switch first {
            case 0..<192:
                body.append(try reader.readData(first))
                return PgpPacket(tag: tag, body: body)
            case 192..<224:
                let second = Int(try reader.readUInt8())
                body.append(try reader.readData((first - 192) << 8 + second + 192))
                return PgpPacket(tag: tag, body: body)
            case 255:
                body.append(try reader.readData(Int(try reader.readUInt32())))
                return PgpPacket(tag: tag, body: body)
            default:
                // A partial body length: this many bytes, then another length.
                body.append(try reader.readData(1 << (first & 0x1F)))
            }
        }
    }
}
