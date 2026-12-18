import Foundation

/// [RFC 9580] 5.5.2 A version 4 or version 6 public key or public subkey packet.
public struct PgpPublicKey: Hashable, Sendable {
    /// [RFC 9580] 5.5.5 The key's algorithm-specific values. Numbers are big-endian without leading zero bytes.
    public enum Material: Hashable, Sendable {
        case rsa(modulus: Data, exponent: Data)
        case dsa(p: Data, q: Data, g: Data, y: Data)
        case elgamal(p: Data, g: Data, y: Data)
        /// The point, uncompressed: 0x04, then x and y.
        case ecdsa(curve: PgpCurve, point: Data)
        /// The point as the curve encodes it: for Curve25519, 0x40 and then 32 bytes.
        case ecdh(curve: PgpCurve, point: Data)
        /// The point as the curve encodes it: for Ed25519, 0x40 and then 32 bytes.
        case eddsaLegacy(curve: PgpCurve, point: Data)
        case x25519(Data)
        case x448(Data)
        case ed25519(Data)
        case ed448(Data)
        /// An algorithm this package doesn't read the values of.
        case other(Data)
    }

    public let version: UInt8
    public let creationTime: Date
    public let algorithm: PgpPublicKeyAlgorithm
    public let material: Material
    /// [RFC 9580] 5.5.4 The fingerprint: SHA-1 of a version 4 key, SHA-256 of a version 6 key.
    public let fingerprint: Data
    /// The packet body, which signatures over the key hash.
    public let body: Data

    /// Reads a public key or public subkey packet.
    public init(packet: PgpPacket) throws {
        guard packet.tag == .publicKey || packet.tag == .publicSubkey else {
            throw PgpError.missingPacket(.publicKey)
        }
        let bytes = [UInt8](packet.body)
        var reader = ByteReader(bytes)
        version = try reader.readUInt8()
        guard version == 4 || version == 6 else {
            throw PgpError.unsupportedVersion(version)
        }
        creationTime = Date(timeIntervalSince1970: TimeInterval(try reader.readUInt32()))
        algorithm = PgpPublicKeyAlgorithm(rawValue: try reader.readUInt8())
        if version == 6 {
            // A version 6 key gives the size of its values, and nothing may follow them.
            let length = Int(try reader.readUInt32())
            guard length == reader.remaining else {
                throw PgpError.malformed("A version 6 key's size doesn't match its packet.")
            }
        }

        func curve() throws -> PgpCurve {
            let length = Int(try reader.readUInt8())
            guard length > 0 && length < 0xFF else {
                throw PgpError.malformed("A key's curve identifier has a reserved length.")
            }
            return PgpCurve(oid: try reader.readData(length))
        }

        switch algorithm {
        case .rsa, .rsaEncryptOnly, .rsaSignOnly:
            material = .rsa(modulus: try reader.readMPI(), exponent: try reader.readMPI())
        case .dsa:
            material = .dsa(p: try reader.readMPI(), q: try reader.readMPI(), g: try reader.readMPI(), y: try reader.readMPI())
        case .elgamal:
            material = .elgamal(p: try reader.readMPI(), g: try reader.readMPI(), y: try reader.readMPI())
        case .ecdsa:
            material = .ecdsa(curve: try curve(), point: try reader.readMPI())
        case .ecdh:
            // The key derivation parameters follow the point.
            material = .ecdh(curve: try curve(), point: try reader.readMPI())
        case .eddsaLegacy:
            material = .eddsaLegacy(curve: try curve(), point: try reader.readMPI())
        case .x25519:
            material = .x25519(try reader.readData(32))
        case .x448:
            material = .x448(try reader.readData(56))
        case .ed25519:
            material = .ed25519(try reader.readData(32))
        case .ed448:
            material = .ed448(try reader.readData(57))
        default:
            material = .other(reader.readRest())
        }

        body = packet.body
        fingerprint = Data(version == 6 ? SHA.sha256(PgpPublicKey.hashPrefix(version: 6, body: bytes)) : SHA.sha1(PgpPublicKey.hashPrefix(version: 4, body: bytes)))
    }

    /// [RFC 9580] 5.5.4 The key ID: the last 8 bytes of a version 4 fingerprint, or the first 8 of a version 6 one.
    public var keyID: Data {
        return PgpPublicKey.keyID(fingerprint: fingerprint) ?? Data()
    }

    static func keyID(fingerprint: Data) -> Data? {
        switch fingerprint.count {
        case 20: return Data(fingerprint.suffix(8))
        case 32: return Data(fingerprint.prefix(8))
        default: return nil
        }
    }

    /// The fingerprint in upper-case hexadecimal, in groups of four digits.
    public var formattedFingerprint: String {
        let hex = Array(fingerprint.hex)
        return stride(from: 0, to: hex.count, by: 4).map { String(hex[$0..<min($0 + 4, hex.count)]) }.joined(separator: " ")
    }

    /// Whether a signature names this key as its issuer, by fingerprint or else by key ID. This doesn't verify the
    /// signature.
    public func isIssuer(of signature: PgpSignature) -> Bool {
        if let fingerprint = signature.issuerFingerprint {
            return fingerprint == self.fingerprint
        }
        return signature.issuerKeyID == keyID
    }

    /// [RFC 9580] 5.2.4 What a signature over the key hashes for it: 0x99 and a two-byte length for a version 4 key, or
    /// 0x9B and a four-byte length for a version 6 key, then the packet body.
    var hashedForm: Data {
        return Data(PgpPublicKey.hashPrefix(version: version, body: [UInt8](body)))
    }

    private static func hashPrefix(version: UInt8, body: [UInt8]) -> [UInt8] {
        if version == 6 {
            return [0x9B] + bigEndian(UInt32(body.count)) + body
        }
        return [0x99, UInt8(body.count >> 8 & 0xFF), UInt8(body.count & 0xFF)] + body
    }
}

/// A user ID packet and the signatures over it.
public struct PgpUserID: Hashable, Sendable {
    /// The user ID's bytes, which are UTF-8 by convention, such as "Alice Example <alice@example.org>".
    public let data: Data
    public let signatures: [PgpSignature]

    public var userID: String {
        return String(decoding: data, as: UTF8.self)
    }

    /// The name part of a user ID in the usual "Name (comment) <address>" form, or nil if it has none.
    public var name: String? {
        var text = userID
        if let open = text.lastIndex(of: "<") {
            text = String(text[..<open])
        }
        if let open = text.firstIndex(of: "("), text.trimmingCharacters(in: .whitespaces).hasSuffix(")") {
            text = String(text[..<open])
        }
        let name = text.trimmingCharacters(in: .whitespaces)
        // A user ID that is only an address has no name.
        if name.isEmpty || (name.contains("@") && !name.contains(" ")) {
            return nil
        }
        return name
    }

    /// The email address in a user ID: the text in angle brackets, or the whole user ID if it's only an address.
    public var emailAddress: String? {
        let text = userID
        if let open = text.lastIndex(of: "<"), let close = text.lastIndex(of: ">"), open < close {
            let address = text[text.index(after: open)..<close].trimmingCharacters(in: .whitespaces)
            return address.isEmpty ? nil : address
        }
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        return trimmed.contains("@") && !trimmed.contains(" ") ? trimmed : nil
    }
}

/// A subkey and the signatures over it, such as its binding signature.
public struct PgpSubkey: Hashable, Sendable {
    public let key: PgpPublicKey
    public let signatures: [PgpSignature]
}

/// [RFC 9580] 10.1 A transferable public key, which [RFC 9580] also calls an OpenPGP certificate: a primary key, its user
/// IDs and subkeys, and the signatures over them.
public struct PgpCertificate: Hashable, Sendable {
    public let primaryKey: PgpPublicKey
    /// Signatures directly over the primary key, such as a direct key self-signature or a revocation.
    public let directSignatures: [PgpSignature]
    public let userIDs: [PgpUserID]
    public let subkeys: [PgpSubkey]

    /// Reads every certificate in binary or ASCII-armoured data, such as an `application/pgp-keys` part or an
    /// Autocrypt header's key data. Keys of versions other than 4 and 6, and secret keys, are skipped.
    public static func certificates(in data: Data) throws -> [PgpCertificate] {
        var certificates: [PgpCertificate] = []
        for bytes in try PgpArmor.binary(data) {
            var builder: Builder?
            for packet in try PgpPacket.packets(in: bytes) {
                switch packet.tag {
                case .publicKey:
                    builder.map { certificates.append($0.certificate) }
                    builder = (try? PgpPublicKey(packet: packet)).map(Builder.init)
                case .secretKey:
                    builder.map { certificates.append($0.certificate) }
                    builder = nil
                default:
                    builder?.add(packet)
                }
            }
            builder.map { certificates.append($0.certificate) }
        }
        return certificates
    }

    /// The primary key and subkeys.
    public var keys: [PgpPublicKey] {
        return [primaryKey] + subkeys.map(\.key)
    }

    /// The primary key or subkey that a signature names as its issuer. This doesn't verify anything; see
    /// `signingKey(for:)` to find a key whose binding verifies.
    public func key(for signature: PgpSignature) -> PgpPublicKey? {
        return keys.first { $0.isIssuer(of: signature) }
    }

    private struct Builder {
        let primaryKey: PgpPublicKey
        var directSignatures: [PgpSignature] = []
        var userIDs: [PgpUserID] = []
        var subkeys: [PgpSubkey] = []
        /// What the next signatures are over.
        var target: Target = .key

        enum Target {
            case key, userID, userAttribute, subkey, skipped
        }

        init(primaryKey: PgpPublicKey) {
            self.primaryKey = primaryKey
        }

        mutating func add(_ packet: PgpPacket) {
            switch packet.tag {
            case .signature:
                guard let signature = try? PgpSignature(packet: packet) else {
                    return
                }
                switch target {
                case .key:
                    directSignatures.append(signature)
                case .userID:
                    let last = userIDs.removeLast()
                    userIDs.append(PgpUserID(data: last.data, signatures: last.signatures + [signature]))
                case .subkey:
                    let last = subkeys.removeLast()
                    subkeys.append(PgpSubkey(key: last.key, signatures: last.signatures + [signature]))
                case .userAttribute, .skipped:
                    break
                }
            case .userID:
                userIDs.append(PgpUserID(data: packet.body, signatures: []))
                target = .userID
            case .userAttribute:
                target = .userAttribute
            case .publicSubkey:
                if let key = try? PgpPublicKey(packet: packet) {
                    subkeys.append(PgpSubkey(key: key, signatures: []))
                    target = .subkey
                } else {
                    target = .skipped
                }
            case .secretSubkey:
                target = .skipped
            default:
                // Trust, marker and padding packets, and packets this package doesn't know, are skipped.
                break
            }
        }

        var certificate: PgpCertificate {
            return PgpCertificate(primaryKey: primaryKey, directSignatures: directSignatures, userIDs: userIDs, subkeys: subkeys)
        }
    }
}
