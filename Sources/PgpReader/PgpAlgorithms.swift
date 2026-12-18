import Foundation

/// [RFC 9580] 9.1 A public key algorithm ID.
public struct PgpPublicKeyAlgorithm: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let rsa = PgpPublicKeyAlgorithm(rawValue: 1)
    public static let rsaEncryptOnly = PgpPublicKeyAlgorithm(rawValue: 2)
    public static let rsaSignOnly = PgpPublicKeyAlgorithm(rawValue: 3)
    public static let elgamal = PgpPublicKeyAlgorithm(rawValue: 16)
    public static let dsa = PgpPublicKeyAlgorithm(rawValue: 17)
    public static let ecdh = PgpPublicKeyAlgorithm(rawValue: 18)
    public static let ecdsa = PgpPublicKeyAlgorithm(rawValue: 19)
    /// EdDSA with the encoding of [RFC 4880bis], which GnuPG writes for Ed25519 keys. [RFC 9580] calls it EdDSALegacy.
    public static let eddsaLegacy = PgpPublicKeyAlgorithm(rawValue: 22)
    public static let x25519 = PgpPublicKeyAlgorithm(rawValue: 25)
    public static let x448 = PgpPublicKeyAlgorithm(rawValue: 26)
    public static let ed25519 = PgpPublicKeyAlgorithm(rawValue: 27)
    public static let ed448 = PgpPublicKeyAlgorithm(rawValue: 28)

    public var description: String {
        switch self {
        case .rsa: return "RSA"
        case .rsaEncryptOnly: return "RSA (encrypt only)"
        case .rsaSignOnly: return "RSA (sign only)"
        case .elgamal: return "Elgamal"
        case .dsa: return "DSA"
        case .ecdh: return "ECDH"
        case .ecdsa: return "ECDSA"
        case .eddsaLegacy: return "EdDSA"
        case .x25519: return "X25519"
        case .x448: return "X448"
        case .ed25519: return "Ed25519"
        case .ed448: return "Ed448"
        default: return "Public key algorithm \(rawValue)"
        }
    }
}

/// [RFC 9580] 9.5 A hash algorithm ID.
public struct PgpHashAlgorithm: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let md5 = PgpHashAlgorithm(rawValue: 1)
    public static let sha1 = PgpHashAlgorithm(rawValue: 2)
    public static let ripemd160 = PgpHashAlgorithm(rawValue: 3)
    public static let sha256 = PgpHashAlgorithm(rawValue: 8)
    public static let sha384 = PgpHashAlgorithm(rawValue: 9)
    public static let sha512 = PgpHashAlgorithm(rawValue: 10)
    public static let sha224 = PgpHashAlgorithm(rawValue: 11)
    public static let sha3_256 = PgpHashAlgorithm(rawValue: 12)
    public static let sha3_512 = PgpHashAlgorithm(rawValue: 14)

    public var description: String {
        switch self {
        case .md5: return "MD5"
        case .sha1: return "SHA-1"
        case .ripemd160: return "RIPEMD-160"
        case .sha256: return "SHA-256"
        case .sha384: return "SHA-384"
        case .sha512: return "SHA-512"
        case .sha224: return "SHA-224"
        case .sha3_256: return "SHA3-256"
        case .sha3_512: return "SHA3-512"
        default: return "Hash algorithm \(rawValue)"
        }
    }

    /// [RFC 9580] 9.5 The size of the salt a version 6 signature with this hash has.
    var v6SaltSize: Int? {
        switch self {
        case .sha256, .sha224, .sha3_256: return 16
        case .sha384: return 24
        case .sha512, .sha3_512: return 32
        default: return nil
        }
    }
}

/// [RFC 9580] 9.2 The elliptic curves an ECDSA, EdDSALegacy or ECDH key can use, named by their object identifiers.
public enum PgpCurve: Hashable, Sendable, CustomStringConvertible {
    case p256
    case p384
    case p521
    /// Ed25519, written as an EdDSALegacy key.
    case ed25519Legacy
    /// Curve25519, written as an ECDH key.
    case curve25519Legacy
    case brainpoolP256r1
    case brainpoolP384r1
    case brainpoolP512r1
    /// A curve this package has no name for. The value is the encoded object identifier.
    case other(Data)

    init(oid: Data) {
        switch [UInt8](oid) {
        case [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]: self = .p256
        case [0x2B, 0x81, 0x04, 0x00, 0x22]: self = .p384
        case [0x2B, 0x81, 0x04, 0x00, 0x23]: self = .p521
        case [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]: self = .ed25519Legacy
        case [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]: self = .curve25519Legacy
        case [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07]: self = .brainpoolP256r1
        case [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B]: self = .brainpoolP384r1
        case [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D]: self = .brainpoolP512r1
        default: self = .other(oid)
        }
    }

    public var description: String {
        switch self {
        case .p256: return "NIST P-256"
        case .p384: return "NIST P-384"
        case .p521: return "NIST P-521"
        case .ed25519Legacy: return "Ed25519"
        case .curve25519Legacy: return "Curve25519"
        case .brainpoolP256r1: return "brainpoolP256r1"
        case .brainpoolP384r1: return "brainpoolP384r1"
        case .brainpoolP512r1: return "brainpoolP512r1"
        case let .other(oid): return "Curve \(oid.hex)"
        }
    }

    /// The size of a coordinate, and of each half of a signature, in bytes.
    var coordinateSize: Int? {
        switch self {
        case .p256, .brainpoolP256r1, .ed25519Legacy, .curve25519Legacy: return 32
        case .p384, .brainpoolP384r1: return 48
        case .p521: return 66
        case .brainpoolP512r1: return 64
        case .other: return nil
        }
    }
}
