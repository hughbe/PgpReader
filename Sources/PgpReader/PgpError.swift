import Foundation

/// Why OpenPGP data can't be read.
public enum PgpError: Error, Equatable, Sendable {
    /// The text has no `-----BEGIN PGP` armour line, or the block has no end line.
    case noArmor
    /// The armoured data isn't valid base64.
    case invalidBase64
    /// The data ends inside a packet or a field.
    case truncated
    /// A packet's header or a field in it isn't valid. The value says which.
    case malformed(String)
    /// The packet has a version this package doesn't read, such as a version 3 signature.
    case unsupportedVersion(UInt8)
    /// The data has no packet of the kind asked for, such as a signature or a public key.
    case missingPacket(PgpPacketTag)
    /// A cleartext signed message has an armour header other than `Hash` between its first line and the text.
    /// [RFC 9580] 7.1 says a reader must not verify its signatures.
    case unexpectedArmorHeader(String)
}
