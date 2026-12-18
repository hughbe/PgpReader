#if canImport(CryptoKit) && canImport(Security) && canImport(CommonCrypto)
import CommonCrypto
import CryptoKit
import Foundation
import Security

/// Why a signature can't be verified with a key.
public enum PgpVerificationError: Error, Equatable, Sendable {
    /// The signature uses a hash this package doesn't compute, such as MD5, RIPEMD-160 or SHA-3.
    case unsupportedHashAlgorithm(PgpHashAlgorithm)
    /// The key uses an algorithm this package doesn't verify with, such as DSA or Ed448.
    case unsupportedPublicKeyAlgorithm(PgpPublicKeyAlgorithm)
    /// The key is on a curve this package doesn't verify with, such as a Brainpool curve.
    case unsupportedCurve(PgpCurve)
    /// The signature's algorithm or version isn't one the key can make: for example, an RSA signature and an Ed25519
    /// key, or a version 6 signature and a version 4 key.
    case keyDoesNotMatch
    /// The key's values can't be used, such as an elliptic curve point that isn't on its curve.
    case invalidKey
    /// The signature isn't over a document: its type isn't binary (0x00) or text (0x01).
    case notADocumentSignature
}

extension PgpSignature {
    /// Verifies a binary or text signature over a document with a key. Returns false if the signature doesn't match the
    /// document; throws if it can't be checked.
    ///
    /// This checks only the signature. It doesn't look at when the key or the signature expires, whether the key was
    /// revoked, or who the key belongs to.
    public func verify(document: Data, with key: PgpPublicKey) throws -> Bool {
        guard type == .binary || type == .text else {
            throw PgpVerificationError.notADocumentSignature
        }
        return try verify(hashing: [canonicalDocument(document)], with: key)
    }

    /// Verifies the signature over the data in `parts`, which are hashed in order after the salt and before the trailer.
    func verify(hashing parts: [Data], with key: PgpPublicKey) throws -> Bool {
        guard PgpSignature.algorithmsMatch(publicKeyAlgorithm, key.algorithm), version == 4 || key.version == 6 else {
            throw PgpVerificationError.keyDoesNotMatch
        }
        // Check the key and algorithm before hashing what may be a large document.
        let verifier = try PgpSignature.verifier(for: key, hashAlgorithm: hashAlgorithm)
        if version == 6 {
            guard hashAlgorithm.v6SaltSize == salt.count else {
                return false
            }
        }

        let digest = try PgpSignature.digest([salt] + parts + [trailer], algorithm: hashAlgorithm)
        // [RFC 9580] 5.2.3 The packet gives the hash's first two bytes, so a different document fails here.
        guard digest.prefix(2) == hashPrefix else {
            return false
        }
        return verifier(digest, values)
    }

    private static func algorithmsMatch(_ signature: PgpPublicKeyAlgorithm, _ key: PgpPublicKeyAlgorithm) -> Bool {
        let rsa: Set<PgpPublicKeyAlgorithm> = [.rsa, .rsaSignOnly]
        return signature == key || (rsa.contains(signature) && rsa.contains(key))
    }

    // MARK: - Hashing

    static func digest(_ parts: [Data], algorithm: PgpHashAlgorithm) throws -> Data {
        func hash<H: HashFunction>(_ function: H) -> Data {
            var function = function
            for part in parts {
                function.update(data: part)
            }
            return Data(function.finalize())
        }

        switch algorithm {
        case .sha1: return hash(Insecure.SHA1())
        case .sha256: return hash(SHA256())
        case .sha384: return hash(SHA384())
        case .sha512: return hash(SHA512())
        case .sha224:
            // CryptoKit has no SHA-224.
            var context = CC_SHA256_CTX()
            CC_SHA224_Init(&context)
            for part in parts {
                part.withUnsafeBytes { _ = CC_SHA224_Update(&context, $0.baseAddress, CC_LONG($0.count)) }
            }
            var result = [UInt8](repeating: 0, count: Int(CC_SHA224_DIGEST_LENGTH))
            CC_SHA224_Final(&result, &context)
            return Data(result)
        default:
            throw PgpVerificationError.unsupportedHashAlgorithm(algorithm)
        }
    }

    // MARK: - Public key algorithms

    /// A function that checks a digest's signature values with the key.
    private static func verifier(for key: PgpPublicKey, hashAlgorithm: PgpHashAlgorithm) throws -> (Data, [Data]) -> Bool {
        switch key.material {
        case let .rsa(modulus, exponent):
            let algorithms: [PgpHashAlgorithm: SecKeyAlgorithm] = [
                .sha1: .rsaSignatureDigestPKCS1v15SHA1, .sha224: .rsaSignatureDigestPKCS1v15SHA224,
                .sha256: .rsaSignatureDigestPKCS1v15SHA256, .sha384: .rsaSignatureDigestPKCS1v15SHA384,
                .sha512: .rsaSignatureDigestPKCS1v15SHA512,
            ]
            guard let algorithm = algorithms[hashAlgorithm] else {
                throw PgpVerificationError.unsupportedHashAlgorithm(hashAlgorithm)
            }
            // [RFC 8017] A.1.1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
            let der = DER.sequence(DER.integer(modulus) + DER.integer(exponent))
            let secKey = try secKey(der, type: kSecAttrKeyTypeRSA)
            return { digest, values in
                guard values.count == 1, values[0].count <= modulus.count else {
                    return false
                }
                // The signature is as long as the modulus, with the zero bytes the number lost put back.
                let signature = Data(count: modulus.count - values[0].count) + values[0]
                return SecKeyVerifySignature(secKey, algorithm, digest as CFData, signature as CFData, nil)
            }

        case let .ecdsa(curve, point):
            guard let size = curve.coordinateSize, [.p256, .p384, .p521].contains(curve) else {
                throw PgpVerificationError.unsupportedCurve(curve)
            }
            guard point.count == 1 + 2 * size, point.first == 0x04 else {
                throw PgpVerificationError.invalidKey
            }
            let secKey = try secKey(point, type: kSecAttrKeyTypeECSECPrimeRandom)
            return { digest, values in
                guard values.count == 2 else {
                    return false
                }
                // [RFC 3279] 2.2.3 Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
                let signature = DER.sequence(DER.integer(values[0]) + DER.integer(values[1]))
                return SecKeyVerifySignature(secKey, .ecdsaSignatureDigestX962, digest as CFData, signature as CFData, nil)
            }

        case let .eddsaLegacy(curve, point):
            // [RFC 9580] 5.5.5.5 The point is 0x40 and then the 32-byte public key.
            guard curve == .ed25519Legacy else {
                throw PgpVerificationError.unsupportedCurve(curve)
            }
            guard point.count == 33, point.first == 0x40 else {
                throw PgpVerificationError.invalidKey
            }
            return try ed25519Verifier(Data(point.dropFirst())) { values in
                // [RFC 9580] 5.2.3.3 r and s are numbers, so a leading zero byte is left out of each.
                guard values.count == 2, values[0].count <= 32, values[1].count <= 32 else {
                    return nil
                }
                return Data(count: 32 - values[0].count) + values[0] + Data(count: 32 - values[1].count) + values[1]
            }

        case let .ed25519(publicKey):
            return try ed25519Verifier(publicKey) { values in
                values.count == 1 && values[0].count == 64 ? values[0] : nil
            }

        default:
            throw PgpVerificationError.unsupportedPublicKeyAlgorithm(key.algorithm)
        }
    }

    /// [RFC 9580] 5.2.3.4 Ed25519 signs the digest, not the data.
    private static func ed25519Verifier(_ publicKey: Data, signature: @escaping ([Data]) -> Data?) throws -> (Data, [Data]) -> Bool {
        guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else {
            throw PgpVerificationError.invalidKey
        }
        return { digest, values in
            guard let signature = signature(values) else {
                return false
            }
            return key.isValidSignature(signature, for: digest)
        }
    }

    private static func secKey(_ data: Data, type: CFString) throws -> SecKey {
        let attributes: [CFString: Any] = [kSecAttrKeyType: type, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        guard let key = SecKeyCreateWithData(data as CFData, attributes as CFDictionary, nil) else {
            throw PgpVerificationError.invalidKey
        }
        return key
    }
}

extension PgpCleartextMessage {
    /// Verifies one of the message's signatures over its signed text with a key.
    public func verify(_ signature: PgpSignature, with key: PgpPublicKey) throws -> Bool {
        return try signature.verify(document: signedText, with: key)
    }
}

extension PgpCertificate {
    /// The key that a signature names as its issuer, if it can make signatures for this certificate: the primary key, or
    /// a subkey with a binding signature from the primary key and a primary key binding signature from the subkey that
    /// both verify ([RFC 9580] 5.2.1.10). This doesn't verify the signature itself.
    public func signingKey(for signature: PgpSignature) -> PgpPublicKey? {
        if primaryKey.isIssuer(of: signature) {
            return primaryKey
        }
        for subkey in subkeys where subkey.key.isIssuer(of: signature) && isSigningSubkey(subkey) {
            return subkey.key
        }
        return nil
    }

    private func isSigningSubkey(_ subkey: PgpSubkey) -> Bool {
        let parts = [primaryKey.hashedForm, subkey.key.hashedForm]
        return subkey.signatures.contains { binding in
            guard binding.type == .subkeyBinding, primaryKey.isIssuer(of: binding),
                  (try? binding.verify(hashing: parts, with: primaryKey)) == true else {
                return false
            }
            // A binding with key flags must give the subkey the signing flag.
            if let flags = binding.keyFlags, flags & 0x02 == 0 {
                return false
            }
            return binding.embeddedSignatures.contains { back in
                back.type == .primaryKeyBinding && (try? back.verify(hashing: parts, with: subkey.key)) == true
            }
        }
    }

    /// The user IDs the primary key has a certification of that verifies ([RFC 9580] 5.2.4), with the one its
    /// self-signature marks as primary first. A self-certification shows only that the key's owner gave the key this user
    /// ID; nothing checks that the user ID is theirs.
    public var selfCertifiedUserIDs: [PgpUserID] {
        var primary: [PgpUserID] = []
        var others: [PgpUserID] = []
        for userID in userIDs {
            let parts = [primaryKey.hashedForm, Data([0xB4] + bigEndian(UInt32(userID.data.count))) + userID.data]
            let certification = userID.signatures.first { signature in
                signature.type.isCertification && primaryKey.isIssuer(of: signature)
                    && (try? signature.verify(hashing: parts, with: primaryKey)) == true
            }
            if let certification {
                if certification.isPrimaryUserID {
                    primary.append(userID)
                } else {
                    others.append(userID)
                }
            }
        }
        return primary + others
    }
}

/// The few DER encodings that turn OpenPGP numbers into keys and signatures the Security framework reads.
private enum DER {
    static func integer(_ value: Data) -> Data {
        var content = Data(value.drop { $0 == 0 })
        if content.isEmpty || content[content.startIndex] & 0x80 != 0 {
            content.insert(0, at: content.startIndex)
        }
        return Data([0x02]) + length(content.count) + content
    }

    static func sequence(_ content: Data) -> Data {
        return Data([0x30]) + length(content.count) + content
    }

    private static func length(_ count: Int) -> Data {
        if count < 0x80 {
            return Data([UInt8(count)])
        }
        var bytes: [UInt8] = []
        var value = count
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }
}
#endif
