# PgpReader

A Swift reader for OpenPGP signatures and public keys, as mail programs send them: the `application/pgp-signature` part of a PGP/MIME message ([RFC 3156](https://www.rfc-editor.org/rfc/rfc3156)), text signed with `-----BEGIN PGP SIGNED MESSAGE-----`, and public keys in an `application/pgp-keys` part or an Autocrypt header. It reads the packets of [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580), version 4 and version 6, and the version 4 packets of [RFC 4880](https://www.rfc-editor.org/rfc/rfc4880).

On Apple platforms it also verifies signatures, with CryptoKit and the Security framework. Reading builds on Linux too, and depends only on Foundation.

## Installation

```swift
.package(url: "https://github.com/hughbe/PgpReader", from: "1.0.0")
```

## Usage

```swift
import PgpReader

// A PGP/MIME message: the signature part, the signed part, and a key sent with the message.
let signature = try PgpSignature(data: signaturePart)
let certificate = try PgpCertificate.certificates(in: keyPart).first!

signature.issuerFingerprint             // The fingerprint of the key the signature names
signature.creationTime
signature.signersUserID                 // "alice@example.org", if the signer gave one

if let key = certificate.signingKey(for: signature) {
    try signature.verify(document: signedPart, with: key)    // true if the signature matches
    key.formattedFingerprint            // "F3A9 67BC F170 833A 096D D401 75EB 5E06 8AD2 CDE5"
}
certificate.selfCertifiedUserIDs.first?.userID    // "Alice Example <alice@example.org>"
```

A cleartext signed message reads the same way:

```swift
let message = try PgpCleartextMessage(text: body)
message.text                            // The text, with dash-escaping undone
try message.verify(message.signatures[0], with: key)
```

### What a signature covers

`PgpSignature.signedData(document:)` gives every byte a signature's hash covers, so a program that verifies some other way can use it: a version 6 signature's salt, the document, and the trailer of [RFC 9580] 5.2.4. A text signature (type 0x01) covers the document with its line endings converted to CR LF. A cleartext signed message's `signedText` is its text with dash-escaping undone, spaces and tabs removed from the end of each line, CR LF line endings, and no line ending after the last line, as [RFC 9580] 7 says.

For a PGP/MIME message, the signed part is the MIME part with its headers, and [RFC 3156] 5 says it's signed with CR LF line endings. A message saved with LF line endings needs them converted back before it's verified.

### Keys

`PgpCertificate` reads transferable public keys, armoured or binary, and several in one block. Each has a primary key, its user IDs and subkeys, and the signatures over each. Keys can be RSA, DSA, Elgamal, ECDSA, ECDH, EdDSALegacy, X25519, X448, Ed25519 and Ed448. Fingerprints and key IDs are computed for version 4 keys (SHA-1) and version 6 keys (SHA-256).

`signingKey(for:)` finds the key a signature names. A subkey counts only if the primary key's binding signature and the subkey's primary key binding signature both verify. `selfCertifiedUserIDs` gives the user IDs the primary key certified. Neither says who owns the key. Anyone can make a key with any user ID, so a program that shows the user ID needs to say that no one has checked it.

### Verifying

`verify(document:with:)` checks a signature with:

- RSA (PKCS #1 v1.5)
- ECDSA on NIST P-256, P-384 and P-521
- EdDSALegacy on Ed25519, which GnuPG writes, and version 6 Ed25519
- SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512

It returns false when the signature doesn't match, and throws `PgpVerificationError` when it can't check it, such as for a DSA or Brainpool key or a SHA-3 hash. It doesn't look at expiry or revocation.

### Damaged data

The armour's CRC-24 checksum is checked, and the result is in `checksumMatches`, but a wrong checksum doesn't stop the data being read, as [RFC 9580] 6.1 says. Signatures of other versions, such as version 3, are skipped when reading several, and throw `PgpError.unsupportedVersion` when read alone. A cleartext signed message with an armour header other than `Hash` throws, because [RFC 9580] 7.1 says its signatures must not be verified.

## Speed

Packets are read from the bytes, and only signatures and keys are copied. Verifying hashes the document once, with CryptoKit. On an Apple M4, checking a text signature over a 100 MB document, including converting its line endings, takes about 0.3 seconds. To measure it on your own machine, run:

```sh
PGP_BENCHMARK=1 swift test -c release --filter VerificationTests/testSpeed
```

## Tests

The tests use keys, signatures and cleartext signed messages made by GnuPG 2.5 with throwaway RSA, Ed25519 and ECDSA keys, and the test vectors in [RFC 9580] Appendix A for version 6.

## What it doesn't do

- It doesn't decrypt, and it doesn't read encrypted, compressed or literal data packets.
- It doesn't sign, or write packets or armour.
- It doesn't fetch keys from key servers or WKD, or keep a keyring.
- It doesn't verify DSA, Elgamal, Ed448 or Brainpool signatures, or check whether a key has expired or been revoked.

## Licence

MIT. See [LICENSE](LICENSE).

[RFC 3156]: https://www.rfc-editor.org/rfc/rfc3156
[RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580
