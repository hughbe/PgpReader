# ``PgpReader``

Read OpenPGP signatures and public keys, and verify signatures.

## Overview

PgpReader reads the packets of [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580), version 4 and version 6: the signature of a PGP/MIME message, text signed with `-----BEGIN PGP SIGNED MESSAGE-----`, and public keys sent with a message. On Apple platforms it verifies signatures with CryptoKit and the Security framework.

```swift
let signature = try PgpSignature(data: signaturePart)
let certificate = try PgpCertificate.certificates(in: keyPart)[0]
if let key = certificate.signingKey(for: signature) {
    print(try signature.verify(document: signedPart, with: key), key.formattedFingerprint)
}
```

A key that comes with a message says nothing about who owns it. ``PgpCertificate/selfCertifiedUserIDs`` gives the user IDs the key's owner certified, which no one else has checked.

## Topics

### Signatures

- ``PgpSignature``
- ``PgpSignatureType``
- ``PgpSubpacket``
- ``PgpSubpacketType``
- ``PgpCleartextMessage``

### Keys

- ``PgpCertificate``
- ``PgpPublicKey``
- ``PgpUserID``
- ``PgpSubkey``
- ``PgpCurve``

### Algorithms

- ``PgpPublicKeyAlgorithm``
- ``PgpHashAlgorithm``

### Verifying

- ``PgpVerificationError``

### Reading data

- ``PgpArmor``
- ``PgpArmorHeader``
- ``PgpPacket``
- ``PgpPacketTag``
- ``PgpError``
