# Co-signing payloads

> **Status: NORMATIVE** · Scope: co-signing roles, QR payloads, signature storage and verification · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> Engineering reference for co-signing: roles, the QR payloads and their checks, how signatures are stored, and how they are verified.

The flows and the `cosign.request` handler are in
[architecture.md](architecture.md).

## Roles

| Role | Written by |
|------|------------|
| `CREATOR` | Sign in `FileOperationActivity` and the media signing service |
| `ATTESTOR` | The owner's phone when it appends a witness's QR response (`CoSignResponse.toAttestorEntry`) |
| `WITNESS` | Defined in `SignerRole`; no code writes it |

The role is a label. Verification treats every entry the same way.

## QR request

The owner's phone shows this. `CoSignRequest` (`media/CoSignPayload.kt`)
builds it and `CoSignPayload.parseRequest` parses it.

```json
{
    "v": 1,
    "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "alg": "SHA-256",
    "from": "a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890"
}
```

| Field | Rule on parse |
|-------|---------------|
| `v` | Must be `1` |
| `hash` | Lowercase hex, exactly the digest length of `alg`: 64 characters for SHA-256, 96 for SHA-384, 128 for SHA-512 |
| `alg` | `SHA-256`, `SHA-384` or `SHA-512` |
| `from` | Non-blank. The owner's key fingerprint, shown to the witness in the approval dialog |

## QR response

The witness's phone shows this. `CoSignResponse` builds it and
`CoSignPayload.parseResponse` parses it.

```json
{
    "v": 1,
    "sig": "MEUCIQDxE9vVU3r7KnYm+B8r8r5w...",
    "fp": "f5e6d7c8b9a01234567890abcdef1234567890abcdef1234567890abcdef1234",
    "name": "Witness key",
    "alg": "ES256",
    "hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "pub": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE..."
}
```

| Field | Rule on parse |
|-------|---------------|
| `v` | Must be `1` |
| `sig` | Non-empty base64 |
| `fp` | Non-blank. Hex SHA-256 of the witness's public key DER |
| `name` | Non-blank. The witness key's label |
| `alg` | Non-blank. The signature algorithm, such as `ES256` |
| `hash` | Lowercase hex of 64, 96 or 128 characters. The hash from the request |
| `pub` | Must be present. The witness's public key as base64 SPKI DER |

A payload that fails to parse is reported by type (`CoSignPayloadError`):
`NotJson`, `UnsupportedVersion`, `MissingField`, `UnsupportedHashAlgorithm`,
`InvalidHash`, `InvalidSignature`, or `WitnessTooOld` for a response without
`hash` or `pub`.

A response that parses is then checked against the request on screen by
`CoSignPayload.acceptResponse`. It refuses with one of these `CoSignRefusal`
reasons:

| Reason | When |
|--------|------|
| `OTHER_REQUEST` | `hash` is not the hash of the request |
| `INVALID_PUBLIC_KEY` | `pub` is not base64, or not an EC or RSA public key |
| `FINGERPRINT_MISMATCH` | `fp` is not the SHA-256 of `pub` (compared without case) |
| `BAD_SIGNATURE` | `sig` does not verify under `pub` over the hash bytes |

The witness signs the hash bytes with the JCA algorithm for its key
(`KeystoreManager.jcaSignatureAlgorithm`), which hashes them again with the
key algorithm's own digest: SHA-256 for ES256 and RS256, SHA-384 for ES384 and
RS384, SHA-512 for ES512 and RS512. That digest follows the key, not the
request's `alg`. This matches how Sign in file operations signs and how
`SignatureVerifier` checks.

## Storing co-signatures

All signatures of a photo live in the `signatures` array of one
`ContentAuthenticityData`. It is in one of two places:

| Place | When | How a co-signature is written |
|-------|------|-------------------------------|
| The JPEG's EXIF `UserComment` (`XKEY_SIG:` followed by JSON) | The photo has such a block | `XmpMetadataHelper.appendSignature` on the temporary copy, which is then written back over the photo |
| `PrivateSignatureStore`, under the photo's content hash | The photo has no block, because the app may not write to it | `PrivateSignatureStore.put` replaces the entry through a temporary file and a rename. The photo is not opened for writing |

`CoSignActivity.appendToMedia` reads the block of the temporary copy first.
Only when there is none does it hash the copy
(`XmpMetadataHelper.readPrivateSignature`) and look the hash up in the private
store. With data in neither place the append is refused. A failed write is
reported and never moved to the other place. A co-signature in the private
store stays on the device and does not travel with a shared copy.

Both places then follow the same rules. The owner's phone first checks that
the data still carries the request's content hash.
`CoSignPayload.appendAttestor` then adds the new entry with role `ATTESTOR`
and the current time, and refuses it when an entry with the same fingerprint
(compared without case) is already there. A refused entry changes neither
place.

Every signer signs the same content hash. It is the canonical JPEG hash,
which skips the `APPn` and `COM` segments, so rewriting the EXIF block to add
a signature does not change the hash the earlier signatures cover.

## Verifying co-signed media

Co-signed files are checked like any signed file, by
`SignerVerification.verify` (`media/`), from both the
[verified-media viewer](../verified-media-viewer/architecture.md) and Verify
in [file operations](../file-operations/architecture.md):

1. The stored content hash must match the file. If it does not, every signer
   fails.
2. For each entry, a contact whose fingerprint equals `keyFingerprint` gives
   the public key. With no contact, a local key whose public key DER hashes
   to the fingerprint does.
3. With a public key, the signature is checked: verified or failed. With
   none, the signer is unknown.

Both screens read the contacts and local keys before they call `verify`. When
that read fails and the content hash matches, the entry is shown as "Could not
be checked", not as failed or unknown.

## Audit events

| Call | When |
|------|------|
| `AuditLogger.logCoSignInitiated(contentHash)` | The owner's phone shows a request QR |
| `AuditLogger.logCoSignReceived(contentHash, signerFingerprint)` | The witness's key has signed, the owner's phone has appended a co-signature, or the handler answers `cosign.request` |

## Limits

- The witness signs the hash it is shown and never sees the photo. A witness
  who wants to check the content has to compare it some other way.
- QR payloads are shown on screen and not stored.
- `cosign.response` received over the protocol is acknowledged and dropped.
  Only the QR path adds signatures to a file.
