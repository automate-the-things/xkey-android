# File operations architecture

> **Status: REFERENCE** · Scope: the sign, verify, encrypt and decrypt flows for shared files · Last verified: 2026-12-23
> How xKey signs, verifies, encrypts and decrypts a file shared to it from another app.

All four operations start in `FileOperationActivity` (`ui/`), which other apps
reach through the Android share sheet. The pieces it calls:

| Class | Package | Job |
|-------|---------|-----|
| `FileEncryptor` | `crypto/` | ECIES encrypt and decrypt in the `.xkeyenc` format |
| `KeystoreManager` | `crypto/` | Signing and ECDH with keys held in Android Keystore |
| `KeyPolicyStore` | `storage/` | The gate every signature and key agreement passes. It refuses a deleted key |
| `MediaHasher` | `media/` | SHA-256 content hashes, including the canonical JPEG hash |
| `XmpMetadataHelper` | `media/` | Reads and writes the signature block in a JPEG's EXIF, and reads the app-private signature store |
| `SignerVerification`, `SignatureVerifier` | `media/` | The per-signer verify decision and the signature check |
| `FileOperationStaging` | `ui/` | Owns the temporary files each operation writes |
| `AuditLogger` | `audit/` | Records each operation in the audit log |

Only the first file of a share is processed. The activity accepts
`ACTION_SEND_MULTIPLE`, but every operation works on `fileUris.first()`.

## File encryption (ECIES)

The ECDH step runs inside Android Keystore, so neither the ephemeral private
key nor the recipient-side private key is ever in app memory. The AES key that
comes out of HKDF is used in software: Keystore cannot import a key derived
outside it.

ECDH needs keys created with `PURPOSE_AGREE_KEY`, which Keystore supports
from Android 12 (API 31). The app installs on Android 9 (minSdk 28), but
encrypt and decrypt fail below Android 12, and an EC key generated without
that purpose cannot decrypt. For such a key `KeystoreManager.performECDH`
throws an `ECDHException` that says so.

### Encryption

```mermaid
sequenceDiagram
    participant App as FileOperationActivity
    participant FE as FileEncryptor
    participant KM as KeystoreManager
    participant KS as Android Keystore

    App->>FE: encryptForRecipient(recipientPublicKeyDer, plaintext, output)

    Note over FE: keyId = "ephemeral_" + UUID
    FE->>KS: KeyPairGenerator(EC secp256r1, PURPOSE_AGREE_KEY)
    KS-->>FE: Ephemeral public key (DER)

    Note over FE: Inside KeyPolicyStore.withUsableKey(ephemeralKeyId)
    FE->>KM: performECDH(ephemeralKeyId, recipientPublicKeyDer)
    KM->>KS: KeyAgreement ECDH
    KS-->>KM: Shared secret
    KM-->>FE: Shared secret

    Note over FE: salt = 32 random bytes
    FE->>FE: HKDF-SHA256(sharedSecret, salt, "xkey-file-encryption-v1") -> AES-256 key
    Note over FE: iv = 12 random bytes

    FE->>FE: Write .xkeyenc header
    FE->>FE: AES-256-GCM encrypt through CipherOutputStream

    FE->>KM: discardGeneratedKey(alias), on success and on failure
    FE-->>App: Encrypted bytes written
```

The ephemeral key is generated without a user-authentication requirement and
without a StrongBox request, so it is not in StrongBox. Its Keystore alias is
`xkey_key_ephemeral_<UUID>`. It is deleted whether the encryption succeeds or
fails. If the delete fails after a successful encryption, `encryptForRecipient`
throws an `EncryptionException` and the activity does not offer the output for
saving. The delete runs inside `SharePermissionLedger.revoking` (in
`remote/RemoteShareClient.kt`), so a share of that key ID that was started
before the delete is refused.

### Decryption

```mermaid
sequenceDiagram
    participant App as FileOperationActivity
    participant FE as FileEncryptor
    participant KM as KeystoreManager
    participant KS as Android Keystore

    App->>FE: decryptWithKey(localKeyId, input, output, authenticate)

    FE->>FE: Read header (version, ephemeral public key, salt, IV)
    Note over FE: Version other than 0x01 or a short header -> DecryptionException

    Note over FE: Inside KeyPolicyStore.withUsableKey(localKeyId)
    FE->>KM: performECDH(localKeyId, ephemeralPublicKeyDer)
    KM->>KS: KeyAgreement ECDH
    KS-->>KM: Shared secret
    KM-->>FE: Shared secret

    FE->>FE: HKDF-SHA256(sharedSecret, salt, "xkey-file-encryption-v1") -> AES-256 key
    FE->>FE: AES-256-GCM decrypt through CipherInputStream
    FE-->>App: Plaintext written
```

A key that needs user authentication behaves by its kind:

- A key with an authentication time window whose window has expired gets one
  "Decrypt File" prompt (`BiometricHelper.authenticateWithoutCrypto`), then
  the key agreement runs again. If the key changed in the meantime, decrypt
  fails with `ApprovedKeyChangedException`.
- A key that needs authentication for every operation is refused with
  `PerOperationKeyException`.

## Sign a file

```mermaid
sequenceDiagram
    actor User
    participant FOA as FileOperationActivity
    participant MH as MediaHasher
    participant KM as KeystoreManager
    participant ST as FileOperationStaging
    participant XMP as XmpMetadataHelper
    participant SAF as Save picker

    User->>FOA: Share a file to xKey, pick Sign, pick a key, tap Process
    FOA->>MH: hashCanonicalUri(uri)
    MH-->>FOA: Content hash (hex)

    Note over FOA: Inside KeyPolicyStore.withKeyUseInOneTurn(keyId)
    FOA->>KM: signApprovedWithPrompt(alias, public key, hashBytes, JCA algorithm)
    Note over KM: "Sign File" prompt when the key needs authentication
    KM-->>FOA: Signature bytes

    FOA->>FOA: Build ContentAuthenticityData with one CREATOR entry

    alt JPEG (MediaHasher.isJpegUri)
        FOA->>ST: stage(fileName, "image/jpeg") and copy the file in
        FOA->>XMP: writeSignature(stagedPath, data)
        Note over XMP: EXIF UserComment = "XKEY_SIG:" + JSON
        FOA->>ST: deliverTo(staged) -> openOutputStream(original uri)
        FOA-->>User: "File signed successfully"
    else Any other type, video included
        FOA->>SAF: CreateDocument("application/json"), name "<file>.xkeysig"
        User->>SAF: Pick a location
        FOA-->>User: "File signed successfully"
    end
```

The signature is made only if the key stored under the alias still has the
public key of the key the user picked.

A file is a JPEG when its MIME type starts with `image/jpeg` or `image/jpg`,
or when its content starts with the bytes `FF D8 FF`.

A JPEG is signed in place: the signed copy is written back over the shared
URI, so the sharing app must grant write access. Every other file, videos
included, gets a detached `.xkeysig` file the user saves through the system
picker. The hash is the canonical one (see
[media signing](../media-signing/architecture.md)): for a JPEG it skips the
`APPn` and `COM` segments, so writing the signature into the EXIF does not change
the hash it covers.

## Encrypt a file for a recipient

The recipient is a contact (`ContactEntity`), and the contact's
`publicKeyDer` is the key the file is encrypted to. There is no key picker
for Encrypt.

```mermaid
sequenceDiagram
    actor User
    participant FOA as FileOperationActivity
    participant FE as FileEncryptor
    participant ST as FileOperationStaging
    participant SAF as Save picker

    User->>FOA: Share a file, pick Encrypt, pick a recipient, tap Process
    FOA->>ST: stage("<file>.xkeyenc")
    FOA->>FE: encryptForRecipient(contact.publicKeyDer, input, staged file)
    FE-->>FOA: Done
    FOA->>SAF: CreateDocument("application/octet-stream"), name "<file>.xkeyenc"
    User->>SAF: Pick a location
    FOA->>ST: Copy staged file to the chosen URI, then delete it
```

## Decrypt a file

The user shares an `.xkeyenc` file and picks Decrypt by hand; the screen does
not pre-select it from the extension.

```mermaid
sequenceDiagram
    actor User
    participant FOA as FileOperationActivity
    participant FE as FileEncryptor
    participant ST as FileOperationStaging
    participant SAF as Save picker

    User->>FOA: Share an .xkeyenc file, pick Decrypt, pick a key, tap Process
    FOA->>ST: stage(outputName)
    FOA->>FE: decryptWithKey(keyId, input, staged file, authenticate)
    FE-->>FOA: Done
    FOA->>SAF: CreateDocument("*/*"), name = outputName
    User->>SAF: Pick a location
    FOA->>ST: Copy staged file to the chosen URI, then delete it
```

The suggested output name is the input name with `.xkeyenc` removed, or
`decrypted_<name>` when the input does not end in `.xkeyenc`.

## Notice about later versions

A card at the top of the screen (`FormatChangeNotice`) says that a later
version of the app does not open `.xkeyenc` files made by this one, and to
decrypt them before the update. It also says that photos and `.xkeysig` files
signed by this version are to be signed again after the update. The photo
viewer and Settings show the same card. "Got it" on any of the three dismisses
it on all of them; the flag is in the preferences file `format_change_notice`.

## Staging files

Sign (JPEG in place), encrypt and decrypt write their output to a staging
file before it is copied to its target. `FileOperationStaging` owns these
files:

- They live in `<cacheDir>/file-ops-staging/` and nowhere else.
- Each name is generated (`stage-<session>-<random>.<ext>`). A session is one
  activity instance. The shared file's display name lends only its extension,
  and only when it is 1 to 10 letters or digits (otherwise it is `.tmp`), so a `../` in a display name cannot move the file, and two
  operations never share a path. When the caller passes the content's MIME
  type, the extension is the one that content requires instead: JPEG content
  stages as `.jpg` whatever its display name, so the EXIF write lands in the
  staged file and not in a sidecar beside it.
- Anything a helper writes beside a staged file, named
  `<staged name>.<suffix>` (the XMP helper's `<staged>.xkeysig` sidecar),
  belongs to that file and is deleted with it at every point below.
- A staging file is deleted when its write step throws, once it is copied to
  the target (whether the copy succeeds or throws), and when the user cancels
  the save picker.
- `onDestroy` calls `shutdown()`, which deletes the instance's remaining
  files, on finish and on recreation alike. A file that is being copied to its
  target goes when the copy ends, and a file that is still being written goes
  when its writer returns.
- `onCreate` sweeps the staging directory when the share holds at least one
  file, before it builds the screen. The sweep removes files that no live
  session owns, such as those left by a process death. It touches nothing
  outside that directory.

## Verify a file

Verify calls `XmpMetadataHelper.readSignatureFromUri`, which looks in two
places:

1. The EXIF of a JPEG.
2. For any file type, the app-private store (`PrivateSignatureStore`, in
   `<noBackupFilesDir>/media-signatures/`), looked up by content hash. A JPEG
   over 32 MiB is not looked up. A stored block is checked as an embedded one.

If neither has a block, the activity opens the system picker to choose a
`.xkeysig` file. Each signer's result comes from `SignerVerification.verify`
(in `media/`), the same rule the verified-media viewer uses:

1. The stored content hash must match the file first: the canonical hash for
   an embedded block, the canonical or whole-file hash for a `.xkeysig` file
   (`MediaHasher.contentHashMatchesUri`). On a mismatch no signature is checked
   and the result is a failure, so a signature block copied onto another file never verifies.
2. The signature is checked against a public key the app holds: the contact
   whose fingerprint equals the entry's `keyFingerprint`, or, when no contact
   matches, the local key whose public key hashes to that fingerprint.
3. No such public key means the signer is unknown, never verified. A local
   key row without public key material never matches by key ID, because the
   fingerprint comes from the file being checked.

`SignatureVerifier` checks ES256, ES384, ES512, RS256, RS384 and RS512. Any
other algorithm name fails.
