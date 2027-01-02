# Exportable symmetric keys architecture

> **Status: NORMATIVE** · Scope: software-backed AES and HMAC keys that may leave the phone · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> This page describes software-backed (exportable) AES and HMAC keys: how `local.generateKey` with `exportable` creates them, where their material lives, and when it may leave the phone.

## Overview

Keys made in the Android Keystore never expose their material. A caller that
needs a symmetric key it can share passes `exportable: true` to
`local.generateKey`. The phone then generates random AES or HMAC material in
software, stores it encrypted at rest in `SoftwareKeyStore`, and stores a row
in the unified key table (`KeyEntity`, `exportable = true`, `strongBoxBacked =
false`, `source = "local"`). An exportable asymmetric key is refused: asymmetric
keys stay hardware-backed.

The material leaves the phone only through `local.importSharedKey`, to a
confirmed peer whose key sharing policy admits it, and only when both the key
table row and the software store record mark the key exportable and shareable
and the enterprise policy allows export. The sharing sheet does not send
symmetric material to a desktop; see
[why symmetric keys are not sent](../key-sharing/architecture.md#why-symmetric-keys-are-not-sent).

The software record's `shareable` flag is set when the key is made. Changing
the key's sharing policy later changes only the table row, so a key made with
`shareable: false` never releases its material.

Material received from a peer through `local.shareSymmetric` is stored
non-exportable and non-shareable. It gets no `KeyEntity` row.

## Components

| Component | File | Role |
|-----------|------|------|
| `RequestHandler` (`handleLocalGenerateKey`, `generateSoftwareKey`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Checks the enterprise policy, asks the user to approve, and routes `exportable` requests to `generateSoftwareKey`, which refuses asymmetric algorithms and writes the software record and the `KeyEntity` row |
| `RequestHandler` (`handleLocalSymmetricEncrypt`, `handleLocalSymmetricDecrypt`, `handleLocalHMAC`) | same | Look the key up in `SoftwareKeyStore` first and, when found, operate with `SoftwareKeyOps` instead of the Keystore |
| `RequestHandler` (`handleImportSharedKey`, `handleShareSymmetric`, `authorizeShare`, `requireConfirmedPeer`) | same | Export to and import from a paired peer |
| `LocalGenerateKeyParams` (`exportable`, default `false`; `shareable`, default `false`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Messages.kt` | Wire parameter parsing |
| `SoftwareKey`, `SoftwareKeyStore` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/SoftwareKeyStore.kt` | File-backed store under `filesDir/software_keys/`; material encrypted with `KeystoreAeadCipher`, metadata as JSON; files named by the SHA-256 of the key id; files with older sanitised names are renamed on first access |
| `SoftwareKeyOps` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/SoftwareKeyOps.kt` | `aesGcmEncrypt` / `aesGcmDecrypt` (12-byte random IV prepended, 128-bit tag, same layout as the Keystore path) and `hmac` (`HmacSHA512` or `HmacSHA384` when the algorithm names 512 or 384, otherwise `HmacSHA256`) |
| `KeyEntity` (`exportable`, `shareable`, `sharingPolicy`) | `app/src/main/kotlin/com/automatethethings/xkey/storage/entity/KeyEntity.kt` | Unified key table row used for display, policy and the export check |
| `KeyPolicyStore` (`insertKey`, `readShareable`) | `app/src/main/kotlin/com/automatethethings/xkey/storage/KeyPolicyStore.kt`, `ShareableKeyRead.kt` in the same directory | Stores the row; reads the key a share sends |
| `EnterprisePolicyGate` (`checkKeyCreation`, `checkSharingPolicy`, `checkExport`) | `app/src/main/kotlin/com/automatethethings/xkey/enterprise/EnterprisePolicyGate.kt` | Refuses creation, sharing or export the [enterprise policy](../enterprise-policy/architecture.md) forbids |

## Wire methods served

| Method | Constant | Effect for exportable keys |
|--------|----------|----------------------------|
| `local.generateKey` | `MethodNames.LOCAL_GENERATE_KEY` | `exportable: true` makes a software AES key (128, 192 or 256 bits) or HMAC key (SHA-256, SHA-384 or SHA-512). The algorithm sets the size; a `keySizeBits` that differs is refused |
| `local.symmetricEncrypt`, `local.symmetricDecrypt` | `LOCAL_SYMMETRIC_ENCRYPT`, `LOCAL_SYMMETRIC_DECRYPT` | AES-GCM with the software material |
| `local.hmac` | `LOCAL_HMAC` | HMAC with the software material |
| `local.deleteKey` | `LOCAL_DELETE_KEY` | Deletes the row, then the material from the store that holds it (the Keystore or `SoftwareKeyStore`) |
| `local.importSharedKey` | `LOCAL_IMPORT_SHARED_KEY` | Returns `wrapped_key` (base64 material), `key_size` and `exportable: true` when export is allowed; otherwise `exportable: false` and no material. Both carry `algorithm` and `key_type` |
| `local.shareSymmetric` | `LOCAL_SHARE_SYMMETRIC` | Stores peer material as a `SoftwareKey` with `exportable = false`, `shareable = false`; returns `accepted` and `import_id` |

The desktop side of the contract is `pkg/pairing` in go-xkey (per the SPEC
row; not in this repository). Material crosses the Noise-encrypted pairing
channel as-is, with no extra wrapping layer, although the field is named
`wrapped_key`.

`local.symmetricEncrypt`, `local.symmetricDecrypt` and `local.hmac` are served
only to a paired desktop. They need a current device attestation when that
desktop's `requireAttestationForKeyUse` setting is on (off by default). They
ask for [user verification](../user-verification/architecture.md) when the
key's row has an authentication window (`authDurationSeconds` of 0 or more), or
when the key was made with `requireUserVerification` and user verification is
not disabled in the settings. An open session or time window that covers the
key counts as the check.

## Main flow

```mermaid
sequenceDiagram
    participant D as Desktop (paired peer)
    participant H as RequestHandler
    participant S as SoftwareKeyStore
    participant K as KeystoreAeadCipher
    participant DB as Key table (KeyEntity)

    D->>H: local.generateKey {keyId, algorithm AES/HMAC, exportable: true, shareable}
    H->>H: enterprise policy check, id not in use
    H->>H: user approval, unless requireUserVerification is false or user verification is disabled
    H->>H: generateSoftwareKey: refuse non-AES/HMAC
    H->>H: SecureRandom material (keySizeBits / 8 bytes)
    H->>S: put(SoftwareKey exportable=true)
    S->>K: encrypt(material)
    S->>S: write <sha256(keyId)>.key and .meta
    H->>DB: insertKey(KeyEntity exportable=true, sharingPolicy ALL_PEERS or PRIVATE)
    H-->>D: LocalGenerateKeyResult (no public key)

    D->>H: local.symmetricEncrypt {keyId, plaintext, aad}
    H->>S: get(keyId)
    S->>K: decrypt(material)
    H->>H: SoftwareKeyOps.aesGcmEncrypt
    H->>DB: recordUsage(keyId)
    H-->>D: ciphertext (iv || ct || tag)

    D->>H: local.importSharedKey {key_id}
    H->>H: requireConfirmedPeer
    H->>DB: authorizeShare (canShareKeyWithPeer)
    H->>S: get(keyId)
    H->>DB: authorizeShare again
    alt entity and software record both exportable and shareable
        H->>H: enterprise policy checkExport
        H-->>D: {wrapped_key, key_size, exportable: true}
    else
        H-->>D: {exportable: false}
    end
```

If the row cannot be stored, the new material is removed. Material read for an
operation or a share is zeroed after use. The `local.importSharedKey` reply is
sent only while the key's sharing permission is unchanged since the request
began (`SharePermissionLedger`).

## Errors and refusals

| Condition | Result |
|-----------|--------|
| Any method while the app is sealed | `ErrorCodes.OPERATION_DENIED` ("App is sealed") |
| `exportable: true` with an asymmetric algorithm | `ErrorCodes.INVALID_PARAMS`: "Exportable asymmetric keys are not supported; ..." (never downgraded silently). An ML-DSA algorithm gets "... keys are not exportable" |
| `local.generateKey` for an id already in use | `ErrorCodes.KEY_EXISTS` |
| The enterprise policy forbids the creation, the sharing or the export | `ErrorCodes.OPERATION_DENIED` |
| Encrypt, decrypt or HMAC from a peer that is not paired, or without a current device attestation when the desktop's setting requires one | `ErrorCodes.DEVICE_ATTESTATION_REQUIRED` |
| Encrypt, decrypt or HMAC when the required user check is refused or unavailable | `ErrorCodes.OPERATION_DENIED` |
| An AES key used for HMAC, or an HMAC key used for AES | `ErrorCodes.KEY_NOT_FOUND` ("... cannot be used for ...") |
| Encrypt, decrypt or HMAC with a software key whose stored algorithm that operation does not run | `ErrorCodes.INVALID_PARAMS` ("Key ... has algorithm ..., which ... does not support"). The AES or HMAC type check in the row above comes first |
| Encrypt, decrypt or HMAC with a software key that has no `KeyEntity` row and was not shared in by a peer | `ErrorCodes.OPERATION_DENIED` ("... has no policy row and cannot be used") |
| AES-GCM fails | `ErrorCodes.ENCRYPTION_FAILED` or `ErrorCodes.DECRYPTION_FAILED` |
| `local.importSharedKey` / `local.shareSymmetric` with no confirmed peer | `ErrorCodes.OPERATION_DENIED` ("... requires a confirmed peer identity") |
| `local.importSharedKey` with no reply scope (`SharePermissionLedger.ReplyScope`) | `ErrorCodes.OPERATION_DENIED` ("importSharedKey is answered only on a served connection"); nothing is disclosed |
| `local.importSharedKey` for an unknown key | `ErrorCodes.KEY_NOT_FOUND` |
| Key has no `KeyEntity` row, or its sharing policy does not admit the peer | `ErrorCodes.OPERATION_DENIED` ("Key is not shareable with this peer") |
| Software key not marked exportable and shareable in both stores | Success with `exportable: false` and no material |
| `local.shareSymmetric` for an id already in the software store, the key table or the Keystore | `ErrorCodes.KEY_EXISTS`; a peer cannot replace local material |
| Missing `wrapped_key` / `key_id` | `ErrorCodes.INVALID_PARAMS` |
| A key store cannot be read | `ErrorCodes.OPERATION_DENIED` ("Key store unavailable: ..."); the key is never treated as absent |

Hardware (Keystore) keys returned by `local.importSharedKey` carry
`public_key_pem`, `algorithm`, `key_type: "public"` and `exportable: false`.

## Tests

- Unit (`app/src/test`): `SoftwareKeyOpsTest`, `SoftwareKeyTest`, `SoftwareKeyStoreConcurrencyTest`, `SoftwareKeyStorePresenceTest`, `LocalMessagesTest`, `KeyEntityValueSemanticsTest`, `KeyCreationPolicyTest`, `SharingExportPolicyTest`, `ImportSharedKeyRefusalTest`, `KeyShareAuditTest`, `SoftwareKeyUserCheckTest`, `SoftwareKeyCheckPerKeyTest`.
- Instrumented (`app/src/androidTest`): `SoftwareKeyStoreCoverageTest`, `SoftwareKeyStoreNamingTest`, `RequestHandlerLocalKeyFamilyTest` (`hmacUsesTheSoftwareMaterialForAnExportableKey`, `anExportableSha512HmacKeyCarries512BitsOfMaterial`), `RequestHandlerErrorPathTest` (`exportableAsymmetricKeyIsRefused`, `shareableButNonExportableSoftwareKeyYieldsNoMaterial`), `RequestHandlerPinAndDataFamilyTest`, and `ProtocolIntegrationTest` (`softwareExportableAesRoundtrip`, `exportableAsymmetricKeyIsRefused`, `shareSymmetricStoresKeyButDoesNotMakeItReExportable`).

## Related features

- [Key sharing](../key-sharing/architecture.md): sharing policies, the peer check used by `local.importSharedKey`, and the audit entries for a share.
- [Hardware-backed keys](../hardware-backed-keys/architecture.md): the non-exportable Keystore path.
- [Noise pairing](../noise-pairing/architecture.md): the encrypted channel the material crosses.
- [Protected memory](../protected-memory/architecture.md): how key material is held in memory.
