# Pairing JSON-RPC reference

> **Status: NORMATIVE** · Scope: every wire method and error code on a paired connection · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
>
> Every method the phone answers or sends on a paired connection, with its wire names and error codes.

xKey is an app, not a library, so there is no SDK reference: this wire interface is its only programming interface.

The handshake, the message envelope and pairing itself are in
[architecture.md](architecture.md). The method names and `ErrorCodes` are in
`protocol/Messages.kt`; `RequestHandler` in `protocol/Handler.kt` routes the
requests. Paths are relative to
`app/src/main/kotlin/com/automatethethings/xkey/`.

## Reading the tables

- Direction: **in** is a request from the desktop that the phone answers;
  **out** is a message the phone sends to the desktop.
- `?` marks an optional parameter, or a result field that can be missing.
  A value after `=` is the default.
- Binary values are base64 strings unless the row says otherwise.
- The request `id` is a string or a non-negative integer, at most 20 bytes as
  JSON.
- The Errors column names the codes a method raises itself. A request can also
  get the codes in [Errors any request can get](#errors-any-request-can-get).

## Errors any request can get

The phone checks these before a method runs, in this order:

| Check | Error |
|-------|-------|
| The desktop is not confirmed yet (`pairing.confirm` is the way in) | `PAIRING_REQUIRED` |
| The method is not in the table | `METHOD_NOT_FOUND` |
| The app is sealed | `OPERATION_DENIED` |
| The app is locked, for `local.oathList`, `local.oathGenerate`, `local.syncOATH`, `local.syncPasswords` and `local.createBackup`; when the policy allows requests while locked, only `local.createBackup` is refused | `OPERATION_DENIED` |
| Trusted computing is required and the desktop is not enrolled; `ping`, `local.getCapabilities`, `local.attestDevice` and the five TPM methods are exempt | `DEVICE_ATTESTATION_REQUIRED` |
| The key named by `keyId`, `credentialId` or `key_id` is being deleted; the methods that generate, delete or share a key do their own check | `KEY_NOT_FOUND` |

See [app-lock](../app-lock/architecture.md) and
[trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md).

A request the [enterprise policy](../enterprise-policy/architecture.md) forbids gets
`OPERATION_DENIED`. A failure inside a method is mapped by its type:

| Failure | Error |
|---------|-------|
| Key not found | `KEY_NOT_FOUND` |
| Key generation | `KEY_GENERATION_FAILED` |
| Signing | `SIGNING_FAILED` |
| Decryption, encryption, HMAC, ECDH | `DECRYPTION_FAILED`, `ENCRYPTION_FAILED`, `HMAC_FAILED`, `ECDH_FAILED` |
| Algorithm not supported | `INVALID_ALGORITHM` |
| StrongBox not available | `STRONGBOX_UNAVAILABLE` |
| User cancelled the prompt | `USER_CANCELLED` |
| Biometric failed, required or unavailable; required user verification did not happen | `BIOMETRIC_FAILED` |
| Biometric locked out | `BIOMETRIC_LOCKOUT` |
| The key store cannot be read, or the key needs an approval for each use that this path cannot give | `OPERATION_DENIED` |
| Anything else | `INTERNAL_ERROR` |

On USB and TCP a reply over 65519 bytes is replaced by `INTERNAL_ERROR`. A
reply is replaced by `OPERATION_DENIED` when the desktop loses its permission
for the key before the reply is sent.

## Prompts

These methods ask the user on the phone:

- `pairing.confirm`: for a new desktop.
- `generateKey`, `local.generateKey`: when `requireUserVerification` is true
  and user verification is not disabled in the settings.
- `sign`: when user verification applies.
- `local.sign`: when the key needs an approval for each use, when it is a
  software ML-DSA key that requires user authentication, or when
  `userVerificationRequired` is true and the last approval no longer counts.
  In any other case a key the Keystore will not use without a new approval
  answers `BIOMETRIC_FAILED`, without a prompt.
- `local.decrypt`, `local.symmetricEncrypt`, `local.symmetricDecrypt`,
  `local.hmac`, `local.ecdh`: when the key needs approval and the last one no
  longer counts.
- `local.setKeyPolicy`: when it opens the key to all desktops.
- `local.attestKey`, `local.attestDevice`, `local.getDeviceEnrollmentRequest`:
  when the attestation settings ask for it and user verification is not
  disabled in the settings.
- `local.verifyUser`, `local.signFido2Assertion`, `cosign.request`: always.

## Pairing

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `pairing.confirm` | in | `deviceName?` = `Unknown`, `publicKeyHex` (hex) | `confirmed`, `deviceName` | `PAIRING_REJECTED`; `PAIRING_REQUIRED` when `publicKeyHex` is missing | [Pairing confirmation](architecture.md#pairing-confirmation) |

`ble/GattServer.kt` and `transport/StreamPairingSession.kt` answer this method
themselves; it is not in the `RequestHandler` table.

## Base methods

These have no prefix.

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `ping` | in | none | `pong` (`true`) | none | [noise-pairing](architecture.md) |
| `getInfo` | in | none | `version`, `deviceName`, `supportedAlgorithms` (COSE numbers), `maxCredentials`, `currentCredentials`, `hasStrongBox`, `hasBiometrics`, `credentialCount` | none | [noise-pairing](architecture.md) |
| `generateKey` | in | `credentialId`, `algorithm` (COSE number; only `-7`, ES256), `requireUserVerification?` = `true`, `preferStrongBox?` = `true` | `publicKey`, `attestation?`, `strongBoxBacked`, `securityLevel?` | `INVALID_PARAMS`, `INVALID_ALGORITHM`, `KEY_GENERATION_FAILED` | [fido2-phone-backend](../fido2-phone-backend/architecture.md) |
| `sign` | in | `credentialId`, `dataHash`, `userVerificationRequired?` = `true` | `signature`, `userVerified` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `SIGNING_FAILED` | [fido2-phone-backend](../fido2-phone-backend/architecture.md) |
| `loadKey` | in | `credentialId` | `exists`, `publicKey?`, `algorithm?` (COSE number) | `INVALID_PARAMS` | [fido2-phone-backend](../fido2-phone-backend/architecture.md) |
| `deleteKey` | in | `credentialId` | `deleted` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `listKeys` | in | none | `credentials`, `count` | none | [fido2-phone-backend](../fido2-phone-backend/architecture.md) |

## `local.*` methods

The desktop uses what the phone holds.

### Keys

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.generateKey` | in | `keyId`, `algorithm`, `keyType?` (derived from `algorithm`), `label?` = `keyId`, `requireUserVerification?` = `true`, `preferStrongBox?` = `true`, `shareable?` = `false`, `exportable?` = `false`, `keySizeBits?`, `keyBacking?`, `rpId?`, `rpName?`, `userId?`, `userName?`, `userDisplayName?`, `isDiscoverable?` = `false` | `keyId`, `publicKeyDer?`, `publicKeyCose?`, `algorithm`, `keySizeBits`, `securityLevel` (`software`, `strongbox` or `tee`) | `INVALID_PARAMS`, `KEY_EXISTS`, `INVALID_ALGORITHM`, `FEATURE_UNAVAILABLE`, `KEY_GENERATION_FAILED`, `STRONGBOX_UNAVAILABLE` | [hardware-backed-keys](../hardware-backed-keys/architecture.md), [pqc-keys](../pqc-keys/architecture.md), [exportable-symmetric-keys](../exportable-symmetric-keys/architecture.md) |
| `local.sign` | in | `keyId`, `data`, `algorithm?`, `userVerificationRequired?` = `true` (a key that needs an approval for each use, and a software ML-DSA key that requires user authentication, prompt also with `false`) | `signature`, `algorithm`, `userVerified` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `INVALID_ALGORITHM`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED`, `BIOMETRIC_FAILED`, `SIGNING_FAILED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.decrypt` | in | `keyId`, `ciphertext` | `plaintext` | `INVALID_PARAMS`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED`, `DECRYPTION_FAILED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.symmetricEncrypt` | in | `keyId`, `plaintext` (or the older name `data`), `aad?` | `ciphertext`, `data` (the same value) | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED`, `ENCRYPTION_FAILED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.symmetricDecrypt` | in | `keyId`, `ciphertext` (or the older name `data`), `aad?` | `plaintext`, `data` (the same value) | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED`, `DECRYPTION_FAILED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.hmac` | in | `keyId`, `data` | `mac` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED`, `HMAC_FAILED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.ecdh` | in | `keyId`, `peerPublicKey` | `sharedSecret` | `INVALID_PARAMS`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED`, `ECDH_FAILED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.getPublicKey` | in | `keyId`, `format?` = `der` (`der`, `pem`, `ssh` or `cose`; ML-DSA keys: `der` or `pem`) | `publicKey` (base64 for `der` and `cose`, text for `pem` and `ssh`), `format`, `algorithm` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `UNSUPPORTED_FORMAT`, `EXPORT_FAILED`, `DEVICE_ATTESTATION_REQUIRED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.listKeys` | in | `keyType?`, `source?` | `keys` (the fields of `local.getKeyInfo`), `count` | none | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.getKeyInfo` | in | `keyId` | `keyId`, `keyType`, `algorithm`, `label`, `keySizeBits`, `strongBoxBacked`, `shareable`, `source`, `useCount`, `createdAt`, `lastUsedAt`, `rpId?`, `rpName?`, `userName?`, `userDisplayName?`, `isDiscoverable`, `signCount` | `INVALID_PARAMS`, `KEY_NOT_FOUND` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.deleteKey` | in | `keyId` (or `credentialId`) | `deleted` (`false` when the id holds nothing) | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED` | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.setKeyPolicy` | in | `keyId`, `shareable?` (missing changes nothing) | `updated` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `BIOMETRIC_FAILED` | [key-sharing](../key-sharing/architecture.md) |
| `local.sharePublicKey` | in | `public_key_pem`, `key_id?`, `label?` = `key_id`, `algorithm?` = `unknown`, `backend?` | `accepted`, `import_id` (`key_id`, or the key's SHA-256 fingerprint without one) | `INVALID_PARAMS`, `OPERATION_DENIED` | [key-sharing](../key-sharing/architecture.md) |
| `local.shareSymmetric` | in | `wrapped_key`, `label?`, `key_id?`, `algorithm?` = `AES`, `key_size?` (default: the key's length in bits) | `accepted`, `import_id` (the id the key is stored under: `label`, else `key_id`, else a generated one) | `INVALID_PARAMS`, `KEY_EXISTS`, `OPERATION_DENIED` | [key-sharing](../key-sharing/architecture.md) |
| `local.importSharedKey` | in | `key_id` | `algorithm`, `key_type`, `exportable`, `wrapped_key?`, `key_size?`, `public_key_pem?` (PEM text) | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED` | [key-sharing](../key-sharing/architecture.md) |

For a key held in the software key store, `local.symmetricEncrypt`,
`local.symmetricDecrypt` and `local.hmac` answer a cancelled or failed user
check with `OPERATION_DENIED`.

`local.sign` refuses a passkey with `OPERATION_DENIED`. `listKeys`,
`local.listKeys` and `local.listFido2Credentials` leave out passkeys this
desktop may not use. `local.getPublicKey` answers `KEY_NOT_FOUND` for them.

### Device, attestation and policy

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.getCapabilities` | in | none | `version`, `deviceName`, `supportedAlgorithms`, `strongBoxAvailable`, `maxKeys`, `currentKeyCount`, `supportedFormats`, `attestationSupport`, `algorithms`, `keyTypes`, `hasStrongBox`, `hasBiometrics`, `supportsAttestation`, `supportsECDH`, `supportsSymmetric`, `supportsHMAC`, `hardwareAlgorithms` | none | [hardware-backed-keys](../hardware-backed-keys/architecture.md) |
| `local.attestKey` | in | `keyId`, `nonce` | `certificateChain`, `securityLevel`, `nonce` | `INVALID_PARAMS`, `ATTESTATION_FAILED`, `DEVICE_ATTESTATION_REQUIRED` | [device-attestation](../device-attestation/architecture.md) |
| `local.attestDevice` | in | `protocolVersion` (`2`), `nonce` (32 bytes), `purpose` (`pair` or `reattest`) | `protocolVersion`, `format`, `certificateChain`, `securityLevel`, `nonce`, `purpose`, `signature`, `signatureAlgorithm`, `bootState`, `deviceLocked`, `verifiedBootKey`, `verifiedBootHash` | `INVALID_PARAMS`, `ATTEST_PROTOCOL_DOWNGRADE`, `ATTESTATION_FAILED` | [device-attestation](../device-attestation/architecture.md) |
| `local.verifyUser` | in | `protocolVersion` (`2`), `nonce` (32 bytes) | `protocolVersion`, `certificateChain`, `signature`, `signatureAlgorithm` | `INVALID_PARAMS`, `ATTESTATION_FAILED`, `SIGNING_FAILED`, `BIOMETRIC_FAILED` | [user-verification](../user-verification/architecture.md) |
| `local.setPolicy` | in | `envelope` (at most 64 KiB), `soKeySpki?` | `applied`, `policySerial?`, `keyRotated?` (only when applied), `unchanged?` (only when nothing changes) | `INVALID_PARAMS`, `FEATURE_UNAVAILABLE`, `OPERATION_DENIED` | [enterprise-policy](../enterprise-policy/architecture.md) |
| `local.getDeviceEnrollmentRequest` | in | `nonce`, `subject?` | `format`, `csr`, `attestationChain`, `securityLevel`, `platformModel?` | `INVALID_PARAMS`, `ATTESTATION_FAILED` | [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |
| `local.storeDeviceCredential` | in | `certificate`, `chain?` | `stored`, `fingerprint`, `notAfter` | `INVALID_PARAMS`, `INTERNAL_ERROR` | [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |
| `local.biometricPending` | out | `operation`, `rpName?`, `timeoutSecs` | none: the phone reads no answer, although the message carries an `id`. Sent only while the phone is locked | none | [user-verification](../user-verification/architecture.md) |

`local.attestDevice` is also the one method the phone answers on a BLE
connection it opened itself; any other request there gets `METHOD_NOT_FOUND`.
See [phone-initiated-pairing](../phone-initiated-pairing/architecture.md).

Not implemented: a phone has no TPM, so these always answer `NOT_APPLICABLE`
and read no parameters.

| Method | Direction | Use instead |
|--------|-----------|-------------|
| `local.getTCGCSRIDevID` | in | `local.getDeviceEnrollmentRequest` |
| `local.activateCredential` | in | `local.getDeviceEnrollmentRequest` |
| `local.getAttestationQuote` | in | `local.getDeviceEnrollmentRequest` |
| `local.getIAKPublicKey` | in | `local.getDeviceEnrollmentRequest` |
| `local.storeEnrollmentCerts` | in | `local.getDeviceEnrollmentRequest` |

### FIDO2

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.listFido2Credentials` | in | `rpId` | `credentials`: `credentialId`, `rpId`, `rpName?`, `userId?`, `userName?`, `userDisplayName?`, `isDiscoverable`, `createdAt` | `INVALID_PARAMS` | [fido2-phone-backend](../fido2-phone-backend/architecture.md) |
| `local.signFido2Assertion` | in | `credentialId`, `clientDataHash`, `rpId`, `userVerificationRequired?` = `true` (with `false` the user still confirms on the phone) | `authenticatorData`, `signature`, `userHandle?`, `signCount` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `BIOMETRIC_FAILED` | [fido2-phone-backend](../fido2-phone-backend/architecture.md) |

### OATH

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.oathList` | in | none | `credentials`: `name`, `issuer`, `account_name`, `secret` (always empty), `type`, `algorithm`, `digits`, `period`, `counter` | `DEVICE_ATTESTATION_REQUIRED` | [oath](../oath/architecture.md) |
| `local.oathGenerate` | in | `credential_id` | `code`, `expires_in` (seconds; `0` for HOTP) | `INVALID_PARAMS`, `OPERATION_DENIED`, `DEVICE_ATTESTATION_REQUIRED` | [oath](../oath/architecture.md) |
| `local.oathAdd` | in | `credential`: `name`, `account_name`, `secret`, `type?` = `totp`, `issuer?`, `algorithm?` = `SHA1`, `digits?` = `6`, `period?` = `30`, `counter?` = `0` | `success`, `credential_id` | `INVALID_PARAMS`, `DEVICE_ATTESTATION_REQUIRED` | [oath](../oath/architecture.md) |
| `local.oathRemove` | in | `credential_id` | `deleted` | `INVALID_PARAMS`, `DEVICE_ATTESTATION_REQUIRED` | [oath](../oath/architecture.md) |

### Store sync and backup

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.syncTrustStore` | in | `certificates?` = empty | `added`, `skipped`, `remote` | `INTERNAL_ERROR` | [store-sync](../store-sync/architecture.md) |
| `local.syncOATH` | in | `credentials?` = empty | `added`, `updated`, `skipped`, `remote` | `INTERNAL_ERROR` | [store-sync](../store-sync/architecture.md) |
| `local.syncPasswords` | in | `passwords?` = empty | `added`, `updated`, `skipped`, `remote` | `PASSWORD_STORE_LOCKED`, `INTERNAL_ERROR` | [store-sync](../store-sync/architecture.md) |
| `local.syncStatus` | in | none | `last_sync`, `device_id`, `store_checksums` | `INTERNAL_ERROR` | [store-sync](../store-sync/architecture.md) |
| `local.createBackup` | in | `backup_data`, `label?` | `success`, `backup_id`, `message?` (only with a `label`) | `INVALID_PARAMS`, `OPERATION_DENIED`, `INTERNAL_ERROR` | [desktop-backup-store](../desktop-backup-store/architecture.md) |
| `local.restoreBackup` | in | `backup_id?` (default: the newest backup) | `backup_data`, `backup_id`, `created_at` | `INVALID_PARAMS`, `INTERNAL_ERROR` | [desktop-backup-store](../desktop-backup-store/architecture.md) |

### PIN

`pinType` is `USER_PIN` or `SO_PIN`. A `PIN_LOCKED` error carries `lockoutUntil`
and `failedAttempts` in its `data`. Every method answers `FEATURE_UNAVAILABLE`
on a transport without PIN support.

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.pinStatus` | in | none | `soPinSet`, `userPinSet`, `initialized`, `soLocked`, `userLocked` | `FEATURE_UNAVAILABLE` | [pin](../pin/architecture.md) |
| `local.pinVerify` | in | `pinType?` = `USER_PIN`, `pin` | `verified` | `INVALID_PARAMS`, `PIN_REQUIRED`, `PIN_INCORRECT`, `PIN_LOCKED` | [pin](../pin/architecture.md) |
| `local.pinSet` | in | `pinType`, `newPin`, `currentPin?`, `soPin?` | `success` | `INVALID_PARAMS`, `PIN_REQUIRED`, `PIN_INCORRECT`, `PIN_LOCKED` | [pin](../pin/architecture.md) |
| `local.pinChange` | in | `pinType`, `currentPin`, `newPin` | `success` | `INVALID_PARAMS`, `PIN_REQUIRED`, `PIN_INCORRECT`, `PIN_LOCKED` | [pin](../pin/architecture.md) |
| `local.pinResetLockout` | in | `soPin` | `success` | `INVALID_PARAMS`, `PIN_REQUIRED`, `PIN_INCORRECT`, `PIN_LOCKED` | [pin](../pin/architecture.md) |

### PIV

`slot` is the slot's hex id, for example `9a`; the older name `slotId` is read
when `slot` is missing. Every method answers `FEATURE_UNAVAILABLE` on a
transport without PIV support.

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `local.pivListSlots` | in | none | `slots`: `slot`, `slotId`, `label`, `description`, `hasKey`, `has_key`, `hasCertificate`, `has_certificate`, `algorithm?`, `algorithm_id?`, `publicKey?`, `public_key_der?`, `public_key_raw?`, `createdAt?`, `lastUsedAt?`, `useCount` | `FEATURE_UNAVAILABLE` | [piv](../piv/architecture.md) |
| `local.pivGenerateKey` | in | `slot`, `algorithm?` = `ES256`, `keyBacking?` (`hardware` or `software`, ML-DSA only) | `slot`, `slotId`, `algorithm`, `algorithm_id?`, `keyBacking?`, `hasKey`, `has_key`, `publicKey?`, `public_key_der?`, `public_key_raw?` (Curve25519 keys) | `INVALID_PARAMS`, `INVALID_ALGORITHM`, `PIV_INVALID_SLOT`, `KEY_GENERATION_FAILED`, `FEATURE_UNAVAILABLE` | [piv](../piv/architecture.md) |
| `local.pivImportCert` | in | `slot`, `certificate_der` (or `certificate`) | `success` | `INVALID_PARAMS`, `PIV_INVALID_SLOT`, `PIV_SLOT_NOT_FOUND`, `FEATURE_UNAVAILABLE` | [piv](../piv/architecture.md) |
| `local.pivSign` | in | `slot`, `data`, `algorithm?` | `signature` | `INVALID_PARAMS`, `INVALID_ALGORITHM`, `PIV_INVALID_SLOT`, `PIV_SIGN_FAILED`, `FEATURE_UNAVAILABLE` | [piv](../piv/architecture.md) |
| `local.pivGetCert` | in | `slot` | `certificate`, `certificate_der` | `INVALID_PARAMS`, `PIV_INVALID_SLOT`, `PIV_SLOT_NOT_FOUND`, `FEATURE_UNAVAILABLE` | [piv](../piv/architecture.md) |

## `remote.*` methods

The phone uses what the desktop holds. The result columns list the fields the
phone reads. The phone refuses a `remote.*` request from the desktop with
`METHOD_NOT_FOUND`.

The desktop chooses the error code; the phone passes it on as it came. The
phone itself raises `INTERNAL_ERROR` when the connection is lost or no reply
arrives in time, and the code in the Errors column when it refuses the reply.
The three backup methods raise the types of `RemoteBackupException` in
`remote/RemoteBackupClient.kt` instead; a timeout or an unreadable reply has no
code there. The share and OATH clients refuse invalid input with
`INVALID_PARAMS` before sending anything.

### Keys

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `remote.listBackends` | out | none | `backends`: `name`, `type`, `hardwareBacked`, `signing`, `decryption`, `symmetricCrypto`, `keyAgreement`, `attestation` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.listKeys` | out | `backend`, `algorithm?` | `keys`: `keyId`, `backend`, `algorithm`, `keySizeBits`, `label`, `createdAt` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.getPublicKey` | out | `backend`, `keyId`, `format` | `publicKey`, `format`, `algorithm` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.sign` | out | `backend`, `keyId`, `data`, `algorithm?` | `signature`, `algorithm` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.verify` | out | `backend`, `keyId`, `data`, `signature`, `algorithm?` | `valid` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.encrypt` | out | `backend`, `keyId`, `plaintext`, `algorithm?`, `aad?` | `ciphertext` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.decrypt` | out | `backend`, `keyId`, `ciphertext`, `algorithm?`, `aad?` | `plaintext` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.deriveKey` | out | `backend`, `keyId`, `peerPublicKey` | `sharedSecret` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.generateKey` | out | `backend`, `keyId`, `algorithm`, `keySizeBits?`, `label?` | `keyId`, `publicKey?`, `algorithm`, `keySizeBits`, `backend` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.getKeyInfo` | out | `backend`, `keyId` | `keyId`, `backend`, `algorithm`, `keySizeBits`, `label`, `createdAt`, `hardwareBacked`, `exportable` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.deleteKey` | out | `backend`, `keyId` | `deleted` | the desktop's | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.attestKey` | out | `backend`, `keyId`, `nonce` | `format`, `certificateChain`, `attestationData?`, `nonce` | `ATTESTATION_FAILED` | [remote-key-access](../remote-key-access/architecture.md) |
| `remote.sharePublicKey` | out | `key_id`, `public_key_pem`, `algorithm`, `certificate_pem?`, `label?`, `backend?` | `accepted`, `import_id`, `backend` | `INTERNAL_ERROR` | [key-sharing](../key-sharing/architecture.md) |
| `remote.shareSymmetric` | out | `key_id`, `wrapped_key`, `algorithm`, `key_size`, `label?`, `backend?` | `accepted`, `import_id`, `backend` | `INTERNAL_ERROR` | [key-sharing](../key-sharing/architecture.md) |
| `remote.importSharedKey` | out | `backend`, `key_id`, `format?` | `algorithm`, `key_type`, `exportable`, `key_size?`, `public_key_pem?`, `certificate_pem?`, `wrapped_key?` | `INTERNAL_ERROR` | [key-sharing](../key-sharing/architecture.md) |

`public_key_pem` and `certificate_pem` in the three share methods are base64 of
the PEM text.

### PIV

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `remote.pivListSlots` | out | `backend?` | `slots`: `slot`, `label?`, `algorithm?`, `has_key`, `has_certificate`, `cert_subject?`, `cert_expiry?` | `PARSE_ERROR` | [piv](../piv/architecture.md) |
| `remote.pivGetCert` | out | `slot`, `backend?` | `certificate_der`, `subject?`, `issuer?`, `expiry?` | `PARSE_ERROR` | [piv](../piv/architecture.md) |
| `remote.pivSign` | out | `slot`, `data`, `algorithm?`, `backend?` | `signature`, `algorithm` | `PARSE_ERROR` | [piv](../piv/architecture.md) |

### TPM enrollment

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `remote.getTCGCSRIDevID` | out | `backend?` | `csr`, `ekCert?`, `iakPublicKey`, `idevidPublicKey`, `platformManufacturer`, `platformModel`, `platformSerial` | the desktop's | [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |
| `remote.activateCredential` | out | `backend?`, `credentialBlob`, `encryptedSecret` | `decryptedSecret` | the desktop's | [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |
| `remote.getAttestationQuote` | out | `backend?`, `nonce`, `pcrIndices`, `pcrBank?` | `quoted`, `signature`, `pcrValues`, `pcrBank`, `nonce` | the desktop's | [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |
| `remote.storeEnrollmentCerts` | out | `backend?`, `iakCert`, `idevidCert`, `chain?` | `stored`, `iakCertFingerprint?`, `idevidCertFingerprint?` | the desktop's | [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |

### OATH, store sync and backup

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `remote.oathAdd` | out | `credential`: `name`, `issuer?`, `account_name?`, `type`, `algorithm`, `digits`, `period?` (TOTP), `counter?` (HOTP, when above 0), `secret` | `success`, `credential_id`, `message?` | `INTERNAL_ERROR` | [oath](../oath/architecture.md) |
| `remote.oathGenerate` | out | `credential_id` | `code`, `expires_in?` | `INTERNAL_ERROR` | [oath](../oath/architecture.md) |
| `remote.syncTrustStore` | out | `certificates` | `added`, `updated`, `local` | the desktop's | [store-sync](../store-sync/architecture.md) |
| `remote.syncOATH` | out | `credentials` | `added`, `updated`, `local` | the desktop's | [store-sync](../store-sync/architecture.md) |
| `remote.syncPasswords` | out | `passwords` | `added`, `updated`, `local` | the desktop's | [store-sync](../store-sync/architecture.md) |
| `remote.syncStatus` | out | none | `last_sync?`, `device_id`, `store_checksums?` | `INTERNAL_ERROR` | [store-sync](../store-sync/architecture.md) |
| `remote.createBackup` | out | `include_trust_store`, `include_oath`, `include_passwords`, `include_ca`, `label?`, `password` | `backup_data`, `backup_id`, `item_count` | the desktop's | [remote-backup-password](../remote-backup-password/architecture.md) |
| `remote.restoreBackup` | out | `backup_data`, `password` | `success`, `restored`, `message?`, `items`: `item`, `restored`, `quarantined`, `skipped`, `errors` | the desktop's | [remote-backup-password](../remote-backup-password/architecture.md) |
| `remote.listBackups` | out | none | `backups`: `backup_id`, `created_at`, `label?`, `size` | the desktop's | [desktop-backup-store](../desktop-backup-store/architecture.md) |

For the backup methods the phone reads these codes from the desktop:

| Code | Meaning |
|------|---------|
| -32602 | The parameters are refused, for example a missing password |
| -32020 | The backup could not be created |
| -32021 | The password is wrong or the backup is damaged |
| -32035 | Backup is not configured on the desktop |
| -32038 | Exporting OATH credentials or passwords needs approval on the desktop |

## `cosign.*` methods

The phone answers both methods and sends neither.

| Method | Direction | Parameters | Result | Errors | Detail |
|--------|-----------|------------|--------|--------|--------|
| `cosign.request` | in | `hash` (hex), `hashAlgorithm?` = `SHA-256` (`SHA-256`, `SHA-384` or `SHA-512`), `keyId?` (default: the newest key that can co-sign) | `signature`, `keyFingerprint` (hex SHA-256), `algorithm`, `signerName` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `OPERATION_DENIED`, `BIOMETRIC_FAILED`, `SIGNING_FAILED` | [co-signing](../co-signing/architecture.md) |
| `cosign.response` | in | `signature`, `keyFingerprint` | `status` | `INVALID_PARAMS` | [co-signing](../co-signing/architecture.md) |

## USB store methods

These have no prefix and are answered only over
[USB](../usb-transport/architecture.md), by `usb/PasswordStoreMethods.kt` and
`usb/SealStoreMethods.kt` instead of `RequestHandler`.

- Passwords: `PasswordAdd`, `PasswordGet`, `PasswordList`, `PasswordUpdate`,
  `PasswordDelete`, `PasswordStoreUnlock`, `PasswordStoreLock`,
  `PasswordStoreStatus`, `PasswordGenerate`. Fields and errors are in
  [password-vault-rpcs](../password-vault-rpcs/engineering.md).
- Sealed secrets: the methods in the table below. `name` is at most 1024 bytes
  in `SealStorePut`.

| Method | Direction | Parameters | Result | Errors |
|--------|-----------|------------|--------|--------|
| `SealStorePut` | in | `name`, `secret` | empty | `INVALID_PARAMS` (also when the secret does not fit one reply), `INTERNAL_ERROR` |
| `SealStoreGet` | in | `name` | `name`, `secret` | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `INTERNAL_ERROR` |
| `SealStoreDelete` | in | `name` | empty | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `INTERNAL_ERROR` |
| `SealStoreList` | in | `page?` = `0` (all names that fit, `page_size` is ignored; pages count from 1), `page_size?` = `0` (25 names) | `names`, `page`, `page_size`, `total`, `has_more` | `INVALID_PARAMS`, `INTERNAL_ERROR` |
| `SealStoreReseal` | in | `name` | empty | `INVALID_PARAMS`, `KEY_NOT_FOUND`, `INTERNAL_ERROR` |
| `SealStoreStatus` | in | none | `available`, `sealer_id`, `secret_count`, `secret_names?` (as many as fit) | `INTERNAL_ERROR` |

## Names without a method

`MethodNames` also declares `remote.attestDevice`, `remote.syncAll`,
`local.getCABundle`, `local.getIDevIDCertificate`, `local.requestIDevIDIssuance`,
`local.generateIDevIDCSR` and `local.storeIDevIDCertificate`. The phone never
sends them and answers them with `METHOD_NOT_FOUND`.

## Error codes

| Code | Name |
|------|------|
| -32700 | `PARSE_ERROR` |
| -32600 | `INVALID_REQUEST` |
| -32601 | `METHOD_NOT_FOUND` |
| -32602 | `INVALID_PARAMS` |
| -32603 | `INTERNAL_ERROR` |
| -32000 | `KEY_NOT_FOUND` |
| -32001 | `USER_CANCELLED` |
| -32002 | `BIOMETRIC_FAILED` |
| -32003 | `KEY_EXISTS` |
| -32004 | `INVALID_ALGORITHM` |
| -32006 | `STORAGE_FULL` |
| -32008 | `BACKEND_DENIED` |
| -32009 | `ATTESTATION_FAILED` |
| -32010 | `ATTESTATION_UNSUPPORTED` |
| -32011 | `OPERATION_DENIED` |
| -32013 | `DECRYPTION_FAILED` |
| -32014 | `HMAC_FAILED` |
| -32015 | `ECDH_FAILED` |
| -32016 | `UNSUPPORTED_FORMAT` |
| -32017 | `PAIRING_REJECTED` |
| -32026 | `PIV_SLOT_NOT_FOUND` |
| -32027 | `PIV_SLOT_OCCUPIED` |
| -32028 | `PIV_SIGN_FAILED` |
| -32029 | `PIV_INVALID_SLOT` |
| -32035 | `FEATURE_UNAVAILABLE` |
| -32036 | `NOT_APPLICABLE` |
| -32037 | `ATTEST_PROTOCOL_DOWNGRADE` |
| -32041 | `BIOMETRIC_NOT_ENROLLED` |
| -32042 | `BIOMETRIC_LOCKOUT` |
| -32043 | `PAIRING_REQUIRED` |
| -32044 | `VAULT_NOT_INITIALIZED` |
| -32045 | `VAULT_CREDENTIAL_REJECTED` |
| -32046 | `VAULT_INVALID_CREDENTIAL` |
| -32047 | `VAULT_FACTOR_NOT_FOUND` |
| -32048 | `VAULT_LAST_FACTOR` |
| -32049 | `VAULT_RECOVERY_FACTOR` |
| -32050 | `VAULT_PASSKEY_EXISTS` |
| -32051 | `VAULT_KEY_EXISTS` |
| -32052 | `VAULT_RELYING_PARTY_MISMATCH` |
| -32053 | `VAULT_PASSKEY_UNAVAILABLE` |
| -32054 | `PASSWORD_STORE_LOCKED` |
| -32055 | `KEY_GENERATION_FAILED` |
| -32056 | `SIGNING_FAILED` |
| -32057 | `ENCRYPTION_FAILED` |
| -32058 | `STRONGBOX_UNAVAILABLE` |
| -32059 | `SESSION_EXPIRED` |
| -32060 | `RATE_LIMITED` |
| -32061 | `EXPORT_FAILED` |
| -32062 | `DEVICE_ATTESTATION_REQUIRED` |
| -32063 | `PIN_REQUIRED` |
| -32064 | `PIN_INCORRECT` |
| -32065 | `PIN_LOCKED` |
