# Hardware-backed keys architecture

> **Status: REFERENCE** · Scope: xKey's key hierarchy, key lifecycle, signing flows and `local.*` key RPCs · Last verified: 2026-12-27

This document covers the keys xKey holds: which algorithms it supports, where
each key lives, how a key is generated, used and deleted, and the `local.*`
RPCs a paired desktop uses to drive them. The
[app architecture](../architecture.md) maps the app's screens and services, and
[Storage](../storage/architecture.md) describes the database and settings files.

## Design principle

Asymmetric private keys are generated and used inside Android Keystore, which
puts them in the TEE (Trusted Execution Environment) or in StrongBox (a
separate secure element) when the device has one. The private key never
leaves that boundary. Ed25519 keys follow this rule from API 33: they are
Keystore keys, sent as `EdDSA` on the wire. There are three exceptions, all
stored encrypted at rest in app storage rather than in Keystore: exportable
symmetric keys (see `docs/exportable-symmetric-keys/`), software ML-DSA keys,
each sealed under its own Keystore key (see `docs/pqc-keys/`), and the Noise
static key. Software Ed25519 keys that earlier builds kept in app storage are legacy
entries, not an exception: they are listed and can be deleted, but they cannot
sign, and their private keys are never migrated. Symmetric keys derived from an ECDH agreement, such as
the file encryption key, are used in software after the agreement runs in
Keystore.

## Key hierarchy

```mermaid
graph TB
    subgraph Hardware["Android Keystore (TEE / StrongBox)"]
        FIDO[FIDO2 Keys<br/>PURPOSE_SIGN<br/>EC P-256]
        SIGN[EC keys<br/>PURPOSE_SIGN + PURPOSE_AGREE_KEY on API 31+<br/>P-256/384/521]
        RSA[RSA keys<br/>PURPOSE_SIGN + PURPOSE_DECRYPT<br/>2048/3072/4096]
        AES[Symmetric Keys<br/>PURPOSE_ENCRYPT/DECRYPT<br/>AES-128/192/256-GCM]
        HMAC[HMAC Keys<br/>PURPOSE_SIGN/VERIFY<br/>HMAC-SHA256/384/512]
        EPHEM[Ephemeral Keys<br/>PURPOSE_AGREE_KEY<br/>EC P-256, single-use]
        ED25519[Ed25519 Keys<br/>PURPOSE_SIGN, TEE<br/>API 33+, EdDSA on the wire]
    end

    subgraph Legacy["EncryptedSharedPreferences (legacy)"]
        ED25519SW[Legacy software Ed25519 Keys<br/>earlier builds only<br/>cannot sign, deletable]
    end

    subgraph Noise["Noise Protocol Keys"]
        X25519[X25519 Static Key<br/>EncryptedSharedPreferences<br/>32-byte raw]
    end
```

## Supported algorithms

### Asymmetric signing

| Algorithm | Curve / Size | JCA Algorithm | Key Purpose |
|-----------|-------------|---------------|-------------|
| ES256 | EC P-256 (secp256r1) | SHA256withECDSA | `PURPOSE_SIGN` |
| ES384 | EC P-384 (secp384r1) | SHA384withECDSA | `PURPOSE_SIGN` |
| ES512 | EC P-521 (secp521r1) | SHA512withECDSA | `PURPOSE_SIGN` |
| RS256 | RSA 2048 by default | SHA256withRSA | `PURPOSE_SIGN \| PURPOSE_DECRYPT` |
| RS384 | RSA 3072 by default | SHA384withRSA | `PURPOSE_SIGN \| PURPOSE_DECRYPT` |
| RS512 | RSA 4096 by default | SHA512withRSA | `PURPOSE_SIGN \| PURPOSE_DECRYPT` |
| EdDSA (UI name Ed25519) | Ed25519, COSE -8, API 33+ | Ed25519 | `PURPOSE_SIGN` (Keystore, TEE) |
| Legacy software Ed25519 | Ed25519, earlier builds only | none | Cannot sign; listed and deletable, never migrated |
| ML-DSA-44 | FIPS 204, COSE -48 | Pure ML-DSA (Bouncy Castle, or the Keystore backend) | Software (Keystore-wrapped) or hardware where reported |
| ML-DSA-65 | FIPS 204, COSE -49 | Pure ML-DSA (Bouncy Castle, or the Keystore backend) | Software (Keystore-wrapped) or hardware where reported |
| ML-DSA-87 | FIPS 204, COSE -50 | Pure ML-DSA (Bouncy Castle, or the Keystore backend) | Software (Keystore-wrapped) or hardware where reported |

The RSA name sets the signature hash. The modulus is the `keySizeBits`
parameter of `generateKeyForAlgorithm` (2048, 3072 or 4096 for any RSA name);
without it, the default in the table applies. On the wire, a
`local.generateKey` `keySizeBits` of 0 counts as absent, so the default applies.

ML-DSA keys and their two backings are described in
[../pqc-keys/architecture.md](../pqc-keys/architecture.md).

### Symmetric encryption

| Algorithm | Key Size | Mode | Key Purpose |
|-----------|----------|------|-------------|
| AES-128-GCM | 128-bit | GCM (NoPadding) | `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT` |
| AES-192-GCM | 192-bit | GCM (NoPadding) | `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT` |
| AES-256-GCM | 256-bit | GCM (NoPadding) | `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT` |

### HMAC

| Algorithm | Output Size | Key Purpose |
|-----------|-------------|-------------|
| HMAC-SHA256 | 32 bytes | `PURPOSE_SIGN \| PURPOSE_VERIFY` |
| HMAC-SHA384 | 48 bytes | `PURPOSE_SIGN \| PURPOSE_VERIFY` |
| HMAC-SHA512 | 64 bytes | `PURPOSE_SIGN \| PURPOSE_VERIFY` |

### Key agreement

| Algorithm | Curve | Key Purpose |
|-----------|-------|-------------|
| ECDH | EC P-256, P-384, P-521 | `PURPOSE_AGREE_KEY` |

Android Keystore has `PURPOSE_AGREE_KEY` from API 31 (Android 12), which is the
app's minimum, so ECDH is there on every phone the app installs on.
`KeystoreCapabilities` checks the level: below API 31 `local.getCapabilities`
would answer `supportsECDH: false` and `local.ecdh` would refuse with
`ECDH_FAILED` without calling `KeyAgreement`. An EC key generated
before the device was upgraded to API 31 has no agree purpose either;
`local.ecdh` on it answers `ECDH_FAILED` saying the key was not generated
with `PURPOSE_AGREE_KEY`. From API 33 `local.getCapabilities` names `EdDSA`
in its algorithms (`KeystoreCapabilities.supportedAlgorithms`), and
`local.generateKey` makes a Keystore Ed25519 key for it. Below API 33 `EdDSA`
is not named and the request is refused. A FIDO2 key is never EdDSA:
`local.generateKey` refuses `EdDSA` with key type `fido2` with
`INVALID_PARAMS`.

## Key lifecycle

```mermaid
stateDiagram-v2
    [*] --> Generation: generateKeyForAlgorithm()
    Generation --> Active: Key stored in Keystore
    Active --> InUse: sign() / performECDH()
    InUse --> Active: Operation complete
    Active --> Exported: getPublicKeyDER() / getPublicKeyPEM()
    Exported --> Active: Public key only
    Active --> Deleted: deleteGeneralKey()
    Deleted --> [*]

    note right of Generation
        P-256, RSA 2048, hardware ML-DSA:
        StrongBox preferred, TEE fallback
        Other keys: no StrongBox request
        Biometric binding optional
    end note

    note right of InUse
        Biometric may be required
        Auth cached for N seconds
    end note
```

## Authentication duration

`authDurationSeconds` sets how a key is unlocked:

| Value | Behavior |
|-------|----------|
| `< 0` | No authentication required (key always usable) |
| `0` | Per-operation authentication (biometric every time) |
| `> 0` | Authentication cached for N seconds after biometric |

`generateKeyForAlgorithm` defaults to 5 seconds for EC, RSA and Ed25519 keys,
so two requests in quick succession (Chrome's conditional UI lookup followed
by the real sign-in, for example) need one prompt, not two.
`generateSymmetricKey` and `generateHMACKey` default to -1 (no
authentication).

`local.generateKey` refuses per-operation authentication (`0`) for
non-exportable AES, HMAC and RSA encryption keys with `INVALID_PARAMS`, before
any prompt.

## Signing flow

`KeystoreManager.sign` and `signApprovedWithPrompt` prompt through
`signWithPrompt`. Requests from a desktop prompt through
`BiometricActivityLauncher`: a time-window key with `requestAuthentication` and
then `signApproved`, a per-operation key with a prompt bound to its
`Signature`. The original `sign` method uses `KeystoreManager.sign` when there
is no launcher.

A key with a time window (`authDurationSeconds > 0`) cannot be bound to a
`CryptoObject`, so the user authenticates first. `signApproved` then rereads
the key under the alias and signs only if its public key is still the one
selected before the prompt. A per-operation key (0) is initialised
first and the prompt unlocks that `Signature` through its `CryptoObject`.
Either prompt of `sign` also accepts the screen lock when the caller allows it
and the key does. Android Credential Manager sign-ins can allow it.

Devices refuse an auth-bound key in two ways. Most throw
`UserNotAuthenticatedException` from `initSign`; some accept the init and fail
only at `sign()` with a `KeyStoreException` whose error code is
`ERROR_USER_AUTHENTICATION_REQUIRED` (API 33+). `requiresUserAuthentication`
recognises both. `sign` and `signApprovedWithPrompt` prompt on either refusal.
`signWithoutBiometric`, `signWithAlgorithm` and `signApproved` throw
`BiometricRequiredException` instead. `local.sign` then answers
`BIOMETRIC_FAILED` and does not prompt: this happens when the key's window has
lapsed and the request asks for no verification, or the session already counts
as verified.

The diagram shows `sign` with a key that has a time window.

```mermaid
sequenceDiagram
    participant App as Application
    participant KM as KeystoreManager
    participant KS as Android Keystore
    participant BIO as Biometric Prompt

    App->>KM: sign(credentialId, dataHash)
    KM->>KS: getKey(alias)
    KS-->>KM: PrivateKey reference
    KM->>KS: Signature.initSign(privateKey)

    alt Auth cached (within timeout)
        KS-->>KM: Signature initialized
        KM->>KS: signature.update(data) + signature.sign()
        KS-->>KM: DER-encoded signature bytes
    else Auth expired
        KS-->>KM: UserNotAuthenticatedException
        KM->>BIO: authenticateWithoutCrypto()
        BIO-->>KM: Biometric success
        KM->>KS: signApproved(): reread the key, initSign, update, sign
        KS-->>KM: DER-encoded signature bytes
    end

    KM-->>App: Signature bytes
```

## Key purposes

| Key type | Purpose flags | Used for |
|----------|---------------|----------|
| FIDO2 credential | `PURPOSE_SIGN` | WebAuthn registration and authentication |
| EC general key | `PURPOSE_SIGN`, plus `PURPOSE_AGREE_KEY` on API 31+ | Signing (files, media, co-signing), ECDH, decrypting `.xkeyenc` files |
| Ephemeral file key | `PURPOSE_AGREE_KEY` | One ECDH for one file encryption, deleted afterwards |
| RSA general key | `PURPOSE_SIGN \| PURPOSE_DECRYPT` | PKCS#1 signing and RSA-OAEP decryption |
| AES key | `PURPOSE_ENCRYPT \| PURPOSE_DECRYPT` | AES-GCM encryption |
| HMAC key | `PURPOSE_SIGN \| PURPOSE_VERIFY` | Message authentication codes |

## StrongBox and TEE

xKey asks for StrongBox when the device has it and falls back to the TEE.
StrongBox is a separate secure element with its own processor and memory,
which makes physical and side-channel attacks harder than on the TEE.

```mermaid
graph LR
    Gen[Key Generation] --> SB{StrongBox<br/>Available?}
    SB -->|Yes| TrySB[Generate in StrongBox]
    SB -->|No| TEE[Generate in TEE]
    TrySB -->|Success| Done[Key Created]
    TrySB -->|Failure that allows a fallback| TEE
    TEE --> Done
```

`KeystoreManager.isStrongBoxAvailable` checks
`PackageManager.FEATURE_STRONGBOX_KEYSTORE`. Among general
keys P-256, RSA 2048 and hardware ML-DSA ask for StrongBox. ML-DSA asks only
when the device makes its parameter set there, and falls back to the TEE only
when the device makes the set there too. P-256 keys and RSA 2048 keys made
for a signature algorithm fall back to the TEE on any StrongBox failure. An RSA
2048 encryption key (RSA-OAEP) falls back only when StrongBox reports itself
unavailable, and the TEE key has the same settings. P-384, P-521, larger RSA moduli, Ed25519, AES and
HMAC keys never ask for it, because StrongBox does not guarantee them.
FIDO2 credentials ask for StrongBox too. A FIDO2 credential also falls back
only when StrongBox reports itself unavailable. For both, any other failure is an
error.

When the enterprise policy requires StrongBox, a key that ended up outside it
is deleted and its creation is refused (see `docs/enterprise-policy/`).

The `securityLevel` that `generateKey` and `local.generateKey` report, and the
`strongBoxBacked` flag those handlers store with the key, come from the
generated key's own `KeyInfo`, not from whether the device has StrongBox. Each
handler reads the exact alias it just generated: `generateKey` its credential
(`KeystoreManager.credentialSecurityLevel`), `local.generateKey` its general
key (`KeystoreManager.generalKeySecurityLevel`), never a credential that
shares the general key's id. Both results carry `securityLevel`; the
`generateKey` result keeps `strongBoxBacked` for older clients. A `KeyInfo`
read that fails is an error (`KeyInfoUnavailableException`): the key is
discarded and nothing is reported or stored as `software`. A key generated
with `preferStrongBox = false`, a StrongBox request that fell back to the TEE,
and every AES or HMAC key therefore report `tee` on a StrongBox device.

| API | KeyInfo | Reported |
|-----|---------|----------|
| 31+ | `securityLevel` STRONGBOX | `strongbox` |
| 31+ | `securityLevel` TRUSTED_ENVIRONMENT or UNKNOWN_SECURE | `tee` |
| 31+ | `securityLevel` SOFTWARE | `software` |
| 28-30 | `isInsideSecureHardware` and the StrongBox spec succeeded | `strongbox` |
| 28-30 | `isInsideSecureHardware` only | `tee` |
| 28-30 | not inside secure hardware | `software` |

Before API 31 `KeyInfo` cannot tell StrongBox from the TEE, so the key
generators record, per process, each alias whose StrongBox spec succeeded
(`markStrongBoxSpec`). After a restart such a key reads `tee`: an
under-claim, never an over-claim. A Keystore Ed25519 key (API 33+) reports
from its `KeyInfo` like any Keystore key; its private key names the algorithm
`EdDSA`, `Ed25519` or, on API 37, its OID `1.3.101.112`. None of these has an
AndroidKeyStore `KeyFactory`, so the `KeyInfo` is read through the EC factory. StrongBox makes no Ed25519 keys, so such a key
reports `tee` (or `software` where its `KeyInfo` says so), never `strongbox`.
Exportable keys and legacy software Ed25519 keys live outside Keystore and
report `software`.

Passkeys created through the Android Credential Manager are the exception:
`CreateCredentialHandler` stores `strongBoxBacked` from
`isStrongBoxAvailable()`, so on a StrongBox device that flag says what the
device has, not where the key landed.

Those are the only backends: StrongBox, the TEE, and encrypted app storage
for the software keys named above.

## Ed25519 keys

From API 33, `generateKeyForAlgorithm` with `EdDSA` (the wire name, COSE -8)
or `Ed25519` (the UI name) makes the key in the Android Keystore: an EC
generator with `ECGenParameterSpec("ed25519")`, `PURPOSE_SIGN`,
`DIGEST_NONE` and the EC path's user-authentication settings. StrongBox
makes no Ed25519 keys, so the key is a TEE key. `local.generateKey` returns
its SubjectPublicKeyInfo DER, and the key signs with the JCA `Ed25519`
signature through the same path as ES256. A per-operation key (validity 0)
signs through its CryptoObject prompt, and `signApproved` returns that
signature only if it verifies with Ed25519 under the approved public key.
Below API 33 the request is
refused with the unsupported-algorithm error, and `local.getCapabilities`
names `EdDSA` only from API 33.

`generateKeyForAlgorithm` refuses a new Ed25519 key while a legacy software
key holds the same id; that key has to be deleted first.

Earlier builds made software Ed25519 keys and kept the private key in the
`xkey_ed25519_keys` `EncryptedSharedPreferences` file. No key is added to that
file now; only a deletion changes it. Its aliases are still listed as software
keys and can be deleted, but they cannot sign: `local.sign` refuses one with
`INVALID_ALGORITHM`, and its private key is never migrated to a Keystore key.
xKey reads the stored entry only to tell which key it is: it derives the public
key to match the entry to its database row, and a digest to notice that the
entry was replaced.

## HKDF key derivation

`FileEncryptor` uses HKDF-SHA256 (Bouncy Castle) to derive the AES-256 key
from the ECDH shared secret:

```
IKM  = ECDH shared secret (32 bytes from P-256)
Salt = random 32 bytes (stored in .xkeyenc header)
Info = "xkey-file-encryption-v1" (UTF-8)
OKM  = 32 bytes (AES-256 key)
```

## Keystore aliases

| Alias | Holds |
|-------|-------|
| `xkey_credential_<id>` | FIDO2 credential keys |
| `xkey_key_<keyId>` | Keys made by `local.generateKey` and the key screens (signing, ECDH, AES, HMAC, hardware ML-DSA, and passkeys made with key type `fido2`) |
| `xkey_attest_<keyId>_<nanos>` | Temporary key for `getKeyAttestationWithChallenge`, deleted after use |
| `xkey_key_ephemeral_<uuid>` | Ephemeral ECDH key for one file encryption (`FileEncryptor.EPHEMERAL_KEY_PREFIX`), deleted after use |
| `xkey_piv_<slot>` | PIV slot keys |
| `xkey_device_attestation_key` | Device Attestation Key (see `docs/device-attestation/`) |
| `xkey_user_verification_key` | Key that signs `local.verifyUser` answers (see `docs/fido2-built-in-uv/`) |
| `xkey_root_ca`, `xkey_intermediate_ca`, `xkey_ssh_ca` | Local CA keys: the X.509 root and intermediate, and the signer of SSH certificates (see `docs/certificate-authority/`) |
| `xkey_device_identity_<...>` | Device identity keys issued by the local CA |
| `xkey_oath_secret_encryption_key`, `xkey_password_encryption_key`, `xkey_seal_store_key`, `xkey_software_key_store` | AES keys that encrypt OATH secrets and vault entries in the database, and sealed blobs and exportable key material in files |
| `xkey_pqc_wrap`, `xkey_pqc_wrap_<id>` | AES keys that wrap software ML-DSA keys (see `docs/pqc-keys/`) |
| `xkey_pqc_probe_<...>` | Temporary key that tests whether the device makes an ML-DSA set in hardware, deleted after the test |
| `xkey_app_seal_credential`, `xkey_app_seal_resume` | The two keys that hold the app data key while the app is sealed and unsealed (see `docs/app-lock/`) |
| `xkey_enterprise_policy_key`, `xkey_enterprise_policy_key.<generation>` | Keys of the enterprise policy store (see `docs/enterprise-policy/`) |

## The local.* key RPCs

A paired desktop drives these keys over the Noise session with the methods in
`protocol/Messages.kt` (`MethodNames`), handled by `RequestHandler` in
`protocol/Handler.kt`:

| Method | Does |
|--------|------|
| `local.generateKey` | Creates an EC, RSA, Ed25519 (API 33+), AES, HMAC or ML-DSA key (ML-DSA takes an optional `keyBacking`: `hardware` or `software`), or an exportable software key; returns `publicKeyDer` and `securityLevel` |
| `local.sign` | Signs with an EC, RSA, Ed25519 or ML-DSA key (pure ML-DSA). A passkey is refused with `OPERATION_DENIED`; it signs only FIDO2 assertions |
| `local.decrypt` | RSA-OAEP decryption |
| `local.symmetricEncrypt`, `local.symmetricDecrypt` | AES-GCM with an AES key |
| `local.hmac` | HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512, by the key's algorithm |
| `local.ecdh` | ECDH with an EC key (API 31+) |
| `local.getPublicKey` | Public key as DER, PEM, SSH or COSE (ML-DSA: DER or PEM only) |
| `local.listKeys`, `local.getKeyInfo` | Key metadata |
| `local.deleteKey` | Deletes the key and its row |
| `local.setKeyPolicy` | Opens or closes a key to peers (below) |
| `local.attestKey` | Keystore attestation chain for a key |
| `local.attestDevice` | Device attestation (see `docs/device-attestation/`) |
| `local.getCapabilities` | Algorithms, the hardware-backed ML-DSA sets (`hardwareAlgorithms`), StrongBox, biometrics, ECDH, export formats and key count |

For `local.generateKey` the phone prompts before it creates the key only when
the request sets `requireUserVerification` and verification is not disabled in
the phone's settings.

The base protocol also keeps the original `generateKey`, `sign`,
`deleteKey`, `listKeys` and `getInfo` methods for FIDO2 credentials.
`local.getCapabilities` lists the algorithms from
`KeystoreCapabilities.supportedAlgorithms`: ES256, ES384, ES512, RS256,
RS384, RS512, AES128, AES192, AES256, HMAC-SHA256, HMAC-SHA384, HMAC-SHA512,
ML-DSA-44, ML-DSA-65 and ML-DSA-87, then EdDSA from API 33. Every device can
hold the ML-DSA keys in software; `hardwareAlgorithms` names the sets it also
makes in hardware.

## local.setKeyPolicy

`local.setKeyPolicy` sets whether a key can be shared with peers.

| Param | Type | Meaning |
|-------|------|---------|
| `keyId` | string, required | The key to change |
| `shareable` | boolean, optional | `true` opens the key to every peer (`ALL_PEERS`), `false` makes it `PRIVATE`; absent changes nothing |

The result is `{"updated": true}`.

Widening needs the owner's approval. A request with `shareable: true` on a key
whose policy is not already `ALL_PEERS` would let any paired peer pass the
sharing check in `local.shareSymmetric`, so the phone first requires a
confirmed peer for the session, then shows a biometric prompt that names the
key (its label, else its id). The policy is stored only when the owner
approves. Narrowing (`shareable: false`), an absent `shareable` and a key
already `ALL_PEERS` need no prompt.

Every stored policy change is written to the audit log as
`KEY_SHARING_CHANGED`, with the old and new policy.

The write is one database transaction (`KeyPolicyStore.setPolicy`), which reads
the policy again and checks the decision against it. A widening lands only with
the owner's approval, and only if the key's policy revision and enforced policy
are still the ones the request read. If either moved while the approval prompt
was up, even to a policy changed away and back, the widening is refused with
`OPERATION_DENIED`. A narrowing needs no such match and applies to the policy
as it is then. A key already at the requested policy is not written or audited.
The audit entry names the policy the write actually replaced. The write is also
bound to the row the request read (its immutable id): a key deleted and
re-created under the same `keyId` meanwhile is another key, so it is not
written and the request answers `OPERATION_DENIED`.

If a narrowing cannot be stored, the request answers `INTERNAL_ERROR` and the
key is denied to every peer until a later policy change is stored. The policy
in force for a key includes such a denial, so `shareable: true` on that key
needs the owner's approval even if its stored policy is `ALL_PEERS`.

On a locked phone the lock-screen notification opens the same prompt the
biometric launcher is waiting on, under the launcher's own request id, so
approving or cancelling from the lock screen completes the request.

The confirmed peer is the one of the connection the request arrived on (its
caller session); the handler-wide peer of the last served connection answers
only for a request that names no connection.

| Error | When |
|-------|------|
| `INVALID_PARAMS` | Params or `keyId` missing |
| `KEY_NOT_FOUND` | No key with that `keyId` |
| `OPERATION_DENIED` | Widening on a session with no confirmed peer, the policy changed while the prompt was up, or the key was replaced under the same `keyId` |
| `BIOMETRIC_FAILED` | Widening with no biometric prompt available, or the owner cancels or fails it; the stored policy is unchanged |
| `OPERATION_DENIED` | The enterprise policy forbids the sharing policy; checked before any prompt and again at the write |
| `INTERNAL_ERROR` | The change could not be stored ("Key policy not stored; the change was refused") |
