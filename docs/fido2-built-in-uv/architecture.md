# FIDO2 built-in UV architecture

> **Status: REFERENCE** · Scope: the `local.verifyUser` method and its biometric-gated key · Last verified: 2026-12-27
>
> This page describes `local.verifyUser`: the biometric-gated, verifiable "verify user" RPC a paired desktop calls before it issues a `pinUvAuthToken` through UV (CTAP 2.3, section 6.5.5.7.3).

## Overview

A paired desktop sends `local.verifyUser` with a fresh 32-byte nonce. The phone
always raises a Class 3 biometric prompt and, once the user passes it, signs a
transcript with its user verification key (UVK, alias
`xkey_user_verification_key`): an AndroidKeyStore EC key
(StrongBox when available, TEE otherwise) that Keystore unlocks only for one
signature behind a strong biometric. The answer carries the UVK's attestation
chain and the signature, so the desktop can check both the key's authorization
list and that the user was present for this nonce on this Noise session.

The signed transcript is:

```
"xkey-attest-transcript-v1" || 0x0b || "verify-user" || nonce || channelBinding || SHA-256(UVK SPKI)
```

The UVK is separate from the device attestation key (DAK): the DAK never
prompts, and the UVK never signs an attest or reattest transcript.

## Components

| Class | File | Role |
|-------|------|------|
| `RequestHandler` (`handleLocalVerifyUser`, `signVerifyUser`, `promptWithUserVerificationKey`, `deriveChannelBinding`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Serves the RPC: parses params, derives the channel binding, builds the transcript, prompts, signs, retries once on key invalidation |
| `LocalVerifyUserParams`, `LocalVerifyUserResult` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Messages.kt` | Wire request and result; `MethodNames.LOCAL_VERIFY_USER = "local.verifyUser"` |
| `AttestTranscript` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/AttestTranscript.kt` | Pure transcript and channel-binding layouts; `PURPOSE_VERIFY_USER = "verify-user"`, `PROTOCOL_VERSION = 2`, `BINDING_SIZE = 32`, `USER_VERIFICATION_CHALLENGE` |
| `UserVerificationKey` (interface), `KeystoreUserVerificationKey` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/UserVerificationKey.kt` | The UVK: `chain()`, `fingerprint()`, `regenerate()`, `initSignature()`; minted with `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)` and `AUTH_BIOMETRIC_STRONG` per use |
| `UserVerificationPrompt` (fun interface) | `app/src/main/kotlin/com/automatethethings/xkey/crypto/UserVerificationKey.kt` | Injectable prompt seam that returns the UVK signature; used by tests |

The app injects no `UserVerificationPrompt`. `promptWithUserVerificationKey`
first calls `initSignature()`, so an invalidated key fails before any prompt.
It then takes one of two paths:

- With a `BiometricActivityLauncher`, which `XKeyGattService` always supplies,
  it calls `requestCryptoSignature` with `KeystoreUserVerificationKey.ALIAS`.
  `CryptoSigningActivity` loads the key by that alias, prompts, signs the
  transcript and returns the signature.
- Without a launcher, it uses the in-activity `BiometricHelper` with a
  `BiometricPrompt.CryptoObject` wrapping the UVK `Signature`, and the handler
  signs.

Both paths, and an injected prompt, take a turn in the one prompt queue. The
wake notification is posted on that turn, and only while the phone is locked.
See [user-verification](../user-verification/architecture.md) for the queue and
for how the service raises the prompt from the background.

## Wire methods served

| Method | Params | Result |
|--------|--------|--------|
| `local.verifyUser` | `protocolVersion` (must be 2), `nonce` (base64, 32 bytes) | `protocolVersion`, `certificateChain` (base64 X.509, leaf first), `signature` (base64 DER ECDSA), `signatureAlgorithm` (`"ES256"`) |

The request carries no channel binding and no purpose: the binding comes from
the Noise session the request arrived on (`CallerSession`), and the purpose is
fixed. BLE, TCP and USB share one `RequestHandler`; each request binds only its
own connection's session.

## Main flow

This is the launcher path, the one the app uses.

```mermaid
sequenceDiagram
    participant Desk as Desktop (paired)
    participant T as Transport (BLE / TCP / USB)
    participant H as RequestHandler
    participant AT as AttestTranscript
    participant UVK as KeystoreUserVerificationKey
    participant L as BiometricActivityLauncher
    participant A as CryptoSigningActivity
    actor User

    Desk->>T: local.verifyUser {protocolVersion: 2, nonce}
    T->>H: request in CallerSession context
    H->>H: LocalVerifyUserParams.fromJson (version), getNonceBytes (32 bytes)
    H->>AT: channelBinding(session static keys, prologue)
    H->>UVK: chain() (mints key on first use)
    H->>AT: build(PURPOSE_VERIFY_USER, nonce, binding, SHA-256(UVK SPKI))
    H->>UVK: initSignature() (detects an invalidated key)
    H->>L: requestCryptoSignature(transcript, KeystoreUserVerificationKey.ALIAS)
    L->>L: wait for the queue turn
    L->>H: onLaunch: wake notification if the phone is locked
    L->>A: start activity
    A->>User: prompt "Verify it's you" (verify_user_prompt_title / subtitle)
    User->>A: Class 3 biometric
    A->>A: sign transcript with the UVK
    A-->>L: signature
    L-->>H: signature
    H->>H: OwnNotifications.close()
    H-->>T: LocalVerifyUserResult {certificateChain, signature, "ES256"}
    T-->>Desk: response
    Note over Desk: Verifies chain + signature,<br/>then issues pinUvAuthToken via UV
```

## Errors and refusals

Refused before the handler runs:

| Condition | Wire error |
|-----------|------------|
| The connection's desktop is not paired | `PAIRING_REQUIRED` (-32043), from the transport |
| The app is sealed | `OPERATION_DENIED` (-32011) |
| A trusted-computing requirement is on and the desktop is not onboarded | `DEVICE_ATTESTATION_REQUIRED` (-32062) |

Failures in the handler:

| Condition | Exception | Wire error |
|-----------|-----------|------------|
| Missing params, `protocolVersion` not 2, missing `nonce`, nonce not base64 or not 32 bytes | `ProtocolException` | `INVALID_PARAMS` (-32602) |
| No Noise session bound to the request | `ProtocolException` | `ATTESTATION_FAILED` (-32009) |
| UVK cannot be generated, or its chain has fewer than two certificates | `KeyGenerationException` | `KEY_GENERATION_FAILED` (-32055) |
| Class 3 biometric not enrolled or not available when the key must be minted | `BiometricUnavailableException` | `BIOMETRIC_FAILED` (-32002) |
| UVK invalidated by a new biometric enrollment (`KeyInvalidatedException`) | The key is regenerated and the prompt asked once more; a second invalidation becomes `SigningException` | `SIGNING_FAILED` (-32056) on the second |
| User cancels | `UserCancelledException` | `USER_CANCELLED` (-32001) |
| Biometric lockout | `BiometricLockoutException` | `BIOMETRIC_LOCKOUT` (-32042) |
| The queue turn does not come within `PendingAuthentications.QUEUE_DEADLINE_MILLIS` (120 s), or another biometric error | `BiometricException` | `BIOMETRIC_FAILED` (-32002) |
| No launcher and no activity for the prompt | `ProtocolException` | `INTERNAL_ERROR` (-32603) |
| Signing fails after the prompt | `SigningException` | `SIGNING_FAILED` (-32056) |

The attestation and UV policies do not apply: the RPC always prompts. The
handler neither reads nor writes a pairing record. App lock does not refuse the
RPC.

## Tests

| Test | Covers |
|------|--------|
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/VerifyUserHandlerTest.kt` | Handler behaviour: errors, the one regeneration, cancellation, the queue wait |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/LocalVerifyUserMessagesTest.kt` | Param and result parsing |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/AttestTranscriptTest.kt` | Transcript layout, cross-repo vectors |
| `app/src/test/kotlin/com/automatethethings/xkey/transport/VerifyUserPerConnectionTest.kt` | Concurrent BLE and TCP requests each sign over their own connection's binding; a lost connection cancels its prompt |
| `app/src/androidTest/kotlin/com/automatethethings/xkey/crypto/UserVerificationKeyDeviceTest.kt` | UVK authorizations, attestation challenge and chain order on a device; no signature before authentication |
| `app/src/androidTest/kotlin/com/automatethethings/xkey/ui/CryptoSigningActivityUserVerificationKeyTest.kt` | The UVK alias reaches the activity's crypto prompt; cancelling dismisses it |
| `app/src/androidTest/kotlin/com/automatethethings/xkey/crypto/FingerprintPresentDeviceTest.kt` | UVK signature through `CryptoSigningActivity` with a real fingerprint |

## Related features

- [user-verification](../user-verification/architecture.md): how the BLE service raises the biometric prompt
- [noise-pairing](../noise-pairing/architecture.md): the session the channel binding is derived from
- [ble-transport](../ble-transport/architecture.md): one of the transports that carries the RPC
- [fido2-phone-backend](../fido2-phone-backend/architecture.md): phone-held FIDO2 credentials over BLE
