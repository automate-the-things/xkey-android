# Device attestation architecture

> **Status: NORMATIVE** · Scope: device attestation protocol version 2 (`local.attestDevice`) · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> This page describes device attestation protocol version 2: the phone proves to a paired desktop, through `local.attestDevice`, that it is the same hardware-backed handset and that it is present on this Noise session now.

## Overview

The phone holds one persistent device attestation key (DAK), an EC P-256
Keystore key minted once under the fixed `AttestTranscript.GENESIS_CHALLENGE`
(`"xkey-device-attestation-v1"`). The key is requested in StrongBox, and only a
StrongBox-unavailable failure falls back to the TEE. The app needs Android 12
(API 31) or later. Its attestation chain proves once
that the key is hardware-backed, and its leaf reports the boot state. Freshness
comes from a live ECDSA signature by the same key over a transcript that commits
to the desktop's nonce, the purpose, a channel binding the phone derives from
its own Noise session, and the device fingerprint. The fingerprint is `SHA-256`
of the DAK leaf's SubjectPublicKeyInfo (`AttestedKeyFingerprint`), so it moves
only when the key is replaced.

On `purpose = "pair"` the phone stores that fingerprint with the paired desktop.
On every reconnect the BLE GATT server (`GattServer.handleIdentityExchange`) and
the stream transports (`StreamPairingSession.exchangeIdentity`) echo it in the
identity ack: `0x01` and the 32 fingerprint bytes, or `0x00` alone when the peer
is unknown or has no usable stored fingerprint (see
[noise-pairing](../noise-pairing/architecture.md)).

## Components

| Component | File | Role |
|-----------|------|------|
| `DeviceAttestationKey` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/DeviceAttestationKey.kt` | Alias `xkey_device_attestation_key`; `chain()` (mints on first call, replaces a stored key whose chain is shorter than 2, and fails when the new key's chain is shorter than 2), `sign()` (`SHA256withECDSA`, ASN.1 DER), `fingerprint()`, `fingerprintHex()`, `rotate()`; `WIRE_SIGNATURE_ALGORITHM = "ES256"` |
| `AttestTranscript` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/AttestTranscript.kt` | Pure byte layouts: `PROTOCOL_VERSION = 2`, `PURPOSE_PAIR`, `PURPOSE_REATTEST`, `PURPOSE_VERIFY_USER`, `build`, `channelBinding`, `shortAuthString`, `formatShortAuthString`. `PURPOSE_VERIFY_USER` is used by `local.verifyUser`, which signs with the user verification key, not the DAK |
| `AttestedKeyFingerprint` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/AttestedKeyFingerprint.kt` | `of` / `hexOf`: SHA-256 of the leaf SPKI |
| `RequestHandler.handleLocalAttestDevice` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | The prover; helpers `deriveChannelBinding`, `requireUserPresenceForAttestation`, `parseAttestationExtension`, `bindFingerprintAtPairing`, `attestingPeerPublicKeyHex` |
| `LocalAttestDeviceParams`, `LocalAttestDeviceResult` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Messages.kt` | Request and response bodies |
| `PairedDeviceRepository.updateDeviceFingerprint` | `app/src/main/kotlin/com/automatethethings/xkey/settings/PairedDeviceRepository.kt` | Stores the fingerprint hex as the paired device's `deviceFingerprint` |
| `AttestationBiometricPolicy` | `app/src/main/kotlin/com/automatethethings/xkey/settings/BiometricSettings.kt` | `ALWAYS` (default), `NEVER`, `PAIRED_DEVICES_SKIP`; setting key `attestation_biometric_policy` |
| `BootStateGate` | `app/src/main/kotlin/com/automatethethings/xkey/enterprise/BootStateGate.kt` | `refusalReason`: checks the phone's own boot state against the enterprise policy field `phone_trusted_boot_keys` |

Transcript bytes (`AttestTranscript.build`):

```
"xkey-attest-transcript-v1" | len8(purpose) | purpose | nonce(32) | channelBinding(32) | deviceFingerprint(32)
```

Channel binding (`AttestTranscript.channelBinding`). Initiator and responder are
the Noise handshake roles. The desktop is the initiator on sessions the phone
accepts (BLE GATT server, TCP, USB); the phone is the initiator on sessions it
opens (`NoiseInitiatorSession.sessionBinding` in `ble/SessionBindings.kt`):

```
SHA-256("xkey-attest-channel-v1" | 0x20 | initiatorStatic | 0x20 | responderStatic | len8(prologue) | prologue)
```

The prologue is `SHA-256(initiatorStatic || deviceFingerprint || "xkey-v1")`
when the identity ack carried a fingerprint, and empty otherwise. On sessions the
phone opens, the fingerprint is the one in the desktop's ack. `channelBinding`
accepts only an empty or a 32-byte prologue.
The pairing SAS shown on both ends is `formatShortAuthString` of the same
channel binding (`NNNN-NNNN-NNNN`).

## Wire methods served

- `local.attestDevice` (`MethodNames.LOCAL_ATTEST_DEVICE`). Params:
  `protocolVersion` (must be `2`), `nonce` (base64, 32 bytes), `purpose`
  (`pair` or `reattest`; `verify-user` is refused here). Result
  (`LocalAttestDeviceResult`): `protocolVersion`, `format = "android-keystore"`,
  `certificateChain` (base64 DER, leaf first), `securityLevel`, `nonce`,
  `purpose`, `signature` (base64), `signatureAlgorithm` (`ES256`), `bootState`,
  `deviceLocked`, `verifiedBootKey` (base64), `verifiedBootHash` (base64).
- `securityLevel` is `software`, `tee` or `strongbox`. When the leaf has no
  readable attestation extension it is `strongbox` if the phone has StrongBox,
  else `tee`.
- `bootState` is `0` VERIFIED, `1` SELF_SIGNED, `2` UNVERIFIED or `3` FAILED. A
  missing or unreadable RootOfTrust is reported as UNVERIFIED, not locked, with an
  empty boot key and hash.
- Served on every transport that reaches `RequestHandler`: BLE GATT, TCP, USB,
  and the sessions the phone opens, where it is the only method served and is
  answered only after the user confirms the SAS (see
  [phone-initiated-pairing](../phone-initiated-pairing/architecture.md)).
- Served before trusted computing onboarding is complete
  (`ONBOARDING_EXEMPT_METHODS`).

## Main flow

```mermaid
sequenceDiagram
    participant Desk as go-xkms desktop
    participant SPS as Transport session
    participant RH as RequestHandler
    participant Bio as Biometric prompt
    participant DAK as DeviceAttestationKey
    participant Repo as PairedDeviceRepository

    Desk->>SPS: Noise XX complete (CallerSession binding)
    Desk->>RH: local.attestDevice {protocolVersion 2, nonce, purpose}
    RH->>RH: LocalAttestDeviceParams.fromJson, getNonceBytes
    RH->>RH: deriveChannelBinding() from this session
    RH->>Bio: requireUserPresenceForAttestation (per policy)
    RH->>DAK: chain() (mint on first use)
    RH->>RH: parseAttestationExtension(leaf)
    RH->>RH: BootStateGate.refusalReason(policy, rootOfTrust)
    RH->>RH: AttestedKeyFingerprint.of(leaf)
    RH->>DAK: sign(AttestTranscript.build(...))
    alt purpose == pair and peer is paired
        RH->>Repo: updateDeviceFingerprint(peer, hex)
    end
    RH-->>Desk: LocalAttestDeviceResult
    Note over Desk: verifies chain to an Android root,<br/>rebuilds the transcript, checks the signature
```

## Errors and refusals

- On a session the phone accepts, before the desktop is paired through
  `pairing.confirm`: `ErrorCodes.PAIRING_REQUIRED` (-32043). The request does not
  reach `RequestHandler`.
- `protocolVersion` absent or not `2`: `ErrorCodes.ATTEST_PROTOCOL_DOWNGRADE`
  (-32037).
- Missing params, `purpose` or `nonce`, an unknown purpose, or a nonce that is
  not 32 bytes: `ErrorCodes.INVALID_PARAMS` (-32602). A nonce that is not valid
  base64: `ErrorCodes.INTERNAL_ERROR` (-32603).
- No Noise session binding on the request's `CallerSession`, a phone-initiated
  session with no peer key, a device with no attestation chain, a boot state the
  enterprise policy refuses, or a failed signature:
  `ErrorCodes.ATTESTATION_FAILED` (-32009).
- The boot-state check runs before anything is signed or stored, and a refusal is
  written to the audit log. No policy, or a policy without
  `phone_trusted_boot_keys`, refuses nothing. With the field set, a locked
  VERIFIED phone passes, a locked SELF_SIGNED phone passes only when its boot key
  digest is listed, and every other state is refused. When the policy cannot be
  read, only a locked VERIFIED phone passes.
- The prompt is skipped when the policy does not require it
  (`NEVER`, or `PAIRED_DEVICES_SKIP` for a paired peer) or when the UV policy
  is `DISABLED`. The enterprise policy field `phone_attestation_biometric_policy`
  (`always`, `paired_devices_skip`, `never`; any other value means `ALWAYS`)
  overrides the setting, and `fido2_always_uv` forces the UV policy to
  `REQUIRED`. An enterprise policy that cannot be read gives `ALWAYS` and
  `REQUIRED`.
- Prompt failures: cancelled `USER_CANCELLED` (-32001), failed or unavailable
  `BIOMETRIC_FAILED` (-32002), locked out `BIOMETRIC_LOCKOUT` (-32042), no
  activity to show it `INTERNAL_ERROR` (-32603).
- While the app is sealed: `OPERATION_DENIED` (-32011).
- The fingerprint is written only for `purpose = "pair"` and only for a peer the
  repository already knows; `reattest` never overwrites it.
- `DeviceAttestationKey.rotate()` replaces the key. Nothing in the app calls it.

## Tests

- JVM: `AttestTranscriptTest` (cross-repo vectors), `AttestedKeyFingerprintTest`,
  `ShortAuthStringTest`, `AttestationPolicyCallerPeerTest`,
  `ProtocolConstantsTest`, `LocalMessagesTest` (params and result),
  `AttestDevicePolicyTest` (boot-state check), `VerifyUserHandlerTest`
  (`app/src/test/kotlin/com/automatethethings/xkey/protocol/`);
  `BleClientPhoneInitiatedAttestTest`, `BleClientPhoneInitiatedSasTest`,
  `SessionBindingsTest` (`app/src/test/kotlin/com/automatethethings/xkey/ble/`).
- Instrumented: `DeviceAttestationKeyTest`, `DeviceAttestationKeyLifecycleTest`
  (`app/src/androidTest/kotlin/com/automatethethings/xkey/crypto/`);
  `RequestHandlerAttestationTest`, `RequestHandlerAttestationParsingTest`,
  `RequestHandlerBiometricGateTest`
  (`app/src/androidTest/kotlin/com/automatethethings/xkey/protocol/`);
  `ProtocolIntegrationTest` (`app/src/androidTest/kotlin/com/automatethethings/xkey/e2e/`).

## Related features

- [noise-pairing](../noise-pairing/architecture.md): the handshake and the identity ack that echoes the stored fingerprint.
- [ble-transport](../ble-transport/architecture.md), [usb-transport](../usb-transport/architecture.md) and [tcp-pairing](../tcp-pairing/architecture.md): the sessions the phone accepts.
- [user-verification](../user-verification/architecture.md): `local.verifyUser`, which signs the same transcript layout with the user verification key.
- [enterprise-policy](../enterprise-policy/architecture.md): the policy fields that can refuse attestation or force the prompt.
- [phone-initiated-pairing](../phone-initiated-pairing/architecture.md): `local.attestDevice` on sessions the phone opens.
- [request-generation-echo](../request-generation-echo/architecture.md): the `generation` the response carries.
