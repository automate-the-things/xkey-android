# FIDO2 phone backend architecture

> **Status: NORMATIVE** · Scope: phone passkeys as a FIDO2 backend · Last verified: 2027-01-02
> Conflicts with this document are defects. Fix them here first.
>
> How a paired desktop discovers and uses passkeys held on the phone, and how the phone serves the same passkeys as a CTAP2 authenticator over BLE.

## Overview

The phone serves two JSON-RPC methods for passkeys over the paired,
Noise-encrypted session (the same `RequestHandler` serves BLE, TCP and USB):
`local.listFido2Credentials` to discover which passkeys the desktop may use for
a relying party, and `local.signFido2Assertion` to produce a WebAuthn assertion
with one of them. Each credential's sharing policy decides whether the
connected desktop may see and use it. The phone prompts for every assertion,
and the UV flag in the signed authenticator data reports only verification that
actually happened.

`xkey fido2 --backend phone` does not use these two methods. There the desktop
is the authenticator the browser talks to, and it keeps the credential record.
The phone makes and holds the private key: the desktop calls `generateKey`,
`sign` and `loadKey` over the paired session.

The phone is also a CTAP2 authenticator over BLE: the FIDO GATT service 0xFFFD
(see [ble-transport](../ble-transport/architecture.md)) carries
authenticatorGetInfo, authenticatorGetAssertion and authenticatorMakeCredential
to `Ctap2Authenticator`, over the same passkey store, sign counter and sharing
policy. See [CTAP2 over BLE](#ctap2-over-ble). It is not verified on a device
against a CTAP2 BLE client.

## Components

| Class | File | Role |
|-------|------|------|
| `RequestHandler` (`handleLocalListFido2Credentials`, `handleLocalSignFido2Assertion`, `canShareKeyWithPeer`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Serves both RPCs; applies the sharing policy; prompts; builds and signs authenticator data |
| `LocalListFido2CredentialsParams`, `Fido2CredentialInfo`, `LocalListFido2CredentialsResult`, `LocalSignFido2AssertionParams`, `LocalSignFido2AssertionResult` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Messages.kt` | Wire params and results; `MethodNames.LOCAL_LIST_FIDO2_CREDENTIALS`, `MethodNames.LOCAL_SIGN_FIDO2_ASSERTION` |
| `Fido2WireIds` (`encode`, `resolve`, `wireId`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Fido2WireIds.kt` | Converts stored ids to wire bytes and back |
| `SharePermission` (`canShare`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/SharePermission.kt` | The sharing decision for both transports |
| `KeyDao` (`getFido2ByRpId`, `getByKeyId`) | `app/src/main/kotlin/com/automatethethings/xkey/storage/dao/KeyDao.kt` | Credential lookup |
| `KeySharingPolicyDao` (`isPeerGranted`) | `app/src/main/kotlin/com/automatethethings/xkey/storage/dao/KeySharingPolicyDao.kt` | Per-peer grants for `SELECTED_PEERS` credentials |
| `PasskeySignCounter` (`next`) | `app/src/main/kotlin/com/automatethethings/xkey/credential/PasskeySignCounter.kt` | The one signature counter for every path that signs with a passkey |
| `SessionAuthManager` (`recordAuthentication`) | `app/src/main/kotlin/com/automatethethings/xkey/auth/SessionAuthManager.kt` | Records a passed prompt; a recorded approval never replaces the prompt of an assertion |
| `BiometricActivityLauncher` (`requestAuthentication`, `requestAccountChoice`, `requestCryptoSignatureOnTurn`) | `app/src/main/kotlin/com/automatethethings/xkey/auth/BiometricActivityLauncher.kt` | Raises the prompt from the service |
| `UserVerificationCompliance` (`enforce`, `flags`) | `app/src/main/kotlin/com/automatethethings/xkey/credential/UserVerificationCompliance.kt` | Refuses a required-UV ceremony that did not verify; computes the authenticator-data flags |
| `KeystoreManager` (`isPerOperationKey`, `signApproved`, and the extension `signApprovedOnTurn`) | `app/src/main/kotlin/com/automatethethings/xkey/crypto/KeystoreManager.kt` | Signs with the credential key |
| `AuditLogger` (`logFido2Authentication`) | `app/src/main/kotlin/com/automatethethings/xkey/audit/AuditLogger.kt` | Records `AuditOperationType.FIDO2_AUTHENTICATION` |

## Wire methods served

| Method | Params | Result |
|--------|--------|--------|
| `local.listFido2Credentials` | `rpId` | `credentials[]`: `credentialId`, `rpId`, `rpName`?, `userId`?, `userName`?, `userDisplayName`?, `isDiscoverable`, `createdAt` |
| `local.signFido2Assertion` | `credentialId`, `clientDataHash`, `rpId`, `userVerificationRequired` (default `true`) | `authenticatorData`, `signature`, `userHandle`?, `signCount` |

Byte fields. `credentialId`, `userId`, `clientDataHash`, `authenticatorData`,
`signature` and `userHandle` are bytes, sent as standard-alphabet, padded
base64 (RFC 4648 section 4). The desktop reads them as Go `[]byte` with
`encoding/json`, which accepts nothing else: a URL-safe or unpadded value
fails the whole result. The phone refuses a `credentialId` that is not
standard padded base64 with `INVALID_PARAMS`.

Stored ids to bytes. The phone stores a passkey's id (`KeyEntity.keyId`) and
user id (`KeyEntity.userId`) as strings, URL-safe unpadded base64 for every
passkey it makes. `Fido2WireIds`
(`app/src/main/kotlin/com/automatethethings/xkey/protocol/Fido2WireIds.kt`)
is the one place the two methods convert them: a stored string that is
base64 in either alphabet, padded or not, maps to its decoded bytes, and any
other string to its UTF-8 bytes. The CTAP2 BLE path uses the same rule
(`Fido2WireIds.wireId`), so a passkey has one credential ID on every
transport. `local.signFido2Assertion` resolves the request's `credentialId`
once, to the single FIDO2 passkey for `rpId` with those bytes; every later
step (Keystore alias, counter, audit, log) uses the stored id. Two stored
passkeys with the same bytes answer `KEY_NOT_FOUND`, as neither is offered
over BLE.

`userVerificationRequired`. The phone reads a missing field as `true`, the
stricter reading.

Sharing policy (`KeyEntity.sharingPolicy`). `canShareKeyWithPeer` asks
`SharePermission.canShare` for both methods, which decides on the policy
`KeyPolicyStore.enforcedPolicy` returns:

| `SharingPolicyType` | Visible to the connected desktop |
|---------------------|----------------------------------|
| `PRIVATE` | Never |
| `ALL_PEERS` | Always |
| `SELECTED_PEERS` | Only if `KeySharingPolicyDao.isPeerGranted` finds a grant for the connected device's public key; refused when that key is unknown or its revocation is pending |

A desktop whose access to the passkey is still being withdrawn is refused under
every policy.

User check. Every assertion takes its own prompt, whether or not the desktop
requires verification. An approval cached by `SessionAuthManager` never skips
it. The passkey and the owner's settings (`uvPolicy`, default `REQUIRED`;
`strictUserVerification`, default `true`) choose the prompt:

| Case | Prompt | Flags |
|------|--------|-------|
| The Keystore key needs the user for every use (`KeystoreManager.isPerOperationKey`) | `requestCryptoSignatureOnTurn`: one prompt checks the user and authorizes the signature | UP and UV |
| Any other key, `uvPolicy` is `UserVerificationPolicy.DISABLED`, and verification is not required or `strictUserVerification` is off | `requestAccountChoice` with the single entry "Confirm": presence only | UP |
| Otherwise | `requestAuthentication` | UP and UV |

The authenticator data is 37 bytes: `SHA-256(rpId)` (32) `|| flags` (1)
`|| signCount` (4, big-endian). The signature is over
`authenticatorData || clientDataHash`, made with SHA256withECDSA, which
hashes it once (`ApprovedKey.signWebAuthn` passes it unhashed). AT is never
set.

The passkey provider serves the same passkeys, so every path takes the counter
from `PasskeySignCounter`. `next(credentialId)` holds a per-credential mutex
shared across the process, reads `keys.sign_count` and
`credential_metadata.sign_count`, and writes max + 1 to both before it returns
the value. The counter advances before signing, so a failed signature leaves a
gap and no value is signed twice. For a per-operation key it advances just
before the prompt shows, so declining that prompt leaves a gap too.

## Main flow

```mermaid
sequenceDiagram
    participant Desk as Paired desktop
    participant H as RequestHandler
    participant DB as Key and grant storage
    participant BL as BiometricActivityLauncher
    actor User
    participant KM as KeystoreManager

    Desk->>H: local.listFido2Credentials {rpId}
    H->>DB: getFido2ByRpId(rpId)
    H->>H: canShareKeyWithPeer per credential
    H-->>Desk: {credentials[]}

    Desk->>H: local.signFido2Assertion {credentialId, clientDataHash, rpId, userVerificationRequired}
    H->>DB: getFido2ByRpId(rpId)
    H->>H: Fido2WireIds.resolve, canShareKeyWithPeer
    alt per-operation key
        H->>H: UserVerificationCompliance.enforce
        H->>H: canShareKeyWithPeer again
        H->>DB: PasskeySignCounter.next (both stores)
        H->>KM: signApprovedOnTurn(authData || clientDataHash)
        KM->>BL: requestCryptoSignatureOnTurn
        User->>BL: biometric
    else any other key
        H->>BL: requestAuthentication, or requestAccountChoice for presence only
        User->>BL: approval
        H->>H: UserVerificationCompliance.enforce
        H->>H: canShareKeyWithPeer again
        H->>DB: PasskeySignCounter.next (both stores)
        H->>KM: signApproved(authData || clientDataHash)
    end
    H->>H: canShareKeyWithPeer again, before release
    H->>H: AuditLogger.logFido2Authentication
    H-->>Desk: {authenticatorData, signature, userHandle, signCount}
```

## Errors and refusals

| Condition | Outcome |
|-----------|---------|
| Missing params, `rpId`, `credentialId` or `clientDataHash`; `credentialId` empty or not standard padded base64 | `ErrorCodes.INVALID_PARAMS` (-32602) |
| No FIDO2 passkey of the requested `rpId` has that id, or its key is not in the Keystore | `ErrorCodes.KEY_NOT_FOUND` (-32000) |
| Sharing policy refuses this peer, before the prompt or after it | `ErrorCodes.OPERATION_DENIED` (-32011) (list omits the credential instead) |
| The passkey changed while the prompt was open | `ErrorCodes.OPERATION_DENIED` |
| No `BiometricActivityLauncher` is set | `ErrorCodes.OPERATION_DENIED`; nothing is signed and the counter does not move |
| The user cancels the prompt | `ErrorCodes.USER_CANCELLED` |
| Biometric lockout | `ErrorCodes.BIOMETRIC_LOCKOUT` |
| The prompt fails, or no biometric is enrolled | `ErrorCodes.BIOMETRIC_FAILED` (-32002) |
| UV required but not performed, with strict user verification on | `UserVerificationRequiredException` from `UserVerificationCompliance.enforce`, answered as `ErrorCodes.BIOMETRIC_FAILED` by [`UserVerificationWireError`](../../app/src/main/kotlin/com/automatethethings/xkey/protocol/UserVerificationWireError.kt) |
| The app is sealed | `ErrorCodes.OPERATION_DENIED` |
| Trusted computing requires attestation and the desktop is not onboarded | `ErrorCodes.DEVICE_ATTESTATION_REQUIRED` |

## CTAP2 over BLE

### Components

| Class | File | Role |
|-------|------|------|
| `FidoGattServer`, `BiometricFidoUserPrompt` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/FidoGattServer.kt` | The 0xFFFD GATT service; the phone's strong-biometric prompt (no device credential) |
| `FidoBleSession` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/FidoBleSession.kt` | One client's request loop: PING, MSG, CANCEL, KEEPALIVE |
| `FidoBle`, `FidoBleReassembler` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/FidoBleFraming.kt` | CMD/CONT framing |
| `Ctap2Requests` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/Ctap2Requests.kt` | Parses and validates the requests |
| `Ctap2Authenticator` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/Ctap2Authenticator.kt` | Serves the three commands: refuses, prompts, builds authenticator data |
| `AndroidFidoCredentialBackend` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/AndroidFidoCredentialBackend.kt` | Passkeys by sharing policy, `PasskeySignCounter`, Keystore signing and key creation |
| `FidoKeyRows` (`passkey`) | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/FidoKeyRows.kt` | Builds the `keys` row of a new passkey |
| `PendingKeyDeletions` | `app/src/main/kotlin/com/automatethethings/xkey/ble/fido/PendingKeyDeletions.kt` | Records Keystore keys that are left to delete |
| `CborEncoder.encode`, `CborDecoder` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/CborEncoder.kt` | Canonical CTAP2 CBOR; the decoder refuses indefinite lengths, tags, duplicate keys, trailing bytes, nesting over 8 and invalid UTF-8 |

### Commands

| Command | Behaviour |
|---------|-----------|
| authenticatorGetInfo (0x04) | versions `FIDO_2_0`; AAGUID all zeros (as the passkey provider); options `rk`, `up`, `uv` (a strong biometric is enrolled), `plat` false, no `clientPin`; maxMsgSize 1024; transports `ble`; algorithms ES256 |
| authenticatorGetAssertion (0x02) | the first stored passkey that the allowList names, or without an allowList the discoverable passkey the sharing policy shows; prompt; with several discoverable passkeys the owner then picks the account on the phone; counter from `PasskeySignCounter`; `authData \|\| clientDataHash` signed once with SHA256withECDSA in Keystore (never pre-hashed); returns credential, authData, signature, user id, and `userSelected` true when the owner picked the account |
| authenticatorMakeCredential (0x01) | ES256 only; prompt; a random 32-byte credential id; a new Keystore P-256 key (not auth-bound: the prompt gates every use), in StrongBox when available, else the TEE; stored as `ALL_PEERS` with sign count 0; attestation `none` with AT set |

The BLE client is not a paired desktop and has no Noise static key, so
`SharePermission.canShare(entity, null)` decides: `ALL_PEERS` passkeys are
offered, `PRIVATE` and `SELECTED_PEERS` never. Only ES256 passkeys whose
Keystore key exists are offered. A passkey made over BLE is stored as
`ALL_PEERS` so that client can use it again; paired desktops see it too.

Credential ids on the wire follow the `Fido2WireIds` rule in
[Wire methods served](#wire-methods-served). The stored id is never rewritten.

The policy is read again around every signature. A passkey that is gone or no
longer shared when signing starts answers CTAP2_ERR_NO_CREDENTIALS, before the
counter moves. One that changes later, up to the release of the signature,
answers CTAP2_ERR_OPERATION_DENIED.

Every GetAssertion and MakeCredential prompts on the phone, so UP and UV are
set only by a prompt the user passed. After it, a passkey whose Keystore key
needs the user for every use signs behind a second prompt bound to that
signature, and a time-window key whose window has closed prompts again. On a
locked phone each prompt shows over the lock screen, with a notification that opens
that request's own prompt and is taken down when it ends.

With no allowList and more than one discoverable passkey the policy shows
for the RP, one list screen follows the passed user check. It shows every
account, the newest passkey first, each named by display name and user name
("Alice (alice)") as plain text, with the RP as subtitle and a Cancel button. Cancel, back or dismissing the list declines
(CTAP2_ERR_OPERATION_DENIED). The list takes its turn in the same prompt queue
as every approval, shows over the lock screen with its own notification on a
locked phone, and goes away if the client cancels. It verifies nobody: the
usual user check prompt comes before it, so nobody sees the accounts who did
not pass that check.

MakeCredential writes the `keys` row and the `credential_metadata` row in one
transaction (`KeyDao.completePasskeyRegistration`). A failure or cancellation
before the commit writes neither row and deletes the new Keystore key; a key
that cannot be deleted is recorded in `PendingKeyDeletions` and tried again at a
later registration. A cancellation after the commit does not undo it. A
discoverable registration replaces the discoverable passkeys of the same
account (same `rpId` and user handle) that BLE clients can see.

While the app is sealed, every request answers CTAP2_ERR_OPERATION_DENIED
without a prompt.

The 0xFFFD service runs on its own GATT server beside the xkey service.
Control point writes, the fidoStatus subscription and both service values need
an encrypted, MITM-protected link, and fidoServiceRevisionBitfield accepts only
the FIDO2 revision.

fidoControlPointLength is per client: min(512, ATT MTU − 3), 20 until the
client negotiates a larger MTU; longer control point writes are refused.
Below API 33 every client shares fidoStatus's one value, so setting it and
the notify call run under one server-wide lock: a frame for one client is
never sent to another.
Every frame reaches the stack through one delivery path, and a frame leaves
the queue only once the stack reports it sent. A notify call the stack
refuses is tried again after 50 ms; a notification whose completion reports
a failure is sent again at once. After three attempts at one frame the
session closes and the connection is cancelled, so a client never gets a
message with a frame missing.
A request must arrive whole within 3 seconds of its first frame; otherwise
the client gets ERROR ERR_REQ_TIMEOUT, the partial message is dropped, and
the next command on the connection starts afresh.
Every outgoing message (MSG, PING, ERROR, KEEPALIVE) is queued whole under
one lock, and the keepalive is joined before the MSG response. A session stays
busy until its request has finished and cleaned up, so a MSG during a
cancelled request's unwind answers ERR_BUSY. It is free again just before the
response frames leave, so a client can send its next MSG as soon as it has
them. No private key leaves Keystore; the
response carries only the public COSE key and signatures.

### Refusals

| Condition | Status |
|-----------|--------|
| No passkey the policy shows matches | CTAP2_ERR_NO_CREDENTIALS (0x2E): before any prompt without `uv`, only after the user is verified with `uv` |
| User declines, cancels or is locked out | CTAP2_ERR_OPERATION_DENIED (0x27) |
| The prompt times out | CTAP2_ERR_USER_ACTION_TIMEOUT (0x2F) with `uv`, otherwise CTAP2_ERR_OPERATION_DENIED |
| `uv` requested while GetInfo reports `uv` false | CTAP2_ERR_INVALID_OPTION (0x2C), before any lookup or prompt |
| No prompt possible otherwise | CTAP2_ERR_OPERATION_DENIED: nothing shows a person is there |
| `pinUvAuthParam` present | no protocol is supported: CTAP1_ERR_INVALID_PARAMETER (0x02) with `pinUvAuthProtocol`, CTAP2_ERR_MISSING_PARAMETER (0x14) without it |
| MakeCredential with `enterpriseAttestation` | CTAP1_ERR_INVALID_PARAMETER |
| GetAssertion with `up` false, or with `rk` of either value | CTAP2_ERR_UNSUPPORTED_OPTION (0x2B) |
| MakeCredential with `up` false | CTAP2_ERR_INVALID_OPTION |
| MakeCredential without ES256 | CTAP2_ERR_UNSUPPORTED_ALGORITHM (0x26) |
| excludeList names a passkey the client may see | CTAP2_ERR_CREDENTIAL_EXCLUDED (0x19), after the prompt: whatever the user answered without `uv`, only once verified with `uv` |
| Malformed CBOR | CTAP2_ERR_INVALID_CBOR (0x12) |
| A value of the wrong type | CTAP2_ERR_CBOR_UNEXPECTED_TYPE (0x11) |
| A missing parameter | CTAP2_ERR_MISSING_PARAMETER (0x14) |
| Empty `rpId`; user handle empty or over 64 bytes; credential id empty or over 1023 bytes; clientDataHash not 32 bytes | CTAP2_ERR_INVALID_LENGTH (0x03) |
| MakeCredential refused by enterprise policy (`EnterprisePolicyGate`) | CTAP2_ERR_OPERATION_DENIED |
| The app is sealed | CTAP2_ERR_OPERATION_DENIED |
| Client sends CANCEL, even before the request starts | CTAP2_ERR_KEEPALIVE_CANCEL (0x2D), exactly one response per MSG |
| Client sends CANCEL in the middle of a message | The partial message is dropped and not answered; a request in flight is cancelled as above |
| Request fails unexpectedly | CTAP1_ERR_OTHER (0x7F) |
| Request frames stop before the message is whole (3 s) | ERROR ERR_REQ_TIMEOUT (0x05); the partial message is dropped |
| A reply frame is not delivered after three attempts | No more frames; the connection is cancelled |
| Several discoverable passkeys and the owner picks none (or cannot be asked) | CTAP2_ERR_OPERATION_DENIED, nothing signed |
| Per-operation passkey with no prompt, or its prompt declined | CTAP2_ERR_OPERATION_DENIED |
| Passkey no longer shared (or gone) once it has signed | CTAP2_ERR_OPERATION_DENIED, signature dropped |
| MSG while another, even a cancelled one still unwinding, is in flight | BLE ERROR frame (ERR_BUSY) |
| Client lets 96 notification frames queue unsent | BLE ERROR frame (ERR_OTHER), queue dropped, session closed |
| Any other command | CTAP1_ERR_INVALID_COMMAND (0x01) |

Not implemented: clientPin, authenticatorGetNextAssertion,
credential management, extensions, U2F, and silent (`up` false)
assertions.

### Conformance to CTAP 2.3

The reference is CTAP 2.3, Proposed Standard, 26 February 2026. This table
lists its rules for the commands and the transport the phone has. A feature
the phone does not have is not a difference. "Corrected" means the phone
answered otherwise before it was held to this edition; "open" means it still
does. Test classes are in
`app/src/test/kotlin/com/automatethethings/xkey/ble/fido/`.

authenticatorMakeCredential and authenticatorGetAssertion:

| Section | Rule | Phone | Test |
|---------|------|-------|------|
| 6.1.2, 6.2.2 | A `pinUvAuthParam` without its protocol lacks a parameter; with a protocol the authenticator does not support, the parameter is invalid | Corrected: answered CTAP2_ERR_PIN_AUTH_INVALID | `Ctap2RequestsTest`: `a makeCredential pinUvAuthParam is an invalid parameter, as no protocol is supported`, `a makeCredential pinUvAuthParam without its protocol is a missing parameter`, `a getAssertion pinUvAuthParam is an invalid parameter, as no protocol is supported`, `a getAssertion pinUvAuthParam without its protocol is a missing parameter` |
| 6.1.2 | The first supported algorithm of `pubKeyCredParams` is used; none supported is refused | Same | `Ctap2AuthenticatorTest`: `makeCredential without ES256 answers CTAP2_ERR_UNSUPPORTED_ALGORITHM` |
| 6.1.2, 6.2.2 | An option the authenticator does not know is treated as absent | Corrected: an unknown option whose value was no boolean was refused | `Ctap2RequestsTest`: `an option the phone does not know is treated as absent, whatever its value` |
| 6.1.2, 6.2.2 | `uv` true is an invalid option when the authenticator has no user verification ready | Corrected: looked up the passkeys first and answered 0x36 or 0x27 | `Ctap2AuthenticatorTest`: `required user verification getInfo does not offer answers CTAP2_ERR_INVALID_OPTION at once` |
| 6.1.2 | `up` false is an invalid option | Same | `Ctap2AuthenticatorTest`: `makeCredential with up false answers CTAP2_ERR_INVALID_OPTION` |
| 6.1.2 | Without `rk`, or with `rk` false, the credential is not discoverable | Same | `Ctap2AuthenticatorTest`: `makeCredential without rk makes a non-discoverable credential` |
| 6.1.2 | `enterpriseAttestation` is an invalid parameter for an authenticator without that feature | Corrected: was ignored | `Ctap2AuthenticatorTest`: `enterpriseAttestation answers CTAP1_ERR_INVALID_PARAMETER without a prompt` |
| 6.1.2 | Without a token, and without the `makeCredUvNotRqd` option in GetInfo, an authenticator with user verification refuses a request that does not set `uv` | Open: the phone verifies the user all the same and creates the passkey. Conformance needs either a new GetInfo option or a refusal of clients the phone serves today; it belongs with the PIN/UV token | none |
| 6.1.2 | A credential the excludeList names is reported after the user was asked, whatever they answered; if verification is required, only after it | Corrected: a refusal hid it | `Ctap2AuthenticatorTest`: `an excluded credential is named even if the user declines, unless verification was required` |
| 6.1.2 | A resident registration replaces the credential of the same RP and user | Same | `AndroidFidoCredentialBackendTest`: `a repeated resident registration replaces the client's discoverable passkey for that user` |
| 6.2.2 | `rk` in an assertion is an unsupported option | Corrected: was ignored | `Ctap2AuthenticatorTest`: `getAssertion with rk answers CTAP2_ERR_UNSUPPORTED_OPTION whatever its value` |
| 6.2.2 | `up` false signs without asking the user | Open: refused with CTAP2_ERR_UNSUPPORTED_OPTION. Every assertion asks the user on the phone by design; a silent one changes that rule and the prompt of a key bound to the user | `Ctap2AuthenticatorTest` holds the refusal: `a silent assertion with up false is refused` |
| 6.2.2 | Required verification comes before the answer that no credential exists | Corrected: answered before the prompt | `Ctap2AuthenticatorTest`: `a client that requires verification learns of no credentials only after it` |
| 6.2.2 | With several discoverable credentials an authenticator with a display asks for consent, then shows the accounts | Corrected: showed the accounts first | `Ctap2AuthenticatorTest`: `the owner approves before the accounts are shown` |
| 6.2.2 | The accounts are ordered by creation, the newest first | Corrected: were in storage order | `AndroidFidoCredentialBackendTest`: `the account chooser shows the newest passkey first and the pick is the account shown there` |
| 6.2.2 | `userSelected` is true when the user chose the account on the authenticator | Corrected: was absent | `Ctap2AuthenticatorTest`: `userSelected is true after a choice on the phone and absent without one` |

authenticatorGetInfo:

| Section | Rule | Phone | Test |
|---------|------|-------|------|
| 6.4 | `versions` names only what the authenticator supports in full | Same: `FIDO_2_0` and nothing else | `Ctap2AuthenticatorTest`: `getInfo names FIDO_2_0 and no other version` |
| 6.4 | `versions` and `aaguid` are present; options, message size, transports and algorithms report what the authenticator does | Same | `Ctap2AuthenticatorTest`: `getInfo reports FIDO_2_0, the AAGUID, options, message size and BLE transport` |
| 6.4 | `uv` is false when user verification exists but is not set up | Same | `Ctap2AuthenticatorTest`: `getInfo reports uv false when the phone cannot verify the user` |

Message encoding:

| Section | Rule | Phone | Test |
|---------|------|-------|------|
| 8 | What the authenticator sends is canonical CBOR: shortest integers, sorted keys | Same | `CborCodecTest`: `integers encode in their shortest form`, `map keys are sorted in CTAP2 canonical order` |
| 8 | Definite lengths, no duplicate keys | Same: refused in a request | `CborCodecTest`: `decode refuses truncated input, trailing bytes and indefinite lengths`; `Ctap2MalformedMessageTest`: `a duplicate map key answers ERR_INVALID_CBOR and the session serves the next request` |
| 8 | At least four levels of nesting are understood | Same: eight | `CborCodecTest`: `decode refuses nesting deeper than the limit` |

The phone is more lenient than the recommendation of section 8 in one place,
which is no difference: it accepts a request whose integers are not in their
shortest form or whose keys are not sorted.

Status codes:

| Section | Rule | Phone | Test |
|---------|------|-------|------|
| 8.1 | An unknown command answers CTAP1_ERR_INVALID_COMMAND | Same | `Ctap2AuthenticatorTest`: `an unknown command answers CTAP1_ERR_INVALID_COMMAND` |
| 8.2, 6.1.2, 6.2.2 | A required verification that times out is CTAP2_ERR_USER_ACTION_TIMEOUT; an approval that does not come is CTAP2_ERR_OPERATION_DENIED | Corrected: both answered CTAP2_ERR_OPERATION_DENIED | `Ctap2AuthenticatorTest`: `a required verification that times out answers CTAP2_ERR_USER_ACTION_TIMEOUT, an approval CTAP2_ERR_OPERATION_DENIED`; `BiometricFidoUserPromptTest`: `a prompt nobody answers is timed out, any other failure is declined` |
| 8.2, 6.1.2, 6.2.2 | A verification that is offered and then fails is CTAP2_ERR_OPERATION_DENIED where no PIN can take its place | Corrected: answered 0x36, which asks for a PIN or token | `Ctap2AuthenticatorTest`: `required user verification the phone cannot perform answers CTAP2_ERR_OPERATION_DENIED` |

Bluetooth framing:

| Section | Rule | Phone | Test |
|---------|------|-------|------|
| 11.4.4 | A message is one CMD frame and CONT frames whose SEQ runs 0 to 0x7F and wraps; each frame fits the negotiated length | Same | `FidoBleFramingTest`: `a long message is a CMD frame and CONT frames with rising sequence numbers`, `the sequence number wraps from 0x7F to 0`; `FidoBleSessionTest`: `MSG is answered with the authenticator's response in frames of the notification size` |
| 11.4.4 | Framing faults answer ERROR with the code of the fault | Same | `FidoBleSessionTest`: `a framing error answers an ERROR frame with its code`, `an unknown command answers ERR_INVALID_CMD`, `an incomplete request times out with ERR_REQ_TIMEOUT and the next command on the connection runs`, `a second MSG while one is pending answers ERR_BUSY` |
| 11.4.5.1 | The FIDO Service's characteristics have fixed UUIDs | Corrected: had others, so no client of the standard could find them | `FidoBleFramingTest`: `the FIDO service and its characteristics have the UUIDs the standard gives` |
| 11.4.5.1 | The control point length is 20 to 512; the client selects a revision the bit field offers | Same | `FidoGattServerTest`: `the control point length and the FIDO2-only revision are readable`, `the control point length follows the MTU this client negotiated`, `a revision other than FIDO2 is refused` |
| 11.4.5.2 | The peripheral also has the Device Information Service | Open: it has none. It needs a second GATT service and a decision on which facts about the phone it may show | none |
| 11.4.8 | CANCEL stops the request in flight, which answers CTAP2_ERR_KEEPALIVE_CANCEL | Same | `FidoBleSessionTest`: `CANCEL stops the pending request, which answers CTAP2_ERR_KEEPALIVE_CANCEL`, `CANCEL with no request pending sends nothing` |
| 11.4.8 | CANCEL may come at any time and is not answered itself | Corrected: in the middle of a message it was a sequence error | `FidoBleFramingTest`: `a CANCEL frame in the middle of a message drops the message and is no error`; `FidoBleSessionTest`: `CANCEL in the middle of a message drops it unanswered and the next command runs`, `CANCEL in the middle of another message still stops the pending request` |
| 11.4.9 | KEEPALIVE goes out at least every 500 ms and says UP_NEEDED only while the authenticator waits for the user | Corrected for a registration, which reported UP_NEEDED after the approval too. Open for an assertion: while the passkey signs, the phone still reports UP_NEEDED, as the key may ask for a prompt of its own. Knowing when needs the shared prompt queue to report its turn | `FidoBleSessionTest`: `KEEPALIVE frames report PROCESSING before and after the wait for the user`; `Ctap2AuthenticatorTest`: `a registration no longer waits for the user once they approved` |

The sharing policy decides which passkeys these rules see: one it hides from a
BLE client is neither offered nor reported as excluded.

## Tests

| Test | Covers |
|------|--------|
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/FidoBleFramingTest.kt` | Fragment and reassembly, SEQ wrap, every framing fault |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/CborCodecTest.kt` | Canonical encoding, decoding, every decoder refusal |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/Ctap2AuthenticatorTest.kt` | The three commands end to end over CBOR bytes with a fake backend, signature verified, counter, the owner's account choice, every refusal including UV |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/FidoBleSessionTest.kt` | PING, MSG, keepalive, CANCEL (also before start), handler failure, BUSY, framing errors, the reassembly timeout and the command after it, close |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/Ctap2BleClientRoundTripTest.kt` | A CTAP2 BLE client writing 20-byte frames, skipping KEEPALIVE and reassembling responses, over the real session, authenticator and backend with in-memory database and Keystore fakes: GetInfo, MakeCredential's attested credential data and P-256 COSE key, a credential ID equal to the listed wire ID, allowList and discoverable assertions verified with the COSE key on the counter the JSON-RPC path continues, a declined or impossible prompt signing nothing, multi-frame requests and responses, and a next request written as soon as a response arrives over a slow notify queue being served rather than refused ERR_BUSY |
| `app/src/androidTest/kotlin/com/automatethethings/xkey/ble/fido/Ctap2KeystoreRoundTripTest.kt` | MakeCredential then allowList and discoverable GetAssertion through the authenticator and backend on the app database and AndroidKeyStore with an approving prompt fake: the stored key matches the COSE key, each signature verifies with it, the counter rises |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/AndroidFidoCredentialBackendTest.kt` | Sharing policy on list and sign, shared counter, one Keystore signature over unhashed data, per-operation passkeys, account names and their order in the chooser, rollback of a failed MakeCredential |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/BiometricFidoUserPromptTest.kt` | `uv` only with a strong biometric; a timeout told apart from a refusal; both prompts over the lock screen with their own notification; the account chooser as one list call |
| `app/src/test/kotlin/com/automatethethings/xkey/ui/TransparentBiometricActivityAccountChoiceTest.kt` | The account list: every account in order as plain text under the RP, a tap answers its index, Cancel and back answer none, over the lock screen, taken down when its caller is cancelled |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/FidoGattServerTest.kt` | Control point write to fidoStatus notification, permissions, revision, MTU, subscription, the bounded queue, no cross-client frame below API 33, a refused or failed notification sent again and the connection ended after three attempts |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/FidoGattCtap2ClientTest.kt` | A CTAP2 BLE client through the GATT callbacks, writing fidoControlPoint and reading fidoStatus notifications, over the real GATT server, session, authenticator and backend with in-memory database and Keystore fakes: MakeCredential then allowList and discoverable GetAssertion at 20-byte frames with KEEPALIVE UP_NEEDED during the prompt, the same at the 182-byte control point length after an MTU of 185 with a multi-frame reply, CANCEL during MakeCredential and GetAssertion answering KEEPALIVE_CANCEL once with no row, key or signature left, and ERR_INVALID_SEQ, ERR_INVALID_LEN, ERR_INVALID_CMD and CTAP1_ERR_INVALID_COMMAND each followed by a served request |
| `app/src/androidTest/kotlin/com/automatethethings/xkey/protocol/RequestHandlerFido2AndCosignTest.kt` | Discovery metadata, sharing policies, rpId scoping, verifiable assertion, counter persistence, every refusal; every listing assertion goes through one wire-ID helper (`listsCredential`/`listedEntry`) that encodes the stored id |
| `app/src/androidTest/kotlin/com/automatethethings/xkey/e2e/ProtocolIntegrationTest.kt` | `local.listFido2Credentials` end to end |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/ProtocolConstantsTest.kt` | Method name constants |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/UserVerificationWireErrorTest.kt` | Missing user verification answers `BIOMETRIC_FAILED` on both methods |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/Fido2WireEncodingTest.kt` | Listed `credentialId` and `userId` decode as standard padded base64 to the stored bytes, a non-base64 stored id as its UTF-8 bytes; the listed id signs and `userHandle` decodes the same way; a non-standard id answers `INVALID_PARAMS`, an unknown one `KEY_NOT_FOUND`; the raw stored id and an id two passkeys share do not sign; a passkey of another `rpId` and a non-FIDO2 key with the same bytes answer `KEY_NOT_FOUND`; a source scan keeps the device test's listing reads in its wire-ID helpers |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/Fido2AssertionUserCheckTest.kt` | Every assertion prompts, also inside an approved session; presence only with verification turned off; the key-bound prompt; a cancelled prompt or no launcher signs nothing |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/Fido2AssertionUserCheckBypassTest.kt` | A source scan: flags, enforcement, prompts and signing of an assertion happen in one function, which reads no cached approval |
| `app/src/test/kotlin/com/automatethethings/xkey/protocol/PostPromptSharingRecheckTest.kt` | A passkey made private, or whose grant is withdrawn, while the prompt is open is refused |
| `app/src/test/kotlin/com/automatethethings/xkey/credential/PasskeySignCounterTest.kt` | The counter rises across both paths and concurrent use, writes both stores, continues from the larger value |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/Ctap2RequestsTest.kt` | Each field of both requests: missing, wrong type, invalid length, ignored unknown keys |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/Ctap2RequestValidationTest.kt` | A malformed request is refused before any prompt or lookup |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/Ctap2MalformedMessageTest.kt` | Malformed CBOR answers CTAP2_ERR_INVALID_CBOR and the session serves the next request |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/FidoGattServerLifecycleTest.kt` | A stop or destroy during start leaves no server open |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/FidoGattServerSealTest.kt` | A sealed app denies each request without a prompt |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/PasskeyReplacedWhileSigningTest.kt` | A passkey recreated while its assertion waits yields no assertion |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/IncompleteRegistrationTest.kt` | A registration that stops part way leaves no visible row |
| `app/src/test/kotlin/com/automatethethings/xkey/ble/fido/PendingKeyDeletionsTest.kt` | Recorded deletions survive a new instance and go once forgotten |

## Related features

- [passkey-provider](../passkey-provider/architecture.md): how passkeys are created on the phone
- [key-sharing](../key-sharing/architecture.md): per-key sharing policies
- [fido2-built-in-uv](../fido2-built-in-uv/architecture.md): `local.verifyUser` for the desktop's pinUvAuthToken
- [user-verification](../user-verification/architecture.md): how the service raises the biometric prompt
- [noise-pairing](../noise-pairing/architecture.md), [ble-transport](../ble-transport/architecture.md): the session the RPCs travel on
