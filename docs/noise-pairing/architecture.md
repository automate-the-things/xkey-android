# Noise pairing architecture

> **Status: NORMATIVE** · Scope: Noise pairing and message framing · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
>
> How xKey runs the Noise_XX handshake, frames its JSON-RPC messages and pairs with a desktop. The wire shapes and handshake constants are in go-xkms `pkg/pairingproto`; go-xkey `pkg/pairing` is the desktop side that uses them.

The same responder code runs on every transport. BLE drives it from
`ble/GattServer.kt`; USB and TCP drive it from
`transport/StreamPairingSession.kt`. Both use `ble/NoiseSession.kt` for the
cryptography and `protocol/Handler.kt` (`RequestHandler`) for the methods.
Paths in this document are relative to
`app/src/main/kotlin/com/automatethethings/xkey/`.

## Identity exchange

Before the handshake the desktop sends a 33-byte identity message: a version
byte `0x01` followed by its 32-byte X25519 static public key. The phone looks
the key up in `PairedDeviceRepository`.

- If the desktop is paired and its record holds a `deviceFingerprint` of 64
  hex characters, the phone answers `0x01` followed by that fingerprint. Both sides then set
  the Noise prologue to
  `SHA256(desktop_public_key || fingerprint || "xkey-v1")`.
- Otherwise the phone answers the single byte `0x00` and the prologue stays
  empty.

The fingerprint is the SHA-256 of the SPKI of the phone's own attested leaf
certificate. The phone stores it in the desktop's record when that paired
desktop calls `local.attestDevice` with `purpose` `pair`; see
[device-attestation](../device-attestation/architecture.md).

A first message that is not 33 bytes, or does not start with `0x01`, is
treated as handshake message 1 with an empty prologue. Older desktops that
skip the identity step still connect.

## Handshake

xKey is the Noise responder; the desktop is the initiator. The protocol name
is `Noise_XX_25519_ChaChaPoly_SHA256`:

| Component | Algorithm |
|-----------|-----------|
| Key exchange | X25519 |
| AEAD | ChaCha20-Poly1305 |
| Hash | SHA-256 |
| Pattern | XX (both static keys travel encrypted) |

```mermaid
sequenceDiagram
    participant I as Desktop (Initiator)
    participant R as xKey (Responder)

    Note over I,R: Both sides initialize:<br/>h = "Noise_XX_25519_ChaChaPoly_SHA256" (32 bytes)<br/>ck = h<br/>MixHash(prologue)

    I->>R: Message 1: e (32 bytes)
    Note over I: Generate ephemeral X25519 key pair<br/>Send ephemeral public key

    Note over R: MixHash(remote_e)<br/>MixHash(empty_payload)<br/>Generate ephemeral key pair<br/>MixHash(local_e)<br/>MixKey(DH(e, re)) -- ee<br/>EncryptAndHash(static_public_key) -- s<br/>MixKey(DH(s, re)) -- es<br/>EncryptAndHash(empty_payload)

    R->>I: Message 2: e || enc(s) || enc(payload) (96 bytes)
    Note over R: 32B ephemeral + 48B encrypted static + 16B encrypted empty

    Note over I: MixHash(remote_e)<br/>MixKey(DH(e, re)) -- ee<br/>DecryptAndHash(encrypted_s)<br/>MixKey(DH(e, rs)) -- es<br/>DecryptAndHash(empty_payload)

    I->>R: Message 3: enc(s) || enc(payload) (64 bytes)
    Note over I: 48B encrypted static + 16B encrypted empty

    Note over R: DecryptAndHash(encrypted_s)<br/>MixKey(DH(e, rs)) -- se<br/>DecryptAndHash(empty_payload)<br/>Split into transport keys

    Note over I,R: Handshake complete<br/>Responder: sendKey = k2, recvKey = k1<br/>Initiator: sendKey = k1, recvKey = k2
```

The phone refuses a message 3 shorter than 64 bytes. On USB and TCP the
handshake must finish within 10 seconds (`HANDSHAKE_TIMEOUT_MS`).

### Static key storage

The phone generates its X25519 static key pair once and keeps it in the
`EncryptedSharedPreferences` file `xkey_noise_keys` (values AES-256-GCM,
names AES-256-SIV, under an Android Keystore master key). The private and
public keys are stored as base64 of the raw 32 bytes. `NoiseSession` also
reads an older PKCS#8 / X.509 encoding, strips it to the raw key and saves
that. If the store cannot be opened, holds only part of the pair or cannot be
written, `NoiseSession` throws `NoiseException` and the session is refused. The
desktop keeps its own static key; go-xkms decides where.

### Transport encryption

After message 3 every frame is ChaCha20-Poly1305 under the split keys. The
responder sends with `k2` and receives with `k1`.

Each direction has its own 64-bit counter starting at 0. The 96-bit nonce is
four zero bytes followed by the counter in little-endian:

```
[4 bytes: 0x00000000] [8 bytes: little-endian counter]
```

As in the Noise framework's DecryptWithAd, `NoiseSession.decrypt` moves the
receive counter only when a frame decrypts. Both transports end the
connection when a frame fails to decrypt. The counter value 2^64-1 is reserved: a
session whose send or receive counter reaches it throws `NoiseException`
instead of encrypting or decrypting.

## Pairing confirmation

A completed handshake proves the desktop holds its static key. It does not
make the desktop trusted. That is the job of `pairing.confirm`.

```mermaid
sequenceDiagram
    participant D as Desktop
    participant S as GattServer / StreamPairingSession
    participant UI as Pairing dialog
    participant PR as PairedDeviceRepository

    D->>S: Identity message, then Noise_XX messages 1-3
    alt Desktop already paired
        Note over S: Session confirmed at once
    else New desktop
        D->>S: pairing.confirm {deviceName, publicKeyHex}
        S->>S: publicKeyHex must equal the handshake's static key
        S->>UI: onPairingConfirmationRequired(name, key prefix, SAS)
        UI-->>S: approve / deny
        alt Approved
            S->>PR: addDevice(publicKeyHex, deviceName)
            Note over S: GattServer only: AuditLogger.logPairingApproved()
            S-->>D: {confirmed: true, deviceName: <phone model>}
        else Denied
            Note over S: GattServer only: AuditLogger.logPairingDenied()
            S-->>D: error -32017 PAIRING_REJECTED
            Note over S: Disconnect
        end
    end
```

The rules the code enforces:

- The peer's identity comes from the Noise transcript, never from the
  request. A `pairing.confirm` whose `publicKeyHex` differs from the
  handshake's static key is refused with `-32017`.
- Over Bluetooth the audit log gets a row for each approved and each denied
  pairing; a key that differs is a denied row with the reason
  `public_key_mismatch`. `StreamPairingSession`, which serves USB and TCP,
  writes none of these rows. There the audit log gets a denied row only when
  `ble/NewDevicePairingGate.kt` refuses a new desktop.
- On a session that is already confirmed, `pairing.confirm` succeeds without
  this check and changes nothing.
- With trusted computing on and `trustNewDevices` off, or when the settings
  cannot be read, a new desktop is refused with `-32017` before any dialog, on
  every transport; see
  [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md).
- The dialog shows the desktop's name, the first 16 hex characters of its
  static key and the short authentication string, the `NNNN-NNNN-NNNN`
  code the desktop prints during `xkey device pair`
  (`AttestTranscript.shortAuthString` over the session's channel binding).
  The user approves only when the two codes match. With no session to derive
  the code from, no dialog to ask, or no paired-device store, pairing is
  refused with `-32017`.
- Until the session is confirmed, every other request is answered with
  `-32043` `PAIRING_REQUIRED` ("Device is not paired; send pairing.confirm
  first").
- An approval that arrives after the session was revoked or replaced gets no
  answer and leaves no record.

The transports differ in these points:

- BLE records the desktop's Bluetooth address with `addDevice`. It
  disconnects 500 ms after a rejection, so the answer can be sent first.
- USB and TCP allow one `pairing.confirm` per connection. One that does not
  confirm the desktop closes the connection after the answer. A connection
  on which none arrives within 60 seconds (`CONFIRM_TIMEOUT_MS`) is closed.
- USB and TCP disconnect a desktop that sends more than 16 frames
  (`FRAME_BUFFER`) ahead of the request being answered.

Paired desktops are listed in `ui/PairedDevicesActivity.kt`; one desktop's
details, including unpairing, are in `ui/DeviceDetailActivity.kt`.

## Message format

Requests and responses are JSON-RPC 2.0 style objects:

```json
{
    "id": 1,
    "generation": 7,
    "method": "local.sign",
    "params": { ... }
}
```

```json
{ "id": 1, "generation": 7, "result": { ... } }
```

```json
{ "id": 1, "generation": 7, "error": { "code": -32000, "message": "Key not found" } }
```

`generation` is the desktop's uint64 request generation. The phone copies it
into the response and never interprets it; see
[request-generation-echo](../request-generation-echo/architecture.md).

### Methods

`RequestHandler` holds the method table. The base, unprefixed methods are
`ping`, `getInfo`, `generateKey`, `sign`, `loadKey`, `deleteKey` and
`listKeys`. The `local.*` key methods are:

| Method | Description | Main parameters |
|--------|-------------|-----------------|
| `local.generateKey` | Generate a key (Keystore; software when `exportable`, or for ML-DSA as `keyBacking` says) | `keyId`, `algorithm`, `keyType` (derived from `algorithm` when absent), `label` (default `keyId`), `keySizeBits`, `requireUserVerification` (default true), `preferStrongBox` (default true), `shareable` (default false), `exportable` (default false), `keyBacking` (ML-DSA only: `hardware` or `software`) |
| `local.sign` | Sign data | `keyId`, `data` (base64), optional `algorithm`, `userVerificationRequired` (default true) |
| `local.getPublicKey` | Public key as `der`, `pem`, `ssh` or `cose` | `keyId`, `format` (default `der`) |
| `local.getKeyInfo` | Metadata for one key | `keyId` |
| `local.deleteKey` | Delete a key | `keyId` |
| `local.listKeys` | List managed keys | optional filters `keyType`, `source` |
| `local.setKeyPolicy` | Change a key's sharing policy; widening to all peers needs approval on the phone | `keyId`, `shareable` |
| `local.setPolicy` | Push a signed enterprise policy | see [enterprise-policy](../enterprise-policy/) |
| `local.symmetricEncrypt` | AES-GCM encrypt | `keyId`, `plaintext` (`data` is also accepted), optional `aad` |
| `local.symmetricDecrypt` | AES-GCM decrypt | `keyId`, `ciphertext` (`data` is also accepted), optional `aad` |
| `local.ecdh` | ECDH key agreement | `keyId`, `peerPublicKey` |
| `local.hmac` | HMAC | `keyId`, `data` |
| `local.decrypt` | RSA-OAEP decrypt | `keyId`, `ciphertext` |
| `local.getCapabilities` | Device capabilities | none |
| `local.attestKey` | Key attestation | `keyId`, `nonce` |
| `local.attestDevice` | Device attestation | `protocolVersion` (2), `nonce`, `purpose` (`pair` or `reattest`) |
| `local.verifyUser` | Ask the user to verify on the phone | see [user-verification](../user-verification/) |

`local.generateKey` returns `keyId`, `publicKeyDer` (omitted for symmetric
and exportable keys), optional `publicKeyCose`, `algorithm`, `keySizeBits` and
a `securityLevel` of `software`, `strongbox` or `tee`.

The table also routes the OATH, PIN, PIV, FIDO2, sync, backup, key-sharing,
co-signing and device-enrollment families. Their own docs cover them. The
five TCG TPM methods (`local.getTCGCSRIDevID`, `local.activateCredential`,
`local.getAttestationQuote`, `local.getIAKPublicKey`,
`local.storeEnrollmentCerts`) are refused with
`-32036` `NOT_APPLICABLE`, because a phone has no TPM. An unknown method gets `-32601`.

### Error codes

`ErrorCodes` in `protocol/Messages.kt` holds the codes. The JSON-RPC ones are
`-32700` parse error, `-32600` invalid request, `-32601` method not found,
`-32602` invalid params and `-32603` internal error. The xKey ones used most
on this path:

| Code | Name |
|------|------|
| -32000 | `KEY_NOT_FOUND` |
| -32001 | `USER_CANCELLED` |
| -32002 | `BIOMETRIC_FAILED` |
| -32017 | `PAIRING_REJECTED` |
| -32035 | `FEATURE_UNAVAILABLE` |
| -32042 | `BIOMETRIC_LOCKOUT` |
| -32043 | `PAIRING_REQUIRED` |
| -32055 | `KEY_GENERATION_FAILED` |
| -32056 | `SIGNING_FAILED` |
| -32058 | `STRONGBOX_UNAVAILABLE` |

## Components

| Component | File | Responsibility |
|-----------|------|----------------|
| `NoiseSession` | `ble/NoiseSession.kt` | Noise_XX handshake, static key storage, transport encryption |
| `GattServer` | `ble/GattServer.kt` | BLE responder: identity exchange, handshake, `pairing.confirm` |
| `StreamPairingSession` | `transport/StreamPairingSession.kt` | The same responder for USB and TCP |
| `RequestHandler` | `protocol/Handler.kt` | Method table and error mapping |
| `MethodNames`, `ErrorCodes` | `protocol/Messages.kt` | Method names, request and response types, error codes |
| `Fragmenter`, `FragmentReassembler` | `ble/FragmentReassembler.kt` | Split messages to fit the BLE MTU and rebuild them |
| `BidirectionalMessageRouter` | `remote/BidirectionalMessageRouter.kt` | Passes the desktop's requests to `RequestHandler` and matches its responses to the phone's `remote.*` requests |
| `PairedDeviceRepository` | `settings/PairedDeviceRepository.kt` | Paired desktops and their fingerprints |
