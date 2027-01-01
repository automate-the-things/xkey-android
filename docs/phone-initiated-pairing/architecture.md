# Phone-initiated pairing sessions architecture

> **Status: NORMATIVE** · Scope: the BLE sessions the phone opens to a desktop · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> The sessions the phone opens to a desktop over BLE, and how the phone answers the desktop's `local.attestDevice` on them.

## Summary

Normally the desktop connects to the phone (BLE GATT server, TCP, USB). The
phone can also dial out: `BleClient` is a BLE central that connects to a
desktop's xKey GATT service and runs the Noise XX handshake as the initiator.
The desktop sends `local.attestDevice` as soon as it reads Noise message 3 and
drops a session that cannot answer it. `BleClient` therefore answers inbound
requests through a `PhoneInitiatedRequestHandler`, which `XKeyGattService`
backs with the same `RequestHandler` every transport uses, bound to this
session's Noise keys. Only `local.attestDevice` is served on such a session.

Before the phone trusts such a session it shows the user the short
authentication string (SAS) derived from the session binding. The desktop
derives the same code from the same transcript. The phone waits for Allow.
Showing the SAS sends nothing on the wire; Deny, or no one to ask, refuses the
session.

A connection to a desktop that is not in the paired-device store is a
first-time pairing. `BleClient` asks `NewDevicePairingGate` about it before it
sends anything (see
[trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md)).

The one caller is device re-attestation in `DeviceDetailActivity`. It first asks
the phone's own records whether the desktop can be checked at all
(`AttestationHelper.refusalFor`); if not, it shows the reason and opens no
session. Otherwise, when the desktop is not already connected and its BLE
address is stored, the phone opens a session, checks the desktop with
`AttestationHelper.checkDesktop` and disconnects. The check asks for a TPM quote with `remote.getAttestationQuote`
and verifies it under the attestation key the desktop enrolled with, exactly as
for a desktop that is already connected. What it needs, its three outcomes and
what each stores are described in
[trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md#the-later-check).
A desktop it cannot check because no attestation key is stored for it has to
enroll again: unpair it, then pair it again over Bluetooth.

## Components

Paths are relative to `app/src/main/kotlin/com/automatethethings/xkey/`.

| Component | File | Role |
|-----------|------|------|
| `BleClient` | `ble/BleClient.kt` | BLE central: `connect(address, localStaticKey, expectedRemoteKey)`, `sendRequest`, `disconnect`; `refusesFirstTimePairing` asks the gate; `performHandshake` sends the identity message and Noise msg1, checks the remote static key from msg2 against `expectedRemoteKey`, then `finalizeHandshake` and msg3 under `writeMutex`; `confirmShortAuthString` shows the SAS (`shortAuthStringFor`) through its `PairingConfirmationCallback` and marks the session trusted only on Allow; `dispatchInboundRequest` answers the desktop's requests once the SAS is confirmed |
| `NoiseInitiatorSession` | same file | Initiator Noise state: `createIdentityMessage`, `processIdentityAck`, `createHandshakeMessage1`, `processHandshakeMessage2`, `createHandshakeMessage3`, `finalizeHandshake`, `getRemoteStaticKey` |
| `PhoneInitiatedRequestHandler` | same file | `handle(request, binding, peerPublicKeyHex)` |
| `BleClientException` | same file | Connection, handshake and SAS failures |
| `NoiseInitiatorSession.sessionBinding` | `ble/SessionBindings.kt` | The static keys and prologue `local.attestDevice` and the SAS bind to |
| `PairingConfirmationCallback` | `ble/PairingConfirmationCallback.kt` | The SAS confirmation, shared with the sessions the phone accepts |
| `NewDevicePairingGate` | `ble/NewDevicePairingGate.kt` | `refuses`: whether a first-time pairing is refused: trusted computing is on with `trustNewDevices` off, or the settings cannot be read |
| `XKeyGattService.phoneInitiatedRequestHandler` | `ble/XKeyGattService.kt` | Returns a `PhoneInitiatedRequestHandler` over `RequestHandler.handleRawRequest(data, binding, peerPublicKeyHex)`; null until the `RequestHandler` exists |
| `RequestHandler.handleRawRequest` (3-argument form) | `protocol/Handler.kt` | Runs the request under a `CallerSession` with `served = false`, so attestation reads this session's binding and peer |
| `DeviceDetailActivity.requestReattest` / `startReattest` / `initiatePhoneConnection` / `sasConfirmation` | `ui/DeviceDetailActivity.kt` | The re-attest entry point, which shows a refusal from the phone's own records before it looks for a session; the choice between the session there is and a new one; the call that opens the session; and the SAS dialog it passes (`pairing_dialog_message_sas`, the text the accepted sessions show) |
| `AttestationHelper.refusalFor` | `protocol/AttestationHelper.kt` | Why the phone's own records already rule out a check, or null when the desktop can be asked. It needs no session |
| `AttestationHelper.checkDesktop` | `protocol/AttestationHelper.kt` | The later check of an enrolled desktop: `Verified`, `NotVerified` with its reason, or `Failure`. It reaches the desktop through the requester it is given; `AttestationHelper.requesterFor(client)` is the one for an open `BleClient` |
| `DeviceDetailActivity.showDesktopCheckResult` | `ui/DeviceDetailActivity.kt` | Shows the outcome, the same way for this session and for one the desktop opened |

## Wire methods and Android entry points

- Entry point: the "Re-attest Now" button on a paired device's detail screen
  (`DeviceDetailActivity.requestReattest`). A desktop that the phone's own
  records rule out (for example not enrolled, or a server is configured) gets
  its reason shown at once: no session, no advertising and no instructions,
  also when the service is not running or no BLE address is stored. Records that
  cannot be read are shown as such in the same way. If the desktop is the one
  already connected to the phone, the phone asks over that session instead
  (`XKeyGattService.requestDeviceAttestation`).
- With no stored BLE address, or when `connect` fails, the screen starts
  advertising if it is off and shows instructions for connecting from the
  desktop. When `XKeyGattService` is not bound it says the service is not
  running.
- The BLE address (`PairedDeviceData.bleAddress`) is stored by a pairing over
  BLE. A pairing over TCP or USB stores a record without one.
- Served to the desktop: `local.attestDevice` only (see
  [device-attestation](../device-attestation/architecture.md)).
- Sent by the phone in the re-attest flow: `remote.getAttestationQuote`.

## Main flow

```mermaid
sequenceDiagram
    actor User
    participant DDA as DeviceDetailActivity
    participant BC as BleClient
    participant Desk as Desktop GATT server
    participant Svc as XKeyGattService
    participant RH as RequestHandler
    participant AH as AttestationHelper

    User->>DDA: Re-attest
    DDA->>AH: refusalFor(publicKeyHex)
    AH-->>DDA: null (a refusal is shown and ends here)
    DDA->>BC: BleClient(context, phoneInitiatedRequestHandler(), sasConfirmation(), newDevicePairingGate)
    DDA->>BC: connect(bleAddress, privateKey, expectedRemoteKey)
    BC->>BC: desktop not in the paired-device store: ask NewDevicePairingGate
    BC->>Desk: identity message
    Desk-->>BC: identity ack
    BC->>Desk: Noise msg1
    Desk-->>BC: Noise msg2
    BC->>BC: remote static key == expectedRemoteKey?
    BC->>Desk: Noise msg3 (after finalizeHandshake)
    Desk->>BC: local.attestDevice (waits for the SAS answer)
    BC->>User: SAS from the session binding (pairing dialog)
    User-->>BC: Allow (Deny: disconnect, nothing answered or stored)
    BC->>Svc: handle(raw, sessionBinding, peerKeyHex)
    Svc->>RH: handleRawRequest(raw, binding, peer)
    RH-->>BC: LocalAttestDeviceResult
    BC-->>Desk: encrypted answer
    DDA->>AH: checkDesktop(publicKeyHex, requesterFor(client))
    AH->>AH: enrolled in this pairing, with a stored key?
    AH->>Desk: remote.getAttestationQuote (fresh nonce)
    Desk-->>AH: quote
    AH->>AH: verify under the enrolled key, store the result
    AH-->>DDA: Verified, NotVerified or Failure
    DDA->>BC: disconnect()
    DDA->>User: the outcome
```

The desktop's `local.attestDevice` is answered by its own coroutine once the
user allows the session, so it can overlap the phone's
`remote.getAttestationQuote`.
`writeMutex` keeps the two messages from interleaving.

## Errors and refusals

- Any method other than `local.attestDevice`: `ErrorCodes.METHOD_NOT_FOUND`
  (-32601), "is not served on a phone-initiated session".
- No handler (`XKeyGattService` is not bound, or its `RequestHandler` does not
  exist yet): `METHOD_NOT_FOUND`, "This phone cannot attest on this session".
- The handler throws: `ErrorCodes.INTERNAL_ERROR` (-32603), "Request failed".
- A first-time pairing the gate refuses: `connect` throws `BleClientException`
  before anything is sent.
- A remote static key in msg2 that differs from the paired key fails the
  handshake before msg3 is sent, with "Remote key mismatch - possible MITM
  attack". A handshake that takes longer than 30 seconds fails with "Handshake
  timed out". `connect` disconnects and throws a `BleClientException` whose
  message is "Connection failed: " and that reason.
- A session with no authenticated peer key, or with no session binding, makes
  attestation fail with `ErrorCodes.ATTESTATION_FAILED` (-32009; see
  [device-attestation](../device-attestation/architecture.md)).
- No stored Noise key pair on the phone: the re-attest flow asks the user to
  re-pair and does not connect.
- A disconnect cancels an inbound request that is still running, including one
  waiting on the user.
- `BleClient` shows the SAS after the handshake on every session it opens, also
  to a paired desktop. On sessions the phone accepts (`GattServer`,
  `StreamPairingSession`) `pairing.confirm` shows it only for a desktop that is
  not in the paired-device store. A denied SAS, or a client with no
  `PairingConfirmationCallback`, fails `connect` with a `BleClientException`
  and disconnects; the desktop's requests on that session are never served or
  answered, `sendRequest` refuses, and the re-attest flow records nothing.
- The SAS prompt runs under the connection's own job and outside
  `stateMutex`: the link dropping, `disconnect()` or `destroy()` ends a prompt
  that is still open, without waiting for the user, and `connect` returns
  false. An Allow is honoured only if its connection is still the client's
  (checked under `stateMutex`); one that lands after the session ended trusts
  nothing. If the caller of `connect` is cancelled, the prompt is ended and
  the session disconnected.

## Tests

JVM tests, under `app/src/test/kotlin/com/automatethethings/xkey/`:

- `ble/`: `BleClientPhoneInitiatedAttestTest`, `BleClientPhoneInitiatedSasTest`,
  `BleClientNewDeviceGateTest`, `BleClientNewDevicePairingTest` and
  `BleClientGenerationEchoTest`, all on `BleClientHarness`, and
  `DesktopCheckServiceTest` for asking a desktop that is already connected.
- `protocol/`: `AttestationHelperTest`, `AttestationPolicyCallerPeerTest`, and
  `ShortAuthStringTest` with the shared `SasTestVectors`.
- `ui/`: `PhoneInitiatedReattestTest`, and `DesktopTrustScreensTest` for what
  the screen shows for each outcome.

## Related features

- [device-attestation](../device-attestation/architecture.md): the `local.attestDevice` prover.
- [request-generation-echo](../request-generation-echo/architecture.md): the refusals carry the request's `generation`.
- [ble-transport](../ble-transport/architecture.md), [usb-transport](../usb-transport/architecture.md) and [tcp-pairing](../tcp-pairing/architecture.md): the sessions the phone accepts.
- [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md): `trustNewDevices`, which the gate enforces.
