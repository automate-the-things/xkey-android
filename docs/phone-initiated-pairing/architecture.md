# Phone-initiated pairing sessions architecture

> **Status: REFERENCE** · Last verified: 2026-11-23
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
Nothing on the wire changes; Deny, or no one to ask, refuses the session.

The one caller on main is device re-attestation in `DeviceDetailActivity`:
when the desktop is not already connected and its BLE address is known, the
phone opens a session, asks the desktop `remote.attestDevice` through
`AttestationHelper`, disconnects, and verifies the answer before it says
anything or records anything (see "Verifying the desktop's attestation").

## Components

Paths are relative to ``.

| Component | File | Role |
|-----------|------|------|
| `BleClient` | `ble/BleClient.kt` | BLE central: `connect(address, localStaticKey, expectedRemoteKey)`, `sendRequest`, `disconnect`; `performHandshake` sends the identity message, Noise msg1, checks the remote static key from msg2 against `expectedRemoteKey`, then `finalizeHandshake` and msg3 under `writeMutex`; `confirmShortAuthString` shows the SAS (`shortAuthStringFor`) through its `PairingConfirmationCallback` and marks the session trusted only on Allow; `dispatchInboundRequest` answers the desktop's requests once the SAS is confirmed |
| `NoiseInitiatorSession` | same file | Initiator Noise state: `createIdentityMessage`, `processIdentityAck`, `createHandshakeMessage1`, `processHandshakeMessage2`, `createHandshakeMessage3`, `finalizeHandshake`, `getRemoteStaticKey` |
| `PhoneInitiatedRequestHandler` | same file | `handle(request, binding, peerPublicKeyHex)` |
| `BleClientException` | same file | Connection, handshake and SAS failures |
| `NoiseInitiatorSession.sessionBinding` | `ble/SessionBindings.kt` | The static keys and prologue `local.attestDevice` and the SAS bind to |
| `PairingConfirmationCallback` | `ble/PairingConfirmationCallback.kt` | The SAS confirmation every session uses |
| `XKeyGattService.phoneInitiatedRequestHandler` | `ble/XKeyGattService.kt` | Wraps `RequestHandler.handleRawRequest(request, binding, peerPublicKeyHex)`; null until the handler exists |
| `RequestHandler.handleRawRequest` (3-argument form) | `protocol/Handler.kt` | Runs the request under a `CallerSession` with `served = false`, so attestation reads this session's binding and peer |
| `DeviceDetailActivity.requestReattest` / `initiatePhoneConnection` / `sasConfirmation` | `ui/DeviceDetailActivity.kt` | The re-attest entry point that opens the session, and the SAS dialog it passes (`pairing_dialog_message_sas`, the text the accepted sessions show) |
| `AttestationHelper.requestLaptopAttestation` | `protocol/AttestationHelper.kt` | Sends `remote.attestDevice` over the open `BleClient` and returns the verifier's outcome |
| `DesktopAttestationVerifier` / `TrustStoreAttestationAnchors` / `attestPairedDesktop` / `recordDesktopAttestation` | `protocol/AttestationHelper.kt` | Checks the desktop's TPM quote and chain; anchors the chain in the phone's trust store; runs one attestation for the pairing current before it; records only a verified outcome |
| `XKeyGattService.attestDesktop` | `ble/XKeyGattService.kt` | The same request and verification over a desktop session that is already connected |

## Wire methods and Android entry points

- Entry point: the re-attest action on a paired device's detail screen
  (`DeviceDetailActivity.requestReattest`). If that desktop is the one already
  connected to the phone's GATT server, the phone attests over that session
  instead. With no BLE address, or when `connect` fails, it makes sure the
  phone is advertising and shows instructions for connecting from the desktop.
- Served to the desktop: `local.attestDevice` only (see
  [device-attestation](../device-attestation/architecture.md)).
- Sent by the phone in the re-attest flow: `remote.attestDevice`.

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
    DDA->>BC: BleClient(context, phoneInitiatedRequestHandler(), sasConfirmation())
    DDA->>BC: connect(bleAddress, staticKey, expectedRemoteKey)
    BC->>Desk: identity message, Noise msg1
    Desk-->>BC: identity ack, Noise msg2
    BC->>BC: remote static key == expectedRemoteKey?
    BC->>Desk: Noise msg3 (after finalizeHandshake)
    Desk->>BC: local.attestDevice (waits for the SAS answer)
    BC->>User: SAS from the session binding (pairing dialog)
    User-->>BC: Allow (Deny: disconnect, nothing answered or stored)
    BC->>Svc: handle(raw, sessionBinding, peerKeyHex)
    Svc->>RH: handleRawRequest(raw, binding, peer)
    RH-->>BC: LocalAttestDeviceResult
    BC-->>Desk: encrypted answer
    DDA->>AH: requestLaptopAttestation(client)
    AH->>Desk: remote.attestDevice
    Desk-->>AH: result
    AH->>AH: DesktopAttestationVerifier.verify (quote, nonce, PCRs, chain, trust store)
    AH-->>DDA: Verified, NotVerified or Failure
    DDA->>BC: disconnect()
    DDA->>DDA: Verified only: PairedDeviceRepository.updateDeviceAttestation (deviceFingerprint untouched)
```

## Verifying the desktop's attestation

The desktop's `remote.attestDevice` result is its own account of itself until
the phone checks it. The phone reports the desktop as verified, and records
an attestation, only when all of these hold:

1. `format` is `tpm2`;
2. `quoteData` parses as a TPM-generated quote (TPM_GENERATED_VALUE, type
   quote);
3. the quote's signed extraData equals the nonce this phone sent (the echoed
   `nonce` field is unsigned and only checked first to name a replay);
4. `quoteSignature` verifies over `quoteData` under the key of the first
   certificate in `certificateChain`, in TPMT_SIGNATURE or bare form;
5. the quote selects one PCR bank, `platformPcrs` names exactly the PCRs it
   selects, and their values hash to the quote's PCR digest;
6. every certificate in the chain is in date, and every one of the attestation
   key's path is signed by the next one;
7. that path ends at a CA in the phone's own certificate trust store
   (`TrustStoreRepository.verifyIDevIDChain`, the same anchors used for a
   desktop's TPM endorsement and device identity certificates). Certificates
   that reached the store by sync never anchor, so the desktop cannot supply
   its own root; an empty store anchors nothing.

The first certificate in `certificateChain` is the attestation key's, and no
other takes its place; the CAs above it follow. One endorsement key
certificate (extended key usage 2.23.133.8.1, not a CA) may end the chain. It
must be in date, is no part of the path, and takes no other part in the
verdict. Sent first, there is no attestation key certificate and the answer is
"could not be verified"; anywhere else, or a second time, it breaks the chain.

A `software` (or any non-`tpm2`) result, a result with no quote or no chain,
and a chain that does not end at a trusted CA are shown as "could not be
verified" with the reason. A malformed quote, a quote over another nonce, a
bad signature, PCR values that do not match, and a broken or expired chain are
failures. Neither is recorded, so neither refreshes the attestation time that
key use can be gated on. The desktop's `bootStateVerified`, `securityLevel`
and `bootHashHex` are claims and are never stored or shown as verified. On a
verified quote the phone stores its own findings: the PCR digest the TPM
signed, `hardware`, and `bootStateVerified` false, since a quote proves which
measurements the TPM holds, not that they are a known-good boot. The
paired device's `deviceFingerprint` is never touched.

Both paths, the session the phone opens and one already connected, attest and
record through `attestPairedDesktop`. It reads the desktop's pairing
generation before the challenge is sent, and `updateDeviceAttestation`
compares it under the store lock with the write. An answer that arrives after
the desktop was removed, or removed and paired again, stores nothing and is a
failure. So is a verified answer the pairing store throws on: the reason says
the attestation could not be stored, not that the connection failed. When the
generation cannot be read, no challenge is sent.

## Errors and refusals

- Any method other than `local.attestDevice`: `ErrorCodes.METHOD_NOT_FOUND`
  (-32601), "is not served on a phone-initiated session".
- No handler (the service's `RequestHandler` does not exist yet):
  `METHOD_NOT_FOUND`, "This phone cannot attest on this session".
- The handler throws: `ErrorCodes.INTERNAL_ERROR` (-32603).
- A remote static key in msg2 that differs from the paired key:
  `BleClientException("Remote key mismatch - possible MITM attack")` before
  msg3 is sent. A handshake past its timeout: `BleClientException("Handshake timed out")`.
- A session with no authenticated peer key makes attestation fail with
  `ATTESTATION_FAILED` (see device-attestation).
- A disconnect cancels an inbound request that is still running, including one
  waiting on the user.
- The SAS is shown on every session: from `pairing.confirm` on sessions the
  phone accepts (`GattServer`, `StreamPairingSession`), and by `BleClient`
  after the handshake on sessions it opens. A denied SAS, or a client with no
  `PairingConfirmationCallback`, fails `connect` with a `BleClientException`
  and disconnects; the desktop's requests on that session are never served or
  answered, `sendRequest` refuses, and the re-attest flow records nothing.
- A desktop attestation that is not verified, or fails, is shown with its
  reason and records nothing (see "Verifying the desktop's attestation").
- The SAS prompt runs under the connection's own job and outside
  `stateMutex`: the link dropping, `disconnect()` or `destroy()` ends a prompt
  that is still open, without waiting for the user, and `connect` returns
  false. An Allow is honoured only if its connection is still the client's
  (checked under `stateMutex`); one that lands after the session ended trusts
  nothing. If the caller of `connect` is cancelled, the prompt is ended and
  the session disconnected.

## Tests

- JVM: `BleClientPhoneInitiatedAttestTest` and `BleClientPhoneInitiatedSasTest`
  with `BleClientHarness` (`app/src/test/kotlin/com/automatethethings/xkey/ble/`);
  `AttestationHelperTest`, `AttestationPolicyCallerPeerTest`,
  `ShortAuthStringTest` with the shared `SasTestVectors`
  (`app/src/test/kotlin/com/automatethethings/xkey/protocol/`).

## Related features

- [device-attestation](../device-attestation/architecture.md): the `local.attestDevice` prover.
- [request-generation-echo](../request-generation-echo/architecture.md): the refusals carry the request's `generation`.
- [usb-transport](../usb-transport/architecture.md) and [tcp-pairing](../tcp-pairing/architecture.md): the sessions the phone accepts, where the SAS is shown too.
