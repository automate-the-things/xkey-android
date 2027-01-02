# Remote key access architecture

> **Status: NORMATIVE** · Scope: the phone's `remote.*` requests to the paired desktop · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> How xKey sends `remote.*` requests to the paired desktop and matches the answers.

The phone sends `remote.*` requests to the desktop on the session the desktop
opened. The desktop answers on the same session. The one exception is the
[check on a session the phone opens](#check-on-a-session-the-phone-opens).
Inbound plaintext on a session the desktop opened goes through `BidirectionalMessageRouter.processMessage`: a message with `result`
or `error` and no `method` is an answer to one of the phone's requests and is
matched to it by id; anything else is a request for `RequestHandler`. Paths
below are relative to `app/src/main/kotlin/com/automatethethings/xkey/`.

## Methods the phone sends

`protocol/Messages.kt` names them in `MethodNames`. The `Remote*Client`
classes live in `remote/`. The enrollment requests are built by
`ble/TcgEnrollmentCeremony.kt`, its quote request by
`ble/DesktopQuoteCheck.kt`, and sent by `ble/GattServer.kt`, so they go
over BLE only. Each row of the table draws request ids from its own range. The
`RemoteKeyClient` counter is held per router and the enrollment counter per
`GattServer`; each other counter is shared by all instances of its client.

| Client | Id range from | Methods |
|--------|---------------|---------|
| `RemoteKeyClient` | 1,000,000 | `remote.listBackends`, `remote.listKeys`, `remote.getPublicKey`, `remote.getKeyInfo`, `remote.generateKey`, `remote.deleteKey`, `remote.sign`, `remote.verify`, `remote.encrypt`, `remote.decrypt`, `remote.deriveKey`, `remote.attestKey`, `remote.pivListSlots`, `remote.pivGetCert`, `remote.pivSign`; and `remote.getAttestationQuote` for the later check of a connected desktop (see [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md#the-later-check)) |
| `RemoteSyncClient` | 2,000,000 | `remote.syncTrustStore`, `remote.syncOATH`, `remote.syncPasswords`, `remote.syncStatus` (see [store-sync](../store-sync/architecture.md)) |
| `GattServer` enrollment | 3,000,000 | `remote.getTCGCSRIDevID`, `remote.activateCredential`, `remote.getAttestationQuote`, `remote.storeEnrollmentCerts` |
| `RemoteBackupClient` | 4,000,000 | `remote.createBackup`, `remote.restoreBackup`, `remote.listBackups` (see [desktop-backup-store](../desktop-backup-store/architecture.md)) |
| `RemoteOathClient` | 5,000,000 | `remote.oathAdd`, `remote.oathGenerate` |
| `RemoteShareClient` | 6,000,000 | `remote.sharePublicKey`, `remote.shareSymmetric`, `remote.importSharedKey` (see [key sharing](../key-sharing/architecture.md#sending-keys-to-the-paired-desktop)) |

`MethodNames` also defines `remote.syncAll` and `remote.attestDevice`; no
client sends them. The clients
implement `remote.generateKey`, `remote.deleteKey`, `remote.encrypt`,
`remote.decrypt`, `remote.deriveKey`, `remote.shareSymmetric` and
`remote.importSharedKey`, but no screen or service calls them.

`remote/RemoteShareClient.kt` implements the three sharing methods, with
params and results as go-xkms `pkg/pairingproto` `RemoteSharePublicKey*`,
`RemoteShareSymmetric*` and `RemoteImportSharedKey*` (xkey/v0.64.2-alpha).
`[]byte` fields, the PEM fields included, travel as base64 strings. A reply
with a missing required field or a wrong type is rejected. In the
`remote.importSharedKey` reply, `public_key_pem`, `certificate_pem`,
`wrapped_key` and `key_size` may be absent.

### OATH methods

`RemoteOathClient` sends both methods to the desktop it was built from (see
[Session binding](#session-binding)). Shapes follow go-xkms `pkg/pairingproto/protocol_oath.go` at `xkey/v0.64.2-alpha`:

| Method | Params | Result |
|--------|--------|--------|
| `remote.oathAdd` | `{"credential": {name, issuer?, account_name?, secret (Base32), type ("totp"/"hotp"), algorithm, digits, period? (TOTP only), counter? (HOTP only, when above 0)}}` | `{success, credential_id, message?}` |
| `remote.oathGenerate` | `{"credential_id"}` | `{code, expires_in?}` (seconds, TOTP only) |

- Request ids come from one counter shared by all `RemoteOathClient`
  instances; the first id is 5,000,001.
- The oathAdd body is built by hand so the secret never becomes a String;
  the caller's secret chars are zeroed once encoded and the body as soon as
  it is sent, before the reply is awaited.
- Replies are type checked: `success` must be a boolean, `credential_id` a
  non-empty string, `code` a digit string and `expires_in` a non-negative
  integer. `success: false` or anything off-shape throws `ProtocolException`.
- The OATH screen offers "Copy to desktop" and, once a credential has a
  desktop copy, "Show desktop code". The phone keeps only the link from the
  desktop's key and the oathId to the `credential_id` (SharedPreferences
  `oath_desktop_links`). With no
  desktop connected neither entry shows and nothing is sent.

### Session binding

`RemoteKeyClient`, `RemoteSyncClient`, `RemoteBackupClient` and
`RemoteOathClient` are built from a `ConnectedDesktop`, never from a
transport. Each server's `connectedDesktop(router)` makes one.
`XKeyGattService.connectedDesktop()` asks BLE, then TCP, then USB.
`DesktopSessions` and the key sharing session (`XKeyGattService.shareSession()`)
ask the servers directly.

| Transport | Hands out a desktop when | The desktop's sender |
|-----------|--------------------------|----------------------|
| BLE (`GattServer`) | the Noise session is established and current | encrypts on that session for that device; fails with `IOException` once the session or device is replaced or ended |
| TCP (`TcpHsmServer`) | `TcpHsmState.Connected` | writes on that `StreamPairingSession` connection; fails once it ends or another connection is installed |
| USB (`UsbAccessoryServer`) | `UsbAccessoryState.Connected` | as TCP |

- `peerKeyHex` is the static key the handshake authenticated; OATH desktop
  links are keyed by it.
- A sender never re-resolves the transport's current session at send time,
  so a request built for desktop A never reaches desktop B, even when B
  replaces A between the lookup and the send.
- The sender in a `ConnectedDesktop` is a `SessionSender`. The transports make
  them, and `DesktopSessions` wraps one to bind it to a confirmed connection.
  `ConnectedDesktopBindingTest` fails if one of the four clients takes any
  other sender, if a transport is itself a sender or exposes a send, or if an
  `XKeyGattService` method returns a `MessageSender`.
- `XKeyGattService.remoteKeyClient()`, `desktopSession()` and
  `requestDeviceAttestation()` go through `DesktopSessions`. It keeps one `RemoteKeyClient` per
  router and connection. Once the peer is confirmed, the client is bound to
  the `ConfirmedConnection` it was confirmed on.
- A transport's sender also carries the scoped send: `confirmedConnection()`
  answers only its own connection's confirmed peer, and
  `sendEncryptedMessageOn(c)` refuses with `ConnectionChangedException`
  unless `c` is that connection and it is still current and confirmed for
  the same peer, checked again at the admission that consumes the nonce.
  Clients bound to a confirmed connection send only that way.
- `RemoteShareClient` takes a `MessageSender` and a router. `ShareSession`
  builds it with a sender that checks the session again before each send and
  uses `sendEncryptedMessageOn`.

### Check on a session the phone opens

When the device detail screen re-attests a desktop that is not connected and
whose BLE address is stored, the phone opens the session itself with
`ble/BleClient`. `AttestationHelper.requesterFor(client)` sends
`remote.getAttestationQuote` on it, with the current time in milliseconds as
the request id. `BleClient.sendRequest` waits up to 60 seconds and returns the
answer directly: no `RemoteKeyClient`, `ConnectedDesktop` or
`BidirectionalMessageRouter` takes part. The phone closes the session after
the check.

## Desktop keys screen

`ui/DesktopKeysActivity` shows the keys the paired desktop's xkmsd backends
hold. It is opened from the Desktop keys button on the device detail screen,
which shows only while `XKeyGattService.desktopSessionPeer()` is that device's
key. The screen takes its client from `XKeyGattService.desktopSession()` and
serves that one device. The state logic is the view-free
`ui/DesktopKeysController`, tested on the JVM with a fake client.

| Step | Requests sent |
|------|---------------|
| Open the screen | `remote.listBackends` |
| Choose a backend | `remote.listKeys` |
| Choose a key | `remote.getKeyInfo`, `remote.getPublicKey` |
| Sign and verify a test message | `remote.sign`, then `remote.verify` with the algorithm the desktop signed with |
| Attest this key | `remote.attestKey` with a fresh 32-byte nonce |

The sign test is offered for backends that sign, attestation for backends
that attest. A failed request keeps the previous screen and shows a typed
error (key not found, denied, unsupported, attestation failed, other desktop
error, link failure) with Retry. When the session is gone or has changed, the
screen is cleared and shows that there is no desktop session. When the desktop
refuses to export a public key (`UNSUPPORTED_FORMAT`, `EXPORT_FAILED`,
`INVALID_ALGORITHM` or `OPERATION_DENIED`), the key's detail opens without it.
The screen adds no wire
method: it only calls `RemoteKeyClient`.

## Desktop PIV slots

`RemoteKeyClient.pivListSlots`, `pivGetCert` and `pivSign` send the three
`remote.piv*` methods with the params and results of go-xkms
`pkg/pairingproto/protocol_piv.go`. Byte fields (`data`, `signature`,
`certificate_der`) are standard base64. A reply with a missing
required field, a mistyped field, an empty byte field or a `certificate_der`
that is not an X.509 certificate raises `ProtocolException` with
`PARSE_ERROR`.

The PIV screen lists the paired desktop's slots read-only below the phone's
own. With no desktop connected, when the desktop errors or when it reports no
slots, the section stays hidden and the phone's slots show as before. A desktop slot's detail view
fetches its certificate with `remote.pivGetCert` (`PIV_SLOT_NOT_FOUND` means
no certificate), and its "sign test" action sends `remote.pivSign`. The section follows
`XKeyGattService.desktopSession`, which publishes the same client
`remoteKeyClient()` returns. Once the peer is confirmed, that client is bound
to the connection it was confirmed on.

## Request and answer flow

```mermaid
sequenceDiagram
    participant UI as Screen or feature
    participant C as Remote client
    participant S as Session sender
    participant T as GattServer / StreamPairingSession
    participant BMR as BidirectionalMessageRouter
    participant Desktop

    UI->>C: e.g. listKeys(backend)
    C->>BMR: registerPendingResponse(id)
    C->>S: request JSON
    S->>T: encrypt on the bound session
    T->>Desktop: frames
    Desktop->>T: frames
    T->>BMR: processMessage(plaintext)
    alt answer (result or error, no method)
        BMR->>C: handleIncomingResponse completes the pending id
        C-->>UI: typed result or ProtocolException
    else request from the desktop
        BMR->>BMR: RequestHandler.handleRawRequest
    end
```

A `Remote*Client` or the enrollment waits up to its request timeout for the answer: 30 seconds, or 60
for `RemoteBackupClient`. A timeout is a `ProtocolException` with
`INTERNAL_ERROR`; `RemoteBackupClient` throws `RemoteBackupException.TimedOut`
instead. When a session ends, `cancelAllPending` answers every waiting
request with `INTERNAL_ERROR` "Connection lost". On TCP and USB this happens only when the ending connection is still the active one.

## Tests

Unit tests are under `app/src/test/kotlin/com/automatethethings/xkey/`, device
tests under `app/src/androidTest/kotlin/com/automatethethings/xkey/`.

| Test class | Covers |
|---|---|
| `remote/RemoteKeyClientTest` | The method names and fields of the key requests, and their errors |
| `remote/RemoteKeyClientPivTest` | The PIV requests |
| `remote/RemoteOathClientTest` | `remote.oathAdd` and `remote.oathGenerate` |
| `remote/RemoteSyncClientTest`, `remote/RemoteBackupClientTest` | The sync and backup requests |
| `protocol/RemoteMessagesTest`, `protocol/RemoteEnrollmentMessagesTest` | The JSON of the `remote.*` messages |
| `remote/BidirectionalMessageRouterTest` | Matching answers to waiting requests |
| `remote/RemoteLocalRoutingTest` | `remote.*` requests go to the desktop, `local.*` requests to the phone's handler |
| `remote/RemoteKeyClientRequestIdTest`, `remote/RemoteKeyClientRequestIdsTest`, `remote/RemoteClientInteropTest` | Request ids when several clients share one router |
| `remote/ConnectedDesktopBindingTest`, `tcp/TcpConnectedDesktopBindingTest`, `usb/UsbConnectedDesktopTest` | A send goes only to the desktop it was made for |
| `remote/ConnectionSendersTest`, `remote/DesktopSessionsTest` | One sender per connection and one key client per router |
| `remote/RemoteClientPolicyTest` | The enterprise policy over sync and backup |
| `ui/DesktopKeysControllerTest`, `ui/DesktopKeysActivityUiTest`, `ui/DesktopKeysActivityLifecycleTest` | The desktop keys screen |
| `ui/DesktopCodeDeadlineTest` | A desktop OATH code disappears when it expires |
| `ui/DesktopPivSessionTest`, `ui/DesktopPivSlotsTest` | The desktop PIV slots, their certificate and the test signature |
| `sync/RemoteSyncRoundTripTest` (device) | A sync started on the phone, on the real database and Keystore |
