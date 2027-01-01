# TCP pairing architecture

> **Status: REFERENCE** · Scope: the loopback TCP pairing server · Last verified: 2026-12-27
> The loopback TCP pairing server on `:8444`, which the emulator and ADB end-to-end suites use.

## Summary

`TcpHsmServer` listens on the loopback address, port `8444`
(`TcpHsmServer.DEFAULT_PORT`), the port of the desktop's default address
`localhost:8444`. A desktop reaches it, on a phone or an emulator, through
`adb forward tcp:8444 tcp:8444`. Binding to loopback keeps the port off the
LAN. Each accepted socket is served by the same `StreamPairingSession`
responder as USB, with the same `StreamMessageFraming` (2-byte big-endian
length, one Noise message per frame). The identity exchange, Noise XX
handshake, `pairing.confirm` gate and JSON-RPC loop are therefore the same
protocol as on the [USB transport](../usb-transport/architecture.md).

The server runs only while all of these hold:

- The TCP Pairing (ADB) switch is on. It is under Developer Options in
  Settings and is off by default.
- USB debugging (`Settings.Global.ADB_ENABLED`) is on. A missing value or a
  read error counts as off.
- The [enterprise policy](../enterprise-policy/architecture.md) does not turn the
  transport off: `phone_allow_tcp_transport` is not `false`, and a stored
  policy can be read.

The desktop's TCP transport is off by default as well. The user turns it on
with the key `phone.tcp_transport_enabled` or the flag `--enable-tcp`.

## Components

Paths are relative to `app/src/main/kotlin/com/automatethethings/xkey/`.

| Component | File | Role |
|-----------|------|------|
| `TcpHsmServer` | `tcp/TcpHsmServer.kt` | `start` binds a `ServerSocket` to `InetAddress.getLoopbackAddress()`; `acceptLoop` serves one socket at a time; `handleConnection` loads the Noise static key and runs `StreamPairingSession.serve` with a connection id `tcp:<uuid>`; `stop` closes the listener and the active socket; `connectedDesktop` returns the desktop for outbound `remote.*` requests while the state is `Connected`, with a sender bound to that connection; `confirmedPeerKeyHex` returns the peer this connection confirmed |
| `TcpHsmState` | same file | `Stopped`, `Listening(port)`, `Handshaking`, `Connected(remote)`, `Error(message)` |
| `AdbDebuggingState` / `SystemAdbDebuggingState` | `tcp/AdbDebuggingState.kt` | Whether USB debugging is on: `isEnabled` reads it now, `enabled` is a flow of the current value and each change |
| `StreamPairingSession` | `transport/StreamPairingSession.kt` | Shared responder (see [usb-transport](../usb-transport/architecture.md)); TCP passes `transportLabel = "TCP"` |
| `StreamMessageFraming` | `transport/StreamMessageFraming.kt` | Shared framing |
| `XKeyGattService.observeTcpTransport` | `ble/XKeyGattService.kt` | Combines `UsbHsmSettingsRepository.settingsFlow` with `AdbDebuggingState.enabled` and calls `applyTcpTransport` when the result changes; stops the server when the service ends |
| `XKeyGattService.applyTcpTransport` | same file | Calls `startTcpHsmServer` or `stopTcpHsmServer` under a mutex. The start checks USB debugging again, builds a `BidirectionalMessageRouter` for TCP and feeds the server's state to `DesktopSessionTracker` |
| `NewDevicePairingGate.guarding` | `ble/NewDevicePairingGate.kt` | Wraps the pairing prompt; refuses a first-time pairing without a prompt when the trusted computing settings do not trust new devices or cannot be read |
| `UsbHsmSettingsRepository` | `usb/UsbHsmSettings.kt` | `setTcpHsmEnabled` persists `tcp_hsm_enabled` (default `false`) and audits each change as a `SETTINGS_CHANGED` entry with setting `tcpPairing` and its old and new values, through `AuditLogger.editAuditedSetting`. `settingsFlow` reports `tcpHsmEnabled = false` while the enterprise policy forces the transport off; the stored value is kept |
| `SettingsActivity` | `ui/SettingsActivity.kt` | The switch titled by `settings_usb_tcp_title` ("TCP Pairing (ADB)"); `applyPolicyLocks` disables it while the policy forces the transport off |

## Wire methods and Android entry points

- Entry point: the service's watcher. Both of its flows emit their current
  value at once, so the server comes up at service start when the conditions
  above hold. No intent or manifest entry is involved.
- The wire is the one the USB page lists: identity exchange, Noise XX,
  `pairing.confirm`, then every method the shared `RequestHandler` serves
  through `BidirectionalMessageRouter.processMessage`. `TcpHsmServer` builds
  its session without `transportMethods`, so the USB-only `Password*` and
  `SealStore*` families are not served over TCP.

## Main flow

```mermaid
sequenceDiagram
    actor User
    participant Set as SettingsActivity
    participant Repo as UsbHsmSettingsRepository
    participant Svc as XKeyGattService
    participant TCP as TcpHsmServer
    participant SPS as StreamPairingSession
    participant Desk as Desktop via adb forward

    User->>Set: switch "TCP Pairing (ADB)" on
    Set->>Repo: setTcpHsmEnabled(true)
    Repo-->>Svc: settingsFlow emits tcpHsmEnabled = true
    Svc->>Svc: USB debugging on? applyTcpTransport(true)
    Svc->>TCP: TcpHsmServer(handler, router, guarded prompt, repo).start(this)
    TCP->>TCP: bind loopback:8444 (Listening)
    Desk->>TCP: connect localhost:8444
    TCP->>SPS: serve(socket streams, NoiseSession, ...) (Handshaking)
    Desk->>SPS: identity exchange + Noise XX
    SPS->>TCP: onConnected (Connected(remote))
    Desk->>SPS: encrypted pairing.confirm (new device)
    SPS-->>Desk: PairingConfirmResult
    Desk->>SPS: encrypted JSON-RPC requests
    SPS-->>Desk: encrypted responses
    Desk-->>TCP: socket closed
    TCP->>TCP: Listening(port), accept next
```

## Errors and refusals

- USB debugging off stops a running server, whatever the switch says. Turning
  it back on starts the server again if the switch is on. Neither changes the
  setting or writes an audit entry.
- `setTcpHsmEnabled(true)` while the enterprise policy forces the transport
  off stores nothing, writes a `POLICY_DENIED` audit entry and throws
  `PolicyLockedException`. Turning the setting off is never refused.
- `start` while already started logs a warning and returns.
- A failure to bind sets `TcpHsmState.Error` and then `Stopped`. An
  `IOException` from `accept` ends the loop and sets only `Stopped`. The
  service does not retry; the server binds again after it is stopped and
  started, for example with the switch.
- One connection at a time: the accept loop does not call `accept` again until
  the current connection ends.
- An unapproved peer that sends no `pairing.confirm` within
  `StreamPairingSession.CONFIRM_TIMEOUT_MS` (60 s) of the handshake is
  disconnected. A `pairing.confirm` that does not confirm the peer ends the
  connection after its answer.
- While the app is sealed, `pairing.confirm` and every method the
  `RequestHandler` serves are refused with `OPERATION_DENIED`.
  `pairing.confirm` is refused before its parameters are read, so no prompt is
  shown and nothing is stored; an unconfirmed connection ends after that
  answer. If the app seals while the prompt is open, the approval is dropped.
- The handshake deadline, the pairing gate (`PAIRING_REQUIRED`,
  `PAIRING_REJECTED`), oversize frames and revocation on unpair behave as on
  USB, since all of it lives in `StreamPairingSession`.

## Tests

- JVM, in `app/src/test/kotlin/com/automatethethings/xkey/`:
  - `tcp/`: `TcpHsmServerDefaultPortTest`, `TcpHsmServerHandshakeTimeoutTest`,
    `TcpHsmServerConfirmDeadlineTest`, `TcpHsmServerRevocationTest`,
    `TcpConnectedDesktopBindingTest` and `AdbDebuggingStateTest`, with helpers
    in `TcpHsmServerTestSupport.kt`.
  - `ble/`: `TcpAdbGateServiceTest` (switch and USB debugging) and
    `TransportPolicyServiceTest` (enterprise policy).
  - `usb/`: `UsbHsmSettingsTest`, `UsbHsmSettingsAuditTest` and
    `UsbHsmSettingsPolicyTest`.
  - `transport/`: the shared session tests.
- Instrumented, in `app/src/androidTest/kotlin/com/automatethethings/xkey/`:
  - `tcp/`: `TcpHsmServerTest`, `TcpSetPolicyTest` (`local.setPolicy` over a
    TCP socket) and the helper `EnableTcpPairingHelper`.
  - `settings/`: `UsbHsmSettingsRepositoryTest`.
  - `e2e/`: `ProtocolIntegrationTest` and `PairingSecurityTest`, with
    `ProtocolTestClient`, and the setup helpers `TcpHsmSettingEnabler` and
    `LinkKeyReporter`.
- `make e2e-device` installs the app and its test APK, runs
  `TcpHsmSettingEnabler` and runs `adb forward tcp:8444 tcp:8444`. It passes the
  instrumentation argument `settings app`, without which a helper changes only the
  settings of its own run ([development.md](../development.md)). The helper
  turns the setting on, and turns user verification and the attestation
  biometric prompt off for an unattended run. USB debugging is already on,
  since adb needs it. It then runs the setup helper `LinkKeyReporter` and
  prints one line, `link public key: <value>`: the public key a paired desktop
  stores for the phone, in standard base64. The target fails when the device
  reports no key.
- `make e2e-setup` checks the desktop checkout named by `GOXKEY_DIR`, runs
  `make e2e-device` and prints the command that runs the desktop's
  `cmd/e2eprobe`.

## Related features

- [usb-transport](../usb-transport/architecture.md): the same session over USB.
- [enterprise-policy](../enterprise-policy/architecture.md): the policy field that turns this transport off.
- [device-attestation](../device-attestation/architecture.md): `local.attestDevice` over this transport.
- [request-generation-echo](../request-generation-echo/architecture.md): the `generation` a response echoes.
