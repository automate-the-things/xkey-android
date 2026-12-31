# BLE transport architecture

> **Status: REFERENCE** · Scope: the Bluetooth LE transport: GATT services, fragmentation and advertising · Last verified: 2026-12-27
> How xKey carries the pairing protocol over Bluetooth LE. The wire shapes and handshake constants are in go-xkms `pkg/pairingproto`; go-xkey `pkg/pairing` is the desktop side that uses them.

The phone is a GATT peripheral. A desktop running go-xkms scans for the xkey
service, connects, and speaks the protocol in
[noise-pairing](../noise-pairing/architecture.md) over three
characteristics. Paths below are relative to
`app/src/main/kotlin/com/automatethethings/xkey/`.

## Requirements

The manifest declares `android.hardware.bluetooth_le` as required, so the app
installs only on phones with BLE. It asks for `BLUETOOTH_CONNECT`,
`BLUETOOTH_ADVERTISE` and `BLUETOOTH_SCAN` (flagged `neverForLocation`), plus
the legacy `BLUETOOTH` and `BLUETOOTH_ADMIN` for Android 9 to 11. The app's
`minSdk` is 28 (Android 9).

## Transport stack

```mermaid
graph TB
    APP[JSON-RPC application messages]
    NOISE[Noise_XX_25519_ChaChaPoly_SHA256]
    FRAG[7-byte fragment header]
    GATT[BLE GATT characteristics]

    APP --> NOISE
    NOISE --> FRAG
    FRAG --> GATT
```

| Layer | Component | Responsibility |
|-------|-----------|----------------|
| Application | `RequestHandler` (`protocol/Handler.kt`) | JSON-RPC dispatch |
| Encryption | `NoiseSession` (`ble/NoiseSession.kt`) | Noise_XX handshake and transport encryption |
| Framing | `Fragmenter`, `FragmentReassembler` (`ble/FragmentReassembler.kt`) | Split and rebuild messages for the MTU |
| GATT | `GattServer` (`ble/GattServer.kt`) | Characteristics, connections, identity exchange, `pairing.confirm` |
| Advertising | `Advertiser` (`ble/Advertiser.kt`) | Connectable advertisement of the service UUIDs |
| Service | `XKeyGattService` (`ble/XKeyGattService.kt`) | Foreground service that owns all of the above |

`ble/BleClient.kt` is the other direction: the phone as a GATT central that
connects to a desktop and runs the Noise initiator. It backs
[phone-initiated-pairing](../phone-initiated-pairing/architecture.md).

### Other transports

BLE is one of three transports for the same protocol. USB and TCP share one
responder:

| Transport | Component | Framing |
|-----------|-----------|---------|
| BLE GATT | `GattServer` | 7-byte fragment header (below) |
| USB accessory (AOA) | `UsbAccessoryServer` -> `StreamPairingSession` | `StreamMessageFraming`, 2-byte big-endian length |
| TCP loopback `:8444` | `TcpHsmServer` -> `StreamPairingSession` | `StreamMessageFraming`, 2-byte big-endian length |

All three run the pre-handshake identity exchange before Noise_XX. All
three also accept a desktop that skips it: a first message that is not an
identity message is taken as the first Noise message.

A desktop program can end while its system keeps the BLE link up, so the phone
sees no disconnect. An identity message that arrives on such a link, which the
finished session cannot decrypt, ends that session as a disconnect does and
starts a new, unconfirmed one on the same link. An identity message is answered
in the same way when the handshake on that link never finished, or when a
refused pairing left the link without a session. Any other message that a
finished session cannot decrypt ends the session and the connection.

A session whose pairing was refused ends when the attempt to send the refusal
has ended, delivered or not. An identity message that comes while it ends is
answered as above.

An approval is written in one step of the paired-device store, on every
transport. The store writes nothing when the desktop was unpaired since the
session learned its key, also when the session has not heard of it yet. The
step returns the generation of the record it wrote, and whatever undoes the
pairing later, a refused enrollment included, removes only that generation: a
later pairing of the same desktop stays. Unpairing a key that a desktop named
or authenticated with ends its connection. Over BLE a desktop whose identity
message names another key than the one it authenticates with is refused with
`PAIRING_REJECTED` before the user is asked.

The TCP server runs only while its setting (`tcpHsmEnabled`, off by default)
and USB debugging are both on. The setting reads as off while enterprise
policy sets `phone_allow_tcp_transport` to false or cannot be read.

## The xkey GATT service

| Characteristic | UUID | Properties | Use |
|----------------|------|------------|-----|
| Service | `f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d0f1d0` | primary | |
| Control point | `f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00001` | write, write without response | Desktop writes identity, handshake and request frames |
| Response | `f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00002` | notify, read | Phone notifies handshake and response frames |
| Status | `f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00003` | read, notify | One byte: 0x00 disconnected, 0x01 connecting, 0x02 connected |

The characteristics use plain read and write permissions, not the encrypted
ones. Noise encrypts at the application layer; BLE link encryption would need
OS bonding, which breaks across app reinstalls and address rotation.

The phone sends only after the desktop has written the CCCD to enable
notifications. A send waits up to 5 seconds for that write and then gives up.

The advertisement is connectable, `ADVERTISE_MODE_BALANCED`, medium TX
power, with no timeout. It carries the 128-bit xkey service UUID and the
16-bit FIDO UUID `0xFFFD`; the device name and TX power go in the scan
response. If the Bluetooth stack refuses it with
`ADVERTISE_FAILED_DATA_TOO_LARGE`, the advertiser tries once more without the
device name.

## Fragments

A message larger than one ATT write is split into fragments, each with a
7-byte big-endian header:

```
Offset  Size  Field       Description
0       1     flags       Bit 0 = first fragment, bit 1 = last fragment
1       2     sequence    Fragment number, from 0
3       2     total       Number of fragments in the message
5       2     length      Payload bytes in this fragment
7       var   payload
```

A message that fits in one fragment has flags `0x03`.

| Parameter | Value |
|-----------|-------|
| Payload per fragment | `min(MTU - 3, 512) - 7` |
| Default payload (`Fragmenter.DEFAULT_PAYLOAD_SIZE`) | 237 bytes (MTU 247) |
| Smallest payload size when sending (`Fragmenter.MIN_PAYLOAD_SIZE`) | 20 bytes, so the MTU must be at least 30 |
| Largest message | 1 MB |
| Most fragments | 1000 |
| Reassembly timeout | 30 seconds |

The server tracks the MTU per connection and clamps it to 23..517. At the BLE default MTU of 23 there
are only 13 bytes per fragment, below the floor, so the server logs the
problem and sends nothing; the desktop must negotiate a larger MTU first.
`BleClient` asks for 517.

A 600-byte message at MTU 247 goes out as three fragments:

```
Fragment 0: flags=0x01 seq=0 total=3 len=237 [237 bytes payload]
Fragment 1: flags=0x00 seq=1 total=3 len=237 [237 bytes payload]
Fragment 2: flags=0x02 seq=2 total=3 len=126 [126 bytes payload]
```

The reassembler drops a half-built message when a new first fragment
arrives. There is no timer: a message still incomplete after 30 seconds is
dropped when the next fragment arrives.

## FIDO GATT service (0xFFFD)

The phone is also a standard CTAP2 BLE authenticator (CTAP 2.1, Bluetooth
transport). It has its own `BluetoothGattServer` (`ble/fido/FidoGattServer.kt`),
with a table, callbacks, queues and framing separate from the xkey service's.
`XKeyGattService` starts it after the xkey GATT server and stops it with that
server. It is best effort: the xkey service runs without it. Flags (3 bytes),
the 128-bit xkey UUID list (18) and the 16-bit list (4) fit the 31-byte
advertising PDU.

| Characteristic | UUID | Properties | Permissions | Value |
|----------------|------|------------|-------------|-------|
| fidoControlPoint | `F1D0FFF1-DEAF-ADDA-1234-56789ABCDEF0` | write | write, encrypted MITM | request frames, at most fidoControlPointLength bytes |
| fidoStatus | `F1D0FFF2-DEAF-ADDA-1234-56789ABCDEF0` | notify (CCCD read/write, encrypted MITM) | none | response frames |
| fidoControlPointLength | `F1D0FFF3-DEAF-ADDA-1234-56789ABCDEF0` | read | read, encrypted MITM | the client's ATT MTU less 3, clamped to 20..512, 2 bytes big-endian |
| fidoServiceRevisionBitfield | `F1D0FFF4-DEAF-ADDA-1234-56789ABCDEF0` | read, write | read/write, encrypted MITM | 0x20 (FIDO2 only); a write of anything else is refused |

fidoControlPointLength is 20 until the MTU changes. A longer write to
fidoControlPoint is refused with `GATT_INVALID_ATTRIBUTE_LENGTH`.

Unlike the xkey service, these need an authenticated, encrypted bond, so a
client pairs with the phone over Bluetooth first.

Framing (`ble/fido/FidoBleFraming.kt`) is CTAP's, not the 7-byte xkey header:
a CMD frame `CMD | HLEN | LLEN | DATA`, then CONT frames `SEQ | DATA` with SEQ
0..0x7F wrapping. The commands are PING 0x81 (echoed), KEEPALIVE 0x82, MSG
0x83, CANCEL 0xBE and ERROR 0xBF. A framing fault is answered with an ERROR
frame. `FidoBleReassembler` finds the first two, `FidoBleSession` the others:

- INVALID_SEQ for a CONT without a CMD, a wrong SEQ, or a new CMD mid-message;
- INVALID_LEN for an empty frame, a CMD frame under 3 bytes, a message over
  1024 bytes, or a frame carrying more than its CMD declared;
- INVALID_CMD for an unknown command;
- REQ_TIMEOUT for a request that is not whole within 3 seconds of its first
  frame; the partial request is dropped.

Each connected client gets one `FidoBleSession`. A MSG goes to
`Ctap2Authenticator` (see
[fido2-phone-backend](../fido2-phone-backend/architecture.md)). While it runs,
a KEEPALIVE goes out every 400 ms: PROCESSING, then UP_NEEDED once the phone
prompts the user. CANCEL stops the request, which answers
CTAP2_ERR_KEEPALIVE_CANCEL. A second MSG while one runs gets ERROR BUSY.
Replies are fragmented to the ATT MTU less 3 (20 bytes until the MTU changes)
and notified one at a time; the next frame goes out on `onNotificationSent`.
Frames go out only while the client has notifications on; turning them off
drops the queued frames. A disconnect closes the session and cancels its
request.

Each client's queue holds 96 frames. On overflow the queue is dropped, one
ERROR OTHER is queued and the session closes. A frame is tried 3 times, then
the connection is ended.

While the app is sealed, every CTAP request is answered
CTAP2_ERR_OPERATION_DENIED with no prompt (see
[app-lock](../app-lock/architecture.md)).

## The foreground service

`XKeyGattService` is declared in the manifest with
`foregroundServiceType="connectedDevice"`. It also owns the USB accessory
server and the TCP server.

| Property | Value |
|----------|-------|
| Foreground service type | `connectedDevice` |
| Notification channel | `XKeyApplication.NOTIFICATION_CHANNEL_ID` |
| Restart policy | `START_STICKY`; a restart with no intent starts advertising again |
| Wake lock | Partial (`xKey:BLEService`), taken in `startAdvertising()`; released in `stopAdvertising()` and `onDestroy()`, and when policy refuses BLE or the GATT server will not start |
| State | `serviceState: StateFlow<ServiceState>` |

`startAdvertising()` checks that Bluetooth is on and that enterprise policy
allows BLE, starts the GATT server (retrying once after 500 ms), starts the
FIDO server, then starts advertising. A `stopAdvertising()` that lands while a
start is still waiting on the Bluetooth stack wins, and the start publishes
nothing.

If the `phone_allow_ble` policy refuses BLE, the start opens nothing and
records a `POLICY_DENIED` audit entry. The service also stops BLE when the
policy turns it off or cannot be read. Allowing it again does not restart
advertising. See [enterprise-policy](../enterprise-policy/architecture.md).

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> Ready: onCreate
    Ready --> Advertising: startAdvertising()
    Advertising --> Connecting: desktop connects
    Connecting --> Connected: Noise handshake complete
    Connecting --> Advertising: disconnect, still advertising
    Connecting --> Ready: disconnect, not advertising, or stopAdvertising()
    Connected --> Advertising: disconnect, still advertising
    Connected --> Ready: disconnect, not advertising, or stopAdvertising()
    Advertising --> Ready: stopAdvertising()

    Ready --> Error: Bluetooth off, or GATT server will not start
    Error --> Advertising: startAdvertising()
    Error --> Ready: stopAdvertising()
```

`onDestroy()` sets `Stopped` from any state. `startAdvertising()` also sets
`Error` when the service's components are not initialized.

A failed `startAdvertising` call on the advertiser is logged but does not
change the state, because the GATT server is still running.

## Activity and service

Activities bind to the service to reach it:

| Mechanism | Direction | Purpose |
|-----------|-----------|---------|
| `bindService()` | Activity -> service | Get the `LocalBinder` |
| `startForegroundService()` with `ACTION_START_ADVERTISING` | Activity -> service | Start the service and BLE advertising |
| `startAdvertising()`, `stopAdvertising()` | Activity -> service | Start or stop BLE on the bound service |
| `serviceState` | Service -> activity | Observe state changes |

`onStartCommand` also handles `ACTION_STOP_ADVERTISING`; no screen sends it.

`MainActivity` starts the service with `ACTION_START_ADVERTISING` and binds to
it. Turning its BLE switch off stops advertising, unbinds and stops the
service. In outline:

```kotlin
private val serviceConnection = object : ServiceConnection {
    override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
        val binder = service as XKeyGattService.LocalBinder
        gattService = binder.getService()
        observeServiceState()
    }
}
bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)

private fun observeServiceState() {
    lifecycleScope.launch {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            gattService?.serviceState?.collectLatest { state -> handleServiceStateChange(state) }
        }
    }
}
```

Prompts that need an activity use the screen in front, which
`PromptActivityTracker` (`ui/PromptActivityTracker.kt`) follows. When no screen
can show the `pairing.confirm` question, the pairing is refused with
`PAIRING_REJECTED` and a message that says nobody could be asked; over BLE the
audit reason is then `no_screen`, not `user_rejected`. The same holds when the
screen goes away before the question is shown. A question that was shown and
ends without an answer is a refusal by the user.

Other screens bind to reach the connected desktop. Device detail and desktop
keys also use `BIND_AUTO_CREATE`. Paired devices, OATH, PIV and key sharing
bind with no flags, so they do not start the service; they connect once it
runs.
