# Protected memory architecture

> **Status: NORMATIVE** · Scope: overwriting Noise key material in memory, and its limits · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> How `NoiseSession` overwrites Noise key material on the heap with `fill(0)`, and the limits of that on Android's managed heap.

## Overview

`NoiseSession` runs the responder side of `Noise_XX_25519_ChaChaPoly_SHA256`
for the BLE (`GattServer`), TCP (`TcpHsmServer`) and USB
(`UsbAccessoryServer`) transports. It keeps its secrets in `ByteArray` fields
it owns, and it overwrites each one with zeros (`fill(0)`) before it drops or
replaces the reference. The secrets are the static private key, the ephemeral
private key, the chaining key, the handshake encryption key, the handshake
hash and the send and receive transport keys. These intermediates are zeroed
too: DH outputs once mixed in, the HKDF pseudorandom key, the PKCS#8 wrapping
of a private scalar, and a PKCS#8-encoded private key read from storage once
its raw key is cut out.

The class KDoc calls this best effort: it is hygiene and makes no compliance
claim. These copies are out of reach:

- A generational collector may copy an array before it is zeroed.
- The JCA objects (`SecretKeySpec`, `PKCS8EncodedKeySpec`, `PrivateKey`,
  `Mac`, `Cipher`) keep their own clones.
- The static key is stored as a Base64 `String`, which is immutable.
- The X25519 implementations behind `X25519` (the platform provider, or Bouncy
  Castle where the platform has none) keep their own working state.

The static private key lives as long as the session object. `reset()` keeps it.

Public keys (ours, the peer's, both ephemerals) and the prologue are not
secret and are not zeroed. Their getters (`getRemoteStaticKey`,
`getStaticPublicKey`, `getPrologue`) return copies.

This covers the responder only. The initiator sessions keep their own Noise
state and do not zero it: `NoiseInitiatorSession` (`ble/BleClient.kt`), used
when the phone connects to a desktop over BLE, and `NoiseNKSession`
(`bootstrap/BootstrapClient.kt`), used to fetch a CA bundle. Both use `X25519`,
so the PKCS#8 wrapping it builds is zeroed for them as well.

## Components

Paths are relative to `app/src/main/kotlin/com/automatethethings/xkey/`.

| Component | File | Role |
|-----------|------|------|
| `NoiseSession` | `ble/NoiseSession.kt` | Owns the secret arrays. Zeroes them in `loadStaticKey`, `generateStaticKey`, `generateEphemeralKey`, `initializeHandshakeState`, `mixHash`, `mixKey`, `mixDh`, `hkdf2`, `splitSymmetricState`, `processHandshakeFinal` and `reset` |
| `NoiseSession.getStoredStaticKeyPair` | `ble/NoiseSession.kt` | Companion loader for the stored static key pair, used by `DeviceDetailActivity`. Zeroes the PKCS#8 encoding once the raw key is cut out, and the decoded private key when the public key does not decode or a key has the wrong size |
| `NoiseSession.secretArraysForTest` | `ble/NoiseSession.kt` | Test seam that returns the live secret arrays (not copies) by field name |
| `X25519` | `ble/X25519.kt` | Key agreement for every Noise handshake. Zeroes the PKCS#8 wrapping of the private scalar |
| `GattServer` (`zeroOnce`) | `ble/GattServer.kt` | Calls `reset()` once per session when a BLE session ends |
| `StreamPairingSession` (`zeroKeys`, `keysZeroed`) | `transport/StreamPairingSession.kt` | Calls `reset()` once per connection when a TCP or USB connection ends, under the connection's `sendLock` |
| `ConnectionSenders` (`retire`) | `remote/ConnectionSenders.kt` | Drops an ended connection's sender, then runs the transport's zeroing. The zeroing runs even if the coroutine scope is cancelled |

At rest, the static key pair lives in `EncryptedSharedPreferences`
(`xkey_noise_keys`, Keystore `MasterKey` AES256_GCM) as Base64 strings. That
is outside the scope of zeroization.

## Android entry points served

There are no wire methods or UI entry points. This behaviour runs inside every
Noise session the transports create (`NoiseSession()` in `GattServer`,
`TcpHsmServer` and `UsbAccessoryServer`), and on their teardown paths.

## Main flow

```mermaid
sequenceDiagram
    participant T as Transport (GattServer / StreamPairingSession)
    participant N as NoiseSession
    participant X as X25519
    participant J as JCA (Mac, Cipher)

    T->>N: loadStaticKey(context)
    N->>N: PKCS#8 form? copy raw key, fill(0) encoding
    N->>N: replacing staticPrivateKey? fill(0) old
    opt known desktop with a stored fingerprint
        T->>N: setPrologue(prologue), reset()
    end
    T->>N: processHandshakeMessage(msg1)
    N->>N: initializeHandshakeState: fill(0) old hash, chaining, ephemeral and encryption keys
    N->>X: dh (PKCS#8 wrapping fill(0) after the key spec is built)
    N->>J: hkdf2: prk fill(0)
    N->>N: mixKey: old chainingKey / encryptionKey fill(0)
    N->>N: mixDh: finally secret.fill(0)
    N->>N: mixHash: previous handshakeHash fill(0)
    T->>N: processHandshakeMessage(msg3)
    N->>N: splitSymmetricState: sendKey / recvKey set, chainingKey and encryptionKey fill(0)
    N->>N: ephemeralPrivateKey fill(0), dropped
    Note over T,N: transport messages with sendKey / recvKey
    T->>N: reset() on teardown (once)
    N->>N: fill(0) ephemeral, chaining, hash, encryption, send, recv keys
    Note over N: staticPrivateKey kept (device identity)
```

`reset()` makes no new secret. The next msg1 creates the handshake state and
the ephemeral key.

Teardown waits for a frame that is being sent, so keys are never zeroed
mid-send. `GattServer` takes `sendMutex` and then `noiseMutex`;
`StreamPairingSession` takes `sendLock`. When a BLE session is revoked, replaced
or ended while its handshake message is processed, `handleHandshakeMessage`
zeroes it at once, under `noiseMutex` only.

## Errors and refusals

| Condition | Behaviour |
|-----------|-----------|
| Mixing a DH output fails | `mixDh` still zeroes the DH output (`finally`) |
| HKDF expand throws | `hkdf2` still zeroes the pseudorandom key (`finally`) |
| Building the `PKCS8EncodedKeySpec` throws | `X25519` still zeroes the PKCS#8 wrapping (`finally`) |
| The platform has no X25519 provider | `X25519` uses Bouncy Castle, which needs no PKCS#8 wrapping |
| X25519 fails for any other reason, or the result is all zeros | `X25519` throws `NoiseException`; there is no second attempt |
| The static key cannot be loaded or saved | `loadStaticKey` zeroes and drops the static private key the session holds, and throws `NoiseException`. The transport does not serve the connection |
| A handshake fails part way | The transport ends the session, and its teardown calls `reset()`. TCP and USB also close the connection; the failed BLE handshake does not itself drop the link |
| Teardown reached twice | `GattServer.zeroOnce` and `StreamPairingSession`'s `zeroKeys` reset only once |

Zeroization raises no errors of its own.

## Tests

Unit tests (`app/src/test`):

- `NoiseSessionZeroizationTest`: the session overwrites its secrets on `reset()` and when the handshake completes, a reset session can run a new handshake, and a key handed out by a getter survives a reset.
- `NoiseHandshakeTest`: the handshake, and `loadStaticKey` and `getStoredStaticKeyPair` failing closed.
- `GattServerReconnectTest`, `GattServerRevocationTest`, `GattServerSessionRaceTest`: the keys are zeroed on BLE teardown.
- `BoundSenderLifecycleTest`, `StreamPairingSessionRevocationTest`, `StreamFrameLimitsTest`: the keys are zeroed on stream teardown.

Instrumented tests (`app/src/androidTest`):

- `NoiseStaticKeyMigrationTest`: the stored-key format conversion on the load path.

The tests prove only that the session overwrites the arrays it owns. They do
not prove that no copy is left on the heap.

## Related features

- [Noise pairing](../noise-pairing/architecture.md): the handshake these keys belong to.
- [BLE transport](../ble-transport/architecture.md): the BLE side of the session lifecycle.
- [Exportable symmetric keys](../exportable-symmetric-keys/architecture.md): software key material, which is outside this zeroization scope.
