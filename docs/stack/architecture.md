# Stack — Architecture

> **Status: REFERENCE** · Last verified: 2026-12-09
> Where the phone sits in the stack. The whole stack is drawn in go-trusted-platform's [Stack Architecture](https://github.com/automate-the-things/go-trusted-platform/blob/main/docs/unified-architecture.md).

xkey-android turns an Android phone into a hardware security module for the desktop. Keys live in Android Keystore (StrongBox or TEE) and each use is confirmed with biometrics. It shares no code with the Go projects: it is coupled to them by the wire protocol only, whose desktop half is `go-xkms/xkey/pkg/pairing`. The phone is always remote to the stack.

```mermaid
flowchart TB
    tp["go-trusted-platform"]
    qb["go-quicbaas"]
    xkmsd["xkmsd (go-xkms)<br/>phone backend"]
    xkey["xkey (go-xkms/xkey)<br/>desktop app and bridge"]
    phone["xkey-android<br/>Android Keystore: StrongBox / TEE"]

    tp --> qb
    qb -->|"composes go-xkms"| xkmsd
    xkey -->|"go-xkms SDK"| xkmsd
    xkey <-->|"Noise XX, JSON-RPC 2.0<br/>BLE GATT · USB AOA · TCP over ADB"| phone
    xkey -->|"bridges remote.* calls"| xkmsd
```

| Link | Status |
|---|---|
| Pairing: Noise_XX_25519_ChaChaPoly_SHA256 after an identity exchange ([noise-pairing](../noise-pairing/architecture.md)) | Built |
| Transports: [BLE](../ble-transport/architecture.md), [USB AOA](../usb-transport/architecture.md), [loopback TCP for ADB and emulators](../tcp-pairing/architecture.md) | Built |
| `local.*` methods run on the phone; `remote.*` methods from the phone reach `xkmsd` backends through the desktop bridge ([remote-key-access](../remote-key-access/architecture.md)) | Built |
| `xkmsd` uses a paired phone as its `phone` key backend (BLE or TCP, created when the phone connects) | Built in go-xkms |
| Phone FIDO2 backend, password-vault RPCs, trusted-computing enrollment | In progress |

Status per feature is in [SPEC](../SPEC.md).
