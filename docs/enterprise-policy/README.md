# Enterprise policy

> **Status: REFERENCE** · Scope: signed enterprise policy and the transport defaults it can lock · Last verified: 2026-12-23

A security officer (SO) signs one policy file for the xkey desktop and this
app. The phone verifies the file, takes it from three carriers, stores it and
applies its locks. It also keeps the TCP server off while USB debugging is off.

- [design.md](design.md): the signed policy envelope, its three delivery routes,
  what it locks, the one YAML block both sides read, trusted verified-boot keys,
  the transport defaults (TCP over adb and native USB), and how it is tested.

Work items, each a [SPEC.md](../SPEC.md) row, which holds the status. A
desktop item, and the desktop side of an item for both, is work in the desktop
repository.

| Item | Feature | Side | Status | Content |
|---|---|---|---|---|
| T1 | tcp-adb-gate | xkey-android | shipped | TCP server stays off while USB debugging is off; default stays false |
| T2 | desktop-tcp-opt-in | desktop | planned | The desktop relay and its TCP transport refuse unless explicitly enabled; policy field and lock |
| U1 | usb-host-probe | desktop | planned | A USB mode for the desktop conformance probe, and a udev rule for the AOA IDs |
| U2 | usb-live-run | both | planned | Live AOA run on a dedicated test phone, results recorded in [usb-transport](../usb-transport/architecture.md) |
| U3 | usb-desktop-scheme | desktop | planned | A `usb://` scheme in the desktop CLI for the store methods |
| E1 | signed-policy-envelope | both | in progress | The signed envelope format, pinning and anti-rollback, which the phone has; the desktop's sign and import commands |
| E2 | policy-golden-fixture | both | in progress | One shared golden policy fixture parsed by a unit test on each side; the phone has the fixture and its test |
| E3 | enterprise-policy-store | xkey-android | shipped | Verify, pin, enforce the serial, apply the locks, locked UI states, audit |
| E4 | policy-carriers | xkey-android | shipped | Managed configuration and user import (file or QR) |
| E5 | policy-desktop-push | both | shipped | Push of the signed file from a paired desktop over the Noise session |
