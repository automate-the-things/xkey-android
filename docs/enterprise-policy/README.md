# Enterprise policy

> **Status: PARTIAL** · Last verified: 2026-12-23
> A signed security-officer (SO) policy file shared by the xkey desktop and this app, and the transport defaults it can lock. The phone's policy store, its three carriers and the TCP gate are built; the rest is planned.

- [design.md](design.md): the signed policy envelope, its three delivery routes,
  what it locks, the one YAML block both sides read, trusted verified-boot keys,
  the transport defaults (TCP over adb and native USB), and how it is tested.

Work items, each a [SPEC.md](../SPEC.md) row:

| Item | Feature | Side | Status | Content |
|---|---|---|---|---|
| T1 | tcp-adb-gate | xkey-android | shipped | TCP server stays off while USB debugging is off; default stays false |
| T2 | desktop-tcp-opt-in | desktop | planned | The desktop relay and its TCP transport refuse unless explicitly enabled; policy field and lock |
| U1 | usb-host-probe | desktop | planned | A USB mode for the desktop conformance probe, and a udev rule for the AOA IDs |
| U2 | usb-live-run | both | planned | Live AOA run on a dedicated test phone, results recorded in [usb-transport](../usb-transport/architecture.md) |
| U3 | usb-desktop-scheme | desktop | planned | A `usb://` scheme in the desktop CLI for the store methods |
| E1 | signed-policy-envelope | desktop | planned | The signed envelope format, sign and import commands, pinning and anti-rollback |
| E2 | policy-golden-fixture | both | planned | One shared golden policy fixture parsed by a unit test on each side |
| E3 | enterprise-policy-store | xkey-android | shipped | Verify, pin, enforce the serial, apply the locks, locked UI states, audit |
| E4 | policy-carriers | xkey-android | shipped | Managed configuration and user import (file or QR) |
| E5 | policy-desktop-push | both | shipped | Push of the signed file from a paired desktop over the Noise session |
