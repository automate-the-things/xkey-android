# Enterprise policy design

> **Status: PLANNED** · Last verified: 2026-12-02
> One signed security-officer policy file for the xkey desktop and this app: how it is signed, delivered, pinned and applied, what it locks, and the transport defaults it can lock. No implementation starts until testing of the current code is complete.

## Summary

A security officer (SO) writes one YAML `policy:` block, signs it with the SO
key, and delivers the signed file to desktops and phones. The phone accepts a
policy only when its ES256 signature verifies under the pinned SO key and its
serial is higher than the one it holds. The file can reach the phone three
ways: Android managed configuration from an EMM, an import by the user, or a
push from a paired desktop. Each route is only a carrier: the phone trusts the
signature, never the route.

Today the app has no enterprise layer. There is no `RestrictionsManager`,
`app_restrictions` resource, `DevicePolicyManager` use or SO concept in
`app/src/main`. Every policy-like setting is user-owned:

| Setting | File |
|---|---|
| `UserVerificationPolicy`, `BiometricAuthMode`, `AttestationBiometricPolicy`, `AuthTimeWindow` | `app/src/main/kotlin/com/automatethethings/xkey/settings/BiometricSettings.kt` |
| `requireFullAttestation`, `requireTrustedIDevID`, `trustNewDevices` and the DEFAULT, PERMISSIVE and STRICT presets | `app/src/main/kotlin/com/automatethethings/xkey/settings/TrustedComputingSettings.kt` |
| Per-key sharing policy | [key-sharing](../key-sharing/architecture.md) |
| Native USB and TCP transports | `app/src/main/kotlin/com/automatethethings/xkey/usb/UsbHsmSettings.kt` |

Backup is already off: `android:allowBackup="false"` and
`android:fullBackupContent="false"` (`app/src/main/AndroidManifest.xml:56,58`),
and the data extraction rules exclude every domain.

## The desktop today

The desktop's enterprise mode keeps its policy in the `policy:` section of its
YAML configuration file: PIN length and attempts, allowed and default backends,
FIDO2 user verification and presence, attestation mode, auto-unseal, the
`user_can_*` switches, phone pairing rules and phone sync export, each user
choice with a `lock_*` partner where the SO may fix it. The section is sealed
with an HMAC-SHA256 under a key derived from the SO PIN, written by the setup
wizard on each machine. Until the SO logs in the desktop runs its default
policy.

That design does not carry over to a phone:

- It is symmetric and per machine, so every device would need the SO PIN.
- Deleting the HMAC file returns a machine to personal mode.
- There is no anti-rollback: an old file with its old HMAC still verifies.
- There is no import: each machine is provisioned by hand.

So there is no signed SO file the phone could reuse, and one is defined here
(E1), on the desktop first. The desktop keeps its PIN-keyed sealing as its
local at-rest check: `xkey policy import <file>` verifies the signature, then
seals the section as it does today (or replaces the HMAC), with no SO PIN and
no wizard run per machine.

## Signed policy envelope (E1)

```
{ "payload": <canonical JSON of the policy section>,
  "alg": "ES256", "kid": <SO key id>, "sig": <signature> }
```

- The payload is the canonical JSON of the shared `policy:` block, plus
  `policy_serial` (a monotonic integer, distinct from the schema
  `policy_version`), `org_id`, `not_before`, `expires` and the `phone_*`
  fields below.
- `alg` is ES256: ECDSA P-256 with SHA-256. The SO key may be held on a
  hardware security key, in a phone's StrongBox or on the key server.
- The desktop gains `xkey policy sign` and `xkey policy import`.

## Pinning, downgrade and removal

- **Pin at first import.** The first policy the phone accepts pins its SO
  public key. A managed-configuration `so_key_pin` (SHA-256 of the SO key's
  SubjectPublicKeyInfo), when present, is used instead and beats
  trust-on-first-use.
- **Monotonic serial.** Every later policy must verify under the pinned key
  and carry a `policy_serial` greater than the stored one. A lower or equal
  serial is refused, so an old policy can never be replayed.
- **Key rotation.** A policy signed by the current SO key may name the next
  one; the phone moves its pin only through such a policy.
- **Storage.** The pin, the serial and the applied policy live in app-private
  storage sealed by a Keystore-wrapped key.
- **Removal.** Only by wiping the app (clear data or uninstall), which also
  destroys every Keystore key the app holds. A user cannot drop to personal
  mode and keep the keys, which is stronger than the desktop, where deleting
  the HMAC file keeps them.
- **Audit.** Every apply and every refusal (bad signature, wrong key, low
  serial, expired) is an [audit-log](../audit-log/architecture.md) event.

## Delivery routes (E4, E5)

| Route | Carrier | Notes |
|---|---|---|
| Managed configuration | `RestrictionsManager` string keys `so_policy` and optional `so_key_pin`, declared in `app_restrictions.xml` | Needs an EMM whose device policy controller is the device or profile owner; the app enrols nothing itself. Absent on unmanaged phones |
| User import | A file from the Share sheet, or a QR code | Works on any phone, verifiable offline |
| Desktop push | `local.setPolicy` over the paired Noise session | Convenient for desktop-led fleets; the desktop is not a trust root, it only forwards the signed file |

All three hand the same bytes to one verifier (E3). A route that delivers an
unsigned or wrongly signed policy changes nothing.

## What it locks

Each phone field has a `lock_*` partner where the user would otherwise choose.
When a field is locked, the matching Settings control shows the enforced value
and is disabled.

| Area | Fields | Effect on the phone |
|---|---|---|
| Transports | `phone_allow_tcp_transport`, `phone_allow_native_usb`, `phone_allow_ble` | `false` forces the transport off and hides its switch |
| Algorithms | `phone_allowed_key_algorithms`, `phone_require_strongbox` | Key creation refuses other algorithms; StrongBox required also refuses exportable symmetric keys |
| Attestation | `attestation_mode`, `pairing_allow_unattestable_devices` | Mapped to `requireFullAttestation` and `requireTrustedIDevID`; pairing refuses unattestable desktops when false |
| User verification | `fido2_always_uv`, `phone_attestation_biometric_policy`, `phone_auth_time_window_max` | `fido2_always_uv` sets `UserVerificationPolicy.REQUIRED`; the time window is capped |
| PIN | `min_pin_length`, `pin_max_attempts` | Applied to the `local.pin*` family |
| Backup and export | `phone_allow_desktop_backup`, `phone_allow_key_export`, `phone_allowed_sharing_policies` | Refuses backup storage, export, or sharing policies outside the list |
| Sync | `phone_sync_allow_secret_export`, `lock_phone_sync_policy` (desktop), `phone_allow_store_sync` (phone) | Store sync off when not allowed |
| Audit | `user_can_view_audit_log` | Hides the audit screen |
| Verified boot | `phone_trusted_boot_keys` | See below |
| App lock | `phone_max_idle_timeout`, `phone_seal_timeout`, `phone_lock_on_screen_off`, `phone_allow_requests_while_locked` | See [app-lock](../app-lock/design.md) (L4) |

### Trusted verified-boot keys

Key attestation reports the verified boot state and the verified-boot key of
the operating system. Stock Android reports `VERIFIED`. An alternate operating
system such as GrapheneOS, installed with a locked bootloader and its own
verified-boot key, reports `SELF_SIGNED`. The policy field
`phone_trusted_boot_keys` lists the SHA-256 digests of the boot keys the SO
accepts. A `SELF_SIGNED` state is accepted only when the attestation reports a
locked bootloader and the reported boot key is in the list; an unlocked
bootloader is never accepted. With the list empty only `VERIFIED` passes.

## One YAML block for both sides

The SO writes one `policy:` block:

```yaml
policy:
  policy_version: 2
  policy_serial: 17
  org_id: example-org
  organization_name: Example Org
  min_pin_length: 8
  pin_max_attempts: 5
  fido2_always_uv: true
  attestation_mode: strict
  allowed_backends: [tpm2, pkcs11]      # desktop only
  phone_allow_tcp_transport: false      # phone only
  lock_phone_transport_policy: true
  phone_require_strongbox: true
  phone_trusted_boot_keys:
    - "<sha-256 of an accepted verified-boot key>"
  phone_max_idle_timeout: 5m
```

The desktop ignores the `phone_*` fields. The phone ignores desktop-only fields
(`allowed_backends`, `storage_type`, `extension_*`, `api_explorer_*`). Shared
fields such as the PIN rules, `fido2_always_uv` and `attestation_mode` apply on
both. The phone refuses a policy with an unknown `phone_*` field, because a
restriction it cannot enforce must not pass as applied; other unknown fields
are ignored on both sides, so either side can add its own fields first. E2 keeps the two parsers in step: one golden fixture, parsed by a unit
test in each repository.

The fixture is `app/src/test/resources/enterprise-policy/golden-policy.json`:
the canonical JSON (RFC 8785) of a payload that sets every phone and shared
field, plus desktop-only and unknown fields. Its SHA-256 is in
`golden-policy.json.sha256` next to it. The desktop repository is to hold the
same bytes and assert the same hash, so a fixture change lands in both
repositories with the new hash.

## Transport defaults

### TCP over adb: off by default on both sides

- The setting defaults to false:
  `app/src/main/kotlin/com/automatethethings/xkey/usb/UsbHsmSettings.kt:70-71`.
- Only two things write it: the user's "TCP Pairing (ADB)" switch in the
  Developer Options section of Settings
  (`app/src/main/kotlin/com/automatethethings/xkey/ui/SettingsActivity.kt:1631`),
  and instrumentation helpers that run only in the device test suites
  (`app/src/androidTest/kotlin/com/automatethethings/xkey/e2e/TcpHsmSettingEnabler.kt:54`,
  `app/src/androidTest/kotlin/com/automatethethings/xkey/tcp/EnableTcpPairingHelper.kt:50`).
  There is no debug source set, first-run code or build config field that
  turns it on.
- A backup or device transfer cannot restore it as true, since backup is off
  (above).
- The service applies the setting, together with USB debugging, on start and
  on every change of either (`observeTcpTransport`,
  `app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt:937`),
  and the server binds loopback only
  (`app/src/main/kotlin/com/automatethethings/xkey/tcp/TcpHsmServer.kt:158`),
  reachable from a desktop only through `adb forward`.
- The desktop never runs adb itself. Its TCP pairing transport is used only by
  its development conformance probe, which does not ship, and its relay
  command binds loopback and runs only when the user starts it.

T1 hardens the phone side (shipped, SPEC row `tcp-adb-gate`): the server runs
only while the setting is on and `Settings.Global.ADB_ENABLED` is 1
(`app/src/main/kotlin/com/automatethethings/xkey/tcp/AdbDebuggingState.kt`;
a missing or unreadable value is off). USB debugging turned off stops a
running server whatever the setting says, and turned back on restarts it when
the setting is on. The setting stays the user's choice: the gate never writes
it, and the switch keeps showing it. Every enable is an audit event; a gate
refusal is not (one log line per transition). Every start and stop goes
through one serialized entry, and the service stops the server as it is
destroyed. T2 makes the desktop side explicit: a
`phone.tcp_transport_enabled` key (default false) or an `--enable-tcp` flag is
required, with `phone_allow_tcp_transport` and `lock_phone_transport_policy`
in the policy. Nothing flips a default, because nothing is on today.

### Native USB: off by default, the supported cable transport

The phone side is complete ([usb-transport](../usb-transport/architecture.md)):
the accessory is ignored unless Native USB Mode is on
(`app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt:787`),
and it needs no adb or developer option. The desktop's AOA host and its Noise
transport exist in its SDK, but the desktop CLI does not use them yet.

For an end-to-end live run (U1 to U3):

1. A host driver: a USB mode of the desktop conformance probe, built with USB
   support, running the same checks as its TCP mode (U1).
2. Host permissions: a udev rule for the Google AOA vendor ID `0x18d1`,
   product IDs `0x2d00` to `0x2d05`, and for the phone's normal ID, so libusb
   can send the AOA control transfers (U1).
3. Phone setup by hand: Native USB Mode on, and a tap to open xKey on the
   accessory prompt. In accessory mode the port is no longer a normal adb port,
   so the run uses a dedicated test phone that is not otherwise in use (U2).
4. The desktop `usb://` scheme for the store methods (U3). The five vault
   verbs stay out until the desktop serves them over USB (see
   password-vault-rpcs in [SPEC.md](../SPEC.md)).

## Components (E3)

| Component | Role |
|---|---|
| `PolicyEnvelopeVerifier` | Parses the envelope, checks ES256 over the canonical payload, `kid`, the pinned key, serial, `not_before` and `expires` |
| `EnterprisePolicyStore` | Holds the pin, serial and applied policy under a Keystore-wrapped key; exposes the effective policy as a flow |
| `PolicySource` | One interface per carrier: managed configuration, user import, desktop push |
| Settings enforcement | Each settings repository reads the effective policy and refuses writes to a locked field |
| Audit events | Apply, refuse and rotate events |

## Testing

- Never set device owner or profile owner, and never do domain enrolment, on a
  personal phone.
- Managed configuration is covered by unit tests that inject a restrictions
  `Bundle` behind the `PolicySource` interface; an emulator-only test DPC job
  is added only if it is ever needed.
- Live device tests use only user import, with a throwaway SO test key.
- Envelope tests cover a good signature, a wrong key, a tampered payload, a
  lower serial, an expired policy and a key rotation.
