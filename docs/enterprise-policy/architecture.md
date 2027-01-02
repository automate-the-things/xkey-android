# Enterprise policy architecture

> **Status: REFERENCE** · Scope: how the enterprise policy is signed, delivered, pinned and applied, and what it locks · Last verified: 2026-12-28

The phone side of the signed policy is built: the check of the signed file, the
store, the three carriers, the locks and the TCP gate. The signed file is a JWS
in compact form. Desktop work is named as such.
The [work items](#work-items) link each part to its SPEC.md row.

## Summary

A security officer (SO) writes one YAML `policy:` block, signs it with the SO
key, and delivers the signed file to desktops and phones. The phone accepts a
policy only when its ES256 signature verifies under the pinned SO key and its
serial is higher than the one it holds. The file can reach the phone three
ways: Android managed configuration from an EMM, an import by the user, or a
push from a paired desktop. Each route is only a carrier: the phone trusts the
signature, never the route.

The policy sits over these user settings. The user's stored choice is kept, and
the policy decides the value in force:

| Setting | File |
|---|---|
| `UserVerificationPolicy`, `BiometricAuthMode`, `AttestationBiometricPolicy`, `AuthTimeWindow` | `app/src/main/kotlin/com/automatethethings/xkey/settings/BiometricSettings.kt` |
| `requireFullAttestation`, `requireTrustedIDevID`, `trustNewDevices`, `tpmCertificateDays` and the `DEFAULT`, `PERMISSIVE` and `STRICT` presets | `app/src/main/kotlin/com/automatethethings/xkey/settings/TrustedComputingSettings.kt` |
| Per-key sharing policy | [key-sharing](../key-sharing/architecture.md) |
| Native USB and TCP transports | `app/src/main/kotlin/com/automatethethings/xkey/usb/UsbHsmSettings.kt` |

Backup is off: `android:allowBackup="false"` and
`android:fullBackupContent="false"` (`app/src/main/AndroidManifest.xml`), and
the data extraction rules exclude the root, file, database, shared preference
and external domains from cloud backup and device transfer.

## Work items

Work items, each a [SPEC.md](../SPEC.md) row, which holds the status. A
desktop item, and the desktop side of an item for both, is work in the desktop
repository, go-xkey.

| Item | Feature | Side | Status | Content |
|---|---|---|---|---|
| T1 | tcp-adb-gate | xkey-android | shipped | TCP server stays off while USB debugging is off; default stays false |
| T2 | desktop-tcp-opt-in | desktop | phone side shipped; desktop side in [go-xkey issue 39](https://github.com/automate-the-things/go-xkey/issues/39) | The desktop relay and its TCP transport refuse unless explicitly enabled; policy field and lock |
| U1 | usb-host-probe | desktop | phone side shipped; desktop side in [go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122) | A USB mode for the desktop conformance probe, and a udev rule for the AOA IDs |
| U2 | usb-live-run | both | planned | Live AOA run on a dedicated test phone, results recorded in [usb-transport](../usb-transport/engineering.md) |
| U3 | usb-desktop-scheme | desktop | phone side shipped; desktop side in [go-xkey issue 123](https://github.com/automate-the-things/go-xkey/issues/123) | A `usb://` scheme in the desktop CLI for the store methods |
| E1 | signed-policy-envelope | both | in progress: the phone reads the signed file as a JWS in compact form; a test vector shared by both sides and a file signed by the desktop are still to come ([#695](https://github.com/automate-the-things/xkey-android/issues/695)); desktop side in [go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40) | The signed file format, pinning and anti-rollback, which the phone has; the desktop's sign and import commands |
| E2 | policy-golden-fixture | both | phone side shipped; desktop side in [go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40) | One shared golden policy fixture parsed by a unit test on each side; the phone has the fixture and its test |
| E3 | enterprise-policy-store | xkey-android | shipped | Verify, pin, enforce the serial, apply the locks, locked UI states, audit |
| E4 | policy-carriers | xkey-android | shipped | Managed configuration and user import (file or QR) |
| E5 | policy-desktop-push | both | shipped | Push of the signed file from a paired desktop over the Noise session |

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

So the phone does not reuse the desktop's sealed section. It takes the signed
file defined here (E1). Signing and importing that file on the desktop is
desktop work: the desktop keeps its PIN-keyed sealing as its local at-rest
check, and `xkey policy import <file>` is to verify the signature, then seal
the section as it does today (or replace the HMAC), with no SO PIN and no
wizard run per machine.

## Signed policy file (E1)

The signed file is a JWS in compact form ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)):
three segments of unpadded base64url with a dot between them.

```
BASE64URL(header) "." BASE64URL(payload) "." BASE64URL(signature)

header = { "alg": "ES256", "kid": <SO key id>, "typ": "xkey-policy+jws" }
```

- **Header.** A JSON object with exactly the members `alg`, `kid` and `typ`. Any
  other header parameter is refused, so the file cannot bring a key of its own
  or ask for an extension.
- **`alg`** is ES256: ECDSA P-256 with SHA-256
  ([RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) section 3.4). The accepted
  key decides the algorithm; `alg` must agree with it and never chooses a check.
- **`kid`** is the lowercase hex SHA-256 of the SO key's SubjectPublicKeyInfo
  (SPKI).
- **`typ`** is `xkey-policy+jws`. It keeps a token the same key signed for
  another purpose from passing as a policy.
- **Payload.** The shared `policy:` block as JSON, plus `policy_serial` (a
  monotonic integer, distinct from the schema `policy_version`), `org_id`,
  `not_before`, `expires` and the `phone_*` fields below. The phone requires
  `policy_version`, `policy_serial`, `org_id`, `not_before` and `expires`; the
  two times are RFC 3339 UTC, and `expires` is after `not_before`.
  `organization_name` and `next_so_key_spki` are optional.
- **Signature.** The 64-byte `r || s` over the ASCII bytes of the first two
  segments with the dot between them, exactly as delivered. The payload needs no
  canonical form: it may be laid out freely, and a changed layout is a changed
  file with another signature. The SO key may be held on a hardware security
  key, in a phone's StrongBox or on the key server.
- **Size.** At most 65536 bytes. One LF or CR LF at the very end is not part of
  the file; any other white space makes it no policy file.
- **Name.** The media type is `application/xkey-policy+jws` and the file name
  ends in `.xkey-policy`.
- The phone reads the file with `PolicyFile`, `PolicySignature`, `CanonicalJson`
  (a strict JSON reader) and `PolicyPayload` (`policy/`), and
  `PolicyEnvelopeVerifier` (`enterprise/`) makes the checks in order.
- The commands `xkey policy sign` and `xkey policy import` are desktop work.

The phone reads no other format. A JSON object with the members `payload`,
`alg`, `kid` and `sig`, the format before this one, is refused `BAD_FORMAT` on
every route, and nothing converts it.

## Pinning, downgrade and removal

- **Pin at first import.** The first policy the phone accepts pins its SO
  public key. The file names its signer only by `kid`, so the carrier must also
  bring the key; without it the first import is refused `NO_KEY`. A
  managed-configuration `so_key_pin` (SHA-256 of the SO key's SPKI), when
  present, is used instead and beats trust-on-first-use.
- **Monotonic serial.** Every later policy must verify under the pinned key
  and carry a `policy_serial` greater than the stored one. A lower or equal
  serial is refused, so an old policy can never be replayed. When the file
  already in force arrives again by managed configuration or desktop push, with
  or without its line break, it is reported as unchanged and is not stored
  again; a user import of it is refused `LOW_SERIAL`.
- **Validity.** A policy is refused before `not_before` and from `expires` on.
  A policy already applied stays in force after it expires.
- **Key rotation.** A policy signed by the current SO key may name the next
  one in `next_so_key_spki` (unpadded base64url of a P-256 SPKI); the phone
  then moves its pin to it. The only other way to move the pin is a managed
  configuration whose `so_key_pin` names another key and whose `so_key` brings
  that key, with a policy signed by it.
- **Retired keys.** A key is retired when the pin moves from it to another key,
  in either of the two ways. The phone never goes back to a retired key. A
  managed configuration that names and brings a retired key is refused
  `RETIRED_KEY` before the signature is checked; a policy whose
  `next_so_key_spki` names a retired key is refused the same way, on every
  route, after its signature is verified. The pin, the policy in force and the
  stored file stay. A file or a push signed by a retired key is checked with the
  pinned key and refused `WRONG_KEY`. To undo a rotation, the organization moves
  to a new key.
- **Two moves in one delivery.** A managed configuration can name a new key
  whose policy names the next one. The phone judges this as one step: both keys
  it leaves are retired in the same write, and a policy that names the key the
  same delivery replaces is refused `RETIRED_KEY` with nothing changed.
- **Storage.** The pin, the serial, the applied policy and the ids of the
  retired keys live in the app-private file `enterprise_policy.bin`, sealed with
  AES-256-GCM under an Android Keystore key. The file is separate from the app
  lock's seal, so the policy is in force while the app is sealed. The record
  keeps the signed file as it was delivered, without the line break at its end.
  When the store loads it, it reads the file's form, its `kid` and its payload
  and does not check the signature again: the signature was checked when the
  policy was accepted, the seal protects the record since, and after a key
  rotation the pin is the next key, not the one that signed the file.
- **List of retired keys.** The ids (SHA-256 of the SPKI) follow the policy file
  in the record, 32 bytes each, up to its end. They are written in the same atomic
  write as the new pin and are never dropped. The key that signed the stored
  policy also counts as retired when it is not the pinned key, whether or not
  the list has it. So a record without a list is read, and the key its last
  rotation left is refused; keys left before that are not known from such a
  record. A record with a cut id, a repeated id or the id of the pinned key is
  unreadable.
- **Unreadable store.** A stored policy that cannot be read counts as in force
  with the strictest values, not as absent. New policies are refused
  `STORE_UNREADABLE`. The store is read again at each later use until a read
  succeeds, so a Keystore that failed once does not lock a phone, with or
  without a policy, until the app restarts. A damaged record fails every read
  and stays refused. After a failed read, a use starts a new one only when five
  seconds have passed, in which time the phone sleeps may not count; until
  then the policy stays unreadable. A record that holds a file in the format
  before the JWS fails every read too: only clearing the app's data ends that
  state.
- **Removal.** Only by wiping the app (clear data or uninstall), which also
  destroys every Keystore key the app holds. A user cannot drop to personal
  mode and keep the keys, which is stronger than the desktop, where deleting
  the HMAC file keeps them.
- **Audit.** Every apply, key rotation, pin replacement and refused policy is
  an [audit-log](../audit-log/architecture.md) event. The entry of a
  `RETIRED_KEY` refusal also holds the id of the retired key (`keyId`).

The verifier makes its checks in this order and stops at the first that fails:

1. The form of the file, the header and `typ`: `BAD_FORMAT`.
2. The key to check with, from `so_key_pin`, the stored pin and the key the
   carrier brings, never from the file: `NO_KEY` or `PIN_MISMATCH`.
3. `alg`: `BAD_ALG`.
4. Whether the key to check with is retired: `RETIRED_KEY`.
5. `kid`: `WRONG_KEY`.
6. The signature: `BAD_SIGNATURE`.
7. The payload, which is read as JSON only now: `BAD_FORMAT`.
8. Whether the next key the policy names is retired: `RETIRED_KEY`.
9. The serial, then the two times: `LOW_SERIAL`, `NOT_YET_VALID`, `EXPIRED`.

A payload with the member `policy_signature_class` is refused `BAD_FORMAT`: the
phone cannot enforce it yet and does not drop it silently.

A refusal has one reason (`RefusalReason`):

| Reason | Meaning |
|---|---|
| `BAD_FORMAT` | Not a policy file, or a payload the phone cannot read or enforce |
| `BAD_ALG` | `alg` is not `ES256` |
| `BAD_SIGNATURE` | The signature does not verify |
| `WRONG_KEY` | `kid` does not name the trusted key |
| `NO_KEY` | No key is pinned and none was brought |
| `LOW_SERIAL` | The serial is not above the stored one |
| `NOT_YET_VALID`, `EXPIRED` | Outside `not_before` to `expires` |
| `PIN_MISMATCH` | The key does not match `so_key_pin`, or `so_key_pin` is malformed |
| `RETIRED_KEY` | The managed configuration names, or the policy changes to, a key the phone has moved away from |
| `STORE_UNREADABLE`, `STORE_WRITE_FAILED` | The stored policy cannot be read, or the new one cannot be saved |

## Delivery routes (E4, E5)

| Route | Carrier | Notes |
|---|---|---|
| Managed configuration | `RestrictionsManager` string keys `so_policy`, optional `so_key_pin` (64 hex characters) and optional `so_key` (the SO key's SPKI DER in standard base64), declared in `app/src/main/res/xml/app_restrictions.xml` | Read at start and on every change. The same values are handled once. After `NOT_YET_VALID`, `EXPIRED`, `STORE_UNREADABLE` or `STORE_WRITE_FAILED` they are not remembered, so the next read tries them again and audits another refusal if it fails. `so_key` is needed for the first import. Removing `so_policy` clears nothing. Needs an EMM whose device policy controller is the device or profile owner; the app enrols nothing itself. Absent on unmanaged phones |
| User import | A file opened or shared to the app or chosen with "Import policy file" in Settings, or a QR code from "Scan policy QR". One code carries at most 2953 characters | Shows the organization, serial and signing key, and applies on confirmation. Brings no key, so it works on a phone that already has a pinned SO key and is refused `NO_KEY` on any other. Verifiable offline |
| Desktop push | `local.setPolicy` over the paired Noise session | Convenient for desktop-led fleets; the desktop is not a trust root, it only forwards the signed file |

All three hand the same bytes to one verifier (E3), and no route trims them. What
is not a policy file by its form is refused `BAD_FORMAT` and audited once without
a call of the store; the QR scanner does not accept it at all. A route that delivers an
unsigned or wrongly signed policy changes nothing.

`local.setPolicy` takes `envelope` (the file as a string) and an optional
`soKeySpki` (the SO key's SPKI DER in standard base64), which counts only while
no key is pinned.

| Outcome | Answer |
|---|---|
| Applied | `applied` true, `policySerial`, `keyRotated` |
| Already in force | `applied` false, `unchanged` true, `policySerial` |
| Refused | Error `OPERATION_DENIED`, "Policy refused: " and the reason |
| Bad parameters | Error `INVALID_PARAMS` |
| Peer not paired | Error `PAIRING_REQUIRED` |

## What it locks

The phone needs no `lock_*` key to apply a field. Settings disables the controls
for user verification, attestation, new devices, native USB and the TCP server
when the policy decides them, and shows "Set by your organisation". The app lock
section is described in [app-lock](../app-lock/architecture.md). A refused write
or operation throws `PolicyLockedException` and is audited; over the wire it is
`OPERATION_DENIED`.

| Area | Fields | Effect on the phone |
|---|---|---|
| Transports | `phone_allow_tcp_transport`, `phone_allow_native_usb`, `phone_allow_ble` | `false` forces the transport off and disables its switch; BLE has no switch, and `false` stops its advertising |
| Algorithms | `phone_allowed_key_algorithms`, `phone_require_strongbox` | Key creation refuses other algorithms; names are compared without case, `-` or `_`, and `EdDSA` and `Ed25519` are the same name. StrongBox required refuses every new key outside StrongBox, so also software and exportable keys |
| Attestation | `attestation_mode`, `pairing_allow_unattestable_devices` | `attestation_mode` turns `requireFullAttestation` and `requireTrustedIDevID` on, unless it is `auto`, `software` or empty. `pairing_allow_unattestable_devices` `false` turns `trustNewDevices` off. All three settings are enforced only while the user's `enabled` (Trusted computing) is on; it is off by default and no policy field sets it. What each setting refuses is in [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md) |
| Certificates of a desktop's TPM keys | `phone_tpm_certificate_validity` (duration) | Replaces the user's `tpmCertificateDays`, longer or shorter: how long the two certificates this phone issues at an enrollment are valid. A whole number of days from 1 to 41666666 when written in hours (`999999984h`), since each part of a duration has at most nine digits; with minutes and seconds added, up to 42372685 days (`999999999h999999999m999987660s`). Any other value refuses the whole policy. A policy that cannot be read keeps the user's value up to 365 days. Certificates already issued are not changed. See [the issued certificates](../trusted-computing-enrollment/architecture.md#the-issued-certificates) |
| PCR banks of a desktop's quote | `allowed_pcr_banks` (list of strings) | The PCR banks a desktop's quote may use, at the enrollment and at each later check. See [Allowed PCR banks](#allowed-pcr-banks) |
| User verification | `fido2_always_uv`, `phone_attestation_biometric_policy`, `phone_auth_time_window_max` | `fido2_always_uv` `true` sets `UserVerificationPolicy.REQUIRED`; `phone_attestation_biometric_policy` sets `AttestationBiometricPolicy` (`paired_devices_skip`, `never`, any other value is `ALWAYS`); the time window and the length of a session are capped |
| PIN | `min_pin_length`, `pin_max_attempts` | Read and type-checked only; the app does not apply them to its PINs yet |
| PIN and passphrase derivation | `phone_require_approved_algorithms` (boolean) | `true` derives every new hash of a PIN and key of a vault passphrase with Android's own PBKDF2 in place of Argon2id, and replaces an Argon2id record at its next correct entry, before that entry is answered (`EnterprisePolicyGate.requiresApprovedAlgorithms`, asked at each derivation). A policy that cannot be read asks for it too. An absent field, `null`, `false` and no policy do not; records made with PBKDF2 then stay and still verify. See [derivation records](../pin/architecture.md#derivation-records) |
| Backup and export | `phone_allow_desktop_backup`, `phone_allow_key_export`, `phone_allowed_sharing_policies` | Refuses backup storage, export and the creation of exportable keys, or sharing policies outside the list; `PRIVATE` is always allowed |
| Sync | `phone_sync_allow_secret_export`, `lock_phone_sync_policy` (desktop), `phone_allow_store_sync` (phone) | `phone_allow_store_sync` `false` turns store sync off; `phone_sync_allow_secret_export` is read but not acted on |
| Audit | `user_can_view_audit_log` | `false` hides the audit log |
| Verified boot | `phone_trusted_boot_keys` | See below |
| App lock | `phone_max_idle_timeout`, `phone_seal_timeout`, `phone_lock_on_screen_off`, `phone_allow_requests_while_locked` | See [app-lock](../app-lock/architecture.md) (L4) |
| Reads without a prompt | `phone_allow_unprompted_read` (boolean) | Whether the phone may give a paired desktop an entry of the phone's own password vault without a prompt. Only `true` allows it: an absent field, `null` and `false` do not, and neither does a policy that cannot be read. Without a policy the user decides. The app has no such read yet, so the field is read and type-checked and changes nothing today. The reads of a desktop's own password store over USB are not part of it |
| Vault factors | `vault_factor_rule`, `phone_vault_factor_roots` | None yet; see [Vault factor rule](#vault-factor-rule) |

### Trusted verified-boot keys

Key attestation reports the verified boot state and the verified-boot key of
the operating system. Stock Android reports `VERIFIED`. An alternate operating
system such as GrapheneOS, installed with a locked bootloader and its own
verified-boot key, reports `SELF_SIGNED`. The policy field
`phone_trusted_boot_keys` lists the SHA-256 digests of the boot keys the SO
accepts, each as 64 hex characters. A `SELF_SIGNED` state is accepted only when
the attestation reports a locked bootloader and the reported boot key is in the
list; an unlocked bootloader is never accepted. With the list empty only
`VERIFIED` passes. With the field not set there is no restriction.

The phone checks its own boot state when a desktop calls `local.attestDevice`,
and answers `ATTESTATION_FAILED` when the state is not accepted
(`BootStateGate`).

### Vault factor rule

Two fields say which factors may open the vault of a paired desktop:

| Field | Value |
|---|---|
| `vault_factor_rule` | `any` or `key_with_pin`, exact characters. Absent or `null` means `any`. The field is shared with the desktop |
| `phone_vault_factor_roots` | A list of at most 16 root certificates of the makers whose keys can show that they are used with a PIN. Each entry is the DER of one X.509 certificate as unpadded base64url. Its basic constraints must say CA, and a key usage, when it has one, must allow `keyCertSign` |

- **`key_with_pin` is refused for now.** The phone does not enforce it yet, and a
  rule it does not enforce must not pass as applied. A policy with this value is
  refused as a format error (`BAD_FORMAT`), as is any other value.
- **The roots are read and checked, and not used yet.** Nothing compares a key
  with them. One entry that is not such a certificate, or a seventeenth entry,
  refuses the whole policy. The dates of a root, and whether it is self-signed,
  are not checked. An empty list is allowed and means no roots.
- **The answer of the gate.** `EnterprisePolicyGate.vaultFactorRule` returns the
  rule and its roots. Without a policy the rule is `any` with no roots. A policy
  that cannot be read counts as `key_with_pin` with no roots, the strictest
  answer: with no root, no key can show that it is used with its PIN.

The two fields are not in the golden policy file described below. They join it
with the change that makes the phone enforce the rule.

### Allowed PCR banks

A desktop's TPM quotes its PCR values in the bank of the hash algorithm its
attestation key names itself with. `allowed_pcr_banks` lists the banks the phone
accepts: one or more of `sha256`, `sha384` and `sha512`, in exactly these
characters. The field is shared with the desktop.

- **The format.** An absent field and `null` are the same: not set. An empty
  list, a value that is not a list of strings, and a list with any other name,
  also beside allowed ones, refuse the whole policy as a format error
  (`BAD_FORMAT`). `sha1` is such a name.
- **The answer of the gate.** `EnterprisePolicyGate.allowedPcrBanks` returns the
  listed banks. Without a policy, or with the field not set, it returns all
  three. A policy that cannot be read allows none, because it may have allowed
  fewer and which ones is not known.
- **The one place it is enforced.** `DesktopQuoteCheck.run` asks for the allowed
  banks at each check, so a changed policy counts from the next check on. A
  desktop whose bank is not allowed is refused before it is asked for a quote.
  The SHA-1 bank is refused there under every policy, and with no policy.
- **What the user sees.** The reason names the desktop's bank and the allowed
  ones. At an enrollment it is stored as a `QuoteInvalid` refusal; at a later
  check the desktop is not verified, and its earlier check is removed. See
  [the ceremony and the later check](../trusted-computing-enrollment/architecture.md#the-later-check).
- **A recorded check is not looked at again.** One that is still within its
  accepted age serves operations until it is too old, also when the policy has
  changed since.

The field is not in the golden policy file described below.

## One YAML block for both sides

The SO writes one `policy:` block:

```yaml
policy:
  policy_version: 2
  policy_serial: 17
  org_id: example-org
  not_before: "2030-01-01T00:00:00Z"
  expires: "2031-01-01T00:00:00Z"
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

The desktop is to ignore the `phone_*` fields. The phone ignores desktop-only
fields (`allowed_backends`, `storage_type`, `extension_*`, `api_explorer_*`).
Shared fields such as the PIN rules, `fido2_always_uv`, `attestation_mode` and
`allowed_pcr_banks` are meant for both. The phone refuses a policy with an unknown `phone_*` field, because a
restriction it cannot enforce must not pass as applied; other unknown fields
are ignored on both sides, so either side can add its own fields first.
Durations are hours, minutes and seconds in that order, such as `5m`, `30s` or
`1h30m`; zero is refused.

E2 keeps the two parsers in step: one golden fixture, parsed by a unit test in
each repository. The phone has the fixture and its test,
`PolicyGoldenFixtureTest`; the desktop's copy and test are desktop work,
[go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40).

The fixture is `app/src/test/resources/enterprise-policy/golden-policy.json`:
a payload that sets every phone and shared field except `vault_factor_rule`,
`phone_vault_factor_roots` and `allowed_pcr_banks`, plus desktop-only and unknown
fields. It is a payload alone, without header and signature. It is laid out as
RFC 8785 canonical JSON, which the signature does not need. Its SHA-256 is in
`golden-policy.json.sha256` next to it. The desktop repository is to hold the
same bytes and assert the same hash, so a fixture change lands in both
repositories with the new hash.

## Transport defaults

### TCP over adb: off by default on both sides

- The setting defaults to false: `tcpHsmEnabled` in
  `app/src/main/kotlin/com/automatethethings/xkey/usb/UsbHsmSettings.kt`.
- In the app only the user's "TCP Pairing (ADB)" switch writes it, under
  Developer Options in Settings
  (`app/src/main/kotlin/com/automatethethings/xkey/ui/SettingsActivity.kt`).
  Device tests under `app/src/androidTest` write it too, in settings of their own
  run. The setup helpers `TcpHsmSettingEnabler`, `NativeUsbSettingEnabler` and
  `EnableTcpPairingHelper` write the app's own when they are started with the
  instrumentation argument `settings app`. There is no debug source set,
  first-run code or build config field that turns it on.
- A backup or device transfer cannot restore it as true, since backup is off
  (above).
- The service applies the setting, together with USB debugging, on start and
  on every change of either (`observeTcpTransport`,
  `app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt`),
  and the server binds loopback only
  (`app/src/main/kotlin/com/automatethethings/xkey/tcp/TcpHsmServer.kt`),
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
it, and the switch keeps showing it. Every change of the setting is an audit
event; a gate refusal is not (one log line per transition). A policy with
`phone_allow_tcp_transport` `false` keeps the server off. Every start and stop
goes through one serialized entry, and the service stops the server as it is
destroyed.

The phone side of T2 is built. The desktop refuses TCP and the relay unless
`phone.tcp_transport_enabled` (default false) or the `--enable-tcp` flag turns
them on. Its reading of `phone_allow_tcp_transport` and
`lock_phone_transport_policy`, with an audit event, is
[go-xkey issue 39](https://github.com/automate-the-things/go-xkey/issues/39).
No default changes.

### Native USB: off by default, the supported cable transport

The phone side is complete ([usb-transport](../usb-transport/architecture.md)):
the accessory is ignored unless Native USB Mode is on
(`app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt`),
and it needs no adb or developer option. The desktop's AOA host and its Noise
transport exist in its SDK, but the desktop CLI does not use them yet.

An end-to-end live run (U1 to U3) is planned. U1 and U3 are desktop work; the
procedure and the results table for U2 are in
[the live run page](../usb-transport/engineering.md). It needs:

1. A host driver: a USB mode of the desktop conformance probe, built with USB
   support, running the same checks as its TCP mode (U1,
   [go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122)).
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
| `PolicyEnvelopeVerifier` | Checks the form, the trusted key, `alg`, whether the key is retired, `kid`, the ES256 signature over the bytes as delivered, the payload, whether the next key is retired, the serial, `not_before` and `expires`, in this order |
| `EnterprisePolicyStore` | Holds the pin, serial and applied policy under a Keystore key; exposes the effective policy as a flow (`None`, `Unreadable` or `Applied`) |
| `PolicyIntake` | The one path from every carrier to the store; refuses what is not a policy file |
| `ManagedConfigPolicySource`, `ManagedConfigWatcher` | The managed configuration carrier |
| `PolicyImportActivity`, `EnterprisePolicySection.kt` | The user import carrier: preview and confirmation, and the Settings card |
| `DesktopPushPolicySource` | The desktop push carrier; implements `PolicySource` and records the pushing desktop in the audit entry |
| Settings enforcement | Each settings repository reads the effective policy and refuses writes to a locked field |
| `EnterprisePolicyGate` | The locks on key creation, sharing, export, store sync and desktop backup, and two answers nothing asks for yet: whether a read of the phone's own vault without a prompt is allowed (`allowsUnpromptedRead`), and which factors may open a desktop's vault (`vaultFactorRule`) |
| `BootStateGate` | The trusted verified-boot keys |
| Audit events | Apply, refuse, rotate and pin replacement events |

The components are in
`app/src/main/kotlin/com/automatethethings/xkey/enterprise/`, except the two
import screens, which are in `ui/`. The readers of the signed file and of its
payload are in `policy/`.

## Testing

- Never set device owner or profile owner, and never do domain enrolment, on a
  personal phone.
- Managed configuration is covered by unit tests that pass a restrictions
  `Bundle` to `ManagedConfigPolicySource`; an emulator-only test DPC job
  is added only if it is ever needed. `ManagedConfigRetryTest` covers which
  refusals are tried again: a policy refused before its start time, or as expired
  under a wrong clock, applies at a later sync, and a replaced policy is refused
  and audited once.
- Device tests use user import (`PolicyImportFlowTest`) and desktop push
  (`TcpSetPolicyTest`), with a throwaway SO test key.
- The verifier's tests cover the order of the checks, a good signature, a wrong
  key, a changed payload, a lower serial, an expired policy, a key rotation and
  the refusal of the format before the JWS. `PolicyQrSizeTest` covers the largest
  file one QR code carries.
