# Administrator guide

> **Status: REFERENCE** · Scope: deploying the app in an organization with a signed policy · Last verified: 2026-12-27
> How to deploy the app in an organization: managed configuration, the signed policy, the settings to know, backup and upgrades.

The app takes its rules from one policy file signed by a security officer (SO).
The managed configuration, a file and a paired desktop only carry that file. The
app applies it only if the signature verifies. [architecture.md](architecture.md) describes
the design behind it.

## Managed configuration keys

The app declares four keys in `app/src/main/res/xml/app_restrictions.xml`. All
are strings and none has a default.

| Key | Value | Effect |
|---|---|---|
| `so_policy` | The text of the signed policy file | The policy to apply. Blank or absent delivers nothing and removes nothing |
| `so_key_pin` | SHA-256 of the SO public key (SubjectPublicKeyInfo, DER), 64 hex digits | The only SO key the app accepts from managed configuration |
| `so_key` | The SO public key (SubjectPublicKeyInfo, DER) in standard padded base64, at most 4096 bytes before the encoding | The key itself. The first policy needs it |
| `so_signature_class` | `hybrid` | The app refuses every policy signed with a classical key, however it is delivered. See [Require a composite key](#require-a-composite-key) |

There is no managed configuration key for a single app setting. Settings are
controlled only through the fields of the signed policy.

A pin that is not 64 hex digits is refused with `PIN_MISMATCH`. A key that is
not valid base64, or is longer than 4096 bytes, is refused with `BAD_FORMAT`.
While `so_signature_class` has any value other than `hybrid`, every policy is
refused with `BAD_FORMAT`. A blank value counts as absent.

The app reads the managed configuration when its process starts and when Android
reports a change while the process runs. It handles the same values only
once, except after `NOT_YET_VALID`, `EXPIRED`, `STORE_UNREADABLE` or
`STORE_WRITE_FAILED`. After one of these it tries the same values again the next
time it reads the configuration. Each refused try adds an entry to the audit
log.

## The signed policy file

The file is a JWS in compact form (RFC 7515): three segments of unpadded
base64url with a dot between them, `header.payload.signature`, at most 65536
bytes. Its media type is `application/xkey-policy+jws` and its name ends in
`.xkey-policy`.

| Segment | Content |
|---|---|
| header | A JSON object with exactly the three members below |
| payload | The policy, a JSON object |
| signature | The signature, in the form of its algorithm, see [Key types](#key-types) |

| Header member | Value |
|---|---|
| `alg` | `ES256` or `ML-DSA-65-ES384`, as the signing key requires |
| `kid` | SHA-256 of the signing key's SubjectPublicKeyInfo, 64 lowercase hex digits |
| `typ` | `xkey-policy+jws` |

The signature covers the characters `header.payload` as they stand in the file.
Nothing may be changed after signing, not even the layout of the payload's JSON.

One line break at the end of the file is allowed. Any other white space, before,
in or after the three segments, makes the app refuse the file.

The app verifies policies; it has no function to create or sign one.

### Key types

The SO key has one of two types. The type alone decides the algorithm: a file
signed with the other one is refused with `BAD_ALG`.

| SO key | `alg` | Signature | Class shown |
|---|---|---|---|
| P-256 | `ES256` | 64 bytes, `r \|\| s` | classical |
| Composite of ML-DSA-65 and P-384 | `ML-DSA-65-ES384` | The 3309 bytes of the ML-DSA-65 signature, then the ECDSA signature in DER form | hybrid |

The composite key is a SubjectPublicKeyInfo as in
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), and the signature follows
[draft-ietf-jose-pq-composite-sigs-06](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/06/).
The app accepts such a file only when both parts of the signature verify.

The signature of a composite file is about 4550 characters long in the file,
against 86 for `ES256`. Such a file does not fit in one QR code: import it as a
file, or deliver it another way.

### Require a composite key

An organization that has moved to a composite key can make the phone refuse
every policy signed with a P-256 key. Either of these requires it:

- the field `policy_signature_class` with the value `hybrid` in the policy in
  force. It counts for the policies after that one, not for the policy that
  carries it. Repeat the field in every later policy: one without it ends the
  requirement.
- the managed configuration key `so_signature_class` with the value `hybrid`.
  It also counts for the first policy, and for a file, a QR code and a paired
  desktop as well as for the managed configuration.

A policy signed with a P-256 key is then refused with `BAD_ALG`. A policy
already in force stays in force, whichever key signed it.

**Warning:** move to the composite key before you require it, or in the same
policy with `next_so_key_spki`. If a policy in force requires `hybrid` while the
phone still accepts only a P-256 key, the phone refuses every later policy until
the managed configuration brings a composite key in `so_key_pin` and `so_key`,
with a policy signed by it.

### Files in the older format

Earlier versions of the app read a policy file that was one JSON object with the
members `payload`, `alg`, `kid` and `sig`. The app does not read or convert that
format any more:

- A file in that format is refused with `BAD_FORMAT`. Sign the policy again in
  the format above, with a `policy_serial` higher than the one in force.
- **Warning:** a phone that stored a policy in that format cannot read it after
  the upgrade. The app then applies its strictest rules and refuses every new
  policy with `STORE_UNREADABLE`. Only clearing the app's data ends this, and
  that destroys the app's keys and pairings.

### Payload fields that identify the policy

| Field | Type | Required | Meaning |
|---|---|---|---|
| `policy_version` | positive integer | yes | Format version of the policy |
| `policy_serial` | positive integer | yes | Must be higher than the serial in force |
| `org_id` | non-blank string | yes | Identifier of the organization. Must be the same as in the policy in force, see [Change the organization ID](#change-the-organization-id) |
| `not_before` | time | yes | The policy is refused before this time |
| `expires` | time, after `not_before` | yes | The policy is refused from this time on |
| `organization_name` | string | no | Name shown to the user |
| `next_so_key_spki` | unpadded base64url | no | Next SO key, of either [type](#key-types). Once this policy applies, the app accepts only that key |
| `policy_signature_class` | `hybrid` | no | Later policies must be signed with a composite key, see [Require a composite key](#require-a-composite-key) |

Times are RFC 3339 in UTC, for example `2030-01-01T00:00:00Z`. The validity
dates are checked when a policy is applied. A policy already in force stays in
force after `expires`.

### Payload fields that set rules

Every field below is optional. A field that is absent or `null` sets no rule.
Durations are strings of hours, minutes and seconds in that order, such as
`1h`, `5m`, `30s` or `1h30m`, and must be longer than zero.

| Field | Type | Effect |
|---|---|---|
| `phone_allow_tcp_transport` | boolean | `false` turns the TCP pairing server off and refuses to turn it on |
| `phone_allow_native_usb` | boolean | `false` turns native USB off and refuses to turn it on |
| `phone_allow_ble` | boolean | `false` stops Bluetooth LE advertising and the Bluetooth LE server |
| `phone_allowed_key_algorithms` | list of strings | New keys may use only these algorithms. Case, `-` and `_` are ignored, and `EdDSA` and `Ed25519` are the same. An empty list allows none |
| `phone_require_strongbox` | boolean | `true` refuses to create a key outside StrongBox |
| `phone_allow_key_export` | boolean | `false` refuses to export a key and to create an exportable key |
| `phone_allowed_sharing_policies` | list of strings | A key may be given only these sharing policies. `PRIVATE` is always allowed |
| `phone_allow_store_sync` | boolean | `false` refuses store sync |
| `phone_allow_desktop_backup` | boolean | `false` refuses to store a desktop backup on the phone. A stored one can still be fetched |
| `phone_trusted_boot_keys` | list of 64-digit hex strings | When set, even to an empty list, requires a locked bootloader. A phone with a self-signed operating system passes only if its boot key is listed. Checked only when a desktop asks the phone to attest itself (`local.attestDevice`) |
| `attestation_mode` | string | Any value other than `auto`, `software` or the empty string turns on "require full attestation" and "require trusted IDevID". Has no effect while Trusted computing is off, which no policy field turns on |
| `pairing_allow_unattestable_devices` | boolean | `false` turns "trust new devices" off. Has no effect while Trusted computing is off |
| `fido2_always_uv` | boolean | `true` forces user verification on |
| `phone_attestation_biometric_policy` | string | `always`, `paired_devices_skip` or `never`, in any case. Any other value counts as `always` |
| `phone_auth_time_window_max` | duration | Longest time one user verification may serve further operations. Below 30 seconds every operation is verified. Has no effect while user verification is not required, so set `fido2_always_uv` too |
| `phone_max_idle_timeout` | duration, 1 to 60 minutes | Longest idle time before the app locks. A shorter user value stays |
| `phone_lock_on_screen_off` | boolean | `true` makes the app lock when the screen turns off. `false` does not turn the user's setting off |
| `phone_seal_timeout` | duration or `on_reboot` | Longest time without use before the app seals. Any value also makes the app start sealed every time it starts, not only after a reboot; `on_reboot` sets only that. Must not be shorter than `phone_max_idle_timeout` |
| `phone_allow_requests_while_locked` | boolean | `true` lets a paired desktop read stored secrets while the app is locked: one-time passwords, one-time-password and password sync, and reads of the password and seal stores over USB. These requests show no prompt on the phone, locked or unlocked. Key operations ask when the key requires it. Passwords also need an unlocked vault: an app lock locks a USB session's vault that has a factor, until the desktop unlocks it again. Over any other link password sync is refused as soon as one desktop's vault has a factor. Backups stay refused while locked |
| `user_can_view_audit_log` | boolean | `false` hides the audit log screen |

These fields are read and checked for their type, but the app does not act on
them: `min_pin_length` (positive integer), `pin_max_attempts` (positive
integer), `phone_sync_allow_secret_export` (boolean) and every field that starts
with `lock_` (boolean).

A known field with the wrong type, or a `phone_` field the app does not know,
makes the app refuse the whole policy. So does the field
`policy_signature_class` with any value other than `hybrid`, `null` included.
Other unknown fields are ignored. A number
that is not a 64-bit integer, or a member name used twice in one object, makes
the app refuse the file wherever it stands.

A policy covers the user's choice and does not overwrite it. In Settings,
a control for user verification, attestation, new devices, native USB or the TCP
server that the policy decides is disabled and shows "Set by your organisation".

## Deliver a policy

### Prepare the key and the file

These steps make a P-256 key and an `ES256` file. For a composite key, make the
key and the files with a tool that supports `ML-DSA-65-ES384`. `so_key`,
`so_key_pin` and `kid` are made from its SubjectPublicKeyInfo in the same way.

1. Create a P-256 key and keep it off the phone:
   `openssl ecparam -name prime256v1 -genkey -noout -out so-key.pem`.
2. Get the value of `so_key`:
   `openssl ec -in so-key.pem -pubout -outform DER | base64 -w0`.
3. Get the value of `so_key_pin`:
   `openssl ec -in so-key.pem -pubout -outform DER | sha256sum`. Use the 64 hex
   digits. They are also the `kid`.
4. Write the payload as JSON, and the header
   `{"alg":"ES256","kid":"<the 64 hex digits>","typ":"xkey-policy+jws"}`.
5. Encode the header and the payload each in unpadded base64url and join them
   with a dot: `header.payload`. Sign these ASCII bytes with ES256.
   `openssl dgst -sha256 -sign` writes the signature in DER form, which the app
   does not accept: convert it to the 64-byte `r || s` form.
6. Encode the signature in unpadded base64url and add it after a second dot.
   Save the result in a file whose name ends in `.xkey-policy`.

The app has no tool for steps 4 to 6.

### Through managed configuration

1. Set `so_key_pin`, `so_key` and `so_policy` for the app.
2. The app applies the policy the next time it reads the configuration. A policy
   delivered before its `not_before` time is refused. The app does not apply it
   by itself when that time comes, but at the next app start or configuration
   change after it.

With a pin set, the app accepts only the key that matches it. If the stored key
does not match and `so_key` does, `so_key` replaces the stored key. To update
the policy, set `so_policy` to a file with a higher `policy_serial`.

After a policy with `next_so_key_spki` applies, set `so_key_pin` and `so_key` to
the new key together with the next policy. Until then the pin names the old key,
and managed configuration cannot deliver a policy signed with the new key.

### Change the organization ID

The first policy binds the phone to its `org_id`. A later policy with another
`org_id` is refused with `WRONG_ORG`, on every way of delivery. The app compares
the ID letter by letter: `Example-Org` is not `example-org`, and a space more is
another ID. So choose the ID once and copy it into every policy.

A policy that names the next key in `next_so_key_spki` must carry the same
`org_id` too. A change of the key in that way does not allow another ID.

To change the ID, use a new key and the managed configuration:

1. Create a new SO key.
2. Sign a policy with it that has the new `org_id` and a `policy_serial` higher
   than the one in force.
3. Set `so_key_pin`, `so_key` and `so_policy` to the new key and this policy
   together.

From then on the app accepts only the new ID. On a phone without managed
configuration, only clearing the app's storage or uninstalling the app ends the
binding. Both also delete everything else the app stores on the phone.

### By file or QR code

The user can import a policy file in Settings under "Organization policy" with
"Import policy file" or "Scan policy QR", or by opening or sharing the file to
the app. The app shows the organization, the organization ID, the serial, the
signing key and the class of the signature, and applies the policy after the user
confirms.

The class is "classical" for a signature with one classical algorithm and
"hybrid" for one that combines a classical algorithm with ML-DSA. A policy signed
`ES256` shows "Signature: classical", one signed `ML-DSA-65-ES384` shows
"Signature: hybrid". The "Organization policy" card in Settings shows the same
line for the policy in force.

Android offers the app for a file with the media type
`application/xkey-policy+jws` or `application/json`, and for a shared text. It
also offers it for a file whose name ends in `.xkey-policy`, but only when the
app that opens the file puts the file name in the address it passes on, and only
when that address has at most two dots before the ending's own. If the app is not
offered, use "Import policy file".

A QR code holds the text of the file. One code carries at most 2953 characters
(version 40 at error correction level L). Deliver a longer file another way. A
file signed with a composite key is always longer.

This works only on a phone that already has an SO key. The first policy must
come through managed configuration or from a paired desktop.

### From a paired desktop

A paired desktop can send the policy with the `local.setPolicy` method, with the
text of the policy file in `envelope`. The first policy also needs the SO public
key in `soKeySpki` (SubjectPublicKeyInfo, DER, in standard base64); a phone that
already has an SO key ignores it. The phone answers a refused policy with
`OPERATION_DENIED` and the text "Policy refused:" followed by the reason.

### When a policy is refused

A refused policy changes nothing: the policy in force stays.

| Reason | Cause |
|---|---|
| `BAD_FORMAT` | The file, a field or the key is malformed, the file is in the older format, or `policy_signature_class` or `so_signature_class` has a value other than `hybrid` |
| `BAD_ALG` | `alg` is not the algorithm of the SO key, see [Key types](#key-types), or the SO key is a P-256 key and a [composite key is required](#require-a-composite-key) |
| `BAD_SIGNATURE` | The signature does not verify. For a composite key, at least one of its two parts does not |
| `WRONG_KEY` | The policy is signed with another key than the accepted one |
| `NO_KEY` | The phone has no SO key and none was delivered |
| `PIN_MISMATCH` | No available key matches `so_key_pin`, or the pin is malformed |
| `WRONG_ORG` | `org_id` is not the same, letter by letter, as in the policy in force |
| `LOW_SERIAL` | `policy_serial` is not higher than the one in force |
| `NOT_YET_VALID` | `not_before` is in the future |
| `EXPIRED` | `expires` has passed |
| `STORE_UNREADABLE` | The stored policy or the managed configuration cannot be read |
| `STORE_WRITE_FAILED` | The policy could not be stored |

Applied and refused policies are recorded in the
[audit log](../audit-log/architecture.md).

## Remove a policy

The app has no function to remove a policy. Clearing the managed configuration
keys leaves the policy in force. To relax a rule, deliver a policy with a higher
serial that leaves the field out. To remove the policy, clear the app's storage
or uninstall the app. Both also delete everything else the app stores on the
phone.

If the stored policy cannot be read, the app applies its strictest rules and
refuses every new policy. Settings then says that the policy cannot be read and
is treated as in force. If this stays so, only clearing the app's storage or
uninstalling the app ends it.

## App settings to know

These are the values before a user or a policy changes them.

| Setting | Default | Policy field |
|---|---|---|
| Native USB | off | `phone_allow_native_usb` |
| TCP pairing server | off | `phone_allow_tcp_transport` |
| Bluetooth LE | allowed, no setting | `phone_allow_ble` |
| User verification | required, for each operation | `fido2_always_uv`, `phone_auth_time_window_max` |
| Biometric for attestation | always | `phone_attestation_biometric_policy` |
| Lock after idle time | 5 minutes (1 to 60) | `phone_max_idle_timeout` |
| Lock when the screen turns off | on | `phone_lock_on_screen_off` |
| Seal after time without use | off (1 to 24 hours) | `phone_seal_timeout` |
| Seal on restart | off | `phone_seal_timeout` |
| Trusted computing | off | none |
| Require full attestation | off | `attestation_mode` |
| Require trusted IDevID | off | `attestation_mode` |
| Trust new devices | on | `pairing_allow_unattestable_devices` |
| Credential provider | off | none |
| Automatic trust store bootstrap | on | none |
| SO PIN and user PIN | not set | none |
| Failed PIN attempts before lockout | 5 | none |
| First PIN lockout | 300 seconds, each later one doubles up to 24 hours | none |

The TCP pairing server also stays stopped while USB debugging is off on the
phone. [App lock](../app-lock/architecture.md) describes the lock and the seal,
[USB transport](../usb-transport/architecture.md) native USB,
[PIN](../pin/architecture.md) the PINs, and
[trust store bootstrap](../trust-store-bootstrap/architecture.md) the bootstrap
methods.

**Warning:** do not remove the phone's screen lock while seal on restart is
on, whether the user or `phone_seal_timeout` turned it on. If xKey stops or
the phone restarts afterwards, its stored secrets may be lost for good. If the
screen lock was removed, set a new one and use the Seal action in xKey before
restarting the phone.

## Backup

Android does not back up the app. Its manifest turns backup off, and its data
extraction rules exclude all app data from cloud backup and from device-to-device
transfer. After a reinstall or on a new phone the app starts empty, with no keys,
no pairings, no settings and no policy.

The app can hold encrypted backups that belong to a paired desktop, see
[desktop backup store](../desktop-backup-store/architecture.md). They are not a
backup of the phone, and they are deleted with the app's storage.

To back up the desktop's data:

1. Connect the paired desktop.
2. On the main screen, tap "Desktop Backup", then "Create backup".
3. Enter the backup password twice and choose the items.
4. Tap "Back up". The phone stores the encrypted backup.

To restore it to the desktop:

1. Connect the paired desktop.
2. On the main screen, tap "Desktop Backup", then "Restore latest backup".
3. Enter the password the backup was created with and tap "Restore".

The phone always restores the latest backup it stores. The app cannot recover a
lost password.

## App upgrades

The release build has the application ID `com.automatethethings.xkey` and needs
Android 9 (API 28) or later. Android installs an upgrade over the app only if
both are signed with the same key; see
[release signing](../release-signing/architecture.md). The debug build has the
application ID `com.automatethethings.xkey.debug` and is a separate app with
separate data.

A release build takes its version code and version name from the release tag, so
these values tell two releases apart; see
[versioning](../play-store/versioning.md). A build made without them has version
code 1 and version name 1.0.0.

An upgrade keeps the app's storage and its Android Keystore keys: keys,
pairings, settings, the audit log, and the policy with its SO key and serial.
The app moves its database to the new format when it first opens it. There is no
move back to an older format, so an older app cannot open the database of a
newer one that changed the format.

After an upgrade the app opens locked and reads the managed configuration at its
next start.

To upgrade:

1. Download the APK, `SHA256SUMS` and `signer-cert-sha256.txt` of the release.
2. Check them as described in [From a release](../../README.md#from-a-release).
3. Run `adb install -r xkey-android-<tag>.apk`.
4. Open the app and unlock it.

Do not uninstall the old app first. That deletes its keys and data.
