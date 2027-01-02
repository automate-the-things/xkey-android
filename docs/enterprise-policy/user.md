# Administrator guide

> **Status: REFERENCE** · Scope: deploying the app in an organization with a signed policy · Last verified: 2026-12-28
> How to deploy the app in an organization: managed configuration, the signed policy, the settings to know, backup and upgrades.

The app takes its rules from one policy file signed by a security officer (SO).
The managed configuration, a file and a paired desktop only carry that file. The
app applies it only if the signature verifies. [architecture.md](architecture.md) describes
the design behind it.

## Managed configuration keys

The app declares three keys in `app/src/main/res/xml/app_restrictions.xml`. All
are strings and none has a default.

| Key | Value | Effect |
|---|---|---|
| `so_policy` | The text of the signed policy file | The policy to apply. Blank or absent delivers nothing and removes nothing |
| `so_key_pin` | SHA-256 of the SO public key (SubjectPublicKeyInfo, DER), 64 hex digits | The only SO key the app accepts from managed configuration |
| `so_key` | The SO public key (SubjectPublicKeyInfo, DER) in standard padded base64, at most 1024 bytes | The key itself. The first policy needs it |

There is no managed configuration key for a single app setting. Settings are
controlled only through the fields of the signed policy.

A pin that is not 64 hex digits is refused with `PIN_MISMATCH`. A key that is
not valid base64, or is longer than 1024 bytes, is refused with `BAD_FORMAT`.

The app reads the managed configuration when its process starts and when Android
reports a change while the process runs. It handles the same three values only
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
| signature | The 64-byte `r \|\| s` signature |

| Header member | Value |
|---|---|
| `alg` | `ES256` |
| `kid` | SHA-256 of the signing key's SubjectPublicKeyInfo, 64 lowercase hex digits |
| `typ` | `xkey-policy+jws` |

The signature covers the characters `header.payload` as they stand in the file.
Nothing may be changed after signing, not even the layout of the payload's JSON.

One line break at the end of the file is allowed. Any other white space, before,
in or after the three segments, makes the app refuse the file.

The SO key is a P-256 key. The app verifies policies; it has no function to
create or sign one.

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
| `org_id` | non-blank string | yes | Identifier of the organization |
| `not_before` | time | yes | The policy is refused before this time |
| `expires` | time, after `not_before` | yes | The policy is refused from this time on |
| `organization_name` | string | no | Name shown to the user |
| `next_so_key_spki` | unpadded base64url | no | Next SO key (P-256). Once this policy applies, the app accepts only that key |

Times are RFC 3339 in UTC, for example `2030-01-01T00:00:00Z`. The validity
dates are checked when a policy is applied. A policy already in force stays in
force after `expires`.

### Payload fields that set rules

Every field below is optional. A field that is absent or `null` sets no rule,
except `phone_allow_unprompted_read`: a policy without it does not allow what
the field is about.
Durations are strings of hours, minutes and seconds in that order, such as
`1h`, `5m`, `30s` or `1h30m`, and must be longer than zero.

| Field | Type | Effect |
|---|---|---|
| `phone_allow_tcp_transport` | boolean | `false` turns the TCP pairing server off and refuses to turn it on |
| `phone_allow_native_usb` | boolean | `false` turns native USB off and refuses to turn it on |
| `phone_allow_ble` | boolean | `false` stops Bluetooth LE advertising and the Bluetooth LE server |
| `phone_allowed_key_algorithms` | list of strings | New keys may use only these algorithms. Case, `-` and `_` are ignored, and `EdDSA` and `Ed25519` are the same. An empty list allows none |
| `phone_require_strongbox` | boolean | `true` refuses to create a key outside StrongBox |
| `phone_require_approved_algorithms` | boolean | `true` makes the app derive PINs and vault passphrases with PBKDF2 (HMAC-SHA-256, 600000 iterations) in place of Argon2id. PBKDF2 is an approved algorithm; the code that computes it is Android's own and is not a validated module. The SHA-256 it uses runs in the platform's validated module where the phone's Android version has a certificate. A new PIN or passphrase uses it at once; an existing one is changed over at its next correct entry, which takes longer that one time. Until then its Argon2id hash stays. If the phone cannot compute PBKDF2, the entry fails and is not counted as a wrong one. Without the field, or with `false`, new ones use Argon2id, and those already changed over stay as they are |
| `phone_allow_key_export` | boolean | `false` refuses to export a key and to create an exportable key |
| `phone_allowed_sharing_policies` | list of strings | A key may be given only these sharing policies. `PRIVATE` is always allowed |
| `phone_allow_store_sync` | boolean | `false` refuses store sync |
| `phone_allow_desktop_backup` | boolean | `false` refuses to store a desktop backup on the phone. A stored one can still be fetched |
| `phone_trusted_boot_keys` | list of 64-digit hex strings | When set, even to an empty list, requires a locked bootloader. A phone with a self-signed operating system passes only if its boot key is listed. Checked only when a desktop asks the phone to attest itself (`local.attestDevice`) |
| `attestation_mode` | string | Any value other than `auto`, `software` or the empty string turns on "require full attestation" and "require device identity (LDevID)". Has no effect while Trusted computing is off, which no policy field turns on |
| `pairing_allow_unattestable_devices` | boolean | `false` turns "trust new devices" off. Has no effect while Trusted computing is off |
| `phone_tpm_certificate_validity` | duration in whole days | How long the certificates are valid that this phone issues for the TPM keys of a paired desktop, for example `8760h` for 365 days. Replaces the user's value, whether it is longer or shorter. Zero, a negative value or a part of a day makes the app refuse the policy. Applies to certificates issued from then on; none outlives the phone's own certificate authority |
| `fido2_always_uv` | boolean | `true` forces user verification on |
| `phone_attestation_biometric_policy` | string | `always`, `paired_devices_skip` or `never`, in any case. Any other value counts as `always` |
| `phone_auth_time_window_max` | duration | Longest time one user verification may serve further operations. Below 30 seconds every operation is verified. Has no effect while user verification is not required, so set `fido2_always_uv` too |
| `phone_max_idle_timeout` | duration, 1 to 60 minutes | Longest idle time before the app locks. A shorter user value stays |
| `phone_lock_on_screen_off` | boolean | `true` makes the app lock when the screen turns off. `false` does not turn the user's setting off |
| `phone_seal_timeout` | duration or `on_reboot` | Longest time without use before the app seals. Any value also makes the app start sealed every time it starts, not only after a reboot; `on_reboot` sets only that. Must not be shorter than `phone_max_idle_timeout` |
| `phone_allow_requests_while_locked` | boolean | `true` lets a paired desktop read stored secrets while the app is locked: one-time passwords, one-time-password and password sync, and reads of the password and seal stores over USB. These requests show no prompt on the phone, locked or unlocked. Key operations ask when the key requires it. Passwords also need an unlocked vault: an app lock locks a USB session's vault that has a factor, until the desktop unlocks it again. Over any other link password sync is refused as soon as one desktop's vault has a factor. Backups stay refused while locked |
| `phone_allow_unprompted_read` | boolean | Only `true` allows the phone to give a paired desktop an entry of the phone's own password vault without a prompt. Absent, `null` and `false` do not allow it. Without a policy the user decides. The app has no such read yet, so the field has no effect today. It does not change how a desktop reads its own password store over USB |
| `vault_factor_rule` | string, `any` or `key_with_pin` | Which factors may open a paired desktop's vault on the phone. `any`, like an absent field or `null`, allows every kind. `key_with_pin` is to allow only a key that is used with its PIN; the app does not enforce it yet, so for now it refuses a policy with this value. Any other value is refused too |
| `phone_vault_factor_roots` | list of at most 16 strings | Root certificates of the makers whose keys count for `key_with_pin`. Each entry is one X.509 CA certificate in DER form, as unpadded base64url; PEM text is refused, and so is a certificate whose key usage does not allow it to sign certificates. The app reads and checks the list and does not use it yet |
| `allowed_pcr_banks` | list of `sha256`, `sha384`, `sha512`, in exactly these characters | The PCR banks a paired desktop's TPM quote may use, at its enrollment and at every later check. A desktop's TPM quotes in the bank of its attestation key's own hash algorithm; a desktop whose bank is not listed is refused before it is asked for a quote, and the reason names its bank and the allowed ones. Without the field, or without a policy, all three are allowed. An empty list or any other name, `sha1` included, makes the app refuse the policy. A `sha1` quote is refused whatever the policy says |
| `user_can_view_audit_log` | boolean | `false` hides the audit log screen |

These fields are read and checked for their type, but the app does not act on
them: `min_pin_length` (positive integer), `pin_max_attempts` (positive
integer), `phone_sync_allow_secret_export` (boolean) and every field that starts
with `lock_` (boolean). `phone_allow_unprompted_read` is one of them until the
app has a read without a prompt. `phone_vault_factor_roots` is read and checked,
and not used until the app enforces `key_with_pin`; until then a policy with
`vault_factor_rule` `key_with_pin` is refused.

A known field with the wrong type, or a `phone_` field the app does not know,
makes the app refuse the whole policy. So does the field
`policy_signature_class`, whatever its value: the app cannot enforce it yet.
Other unknown fields are ignored. A number
that is not a 64-bit integer, or a member name used twice in one object, makes
the app refuse the file wherever it stands.

A policy covers the user's choice and does not overwrite it. In Settings,
a control for user verification, attestation, new devices, the validity of the
certificates for a desktop's TPM keys, native USB or the TCP server that the
policy decides is disabled and shows "Set by your organisation".

The "Organization policy" card in Settings, and the confirmation of an import,
say how PINs and vault passphrases are derived:

- with `phone_require_approved_algorithms` `true`: "PINs and vault passphrases:
  PBKDF2, required by your organization. Approved algorithm; the code that
  computes it is not a validated module";
- otherwise: "PINs and vault passphrases: Argon2id".

## Deliver a policy

### Prepare the key and the file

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

### Keys the phone has moved away from

Once the app has moved from one SO key to another, by `next_so_key_spki` or by
managed configuration, it never accepts the old key again:

- a managed configuration whose `so_key_pin` and `so_key` name the old key is
  refused with `RETIRED_KEY`;
- a policy that names the old key in `next_so_key_spki` is refused with
  `RETIRED_KEY` whichever way it arrives;
- a policy file, a QR code or a desktop that brings a policy signed with the old
  key is refused with `WRONG_KEY`, as for any key but the present one.

To undo a change of key, create a new key and change to that one.

The app keeps the list of these keys with the policy. The list begins with the
app version that introduced it: on a phone that had a policy before that
update, the app knows the key that its last policy changed from, but no key
that it left earlier. Clearing the app's storage or uninstalling the app
removes the list together with the policy.

### By file or QR code

The user can import a policy file in Settings under "Organization policy" with
"Import policy file" or "Scan policy QR", or by opening or sharing the file to
the app. The app shows the organization, the organization ID, the serial, the
signing key and how PINs and vault passphrases are derived, and applies the
policy after the user confirms.

Android offers the app for a file with the media type
`application/xkey-policy+jws` or `application/json`, and for a shared text. It
also offers it for a file whose name ends in `.xkey-policy`, but only when the
app that opens the file puts the file name in the address it passes on, and only
when that address has at most two dots before the ending's own. If the app is not
offered, use "Import policy file".

A QR code holds the text of the file. One code carries at most 2953 characters
(version 40 at error correction level L). Deliver a longer file another way.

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
| `BAD_FORMAT` | The file, a field or the key is malformed, the file is in the older format, or the policy has the field `policy_signature_class` |
| `BAD_ALG` | `alg` is not `ES256` |
| `BAD_SIGNATURE` | The signature does not verify |
| `WRONG_KEY` | The policy is signed with another key than the accepted one |
| `NO_KEY` | The phone has no SO key and none was delivered |
| `PIN_MISMATCH` | No available key matches `so_key_pin`, or the pin is malformed |
| `RETIRED_KEY` | The managed configuration names, or the policy changes to, a key that the app has moved away from. Use the present key or a new one |
| `LOW_SERIAL` | `policy_serial` is not higher than the one in force |
| `NOT_YET_VALID` | `not_before` is in the future |
| `EXPIRED` | `expires` has passed |
| `STORE_UNREADABLE` | The stored policy cannot be read |
| `STORE_WRITE_FAILED` | The policy could not be stored |

Applied and refused policies are recorded in the
[audit log](../audit-log/architecture.md). The entry for `RETIRED_KEY` also holds
the SHA-256 of the old key.

## Remove a policy

The app has no function to remove a policy. Clearing the managed configuration
keys leaves the policy in force. To relax a rule, deliver a policy with a higher
serial that leaves the field out; for `phone_allow_unprompted_read`, set it to
`true`. To remove the policy, clear the app's storage or uninstall the app. Both also delete everything else the app stores on the
phone.

If the stored policy cannot be read, the app applies its strictest rules, under
which a read without a prompt is not allowed either and PINs and vault
passphrases are derived with the approved algorithm, and refuses every new
policy. Settings then says that the policy cannot be read and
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
| Require device identity (LDevID) | off | `attestation_mode` |
| Validity of the certificates for a desktop's TPM keys | 365 days | `phone_tpm_certificate_validity` |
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
Android 12 (API 31) or later. Android installs an upgrade over the app only if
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
