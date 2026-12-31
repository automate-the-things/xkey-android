# OATH architecture

> **Status: REFERENCE** · Scope: TOTP and HOTP credentials: wire methods, code engine and storage · Last verified: 2026-12-27
> As-built description of the phone's OATH (TOTP/HOTP) credentials: the `local.oath*` and `remote.oath*` wire methods, the code engine and how secrets are stored.

## Summary

The phone holds OATH credentials in the Room table behind
`OathCredentialDao` (`OathCredentialEntity`). Each shared secret is encrypted
at rest by `OathSecretManager` with an AES-256-GCM key in the Android Keystore.
Once the app data key exists, the secret is first encrypted under that key and
the Keystore key encrypts the result, so a sealed app cannot decrypt it (see
[app lock](../app-lock/architecture.md)).
`OathEngine` computes HOTP (RFC 4226) and TOTP (RFC 6238) codes with SHA1,
SHA256 or SHA512 and 6, 7 or 8 digits. `OathRepository` ties them together:
it imports credentials, generates codes (advancing the HOTP counter), records
use and writes the audit records.

The desktop drives this through `local.oathAdd`, `local.oathGenerate`,
`local.oathList` and `local.oathRemove`. On the phone, `OathActivity` lists the
credentials with their current codes. A credential is added by scanning an
`otpauth://` QR code (`QrScannerActivity`) or by typing it in
(`AddOathDialog`).

The phone can also copy one of its credentials to the paired desktop and ask
the desktop for that copy's code, through `remote.oathAdd` and
`remote.oathGenerate` from the credential's long-press menu. `local.syncOATH`
(`handleSyncOATH`) replicates credentials both ways; it belongs to
[store sync](../store-sync/architecture.md) and is not covered here.

## Components

| Component | File | Role |
|-----------|------|------|
| `RequestHandler` (`handleOathList`, `handleOathGenerate`, `handleOathAdd`, `handleOathRemove`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Wire handlers; `handleOathList` uses the DAO directly, the others build an `OathRepository(db.oathCredentialDao(), OathSecretManager())` |
| `OathRepository`, `OathCredentialWithCode`, `otpauthUri` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathRepository.kt` | `addCredential` (new random UUID `oathId`), `importStructured` (app-held fields), `importFromUri` (external URIs), `upsertStructured` (sync merge under the peer's id), `generateCode`, `observeAll`, `deleteCredential`, `getCredentialsForSync`; RFC 4648 Base32 decoding; audits each add, delete, generated code and sync conflict |
| `OathCurrentCode` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathCurrentCode.kt` | The code shown on the list and the details screen; never advances a counter |
| `OathEngine` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathEngine.kt` | `generateHotpCode`, `generateTotpCode`; stateless |
| `OathSecretManager` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathSecretManager.kt` | `encryptSecret` / `decryptSecret`: Keystore AES-256-GCM through `KeystoreAeadCipher`, output `IV(12) || ciphertext || tag`. With the app data key in place, the ciphertext is of an inner AES-256-GCM record under that key, `XKS2 || IV(12) || ciphertext || tag` |
| `OathCredentialEntity`, `OathCredentialDao` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathCredentialEntity.kt`, `OathCredentialDao.kt` | Table `oath_credentials`: `id` (generated key), `oath_id`, `oath_type`, `algorithm`, `digits`, `period_seconds`, `counter`, `issuer`, `account_name`, `secret_encrypted`, `source`, `remote_device_id`, `created_at`, `last_used_at`, `use_count`. `claimAndRecordUsage` advances an HOTP counter by compare-and-set and records the use in one transaction |
| `OathDeletionEntity` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathDeletionEntity.kt` | Table `oath_deletions`: ids deleted on the phone or by `local.oathRemove`, with the deletion time, so a sync does not add them back |
| `parseOathLabel`, `parseStructuredOathLabel` | `app/src/main/kotlin/com/automatethethings/xkey/oath/OathLabel.kt` | Split an `otpauth://` label into issuer and account |
| `OathActivity`, `OathAdapter` (`OathRowLayout`), `AddOathDialog`, `QrScannerActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/` | On-phone screens: the list with live codes, manual entry, QR import |
| `OathCodeClipboard` | `app/src/main/kotlin/com/automatethethings/xkey/ui/OathCodeClipboard.kt` | The one copy path: `copy(oathId)` takes the code from `generateCode` when it runs; sensitive clip |
| `OathListMenu` | `app/src/main/kotlin/com/automatethethings/xkey/ui/OathListMenu.kt` | Long-press menu entries and index-to-action mapping |
| `OathCredentialDetailActivity`, `OathCredentialDetailViewModel` | `app/src/main/kotlin/com/automatethethings/xkey/ui/` | Details screen; state without the secret, injectable clock |
| `OathDesktopActions`, `PrefsDesktopOathLinks` | `app/src/main/kotlin/com/automatethethings/xkey/ui/OathActivity.kt` | The long-press menu's desktop entries; remembers, per desktop, the id the desktop gave each copied credential (SharedPreferences `oath_desktop_links`, ids only) |
| `RemoteOathClient` | `app/src/main/kotlin/com/automatethethings/xkey/remote/RemoteOathClient.kt` | `remote.oathAdd` and `remote.oathGenerate`; builds the add request without putting the Base32 secret in a `String`, and zeroes the secret and the encoded body after sending |
| `DesktopCodeDeadline`, `MonotonicClock` | `app/src/main/kotlin/com/automatethethings/xkey/ui/DesktopCodeDeadline.kt` | How long a desktop code is shown |
| `SensitiveClipboard`, `ClipboardFocusRetry` | `app/src/main/kotlin/com/automatethethings/xkey/ui/` | Sets the sensitive clip and clears it later |
| `AuditLogger` (`logOathCodeGenerated`, `logOathCredentialCreated`, `logOathCredentialDeleted`, `logOathSyncConflict`) | `app/src/main/kotlin/com/automatethethings/xkey/audit/AuditLogger.kt` | Audit records |

## Wire methods served

| Method | Constant | Params | Result |
|--------|----------|--------|--------|
| `local.oathList` | `MethodNames.LOCAL_OATH_LIST` | none | `credentials[]`: `name` (the stored `oathId`), `issuer`, `account_name`, `secret` (always `""`), `type` (lower case), `algorithm`, `digits`, `period`, `counter` |
| `local.oathGenerate` | `LOCAL_OATH_GENERATE` | `credential_id` (an `oathId`) | `code`, `expires_in` (seconds left in the TOTP window; 0 for HOTP) |
| `local.oathAdd` | `LOCAL_OATH_ADD` | `credential` {`name`, `account_name`, `secret` (Base32), `issuer`, `type` (default `totp`), `algorithm` (`SHA1`), `digits` (6), `period` (30), `counter` (HOTP, 0)} | `success: true`, `credential_id` |
| `local.oathRemove` | `LOCAL_OATH_REMOVE` | `credential_id` | `deleted: true`, or `deleted: false` when no credential has that id |

## Wire methods sent

| Method | Constant | Params | Result |
|--------|----------|--------|--------|
| `remote.oathAdd` | `REMOTE_OATH_ADD` | `credential`: `name` (the phone's `oathId`), `secret`, `type`, `algorithm`, `digits`; `issuer` and `account_name` when not empty; `period` for TOTP only; `counter` for HOTP only, when above 0 | `success`, `credential_id` (the desktop's id for its copy), optional `message` |
| `remote.oathGenerate` | `REMOTE_OATH_GENERATE` | `credential_id` (the desktop's id) | `code`, optional `expires_in` |

The wire shapes follow go-xkms `pkg/pairingproto/protocol_oath.go`. A request times
out after 30 seconds. Replies are type checked strictly; an off-shape reply, or
`success: false`, throws `ProtocolException`. The "Show desktop code" entry
appears only for a credential this phone has already copied to the connected
desktop.

`OathRepository` has two import paths that store a credential under a new id:

- `importStructured(type, issuer, accountName, secret, ...)` is the path
  for a credential the app holds as separate fields: `local.oathAdd` and
  manual entry (`OathActivity`). It builds an
  `otpauth://<type>/<issuer>:<account>?secret=...` URI with `otpauthUri`
  (oath/OathRepository.kt), every value percent-encoded (RFC 3986, a space as
  `%20`) and `counter` written for HOTP only, and reads the label back with
  `parseStructuredOathLabel`: only the literal `:` it wrote separates the
  issuer from the account, so an issuerless account `host:user` is stored
  whole.
- `importFromUri(uri)` is for a URI from outside the app (a scanned QR
  code). Its label also splits on an encoded `%3A` (`parseOathLabel`), as
  third-party generators write the separator. No app-built URI goes here.

`SyncEngine.mergeOath` uses neither: it calls `upsertStructured`, which keeps
the peer's id. See [store sync](../store-sync/architecture.md).

An import is refused unless the type is `totp` or `hotp`, the secret is valid
Base32 of at least 10 bytes (80 bits), the algorithm is SHA1, SHA256 or SHA512,
the digits are 6 to 8 and, for TOTP, the period is positive.

Digits or a period in the URI that are not numbers become 6 and 30. A counter
that is negative or not a number becomes 0. No error is shown.

`local.oathAdd` imports through `importStructured`, which stores the
credential under a new random UUID, and returns that UUID as
`credential_id`. It is the `name` field
`local.oathList` returns and the `credential_id` `local.oathGenerate` and
`local.oathRemove` accept. The request's own `name` must not be empty but is
not stored.

## Main flow

```mermaid
sequenceDiagram
    participant D as Desktop
    participant H as RequestHandler
    participant R as OathRepository
    participant SM as OathSecretManager
    participant E as OathEngine
    participant DB as OathCredentialDao

    D->>H: local.oathAdd {credential}
    H->>R: importStructured(type, issuer, account, secret, ...)
    R->>R: otpauthUri, parse structured label and params, base32Decode(secret)
    R->>SM: encryptSecret(secret)
    R->>DB: insert(OathCredentialEntity oathId = UUID)
    R-->>H: oathId
    H-->>D: {success, credential_id = oathId}

    D->>H: local.oathList
    H->>DB: getAll()
    H-->>D: credentials[] (name = oathId, secret "")

    D->>H: local.oathGenerate {credential_id}
    H->>R: generateCode(oathId)
    R->>DB: getByOathId
    R->>SM: decryptSecret
    alt TOTP
        R->>E: generateTotpCode(secret, algorithm, digits, period)
    else HOTP
        R->>E: generateHotpCode(secret, counter, ...)
    end
    R->>DB: claimAndRecordUsage(oathId, counter, hotp, now)
    Note over R,DB: HOTP: when the counter has moved, read again and retry
    H-->>D: {code, expires_in}
```

The code is computed before the counter is claimed and returned only once the
claim succeeds, so two callers never get the same HOTP code. The claim is
tried at most 8 times (`MAX_COUNTER_ATTEMPTS`). A counter at `HOTP_COUNTER_MAX`
(the largest `Long`) gives no further code.

## Phone screens

**List row.** `OathRowLayout` gives every row the same stacked shape at any
width and font scale. The top line is a small title: a circle with the initial
of the issuer (of the account when there is no issuer), then the issuer and the
account in small text, one line each, ellipsized at the end when too long.
Without an issuer only the account is shown. The code has its own line below the title, in large
monospace text on one line and never ellipsized, with the countdown at the end
of the same line (under the code only if both do not fit side by side); the
period progress bar runs across the bottom. Only if the code alone is wider
than the whole row is its text size reduced to fit. The row mirrors for
right-to-left layouts.

**Tap and copy.** A tap on a row, the long-press Copy and the details screen's
Copy all go through `OathCodeClipboard`. The clip is marked sensitive
(`ClipDescription.EXTRA_IS_SENSITIVE`, API 33+). Every copy passes only the
credential id and takes the code from `OathRepository.generateCode` when it
runs, never a code captured on screen, so a menu or details screen left open
across a TOTP period copies the current code. Every copy records the use
and writes one audit row; an HOTP copy copies the code at the stored counter and
advances the counter once, so every HOTP copy is a fresh code. When no code can be
computed the copy fails before any counter claim, nothing is copied and the
screen shows one generic message, "No code is available for this account". The code shown in the
list and on the details screen comes from `OathCurrentCode`, which never
advances a counter and returns "unavailable" instead of throwing; the details
screen then still shows the metadata, with Copy off. `SensitiveClipboard` takes the
code off the clipboard 45 seconds later (counted on `MonotonicClock.SYSTEM`,
so time the device spends asleep counts; a focus return before the deadline
re-arms the timer for the time left on that clock), but only once it can read the
clipboard and finds the token it tagged the clip with: a clip set by anyone
else stays. Android 10 and later hide the clipboard from an app without window
focus, and an unreadable clipboard is never cleared; the clear waits until any
window of the app, on any screen, gains focus again (`ClipboardFocusRetry`,
registered in `XKeyApplication`, calls `retryPendingClears`) and the token is
still there.

**Long-press menu.** `OathListMenu` lists Copy, Delete and Details, followed by
the desktop entries: "Copy to desktop" while a desktop is connected, and "Show
desktop code" when this phone has copied the credential to that desktop. The
entries stay bound to the desktop connected when the menu opened. A desktop code
with an `expires_in` is shown until that time runs out, then replaced by an
expired notice; one without is shown with no expiry. Delete, from the menu or by
swiping a row left, asks for confirmation; Cancel keeps the credential.

**Manual entry.** `AddOathDialog` defaults to TOTP, SHA1, 6 digits and a period
of 30 seconds. An `otpauth://` URI pasted into its first field fills the other
fields, and the fields are what is submitted. The dialog has no counter field: an
HOTP credential added here starts at counter 0.

**Details screen.** Details opens `OathCredentialDetailActivity` (not
exported, parent `OathActivity`) for one `oathId`. Each second its view model
reads the credential and shows issuer when set, account, type, algorithm, digits,
period (TOTP) or counter (HOTP), created, last used, use count, source, the
remote device id when set, how the secret is stored, the current code and, for
TOTP, the seconds left. The view model decrypts the secret only to compute
the code and zeroes it afterwards; its state carries no secret. The screen
closes if the credential is deleted while it is open. When the database cannot
be read, the screen says so and keeps the last credential it read; it then shows
a TOTP code but no HOTP code.

**A stored secret is never shown.** No screen has a field or button that reveals
the stored secret, raw or Base32. The manual entry dialog shows the secret while
it is being entered.

**Lock and screenshots.** The list, the details screen and their dialogs are
protected by `SecureScreens`, which keeps them out of screenshots. When the app
locks, the list is emptied and computes no codes until the app is unlocked, the
open dialogs close, and the details screen closes. See [app lock](../app-lock/architecture.md).

## Errors and refusals

| Condition | Result |
|-----------|--------|
| Missing params, `credential`, `credential_id`, or any of `name` / `account_name` / `secret` | `INVALID_PARAMS` |
| `local.oathGenerate` for an unknown id | `INVALID_PARAMS` ("Credential not found: ...") |
| `local.oathGenerate` with the HOTP counter at its maximum | `OPERATION_DENIED` ("HOTP counter exhausted") |
| `local.oathAdd` with a field the import refuses | `INVALID_PARAMS` ("Invalid credential: ...") |
| `local.oathRemove` for an unknown id | Success, `deleted: false`; nothing is audited |
| Any other list, generate, add or remove failure | `INTERNAL_ERROR` |
| The app is sealed | `OPERATION_DENIED` ("App is sealed") |
| `local.oathList` or `local.oathGenerate` while the app is locked, unless the policy allows requests while locked | `OPERATION_DENIED` ("phone app is locked") |
| The desktop is not paired, the paired-device store cannot be read, or the phone's settings for that desktop require a current attestation for key use (`requireAttestationForKeyUse`) and it has none | `DEVICE_ATTESTATION_REQUIRED` |
| Trusted computing requires onboarding and the desktop has not completed it, or the trusted computing settings cannot be read | `DEVICE_ATTESTATION_REQUIRED` |

The lock does not refuse `local.oathAdd` or `local.oathRemove`. The
`local.oath*` handlers do not check a PIN or prompt the user. Secrets are
never returned by `local.oathList`; `local.syncOATH` does return decrypted
secrets (see [store sync](../store-sync/architecture.md)).

## Tests

- Unit (`app/src/test`), engine and storage: `OathEngineTest`, `OathEngineRfcVectorTest` (RFC 4226 / RFC 6238 vectors, the basis for codes matching the desktop's), `OathCredentialEntityTest`, `OathLabelTest`, `OathManualEntryUriTest`, `OathRepositoryImportPathTest`, `OathRepositoryAuditTest`, `OathRepositoryHardeningTest`, `OathHotpConcurrentCopyTest`, `OathHotpCounterRaceTest`, `OathSecretManagerFirstCreationTest`.
- Unit, wire: `OathAddHandlerTest`, `OathHandlerWireTest`, `OathDesktopAuditTest`, `PinOathHandlerErrorsTest`, `RemoteOathClientTest`, `SyncEngineMergeOathTest`.
- Unit, screens: `OathAdapterTest`, `OathAdapterLayoutTest` (280dp and 411dp rows at font scale 1 and 2), `OathScreensLayoutTest` (320dp screen), `OathCodeClipboardTest`, `OathPhoneCopyAuditTest`, `SensitiveClipboardTest`, `ClipboardFocusRetryTest`, `OathChokePointsTest`, `OathListMenuTest`, `OathCredentialDetailViewModelTest`, `OathDesktopActionsTest`, `DesktopCodeDeadlineTest`.
- Instrumented (`app/src/androidTest`): `OathRepositoryTest`, `OathSecretManagerTest`, `OathImportIntegrityTest`, `OathActivityUiTest`, `OathCredentialDetailActivityTest`, `OathFlowTest`, `OathManualEntryFlowTest`, `AddOathDialogFlowTest`.

## Related features

- [PIN](../pin/architecture.md)
- [PIV](../piv/architecture.md)
- [Audit log](../audit-log/architecture.md)
- [App lock](../app-lock/architecture.md)
- [Device attestation](../device-attestation/architecture.md)
- [Store sync](../store-sync/architecture.md): `local.syncOATH`.
- [Noise pairing](../noise-pairing/architecture.md): the channel synced and copied secrets cross.
