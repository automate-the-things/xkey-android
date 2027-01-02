# Password vault RPCs

> **Status: NORMATIVE** · Scope: the `Password*` and `SealStore*` methods served over USB · Last verified: 2026-12-26
> Conflicts with this document are defects. Fix them here first.
>
> As-built contract of the `Password*` and `SealStore*` methods the desktop sends over USB.

`usb/PasswordStoreMethods.kt` and `usb/SealStoreMethods.kt` answer the
password-store and seal-store methods go-xkms proxies over the USB accessory
link. Their request and response shapes are those of go-xkms
`pkg/api/transport/types.go`; Go `[]byte` fields travel as standard base64.

`XKeyGattService` builds both, with one `PasswordVault`, each time a USB
accessory attaches while "Native USB Mode" is on. Once the attached desktop's
handshake and pairing are confirmed, `PasswordStoreMethods.onPeerAuthenticated`
binds that vault to the desktop's Noise static key: each paired desktop has a
vault of its own. Neither is served over BLE or TCP. Each response must fit one USB frame (`FrameBudget.RESULT_BUDGET`).

## Password methods

| Method | Needs the store unlocked | Request | Result |
|---|---|---|---|
| `PasswordAdd` | yes | `name` and `password` required; `title`, `username`, `url`, `notes`, `folder_path`, `expires_at`, `shared`, `tenant_id` | `id` (a new UUID), `name`, `created_at` |
| `PasswordGet` | yes | `id`, `tenant_id` | The entry, password included |
| `PasswordList` | yes | `folder_path`, `scope`, `tenant_id`, `page`, `page_size`, `sort_field`, `sort_order` | `passwords[]` without passwords, plus the page fields |
| `PasswordUpdate` | yes | `id`, `tenant_id`; any of `name`, `title`, `username`, `password`, `url`, `notes`, `folder_path`, `expires_at` | `{}` |
| `PasswordDelete` | yes | `id`, `tenant_id` | `{}` |
| `PasswordStoreUnlock` | no | A vault credential (below) | `{}` |
| `PasswordStoreLock` | no | none | `{}` |
| `PasswordStoreStatus` | no | none | `access_mode` `"local"`, `is_locked`, `barrier_sealed` and `auto_unsealed` (always false), `password_count` (every tenant's entries; 0 while locked) |
| `PasswordGenerate` | no | `length`, `charset`, `upper`, `lower`, `digits`, `symbols` | `password` |

Passwords are encrypted at rest by `PasswordRepository`. Of these methods only
`PasswordGet` answers a stored password; a listing never decrypts one.

`PasswordGet` answers `id`, `name`, `title`, `username`, `password`, `url`,
`notes`, `folder_path`, `created_at`, `updated_at`, `expires_at`, `shared` and
`encrypted` (always true). Empty optional fields are omitted.

On `PasswordUpdate`, `name` and `password` must not be empty. `""` clears
`title`, `username`, `url`, `notes`, `folder_path` or `expires_at`; an absent
or null field is kept.

`sort_field` is one of `title`, `username`, `url`, `folder_path`,
`created_at` and `updated_at`; anything else sorts by `name`. `sort_order` 1
sorts descending.

### App lock

While the [app is locked](../app-lock/architecture.md), `StreamPairingSession`
answers every password-store and seal-store method with `OPERATION_DENIED`
"phone app is locked", except `PasswordStoreStatus`, `PasswordStoreLock` and
`SealStoreStatus`. When the enterprise policy sets
`phone_allow_requests_while_locked`, `PasswordGet`, `PasswordList`,
`PasswordStoreUnlock`, `SealStoreGet` and `SealStoreList` are served too, and
each is audited. A sealed app refuses every password-store and seal-store method
with `OPERATION_DENIED` "App is sealed", whatever the policy says.

Locking or sealing the app also locks the USB session's `PasswordVault`
(`UsbVaultLockWipe`), a seal also when the app is locked already. An enrolled
vault then needs `PasswordStoreUnlock` again after the app is unlocked.

### Lock and unlock

Once this desktop's vault has a factor, every entry method answers
`PASSWORD_STORE_LOCKED` until `PasswordStoreUnlock` succeeds. Before any
enrollment the store is open. A factor in another desktop's vault changes
nothing here. Until the vault is bound to a desktop it is locked, and unlock and
lock answer `PASSWORD_STORE_LOCKED` too.
Each USB attach starts with a new `PasswordVault`, so a new connection starts
locked. When the connection ends its vault is closed for good, and an unlock
still under way fails with `PASSWORD_STORE_LOCKED`. `routingContext()` adds the session's vault to every request on that
link, so `local.syncPasswords` on the same link uses the same lock. See
[password-vault](../password-vault/architecture.md) for the lock check.

The `PasswordStoreUnlock` body is one factor's credential
(`PasswordVaultCredential`, go-xkms `transport.PasswordVaultCredential`):

- `{"factor":"passphrase","passphrase":"..."}`
- `{"factor":"passkey","credential_id":"<b64>","secret":"<b64>"}`, where
  `secret` is the 32-byte hmac-secret output; `prf_salt` is optional, and when
  it is present and not null it must be a base64 string
- `{"factor":"piv"|"certificate"|"tpm","key_fingerprint":"...","secret":"<b64>"}`

A `{"user_pin":...}` body is refused with `INVALID_PARAMS`: the device PIN does
not unlock the password store. A passphrase or key credential opens the vault
when any enrolled factor of its type unwraps the vault's data key. A passkey is
refused with `VAULT_INVALID_CREDENTIAL`, because the vault does not take one,
and the recovery factor with `VAULT_RECOVERY_FACTOR`: a recovery code does not
unlock. No method enrolls a factor yet, so no vault has one and the store is
open.

Only a credential that is well formed and wrong counts as a failure. Failures
are counted per desktop, in `filesDir/password_vault_attempts/<subject>.json`
(`VaultAttempts`), so one desktop cannot lock out another. The lockout is the
same `PinLockout` rule as the PINs', with the PIN's `maxPinAttempts`,
`lockoutDurationSeconds` and `backoffEnabled`, but never the permanent block.
See [PIN lockout](../pin/architecture.md#lockout). An attempt is written as a
failed one before its credential is checked, and a successful unlock clears the
count. An attempt that does not count gets the earlier count written back. When
the counter cannot be written, the unlock answers `INTERNAL_ERROR` and the
credential is not checked.

### Generate

`length` counts Unicode code points. Absent or 0 means 24; the most is 256.
With `charset`, every character comes from it, and a charset holding an
unpaired surrogate is refused. Without it, the characters come from the
selected classes (upper, lower, digits, symbols), all four when none is
selected, with at least one from each. A length shorter than the number of
classes is refused. The result is shuffled with `SecureRandom`.

## Policy fields

| Field | Requests | Stored as | Answered |
|---|---|---|---|
| `tenant_id` | Add, Get, List, Update, Delete | `passwords.tenant_id`, as sent; absent, null and `""` are the default tenant `""` | never |
| `shared` | Add | `passwords.shared`; absent, null and `false` are a personal entry | `true` only, omitted when false |
| `expires_at` | Add, Update | `passwords.expires_at`, normalized (below); absent, null and `""` on Add store none | when set |
| `scope` | List | not stored: a filter | never |

### Tenants

Every request reaches only its own tenant's entries. Get, Update and Delete of
an entry in another tenant answer `KEY_NOT_FOUND` "password not found", the
same as an unknown id, so a caller cannot tell another tenant's id exists.
An entry's tenant is fixed at Add; Update never moves it.

### Scope

`personal` lists entries with `shared` false, `shared` those with it true,
and `all`, absent, null or `""` lists both. Any other value, case included,
is `INVALID_PARAMS` "scope must be one of personal, shared, all".

The tenant, scope and `folder_path` are filtered in the query
(`PasswordDao.getForListing`), before sorting and `FrameBudget.page`, so every
page is cut from matching entries only and `total` counts matches.

### Expiry

`expires_at` is an RFC 3339 date-time (`OffsetDateTime.parse`). It is stored
normalized to the UTC instant it names, in `Instant.toString` form, which is
RFC 3339 too: `2027-01-02T05:04:05+02:00` is stored and answered as
`2027-01-02T03:04:05Z`, and a fraction of a second is kept. A value that does
not parse, lacks an offset, or falls outside the years 0000 to 9999 in UTC is
`INVALID_PARAMS` "expires_at must be an RFC 3339 date-time", and nothing is
written.

On Update, `expires_at` is a `*string`: absent or null keeps the expiry, `""`
clears it, and any other value replaces it. The phone stores the expiry and
answers it; it does not enforce it, so an expired entry is still answered.

## Seal store methods

`SealStore` (`storage/SealStore.kt`) keeps named secrets that go-xkms seals to
the phone. Each secret is encrypted with a Keystore AES-GCM key (alias
`xkey_seal_store_key`) and kept under `filesDir/seal_store` as
`<sha256 of name>.sealed` beside `<sha256 of name>.name`. Writes go through a
temporary file and a rename, the name file first, so a readable secret is
always listed. The seal store has no lock of its own; only the
[app lock](#app-lock) guards it.

| Method | Request | Result |
|---|---|---|
| `SealStorePut` | `name` (at most 1024 UTF-8 bytes), `secret` (base64) | `{}`; replaces a secret of the same name |
| `SealStoreGet` | `name` | `name`, `secret` |
| `SealStoreDelete` | `name` | `{}` |
| `SealStoreList` | `page`, `page_size` | `names[]` (sorted) and the page fields |
| `SealStoreReseal` | `name` | `{}`; encrypts the secret again under a fresh IV |
| `SealStoreStatus` | none | `available` true, `sealer_id` `"android-keystore"`, `secret_count`, `secret_names` |

`SealStorePut` refuses a secret whose `SealStoreGet` response would not fit a
frame. Decrypted secrets are zeroed once the response is built.
`secret_count` is exact. `secret_names` is cut to what fits the frame and
omitted when empty; nothing in the response says it was cut.

## Paging

`PasswordList` and `SealStoreList` page with `FrameBudget.page`. `page` is
1-based, and 0 (the default) asks for everything. `page_size` defaults to 25.
Page 0 answers the longest prefix that fits a frame and sets `has_more` when
items were left out. An explicit page that does not fit is refused with
`INVALID_PARAMS`, and the message names the largest `page_size` that would.

A stored entry too large for a page is listed with only `id`, `name` (cut if
needed), `created_at`, `updated_at` and `encrypted`. One whose `id` alone is
too large is left out, and `total` does not count it.

## Errors

| Condition | Error code |
|---|---|
| Missing or mistyped field, bad scope, bad expiry, bad page, missing or mistyped credential field, a `prf_salt` that is not a base64 string, `user_pin` body | `INVALID_PARAMS` |
| A password entry that would not fit a `PasswordGet` frame (`PasswordEntryTooLargeException`), or a sealed secret that would not fit `SealStoreGet` | `INVALID_PARAMS` (nothing written) |
| Unknown id or name, or an entry in another tenant | `KEY_NOT_FOUND` |
| Method refused by the [app lock](#app-lock) | `OPERATION_DENIED` (-32011) |
| Entry method while the store is locked, or any use of the vault before the desktop is confirmed or after its session ended | `PASSWORD_STORE_LOCKED` (-32054) |
| Unlock or lock with no factor enrolled | `VAULT_NOT_INITIALIZED` (-32044) |
| No enrolled factor matched | `VAULT_CREDENTIAL_REJECTED` (-32045), with no detail; the failure is counted for this desktop |
| Unlock with an unknown factor type, a secret of the wrong size or a passkey | `VAULT_INVALID_CREDENTIAL` (-32046); not counted |
| Unlock with the recovery factor | `VAULT_RECOVERY_FACTOR` (-32049); not counted |
| Too many failed unlocks by this desktop | `PIN_LOCKED` (-32065), with no lockout end or count |
| A stored entry or secret that does not fit its frame | `INTERNAL_ERROR` |
| An update that lost the race with another writer twice (`PasswordUpdateConflictException`) | `INTERNAL_ERROR` (nothing written) |
| Any other failure | `INTERNAL_ERROR`, with a fixed message that never echoes the cause |

`ErrorCodes` also holds the vault codes no method answers yet:
`VAULT_FACTOR_NOT_FOUND` (-32047), `VAULT_LAST_FACTOR` (-32048),
`VAULT_PASSKEY_EXISTS` (-32050), `VAULT_KEY_EXISTS` (-32051),
`VAULT_RELYING_PARTY_MISMATCH` (-32052) and `VAULT_PASSKEY_UNAVAILABLE`
(-32053).

## Storage

`XKeyDatabase.MIGRATION_11_12` adds the three policy columns to `passwords`:
`expires_at TEXT`, `shared INTEGER NOT NULL DEFAULT 0` and
`tenant_id TEXT NOT NULL DEFAULT ''`. An entry migrated from an older schema is
a personal entry with no expiry in the default tenant.

A delete also records the entry's id in `password_deletions`, in the same
transaction, so that sync does not add the entry back.

Every password write is held to `PasswordEntryLimit.MAX_ENTRY_SIZE`, so each
entry can be read back in one `PasswordGet` frame.

`PasswordRepository.updateFields` applies the patch with
`PasswordDao.updateFieldsIfUnchanged`, which guards on every column it read,
the policy columns included, and retries a lost race once. A writer that does not
name a policy field therefore keeps the value stored at the write.

## Other writers

- Sync (`sync/PasswordSync.kt`): `SyncPassword` carries no policy field, so
  only personal entries with no expiry in the default tenant sync. Gather
  leaves the others out, and merge skips a remote copy whose id belongs to one
  of them. A remote copy overwrites an entry only when its `updated_at` is
  strictly newer. An entry deleted on the phone at or after the copy's time is
  not added back. See [store-sync](../store-sync/architecture.md).
- UI (`ui/PasswordManagementActivity.kt`, through `PasswordEdits`): lists every
  tenant's entries, adds personal entries in the default tenant and deletes by
  id in any tenant.

## Tests

- Unit (`app/src/test`): `PasswordStoreMethodsTest`, `SealStoreMethodsTest`, `FrameBudgetTest`, `UsbWireContractTest`, `PasswordVaultTest`, `PasswordVaultCredentialTest`, `VaultKeySealTest`, `VaultRecoveryCodeTest`, `VaultKeyringTest`, `VaultFilesAndroidJsonTest`, `WebAuthnPrfTest`, `VaultAttemptsTest`, `VaultFilesTest`, `StreamPairingSessionLockedTest`, `StreamPairingSessionSealedTest`, `UsbVaultLockWipeTest`, `SealStoreConcurrencyTest`, `PasswordRepositoryPolicyTest`, `PasswordSyncTest`.
- Instrumented (`app/src/androidTest`): `SealStoreFrameBudgetTest`, `PasswordDaoTest`, `VaultKeyringInstrumentedTest`.
