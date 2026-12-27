# Password vault architecture

> **Status: REFERENCE** · Scope: the phone's password store, its vault lock and its sync · Last verified: 2026-12-23
> As-built description of the phone's password store, the vault lock in front of it, and its sync with the desktop.

## Summary

The phone keeps passwords in the Room table `passwords`. `PasswordRepository`
encrypts each password value with an Android Keystore key
(`KeystoreAeadCipher`, alias `xkey_password_encryption_key`) before it is
written and decrypts it on read. That key is not derived from any vault factor.
Once an `AppSealKeyring` is installed, the value is first sealed under the
in-memory app data key, inside the Keystore layer. While the app is sealed,
both encryption and decryption throw `AppSealedException`.

`PasswordVault` adds a lock. Once a factor is enrolled, the store is locked
until a credential for an enrolled factor unlocks it; before any enrollment the
store is open. The unlocked state is in memory only, per `PasswordVault`
instance, so with a factor enrolled each new USB session starts locked. An app
lock also locks the vault of every open USB session (`UsbVaultLockWipe`).

The store syncs with the desktop through `local.syncPasswords` and
`remote.syncPasswords` (see [store-sync](../store-sync/architecture.md)), via
`PasswordSync`, which checks the lock before it reads or writes anything. The
USB `Password*` methods are described in
[password-vault-rpcs](../password-vault-rpcs/engineering.md).

## Components

| Class | File | Role |
|-------|------|------|
| `PasswordEntity` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordEntity.kt` | Room entity, table `passwords`; `DEFAULT_TENANT` |
| `PasswordDeletionEntity` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordDeletionEntity.kt` | Room entity, table `password_deletions`: the record of an entry deleted on the phone |
| `PasswordDao`, `PasswordDeletionQueries` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordDao.kt` | Queries: `insert`, `insertIfAbsent`, `insertIfAbsentUnlessDeleted`, `update`, `updateFieldsIfUnchanged`, `getAll`, `getByPasswordId`, `getForListing`, `deleteByPasswordId`, `deleteAndRecordDeletion`, `getDeletedAt`, `pruneDeletionsBefore`, `count` and others |
| `PasswordRepository`, `PasswordRecord`, `PasswordPatch`, `PasswordScope` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordRepository.kt` | Encrypting repository: `list`, `listInTenant`, `listWithoutSecrets`, `get`, `getWithoutSecret`, `upsert`, `insertIfAbsent`, `insertIfAbsentUnlessDeleted`, `updateFields`, `delete`, `pruneDeletions`, `reencryptAll` and others; `PasswordUpdateConflictException`, `PasswordNotNewerException`, `PasswordNotSyncableException` |
| `PasswordEntryLimit`, `PasswordEntryTooLargeException` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordEntryLimit.kt` | Every write is held to `MAX_ENTRY_SIZE`, so go-xkms can read each entry back |
| `PasswordVault` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVault.kt` | `isInitialized`, `isUnlocked`, `isLocked`, `unlock`, `lock`, `enrollPassphrase` |
| `PasswordVaultFactorStore`, `FilePasswordVaultFactorStore` | same file | Enrolled factors in `filesDir/password_vault/factors.json` (`PasswordVault.FACTOR_DIR`), written to a temporary file, synced, renamed, and the directory synced, so an added factor survives a power loss once `add` returns. After a failed `add`, adding the same record again is safe: it is stored once. A salt or verifier of the wrong size, or an unknown factor type, makes the file unreadable |
| `VaultFiles` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultFiles.kt` | File access shared by the factor store and the keyring: replaces a file durably, creates directories durably, and reads JSON strictly (UTF-8, no repeated field name, no unknown escape, no missing element, and only whitespace after the value) |
| `PasswordVaultFactorRecord` | same file | One factor: id, factor type, label, salt, Argon2id verifier |
| `Argon2PassphraseHasher`, `PassphraseHasher` | same file | Argon2id, 64 MiB, 3 iterations, 4 lanes, 32-byte output |
| `VaultUnlockAttemptStore`, `PinSettingsVaultUnlockAttemptStore` | same file | Persisted failed-unlock counter, held to the PIN's `maxPinAttempts`, `lockoutDurationSeconds` and backoff on the same monotonic clock ([PIN lockout](../pin/architecture.md#lockout)), without the permanent block |
| `SessionPasswordVault` | same file | Coroutine-context element naming the session's vault for code below the transport |
| `requirePasswordStoreUnlocked` | same file | The lock check used by every path without a vault of its own |
| `PasswordVaultCredential` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVaultCredential.kt` | Credential types `Passphrase`, `Passkey`, `Key` |
| `VaultKeyRef` | same file | The optional `key_ref` object of a key factor's enroll body: `backend`, `key_id` and `tpm_policy`, all optional strings. A `key_ref` that is not an object is refused. A key factor's enroll body carries exactly one of `public_key` and `certificate`; a `certificate` factor must send `certificate` |
| `VaultKeySeal` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultKeySeal.kt` | Seals a key factor's secret to its public key: ECDH-ES and HKDF-SHA256 on P-256, P-384 or P-521, or RSA-OAEP-256 (at least 2048 bits). `VaultKeyring` calls it |
| `VaultRecoveryCode` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultRecoveryCode.kt` | A recovery code: 20 random bytes in unpadded base32, in groups of four joined by "-". `VaultKeyring` uses only its size; no app code makes a code yet |
| `VaultKeyring`, `VaultFactorRecord` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultKeyring.kt` | Keeps one record file per factor in `<root>/<subject>/`. Each record wraps the vault's data key with AES-256-GCM, under a key from Argon2id of a passphrase, HKDF-SHA256 of a key factor's secret, or HKDF-SHA256 of the recovery code; a passkey is refused. A stored or removed record survives a power loss once `put` or `remove` returns. A failed sync is an `IOException`, and the call can be repeated. No app code calls the keyring yet |
| `PasswordSync` | `app/src/main/kotlin/com/automatethethings/xkey/sync/PasswordSync.kt` | Sync gather and merge behind the lock |
| `PasswordStoreMethods` | `app/src/main/kotlin/com/automatethethings/xkey/usb/PasswordStoreMethods.kt` | USB `Password*` methods; `routingContext()` adds `SessionPasswordVault` to every USB request |
| `XKeyGattService` | `app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt` | Builds one `PasswordVault` per USB accessory attach, and only when "Native USB Mode" is on; BLE and TCP get no vault |
| `UsbVaultLockWipe` | same file | Registers each USB session's vault with `LockWipeRegistry`, so an app lock calls its `lock()`; unregistered when the session's server closes |
| `PasswordEdits` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordEdits.kt` | On-phone `add` and `delete`: writes through `PasswordRepository`, then audits the edit |
| `PasswordManagementActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/PasswordManagementActivity.kt` | On-phone list and detail through `PasswordRepository`; add and delete through `PasswordEdits` |

## Wire methods and entry points

- `local.syncPasswords` (desktop to phone) and `remote.syncPasswords` (phone to
  desktop): see [store-sync](../store-sync/architecture.md).
- USB only, through `PasswordStoreMethods`: `PasswordAdd`, `PasswordGet`,
  `PasswordList`, `PasswordUpdate`, `PasswordDelete`, `PasswordStoreUnlock`,
  `PasswordStoreLock`, `PasswordStoreStatus`, `PasswordGenerate`.
- Android: `PasswordManagementActivity`.

`enrollPassphrase` has no caller on main: its own comment says it is not
reachable over any transport yet. Only the passphrase factor can match; a
`Passkey` or `Key` credential is parsed but always rejected.

## The lock check

`requirePasswordStoreUnlocked(factors)` decides whether the store is locked:

- With a `SessionPasswordVault` in the coroutine context (a USB request), the
  store is locked exactly when that vault `isLocked()`.
- Without one (BLE, TCP, or a phone-initiated sync), the store is locked as soon
  as any factor is enrolled, because no credential can have unlocked it.
- With no factor enrolled, the store is open.

Nothing is hashed for the check.

## Main flow

```mermaid
sequenceDiagram
    participant Desk as Desktop (USB)
    participant PSM as PasswordStoreMethods
    participant V as PasswordVault
    participant RH as RequestHandler
    participant PS as PasswordSync
    participant Repo as PasswordRepository

    Desk->>PSM: PasswordStoreUnlock {credential}
    PSM->>V: unlock(credential)
    V->>V: PinLockout check, Argon2id verify
    V-->>PSM: unlocked
    Desk->>RH: local.syncPasswords {passwords} (context: SessionPasswordVault)
    RH->>PS: merge(incoming)
    PS->>PS: requirePasswordStoreUnlocked
    PS->>Repo: updateFields / insertIfAbsentUnlessDeleted
    Repo->>Repo: encrypt with KeystoreAeadCipher
    RH->>PS: gather()
    PS->>Repo: list()
    Repo-->>PS: decrypted records
    RH-->>Desk: {added, updated, skipped, remote}
```

## Sync rules

- `gather()` leaves out entries with a non-default tenant, sharing or an
  expiry, because `SyncPassword` cannot carry them; it logs only how many.
- `merge()` skips an entry without an id or password, or with an `updated_at`
  that is not RFC 3339.
- An existing entry is patched in place (`updateFields`) only when it is a
  personal entry with no expiry in the default tenant, and the incoming
  `updated_at` is strictly newer than the stored one. Any other existing entry
  is left unchanged and counted as skipped.
- A new entry is added through `insertIfAbsentUnlessDeleted`, as a personal
  entry with no expiry in the default tenant.
- Deleted entries and peer clocks running ahead: see
  [store-sync](../store-sync/architecture.md#password-deletes-peer-clocks-and-policy).
- An entry too large for go-xkms (`PasswordEntryTooLargeException`) or one that
  keeps changing locally (`PasswordUpdateConflictException`) is counted as
  skipped and nothing is written for it.

## Audit

An add or delete on the phone (`PasswordEdits`) writes one audit entry,
`PASSWORD_CREATED` or `PASSWORD_DELETED`, after the repository write
succeeds. The entry holds only the password id (`keyId`) and its display
name, the title or else the name (`keyLabel` and `details.name`); never the
password, username, URL or notes. An add refused with
`PasswordEntryTooLargeException`, and a delete that removed nothing, write no
entry. `PasswordRepository` itself does not log. A sync is audited as a whole,
not per entry: see [store-sync](../store-sync/architecture.md).

## Errors and refusals

| Exception | Meaning |
|-----------|---------|
| `PasswordStoreLockedException` | The store is locked. `local.syncPasswords` answers `ErrorCodes.PASSWORD_STORE_LOCKED` (-32054); `RemoteSyncClient.syncAll()` skips the password leg |
| `PasswordVaultFactorsUnreadableException` | The factor file, or a record `VaultKeyring.list` reads, exists but cannot be read, is empty or is malformed; never taken as "no factor", so every gate stays shut |
| `VaultNotInitializedException` | `unlock` or `lock` with no factor enrolled |
| `VaultCredentialRejectedException` | No enrolled factor matched; the failure is counted. Carries no detail |
| `VaultUnlockLockedOutException` | Too many failed unlocks; refused without checking the credential until the vault's own lockout ends |
| `VaultCredentialInvalidException` | A malformed credential, or a passphrase under 8 UTF-8 bytes at enrollment; unlocking has no minimum |

A successful unlock clears the failure counter. `lock()` withdraws access
before it reads the factors, so a lock that throws never leaves the store open.

## Tests

| Test class | Covers |
|------------|--------|
| `PasswordVaultTest`, `PasswordVaultCredentialTest` (`app/src/test/.../password/`) | Unlock, lock, enrollment, lockout; credential parsing |
| `PinSettingsVaultUnlockAttemptStoreTest` (`app/src/test/.../password/`) | Persisted unlock counter |
| `VaultKeySealTest` (`app/src/test/.../password/`) | Sealing a key factor's secret, against the shared vectors in `app/src/test/resources/usb-vault/usb_vault_vectors.json` |
| `VaultRecoveryCodeTest` (`app/src/test/.../password/`) | Size, alphabet, grouping and normal form of a recovery code |
| `VaultKeyringTest` (`app/src/test/.../password/`) | Wrapping, unwrapping, storing and removing factor records, known answers, malformed records, directory syncs |
| `VaultFilesTest` (`app/src/test/.../password/`) | Replacing a file when a rename or a sync fails |
| `VaultFilesAndroidJsonTest` (`app/src/test/.../password/`) | Strict reading of both kinds of factor file with Android's JSON parser |
| `VaultKeyringInstrumentedTest` (`app/src/androidTest/.../password/`) | Storing, listing and removing a factor on Android's file system |
| `PasswordRepositoryTest`, `PasswordRepositoryPolicyTest`, `PasswordRepositoryUpdateTest`, `PasswordEntityTest` (`app/src/test/.../password/`) | Repository, policy fields, updates, entity |
| `PasswordDeletionsRoomTest`, `PasswordRepositoryHelpersTest` (`app/src/test/.../password/`) | Deletion records; repository helpers |
| `UsbVaultLockWipeTest` (`app/src/test/.../ble/`) | An app lock locks the session vault |
| `PasswordEditsTest` (`app/src/test/.../password/`), `AuditLoggerDispatchTest` (`app/src/test/.../audit/`) | On-phone add and delete audit entries |
| `PasswordSyncTest` (`app/src/test/.../sync/`) | Sync gather and merge behind the lock |
| `PasswordStoreMethodsTest`, `UsbWireContractTest` (`app/src/test/.../usb/`) | USB `Password*` methods |
| `PasswordDaoTest` (`app/src/androidTest/.../password/`) | Room queries |
| `SyncEngineTest` (`app/src/androidTest/.../sync/`) | Password sync on a device database |
| `PasswordManagementActivityUiTest`, `PasswordManagementFlowTest`, `PasswordAdapterDiffTest` (`app/src/androidTest/.../ui/`), `PasswordManagementActivityTest`, `PasswordDiffCallbackTest` (`app/src/test/.../ui/`) | On-phone password screens and list updates |

## Related features

- [store-sync](../store-sync/architecture.md): the sync engine the password leg belongs to
- [password-vault-rpcs](../password-vault-rpcs/engineering.md): the USB `Password*` contract
- [remote-backup-password](../remote-backup-password/architecture.md): a desktop backup can include the passwords
