# Password vault architecture

> **Status: REFERENCE** · Scope: the phone's password store, its vault lock and its sync · Last verified: 2026-12-28
> As-built description of the phone's password store, the vault lock in front of it, the phone's own vault key, and the store's sync with the desktop.

## Summary

The phone keeps passwords in the Room table `passwords`. `PasswordRepository`
encrypts each password value with an Android Keystore key
(`KeystoreAeadCipher`, alias `xkey_password_encryption_key`) before it is
written and decrypts it on read. That key is not derived from any vault factor.
Once an `AppSealKeyring` is installed, the value is first sealed under the
in-memory app data key, inside the Keystore layer. While the app is sealed,
both encryption and decryption throw `AppSealedException`.

`PasswordVault` adds a lock, one vault for each paired desktop. A vault is a
random 32-byte data key, kept only wrapped, once for each factor. Once a
desktop's vault has a factor, its USB session is locked until a credential for
one of those factors unwraps the data key; before any enrollment the store is
open. The data key is in memory only, per `PasswordVault` instance, so with a
factor enrolled each new USB session starts locked. Locking overwrites it with
zeros. An app lock also locks the vault of every open USB session, and so does
an app seal, also when the app is locked already (`UsbVaultLockWipe`). When the
session ends, its vault is closed for good. The entries themselves are not
encrypted under the data key: the vault only gates them.

`PhoneVaultKeyring` keeps the data key of a vault of the phone's own, which
belongs to no desktop: see [the phone's own vault](#the-phones-own-vault). No
screen, no wire method and no sync uses it yet, and no entry is encrypted under
its key.

`VaultCheck` can require the user's authentication on the phone before any vault
opens: see [the second check](#the-second-check). No screen turns it on yet, so
no vault asks for it.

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
| `PasswordVault` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVault.kt` | One desktop's vault: `bind`, `status`, `enroll`, `rotate`, `removeFactor`, `recover`, `unlock`, `lock`, `close`, `isUnlocked`, `isLocked` |
| `PasswordVaults` | same file | Every desktop's vault: `anyHasFactor`, for the paths without a session vault |
| `PhoneVaultKeyring` | `app/src/main/kotlin/com/automatethethings/xkey/password/PhoneVaultKeyring.kt` | The data key of the phone's own vault: `create`, `open`, `recover`, `dataKey`, `close`, `isOpen`, `isRecoveryCodeConfirmed`, `confirmRecoveryCode`, `renewRecoveryCode`. No production code makes one yet |
| `DeviceLockFollower` | `app/src/main/kotlin/com/automatethethings/xkey/password/DeviceLockFollower.kt` | Closes the phone's own vault when the device locks, also when it locks some time after the screen went off. No production code makes one yet |
| `VaultCheck`, `VaultCheckPrompt`, `CheckedVaults` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultCheck.kt` | The second check: `mode`, `authorize`, `storing`, `change`. The caller gives the prompt. `PasswordVaults.checked` and `PhoneVaultKeyring.checked` are the vaults that a change rewraps. No production code makes one yet |
| `VaultKeystore` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultKeystore.kt` | Finds and deletes the vaults' Keystore keys, and tells a key that is gone from one that is refused |
| `VaultSettingsRepository`, `VaultCheckMode` | `app/src/main/kotlin/com/automatethethings/xkey/settings/VaultSettings.kt` | The kind of second check the user chose: off (the default), device credential or biometric. A change is written to the audit log. No screen shows it yet |
| `VaultLockout` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultLockout.kt` | Runs one check of a credential or recovery code under the lockout: refuses it while locked out, counts it before it is checked, and takes the count back when it was no failure. Used by `PasswordVault` and `PhoneVaultKeyring` |
| `VaultAttempts`, `VaultUnlockAttempts` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultAttempts.kt` | The failed-attempt counters, one file per vault, durable once written: the desktops' in `filesDir/password_vault_attempts/`, the phone's own in its vault's directory. A counter that cannot be read whole is an error, never zero |
| `VaultFiles` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultFiles.kt` | File access shared by the counters and the keyring: replaces a file durably, creates directories durably, and reads JSON strictly (UTF-8, no repeated field name, no unknown escape, no missing element, and only whitespace after the value) |
| `Argon2PassphraseHasher` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVault.kt` | Argon2id of a string with the vault's parameters: 64 MiB, 3 iterations, 4 lanes, 32-byte output |
| `SessionPasswordVault` | same file | Coroutine-context element naming the session's vault for code below the transport |
| `requirePasswordStoreUnlocked` | same file | The lock check used by every path without a vault of its own |
| `PasswordVaultCredential` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVaultCredential.kt` | Credential types `Passphrase`, `Passkey`, `Key` |
| `VaultKeyRef` | same file | The optional `key_ref` object of a key factor's enroll body: `backend`, `key_id` and `tpm_policy`, all optional strings. A `key_ref` that is not an object is refused. A key factor's enroll body carries exactly one of `public_key` and `certificate`; a `certificate` factor must send `certificate` |
| `VaultKeySeal` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultKeySeal.kt` | Seals a key factor's secret to its public key: ECDH-ES and HKDF-SHA256 on P-256, P-384 or P-521, or RSA-OAEP-256 (at least 2048 bits). `VaultKeyring` calls it |
| `VaultRecoveryCode` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultRecoveryCode.kt` | A recovery code: 20 random bytes in unpadded base32, in groups of four joined by "-". `PasswordVault` makes one at the first enrollment and at each recovery, `PhoneVaultKeyring` when its vault is made, recovered or given a new code |
| `VaultKeyring`, `VaultFactorRecord` | `app/src/main/kotlin/com/automatethethings/xkey/password/VaultKeyring.kt` | Keeps one record file per factor in `<root>/<subject>/`. Each record wraps the vault's data key with AES-256-GCM, under a key from Argon2id of a passphrase, HKDF-SHA256 of a key factor's secret, or HKDF-SHA256 of the recovery code; a passkey is refused. A stored or removed record survives a power loss once `put` or `remove` returns. A failed sync is an `IOException`, and the call can be repeated. `exchange` stores new records and then removes the one they replace, and takes the change back if either fails. `PasswordVault` and `PhoneVaultKeyring` are its callers, and each serialises the calls for one vault |
| `PasswordSync` | `app/src/main/kotlin/com/automatethethings/xkey/sync/PasswordSync.kt` | Sync gather and merge behind the lock |
| `PasswordStoreMethods` | `app/src/main/kotlin/com/automatethethings/xkey/usb/PasswordStoreMethods.kt` | USB `Password*` methods; `routingContext()` adds `SessionPasswordVault` to every USB request |
| `XKeyGattService` | `app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt` | Builds one `PasswordVault` per USB accessory attach, and only when "Native USB Mode" is on; BLE and TCP get no vault |
| `removeRetiredVaultAtStartup` | `app/src/main/kotlin/com/automatethethings/xkey/XKeyApplication.kt` | At each start, off the main thread and before a USB session gets a vault, deletes `password_vault/factors.json` and the vault counter's keys in the DataStore `pin_settings`, neither of which any code reads. The PIN's own settings and the vaults' directories stay. A deletion that fails is logged and tried at the next start |
| `UsbVaultLockWipe` | `app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt` | Registers each USB session's vault with `LockWipeRegistry` and as an `AppSeal` listener, so an app lock and a seal call its `lock()`. When the session's server closes, or its open throws, is refused or is cancelled, both registrations go and the vault is closed |
| `PasswordEdits` | `app/src/main/kotlin/com/automatethethings/xkey/password/PasswordEdits.kt` | On-phone `add` and `delete`: writes through `PasswordRepository`, then audits the edit |
| `PasswordManagementActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/PasswordManagementActivity.kt` | On-phone list and detail through `PasswordRepository`; add and delete through `PasswordEdits` |

## Wire methods and entry points

- `local.syncPasswords` (desktop to phone) and `remote.syncPasswords` (phone to
  desktop): see [store-sync](../store-sync/architecture.md).
- USB only, through `PasswordStoreMethods`: `PasswordAdd`, `PasswordGet`,
  `PasswordList`, `PasswordUpdate`, `PasswordDelete`, `PasswordStoreUnlock`,
  `PasswordStoreLock`, `PasswordStoreStatus`, `PasswordGenerate`.
- Android: `PasswordManagementActivity`.

No method enrolls a factor yet: `enroll`, `rotate`, `removeFactor`, `recover`
and `status` have no caller outside the tests, so no desktop's vault has a
factor and the store is open.

`status` and the calls that enroll tell each factor as a `VaultFactorInfo`. For
a key factor it carries `keyChallenge` and `keyCheck`, both base64: the desktop
derives the unlock secret from the challenge with its private key and compares
it with the check before it sends it. Neither is a secret. The salt, the wrap
and the nonce of a record are never told.

## One vault for each desktop

A vault is named by its subject, the SHA-256 of the desktop's Noise static key
in lower-case hex. `StreamPairingSession` gives the key to
`PasswordStoreMethods.onPeerAuthenticated` once the desktop is confirmed, and
that binds the session's vault. A vault that is not bound is locked, refuses
every call with `PasswordStoreLockedException`, and reads and writes nothing.

- **Records**: `filesDir/password_vault/<subject>/`, one file per factor
  (`VaultKeyring`). Every wrap authenticates the tenant `xkey`, the subject and
  the factor's id, so a record does not open under another desktop's name.
- **Counter**: `filesDir/password_vault_attempts/<subject>.json`.
- **Changes**: all changes to one vault are serialised across every
  `PasswordVault` of the process, because a new attach builds a new one.

| Call | Rule |
|------|------|
| `enroll` | The first one makes the data key and also a recovery factor, and returns its code, once. It writes the recovery record before the factor. A later one needs the vault open and returns no code |
| `rotate` | Needs the vault open and a credential of the same type. It writes the new record before it removes the old one |
| `removeFactor` | Needs the vault open. The last factor besides recovery stays |
| `recover` | Takes the recovery code and a new credential: enrolls the credential, opens the vault and returns a new code. The used code is rejected from then on |
| `unlock` | Any factor of the credential's type that unwraps the data key opens the vault. The recovery factor is refused |
| `lock` | Zeroes the data key at once, then waits for a call under way and zeroes what it opened |
| `close` | Zeroes the data key at once, without waiting, and for good: an unlock under way cannot open the vault again, and every later call is refused. A change that is stored by then stands |

A vault with nothing but recovery records, which an interrupted first
enrollment leaves, has no factor: it is not initialized, and the next first
enrollment removes those records. An interrupted `rotate` or `recover` leaves
one factor too many, never one too few.

`rotate`, `removeFactor` and `recover` report success only when the old record
is gone and its directory is synced, so that a restart cannot bring the old
credential back. A sync that fails is tried again, three times in all. After
that the old record is put back, the new ones are removed and the call throws.
When the old record cannot be put back, the new ones stay, so that the vault
still opens, and the exception carries both failures.

Wrong credentials and wrong recovery codes count together, per vault, in
`VaultLockout`, under the PIN's `maxPinAttempts`, `lockoutDurationSeconds` and backoff on the same
monotonic clock ([PIN lockout](../pin/architecture.md#lockout)), without the
permanent block. A malformed credential or recovery code, a store that cannot be
read and a cancelled call do not count. While locked out, no key is derived.

A malformed credential or code is refused with
`VaultCredentialInvalidException` before the counter is read and before a key is
derived, also during a lockout:

- a recovery code that, upper-cased and without spaces and dashes, is not 32
  base32 digits (`A` to `Z`, `2` to `7`);
- a key credential whose secret is not 32 bytes long, or whose fingerprint is
  not 64 lower-case hex digits, the form the record holds.

An attempt is written as a failed one before its credential is checked. A
counter that cannot be written therefore refuses the attempt, right or wrong,
without checking it. The attempts that do not count get the earlier count
written back; if that write fails, the attempt stays counted. A process that
dies during the check costs one attempt.

## The phone's own vault

`PhoneVaultKeyring` keeps one random 32-byte data key for a vault that belongs
to the phone and to no desktop. The key is on disk only encrypted, once under an
Android Keystore key and once under a recovery code, and in memory only while
the vault is open. The class is complete and tested, and **nothing in the app
uses it yet**: no screen, no wire method and no sync makes the vault, opens it
or encrypts an entry with its key.

### Keys and files

The Keystore key has the alias `password_vault_phone`
(`KeystoreAeadCipher.PASSWORD_VAULT_PHONE_ALIAS`). It is one of the internal
aliases, so it is never listed, used or deleted as a user's key. It is AES-256
in GCM mode without padding, and `setUnlockedDeviceRequired(true)` makes the
Keystore refuse it while the device is locked.

The vault has a directory of its own, apart from the desktops' vaults:

| Entry | Content |
|-------|---------|
| `dek` | One version byte (1), the 12-byte IV, and the data key under AES-256-GCM with its tag; associated data `xkey/password-vault/phone/v1`. Under the second check: one version byte (2), the 8-byte name of the layer's key, and all of the former under the layer |
| `recovery/<subject>/` | The recovery record, in the form `VaultKeyring` gives a desktop vault's. The subject is the SHA-256 of `xkey/password-vault/phone/v1` in lower-case hex, the tenant is `xkey` |
| `attempts/<subject>.json` | The counter of wrong recovery codes, a `VaultAttempts` |
| `confirmed.json` | The id of the recovery record whose code the user confirmed |

Every file is replaced durably, through `VaultFiles`. A vault exists once `dek`
or `confirmed.json` does. Recovery records with neither are left by a `create`
that was cut short, and the next `create` removes them.

### Opening and closing

| State | How the vault gets there | What `open` answers |
|-------|--------------------------|---------------------|
| No vault | Nothing was made | `VaultNotInitializedException` |
| Closed | `close`, a locked device, a new process | Opens |
| Open | `create`, `open` or `recover` | Stays open |
| Key gone | Android deleted or invalidated the Keystore key, as it does when the screen lock is removed | `PhoneVaultKeyGoneException`; the recovery code opens the vault |
| Key refused | The Keystore refuses the key now | `PhoneVaultKeyRefusedException`; the vault can open later, and the recovery code is not taken |
| Unreadable | `dek` is missing beside `confirmed.json`, damaged, or not made with the present key | `PhoneVaultUnreadableException`; the recovery code opens the vault |

`create`, `open`, `recover` and `renewRecoveryCode` need a device that has a
screen lock and is unlocked. No refusal deletes a file or makes a key, so a
vault that does not open is never replaced by an empty one.

`close` zeroes the data key at once and waits for nothing. An `open`, `create`
or `recover` that is under way ends closed.

Android tells an app that the screen went off, not that the device locked, and
the lock can come later: after the screen lock's own delay, or when a trust
agent lets go. Two checks close the vault then:

- `dataKey`, which gives out the key for one operation, asks each time whether
  the device is locked. If it is, the vault closes and the call throws
  `PhoneVaultDeviceLockedException`. This is the firm check.
- `DeviceLockFollower` asks when the screen goes off or on. While the screen is
  off and the vault is open, it asks again after a fixed delay, until the device
  is locked, the vault is closed or the screen is on. This shortens the time the
  key stays in memory. A sleeping device runs no such check until it wakes.

### The recovery code

`create` returns the recovery code, once. It is a `VaultRecoveryCode`, like a
desktop vault's.

- **Recover**: `recover` takes the code only when the Keystore key is gone or
  `dek` does not open; a vault that opens refuses it with
  `PhoneVaultRecoveryNotNeededException`. It makes a new Keystore key, stores
  the same data key under it, replaces the recovery record and returns a new
  code. The used code is rejected from then on. If a step fails, the used code
  stays valid. The one exception is a record that can be neither removed durably
  nor put back: the vault then opens with its Keystore key, and
  `renewRecoveryCode` makes a new code.
- **Confirm**: a new code is unconfirmed, also after a recovery, because
  `confirmed.json` names the record before it. `confirmRecoveryCode` confirms
  the code that the same `PhoneVaultKeyring` returned last.
  `isRecoveryCodeConfirmed` tells whether the present code is confirmed; one
  that cannot be read counts as unconfirmed.
- **Renew**: `renewRecoveryCode` replaces a code that was never confirmed, for a
  user who did not write it down. It needs the vault open, and refuses a
  confirmed code with `PhoneVaultCodeConfirmedException`.
- **Lockout**: wrong codes count in the vault's own counter, through the same
  `VaultLockout` as a desktop vault's. A malformed code does not count. A
  recovery clears the counter once it is stored.

## The second check

With the second check on, a vault opens only after the user has confirmed on the
phone, with the device credential or with a Class 3 biometric. The class is
complete and tested, and **nothing in the app turns it on yet**: no screen
offers the setting, no prompt exists, and the vaults of a USB session are made
without it.

The check is a property of keys, not a screen. While it is on, what opens a
vault lies under one more layer:

- the wrapped data key in each record of a desktop's vault that unlocks it; the
  record's field `check_key` names the layer's key;
- the phone vault's `dek` file, in its second version.

The layer is AES-256-GCM under a key from HKDF-SHA256 of an X25519 agreement
with a fresh key for each layer. It is bound to the vault and the factor, so it
does not open anywhere else. Putting it on takes only the public key, so
enrolling and rotating a factor in an open vault ask nobody. The private key is
wrapped with RSA-OAEP under a Keystore key that needs the user's authentication
for each use; before API 30 the device credential counts for five seconds
instead. One key serves every vault, so no opening and no change asks twice. A
recovery record never has the layer: its code is what opens a vault whose check
key is gone.

The state is `check.json` in a directory of its own. It alone says what is in
force; the stored setting is the user's wish. A state that is damaged keeps the
check on, and one of a later version refuses every opening.

| Call | With the second check on |
|------|--------------------------|
| `unlock` | Asks once, after the lockout and only if a factor of the credential's type exists. A wrong credential is counted after it |
| `recover`, of either kind of vault | Asks before the code is checked. If the check's key is gone it asks nobody and takes the code |
| `PhoneVaultKeyring.open` | Asks unless the vault is open or its Keystore key is gone |
| `enroll`, `rotate`, `removeFactor`, `status`, `create` | Ask nobody |

A check that is cancelled, or not answered in 60 seconds, throws
`UserCancelledException`, changes nothing and is no failed attempt.
`PasswordStoreUnlock` answers it with `ErrorCodes.USER_CANCELLED` (-32001).

`VaultCheck.change` turns the check on or off or changes its kind. Turning it on
asks nobody; the other two ask once, in the mode that was in force. Turning it on
or off rewrites every record and the phone vault's file. A change of kind wraps
the layer's private key under a new Keystore key and leaves the layers as they
are. No data key changes. A change that is cut short leaves the check on, and
calling again finishes it; a record it did not reach needs the check all the
same, and gets its layer at the next opening.

The Keystore keys are `password_vault_check` and `password_vault_check_2`,
internal aliases both. They take turns, so a new key never replaces the one the
state still names. Android invalidates them when the screen lock is removed, and
the biometric one also when a biometric is enrolled. The vaults then answer
`VaultCheckGoneException` or `PhoneVaultKeyGoneException`, and open with their
recovery codes. The first write after that makes a new layer key.

After such a recovery, a desktop vault still lists the factors under the lost
key, and they open nothing. `rotate` replaces one, also by the same credential.
Enrolling the same key factor again is refused as enrolled already.

## The lock check

`requirePasswordStoreUnlocked(vaults)` decides whether the store is locked:

- With a `SessionPasswordVault` in the coroutine context (a USB request), the
  store is locked exactly when that vault `isLocked()`.
- Without one (BLE, TCP, or a phone-initiated sync), the store is locked as soon
  as any desktop's vault has a factor, because no credential can have unlocked
  it, and also when any desktop's vault cannot be read.
- With no factor enrolled in any vault, the store is open.

A closed vault is locked, with or without a factor, also when it closes while
the check waits for the records. A vault that is unlocked stays open until it is
locked or closed: its records are not read for the check, so it stays open also
when they become unreadable in between.

No key is derived for the check.

## Main flow

```mermaid
sequenceDiagram
    participant Desk as Desktop (USB)
    participant PSM as PasswordStoreMethods
    participant V as PasswordVault
    participant RH as RequestHandler
    participant PS as PasswordSync
    participant Repo as PasswordRepository

    PSM->>V: bind(desktop's static key), once it is confirmed
    Desk->>PSM: PasswordStoreUnlock {credential}
    PSM->>V: unlock(credential)
    V->>V: PinLockout check, unwrap the data key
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
| `PasswordStoreLockedException` | The store is locked, its vault is not bound to a desktop yet, or its session has ended. `local.syncPasswords` answers `ErrorCodes.PASSWORD_STORE_LOCKED` (-32054); `RemoteSyncClient.syncAll()` skips the password leg |
| `PasswordVaultFactorsUnreadableException` | A vault's record or counter exists but cannot be read, is empty or is malformed; never taken as "no factor" or as a count of zero, so every gate of a vault that is not unlocked stays shut |
| `VaultNotInitializedException` | A call that needs a factor, on a vault with none |
| `VaultCredentialRejectedException` | No enrolled factor, or no recovery code, matched; the failure is counted. Carries no detail |
| `VaultUnlockLockedOutException` | Too many failures against this vault; refused without checking the credential until the vault's own lockout ends |
| `VaultCredentialInvalidException` | A malformed credential or recovery code, a passkey, another factor type at `rotate`, or a passphrase under 8 UTF-8 bytes at enrollment; unlocking has no minimum |
| `VaultFactorNotFoundException` | `rotate` or `removeFactor` with an id the vault does not hold |
| `VaultLastFactorException` | `removeFactor` of the last factor besides recovery |
| `VaultRecoveryFactorException` | The recovery factor given to `enroll`, `rotate`, `removeFactor` or `unlock` |
| `VaultKeyExistsException` | The key of a new factor is enrolled already |
| `PhoneVaultNoScreenLockException` | The device has no screen lock; the phone's own vault is neither made nor opened |
| `PhoneVaultDeviceLockedException` | The device is locked; the phone's own vault is closed |
| `PhoneVaultExistsException` | `create` with a phone vault in place, also one that does not open |
| `PhoneVaultKeyGoneException` | The Keystore key of the phone's own vault, or of the second check, is gone for good; the recovery code opens the vault |
| `PhoneVaultKeyRefusedException` | The Keystore refuses that key now, or makes none, or the second check cannot be made; trying later can succeed |
| `PhoneVaultUnreadableException` | The file of the phone's own vault is missing, damaged or made with another key; never taken as "no vault" |
| `PhoneVaultRecoveryNotNeededException` | `recover` on a phone vault that opens without its code |
| `VaultCheckGoneException` | No factor of a desktop's vault opens any more, because the second check's key is gone; the recovery code opens the vault. Not counted |
| `VaultCheckRefusedException` | The Keystore refuses the second check's key now, or the check's state cannot be read. Not counted. A factor that cannot be stored for this reason is an `IOException` |
| `UserCancelledException` | The user cancelled the second check, or did not answer in time. Not counted |
| `PhoneVaultNoCodeToConfirmException` | `confirmRecoveryCode` without a code returned before, or with one that was replaced since |
| `PhoneVaultCodeConfirmedException` | `renewRecoveryCode` with a code the user has confirmed |

A successful unlock clears the failure counter. A recovery clears it once it is
stored: one refused after its code matched leaves the count as it was, and one
that is stored stands even when the counter cannot be cleared. `lock()` zeroes
the data key before it reads the factors, so a lock that throws never leaves
the store open.

## Tests

| Test class | Covers |
|------------|--------|
| `PasswordVaultTest`, `PasswordVaultCredentialTest` (`app/src/test/.../password/`) | Binding, unlock, lock, enrollment, rotation, removal, recovery, lockout, interrupted and concurrent changes; credential parsing |
| `PhoneVaultKeyringTest` (`app/src/test/.../password/`) | The phone's own vault: its Keystore key and file, opening, closing, a locked device, a gone and a refused key, a damaged file, recovery, confirming and renewing the code, lockout, failed writes |
| `DeviceLockFollowerTest` (`app/src/test/.../password/`) | Closing at screen off, a lock that comes later, a screen that turns on again, stopping |
| `PhoneVaultKeyringInstrumentedTest` (`app/src/androidTest/.../password/`) | The phone's own vault with the real Keystore: the screen lock closes it, and the recovery code opens it once the screen lock is removed. For an emulator without a screen lock |
| `VaultCheckTest` (`app/src/test/.../password/`) | The second check's Keystore key for each kind and Android version, its state, its layer, and changes that are cancelled, cut short or concurrent |
| `CheckedPasswordVaultTest` (`app/src/test/.../password/`) | The desktops' vaults under the second check: unlocking, enrolling, recovering, changes of the setting, a lost check key |
| `CheckedPhoneVaultTest` (`app/src/test/.../password/`) | The phone's own vault under the second check: the same, and a lock or a close during the check |
| `VaultSettingsTest` (`app/src/test/.../settings/`) | The stored kind of second check and its audit entry |
| `KeystoreManagerPqcLifecycleTest` (`app/src/test/.../crypto/`) | The aliases of the phone's own vault and of the second check are never resolved or deleted as a user's key |
| `VaultAttemptsTest` (`app/src/test/.../password/`) | The persisted counter of each vault |
| `ExistingInstallUpgradeTest` (`app/src/test/.../pin/`) | The start-up deletion keeps the PIN's settings and the vaults |
| `StreamPairingSessionSealedTest` (`app/src/test/.../transport/`) | A confirmed desktop's key names the session's vault |
| `VaultKeySealTest` (`app/src/test/.../password/`) | Sealing a key factor's secret, against the shared vectors in `app/src/test/resources/usb-vault/usb_vault_vectors.json` |
| `VaultRecoveryCodeTest` (`app/src/test/.../password/`) | Size, alphabet, grouping and normal form of a recovery code |
| `VaultKeyringTest` (`app/src/test/.../password/`) | Wrapping, unwrapping, storing and removing factor records, known answers, malformed records, directory syncs |
| `VaultFilesTest` (`app/src/test/.../password/`) | Replacing a file when a rename or a sync fails |
| `VaultFilesAndroidJsonTest` (`app/src/test/.../password/`) | Strict reading of factor records and counters with Android's JSON parser |
| `VaultKeyringInstrumentedTest` (`app/src/androidTest/.../password/`) | Storing, listing and removing a factor on Android's file system |
| `PasswordRepositoryTest`, `PasswordRepositoryPolicyTest`, `PasswordRepositoryUpdateTest`, `PasswordEntityTest` (`app/src/test/.../password/`) | Repository, policy fields, updates, entity |
| `PasswordDeletionsRoomTest`, `PasswordRepositoryHelpersTest` (`app/src/test/.../password/`) | Deletion records; repository helpers |
| `UsbVaultLockWipeTest` (`app/src/test/.../ble/`) | An app lock and a seal lock the session vault; the end of the session closes it, also during an unlock |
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
