# Desktop backup store architecture

> **Status: NORMATIVE** · Scope: how the phone stores and returns a paired desktop's encrypted backups · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> How xKey holds a paired desktop's encrypted backups and hands them back.

## Summary

A paired desktop can push an already-encrypted backup blob to the phone with
`local.createBackup` and fetch it back with `local.restoreBackup`. The phone
treats each blob as opaque: it never inspects or decrypts it. `BackupStore`
keeps the blobs as files in the app's private storage. The same store also
keeps the envelopes the phone fetches itself with `remote.createBackup` (see
[remote-backup-password](../remote-backup-password/architecture.md)).

## Components

Paths are relative to `app/src/main/kotlin/com/automatethethings/xkey/`.

| Class | File | Role |
|-------|------|------|
| `BackupStore` | `backup/BackupStore.kt` | `store`, `load`, `latestId`, `createdAtMillis`; id generation, on-disk record format and legacy migration |
| `RequestHandler` | `protocol/Handler.kt` | `handleCreateBackup`, `handleRestoreBackup`; `decodeBase64Strict` checks the payload |
| `MethodNames` | `protocol/Messages.kt` | `LOCAL_CREATE_BACKUP`, `LOCAL_RESTORE_BACKUP` |
| `XKeyGattService` | `ble/XKeyGattService.kt` | `latestStoredBackupId()`, and `createDesktopBackup` / `restoreDesktopBackup`, which store and load envelopes in `BackupStore` |
| `EnterprisePolicyGate` | `enterprise/EnterprisePolicyGate.kt` | `checkDesktopBackup` refuses storing a backup the enterprise policy forbids |
| `AuditLogger` | `audit/AuditLogger.kt` | `logBackupCreated`, `logBackupRestored` |
| `SyncCodec` | `crypto/SyncCodec.kt` | `sha256Hex` for file names, `toRfc3339` for `created_at` |

## Wire methods

| Method | Params | Result |
|--------|--------|--------|
| `local.createBackup` | `backup_data` (base64, required), `label` (optional) | `success: true`, `backup_id`, and `message` ("stored backup '<label>'") when a label was given |
| `local.restoreBackup` | `backup_id` (optional; the most recent backup when blank) | `backup_data` (base64), `backup_id`, `created_at` (RFC 3339) |

The shapes match `pkg/pairingproto/protocol_backup.go` in go-xkms
`xkey/v0.64.2-alpha` (`LocalCreateBackupParams`, `LocalCreateBackupResult`,
`LocalRestoreBackupParams`, `LocalRestoreBackupResult`). `backup_data` is a Go
`[]byte`, so it travels as standard, padded base64 both ways; the phone decodes
and encodes it with `java.util.Base64`.

The phone reads the request fields only from JSON strings. A `label` of another
type counts as not given, and a `backup_id` that is null counts as blank.

`handleCreateBackup` always calls `BackupStore.store("", bytes)`, so the phone
generates the id; the `label` is only echoed in the message.

## Gates

`RequestHandler` checks these before a backup handler reads or writes a record:

- A sealed app refuses both methods, and a locked app refuses
  `local.createBackup`, even when the policy allows requests while locked. See
  [app-lock](../app-lock/architecture.md).
- When trusted computing requires enrollment, both methods are refused to a
  desktop that has not completed it. They are also refused when the trusted
  computing settings cannot be read.
- `local.createBackup` is refused when the enterprise policy sets
  `phone_allow_desktop_backup` to false or cannot be read. `BackupStore.store`
  makes the same check itself and throws `PolicyLockedException`, for callers
  that give it the policy, as `handleCreateBackup` and `createDesktopBackup` do.
  See [enterprise-policy](../enterprise-policy/architecture.md).

## Audit

Each successful call writes one audit log entry: `local.createBackup` a
`BACKUP_CREATED` entry (`AuditLogger.logBackupCreated`), `local.restoreBackup`
a `BACKUP_RESTORED` entry (`AuditLogger.logBackupRestored`). The entry names
the requesting device: `backupAuditPeer()` resolves it once per request from
the request's caller session (`attestingPeerPublicKeyHex()`), so `deviceId` is
the Noise static key hex of the peer on the connection the request arrived on,
served or phone-initiated, and `deviceName` its name in
`PairedDeviceRepository`. The handler-wide last-connected key is used only for
a request that carries no caller session, so a second desktop connecting over
another transport cannot take the entry. A session that names no peer logs no
device and the call still succeeds. `details` holds `backupId` and `sizeBytes`
only; the backup bytes, their base64 and the desktop's `label` never enter the
log.

A failed `local.*` call (missing or invalid `backup_data`, no backup stored, an unknown
id, an unreadable or cut-short record) writes neither entry. A call answered
`OPERATION_DENIED` writes one `POLICY_DENIED` entry, unless its connection
authenticated no peer. A call refused for a missing enrollment writes one failed
`DEVICE_ATTESTED` entry.

A backup or restore started on the phone (`XKeyGattService.createDesktopBackup`
and `restoreDesktopBackup`) writes one `BACKUP_CREATED` or `BACKUP_RESTORED`
entry whose `details` also hold `startedOn`: `phone`, with the desktop's key and
no device name. A backup is logged as successful as soon as it is stored, also
when the call is cancelled after that. A backup or restore that does not finish
writes a failed entry; a backup that stored nothing has an empty `backupId` and
size 0. A backup refused by the enterprise policy writes only a `POLICY_DENIED`
entry.

## Backup ids

A generated id is `backup-<creation unix millis>-<sequence>`. The sequence is
one more than the highest sequence of any record in `backups/`, read under a
process-wide lock, so two backups stored in the same millisecond get distinct
ids and neither overwrites the other. If a file for the generated id already
exists, the sequence is bumped until it does not. A caller that passes its own
id replaces any backup under that id. `XKeyGattService` passes the desktop's
`backup_id`; when the desktop sent none, the id is generated.

## Storage format

Each backup is one file under `filesDir/backups/`, named
`<sha256-hex-of-id>.backup`. Hashing the id keeps the name free of path
separators and makes it injective. Records written by this build are:

```
"XKB2" | sequence (8 bytes) | created-at unix millis (8 bytes)
       | id length (4 bytes) | id (UTF-8) | blob        (big endian)
```

so `latestId()` returns the id as it was stored, and `createdAtMillis()` is
the creation time kept in the record; a later change to the file's
modification time does not move it.

`XKB1` records from earlier builds (`"XKB1" | id length | id | blob`) are read
as they are; only storing a backup under the same id replaces one. Their
sequence is 0 and their creation time is the file's modification time.

Files written by still older builds (a bare blob under a sanitised file name)
are migrated on first access in each `BackupStore` instance
(`migrateLegacyRecords`): the file name becomes the id, the file is rewritten
as an `XKB2` record with sequence 0 and its modification time as the creation
time, and the old file is deleted. If a record for that id already exists, it is
kept and only the old file is deleted.

## Latest backup

`latestId()` reads each record's header and picks the highest sequence, then
the newest creation time. It does not use the file modification time of an
`XKB2` record, because its granularity can be a whole second. Every
backup stored by this build has a sequence of at least 1, so it is later than
any `XKB1` record or migrated legacy file. Storing an existing id again gives it
a new sequence and makes it the latest.

## Writes and failures

`store()` (and the legacy migration) write a record to
`.<sha256(id)>.backup.tmp` in the same directory, sync it, and rename it over
`<sha256(id)>.backup`. A write that fails partway deletes the temp file and
leaves the earlier record under that id loadable; a temp file left by a crash
never matches the record name, and the next `BackupStore` deletes it on first
access instead of migrating it as a legacy blob.

| Record | `latestId()` | `load(id)` |
|--------|--------------|------------|
| Shorter than a magic, or an unknown magic | Skipped | null |
| `XKB2` magic, sequence or creation time cut short | Skipped | `IOException` |
| Id length cut short, negative or past the end of the file | `IOException` when it is the latest record | `IOException` |
| Present but unreadable (open or read fails) | `IOException` | `IOException` |

`store()` also fails with an `IOException` when any record is unreadable, since
it cannot tell the highest sequence.

A restore without an id answers INTERNAL_ERROR, not an older backup, when any
record is unreadable or the latest one is cut short at its id. A restore by id
of an unreadable or cut-short record answers INTERNAL_ERROR, not "Backup not
found".

## Main flow

```mermaid
sequenceDiagram
    participant Desk as Desktop
    participant RH as RequestHandler
    participant BS as BackupStore
    participant FS as filesDir/backups

    Desk->>RH: local.createBackup {backup_data, label}
    RH->>RH: checkDesktopBackup()
    RH->>RH: decodeBase64Strict("backup_data")
    RH->>BS: store("", bytes)
    BS->>BS: migrateLegacyRecords(), next sequence
    BS->>FS: write .<sha256(id)>.backup.tmp (XKB2 record), rename to <sha256(id)>.backup
    BS-->>RH: backup-<millis>-<sequence>
    RH-->>Desk: {success, backup_id, message}

    Desk->>RH: local.restoreBackup {backup_id?}
    alt backup_id blank
        RH->>BS: latestId()
    end
    RH->>BS: load(id)
    BS->>FS: read record
    BS-->>RH: blob
    RH->>BS: createdAtMillis(id)
    RH-->>Desk: {backup_data, backup_id, created_at}
```

## Errors and refusals

| Condition | Answer |
|-----------|--------|
| Either method while the app is sealed | `ErrorCodes.OPERATION_DENIED`, "App is sealed" |
| `local.createBackup` while the app is locked | `ErrorCodes.OPERATION_DENIED`, "phone app is locked" |
| Either method from a desktop that has not completed a required enrollment, or while the trusted computing settings cannot be read | `ErrorCodes.DEVICE_ATTESTATION_REQUIRED`, "Desktop has not completed trusted computing enrollment" |
| `local.createBackup` when the policy forbids desktop backups | `ErrorCodes.OPERATION_DENIED`, "enterprise policy does not allow desktop backup" |
| `local.createBackup` when the policy cannot be read | `ErrorCodes.OPERATION_DENIED`, "enterprise policy unreadable: desktop backup refused" |
| `local.createBackup` with no params | `ErrorCodes.INVALID_PARAMS`, "Missing params" |
| `backup_data` missing, empty or not a JSON string | `ErrorCodes.INVALID_PARAMS`, "Missing backup_data" |
| `backup_data` not valid base64 | `ErrorCodes.INVALID_PARAMS`, "Field 'backup_data' is not valid base64" |
| The write fails, or an existing record cannot be read | `ErrorCodes.INTERNAL_ERROR`, "createBackup failed" |
| `backup_id` present but neither a JSON string nor null | `ErrorCodes.INVALID_PARAMS`, "backup_id must be a string" |
| `local.restoreBackup` with no id and no stored backup | `ErrorCodes.INVALID_PARAMS`, "No backup available" |
| No backup under the id | `ErrorCodes.INVALID_PARAMS`, "Backup not found: <id>" |
| A read failure, or the record to restore is cut short | `ErrorCodes.INTERNAL_ERROR`, "restoreBackup failed" |

## Tests

| Test class | Covers |
|------------|--------|
| `BackupStoreIdTest` (`app/src/test/.../backup/`) | Unique generated ids (same millisecond, two instances), latest order with equal or reversed mtimes, creation time, `XKB1` and legacy records, cut-short and unreadable records, a write that fails partway, stray temp files, a policy refusal |
| `BackupHandlerWireTest` (`app/src/test/.../protocol/`) | `local.*` backup params and results against the go-xkms structs: padded base64, `success`/`backup_id`, RFC 3339 `created_at`, latest when no id, INVALID_PARAMS cases, INTERNAL_ERROR on a cut-short newest record |
| `BackupHandlerAndroidJsonTest` (`app/src/test/.../protocol/`) | `backup_data`, `label` and `backup_id` given as null or as a type other than a string |
| `BackupHandlerAuditTest` (`app/src/test/.../protocol/`) | One `BACKUP_CREATED`/`BACKUP_RESTORED` entry per success, none per failure, no backup bytes in the log; the entry names the request's own peer when another desktop connected last |
| `SyncBackupPolicyTest` (`app/src/test/.../protocol/`) | A forbidden or unreadable policy refuses `local.createBackup` and stores nothing; the store refuses on its own |
| `AppLockedRequestTest`, `AppLockPolicyRequestTest` (`app/src/test/.../protocol/`) | `local.createBackup` is refused while the app is locked, also when the policy allows requests while locked |
| `DesktopBackupServiceTest` (`app/src/test/.../ble/`) | `XKeyGattService` keeps an envelope under the desktop's id, or a generated one, and sends the stored envelope on a restore |
| `BackupStoreTest` (`app/src/androidTest/.../backup/`) | Store and load, generated ids for blank ids |
| `BackupStoreIdentityTest` (`app/src/androidTest/.../backup/`) | Id-to-file mapping; nothing written outside `backups/` |
| `ProtocolIntegrationTest.backupRoundtrip` (`app/src/androidTest/.../e2e/`) | Create then restore over the protocol |
| `RequestHandlerPinAndDataFamilyTest` (`app/src/androidTest/.../protocol/`) | Missing payload, restore of the latest backup, label message |
| `RequestHandlerRefusalDetailTest` (`app/src/androidTest/.../protocol/`) | A payload that is not base64 |
| `RequestHandlerErrorPathTest` (`app/src/androidTest/.../protocol/`) | Restore of an unknown backup |
| `ProtocolConstantsTest` (`app/src/test/.../protocol/`) | Method name spelling |

## Related features

- [remote-backup-password](../remote-backup-password/architecture.md): the phone-initiated backup whose envelopes this store keeps
- [store-sync](../store-sync/architecture.md): the other way the desktop and phone exchange store contents
- [noise-pairing](../noise-pairing/architecture.md): the paired session these methods run on
