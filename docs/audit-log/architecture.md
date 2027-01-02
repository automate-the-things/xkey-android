# Audit log architecture

> **Status: NORMATIVE** · Scope: how the `audit_logs` table is written, kept and shown · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The `audit_logs` table is in the xKey Room database
(`storage/XKeyDatabase.kt`, schema version 16). `MIGRATION_4_5` creates the
table and its six indexes; no later migration changes it. All migrations are
listed in
[Storage](../storage/architecture.md#migration-history).

## The entity

### AuditLogEntity (`audit_logs`)

The phone's security event log. `AuditOperationType` has 76 values: key
lifecycle and key use, FIDO2, pairing and connections (device attestation
and enrollment included), settings and the trust store, biometric results and
policy denials, service start and stop, certificates, files and media,
contacts, OATH, the OATH, password and trust-store syncs, co-signing, PINs,
PIV slots, password entries, desktop backups, the audit log's own clearing and
pruning, app lock, app seal and the security-officer policy. `AuditLog.kt`
holds the list.

Key attestation is among the recorded events: every `local.attestKey` that
reaches the keystore writes one `KEY_ATTESTED` entry with the key id, label,
type (`unknown` for a key with no stored row), the duration and, on success,
the attestation security level. The entry is a failed one when the keystore throws, returns
no certificate chain (the reply is then `ATTESTATION_FAILED`) or returns a
chain that cannot be read, and when the request's nonce is not valid Base64.
Any other request refused before the keystore is asked
(missing parameters, a stale device attestation, a refused user-presence
check) records none.

Key-use requests write one entry per successful operation, naming the key,
the requesting device and the duration; the output and the inputs (data,
MAC, shared secret, peer key) are never logged. The entry is written before the
last check that releases the output, so it stays when that check refuses the
request (the key was deleted or replaced while the prompt was shown):

| Request | Operation type | Writer |
|---------|----------------|--------|
| `local.sign` | `SIGNING_REQUEST` | `AuditLogger.logSigningRequest` |
| `local.hmac` (Keystore and software keys) | `HMAC_REQUEST` | `AuditLogger.logHmacRequest` |
| `local.ecdh` | `KEY_DERIVATION_REQUEST` | `AuditLogger.logKeyDerivationRequest` |
| `local.decrypt`, `local.symmetricDecrypt` (Keystore and software keys) | `DECRYPTION_REQUEST` | `AuditLogger.logDecryptionRequest` |
| `local.symmetricEncrypt` (Keystore and software keys) | `ENCRYPTION_REQUEST` | `AuditLogger.logEncryptionRequest` |

The entry's `keyType` is the type the key is stored with, never the
operation: the operation type already names the operation, and the audit
screen filters by `keyType`. An ECDH on an EC key stored as `signing` is
recorded as `signing`; an HMAC as its key's stored type (the key row's,
else the software key's). A key with no stored metadata is recorded as
`unknown`. `RequestHandler.auditKeyType` is the one source of this value
for sign, decrypt, encrypt, HMAC and ECDH entries.

The entry's `algorithm` (in `details`) is the algorithm the operation ran:

- sign: the request's `algorithm`, or the key's stored algorithm when the
  request leaves it empty. The signature runs under that name;
  `KeystoreManager.jcaSignatureAlgorithm` refuses a name it does not know, and
  an ML-DSA key signs only under its own parameter set;
- Keystore HMAC: the MAC that ran (`computeHMACWithAlgorithm`);
- software HMAC: the MAC the stored name maps to
  (`SoftwareKeyOps.hmacAlgorithm`: `HMAC-SHA512`, `HMAC-SHA384` or
  `HMAC-SHA256`), not the stored name, which is not validated;
- RSA decrypt: the OAEP parameters its cipher is initialised with
  (`KeystoreManager.rsaOaepSpec`: SHA-256 OAEP with SHA-1 MGF1, passed
  explicitly because the MGF1 default differs by provider). The entry reads
  `RSA-OAEP-SHA-256-MGF1-SHA-1`; JOSE `RSA-OAEP-256` would mean SHA-256 for
  both;
- AES-GCM and ECDH: `AES-GCM` and `ECDH`.

`RequestHandler.logKeyUse` writes every key-use entry;
`AuditKeyTypeChokePointTest` fails on a writer outside it.

The entry's `deviceId` and `deviceName` name the desktop that sent the
request: each key-use handler captures it once with
`RequestHandler.auditCaller` (the peer of the session the request arrived
on) before any prompt or crypto call, and `logKeyUse` takes the device from
that capture alone. The handler-wide connected device is never used: a
second desktop confirming over another transport overwrites it while the
first request is still running. The same scan test fails on a call that
passes its own device or captures the caller late.

### Key-sharing transfers

A transfer that a paired desktop requests through the methods below is audited
as the table describes. Its entries carry `device_id` (the peer's static key,
hex) and `device_name` (its pairing name). A key sent from the phone's sharing
sheet is described under
[Actions started on the phone](#actions-started-on-the-phone). No entry carries
key material.

| Method | Operation type | Details |
|--------|----------------|---------|
| `local.importSharedKey` (a key leaves the phone) | `KEY_EXPORTED` | `format`: `raw` (software material), `metadata` (software key, no material), `public` (hardware key, public key only). A refusal by the sharing policy or by the enterprise policy's export lock records `success = false`; so does a sharing permission revoked before the reply is sent, as a second entry after the successful one. Granted or refused, `keyType` is the key's stored type (`RequestHandler.auditKeyType`), never the format. An unknown key records nothing. |
| `local.shareSymmetric` (material arrives) | `KEY_CREATED` | `algorithm`, `strongBox = false`, `source = shared`. A refused duplicate id records nothing. |
| `local.sharePublicKey` (a public key arrives) | `CONTACT_IMPORTED` | `name`, `fingerprint`, `source = shared`. A key already in contacts records nothing. |

An arriving key's write and its entry run together, outside cancellation
(`persistAudited` in `RequestHandler`). If the connection drops mid-write,
the stored key still gets its entry. A request cancelled before the write,
or already cancelled when it reaches it, stores and records nothing. The
device name comes from `RequestHandler.auditPeerName`: when
the paired-device store cannot be read the entry still lands, with a null
`device_name`.

### Actions started on the phone

These entries carry the desktop's `device_id` where one is involved, and no
`device_name`. An error is a fixed text or an exception's class name, never the
desktop's text.

| Action | Operation type | When it is written |
|--------|----------------|--------------------|
| A key sent from the sharing sheet (`RemoteShareClient`) | `KEY_EXPORTED`, `format`: `pem` | One entry once the transport has admitted the send, and none before that. It is a failed entry when the desktop declines the key, the send fails or it is cancelled. |
| A backup kept on the phone (`XKeyGattService.createDesktopBackup`) | `BACKUP_CREATED`, `startedOn`: `phone` | One entry as soon as the backup is stored. It is a failed entry when nothing was stored. A cancel after the backup is stored leaves the successful entry. A refusal by the enterprise policy writes only `POLICY_DENIED`. |
| A stored backup sent back to the desktop (`XKeyGattService.restoreDesktopBackup`) | `BACKUP_RESTORED`, `startedOn`: `phone` | One entry when the desktop has answered. It is a failed entry when the restore does not finish. |
| A certificate deleted on the certificate list, its detail screen or the trust store screen (`recordCertificateDeletion`) | `CERTIFICATE_DELETED` with `serialNumber` and `subjectDN` | One entry for each `certificates` row removed. It is a failed entry when the row could not be deleted. A certificate without a row writes none. |

A trusted certificate also gets the trust store's own `TRUST_STORE_DELETE`
entry. When the trust store keeps the certificate, its row stays too: the trust
store screen then writes only the failed `TRUST_STORE_DELETE` entry, and the
other two screens a failed `CERTIFICATE_DELETED` entry beside it.

### Sync events

Operation types are stored by name (the type converter in `XKeyDatabase.kt`),
so a new type needs no migration.

| Operation type | Logger | Recorded when | Details |
|----------------|--------|---------------|---------|
| `OATH_SYNC_PERFORMED` | `AuditLogger.logOathSyncPerformed` | each `local.syncOATH` (`RequestHandler.handleSyncOATH`) and `remote.syncOATH` (`RemoteSyncClient.syncOath`) | `direction` (`inbound` / `outbound`), `credentialCount` (sent to the peer), `added`, `updated`, `skipped` |
| `PASSWORD_SYNC_PERFORMED` | `AuditLogger.logPasswordSyncPerformed` | each `local.syncPasswords` (`RequestHandler.handleSyncPasswords`) and `remote.syncPasswords` (`RemoteSyncClient.syncPasswords`) | `direction`, `passwordCount` (sent to the peer), `added`, `updated`, `skipped`; never a password, site or user name |
| `TRUST_STORE_SYNC_PERFORMED` | `AuditLogger.logTrustStoreSyncPerformed` | each `local.syncTrustStore` (`RequestHandler.handleSyncTrustStore`) and `remote.syncTrustStore` (`RemoteSyncClient.syncTrustStore`) | `direction`, `certificateCount` (sent to the peer), `added`, `skipped` |

The count of an inbound sync is the number of items returned to the desktop.
The count of an outbound sync is the number the desktop added or updated, not
the number offered.

A failed sync, a locked password vault included, records one entry with
`success = false` and `error_message` set, and zero merge counts. Its count is
0, except that an outbound sync whose local merge fails after the desktop
answered keeps the count the desktop acknowledged. A sync the
enterprise policy forbids records one `POLICY_DENIED` entry and no sync entry.
An OATH credential whose merge conflicts records its own failed
`OATH_SYNC_PERFORMED` entry (`AuditLogger.logOathSyncConflict`) with the
credential's id in `key_id`, besides the sync's entry.

`device_id` and `device_name` name the desktop. The inbound OATH and password
handlers audit through one path (`RequestHandler.auditedInboundSync`): the id
is the peer of the request's own connection, never the phone's last served
desktop, so two desktops syncing at once each get their own entry; and
`device_name` is null when the paired-device store cannot be read, so the sync
still runs and is audited. See
[store-sync](../store-sync/architecture.md#audit).

### Trust store events

`TrustStoreRepository` records:

- `TRUST_STORE_IMPORT` (`subject`, `fingerprint`, `source`) for each stored
  certificate. The source is `manual`, `url:<url>` (the URL redacted),
  `internal-ca` or `sync`. A certificate first stored by sync and then added on
  the phone is stored again and records a second entry. Other duplicates and
  refused certificates record nothing.
- `TRUST_STORE_DELETE` (`subject`, `fingerprint`) for each removal, `clearAll`
  included. A removal that fails records `success = false` and
  `error_message`. A certificate removed while its metadata row could not be
  updated records a success that carries `error_message`.

## Indexes

### audit_logs

| Index | Columns | Unique | Purpose |
|-------|---------|--------|---------|
| `index_audit_logs_timestamp` | `timestamp` | No | Chronological queries and recent activity |
| `index_audit_logs_operation_type` | `operation_type` | No | Filter by operation category |
| `index_audit_logs_key_id` | `key_id` | No | Audit trail for specific key |
| `index_audit_logs_key_type` | `key_type` | No | Aggregate by key type |
| `index_audit_logs_device_id` | `device_id` | No | Device-specific audit trail |
| `index_audit_logs_success` | `success` | No | Filter by outcome |

## Views

### Audit screen (`AuditLogActivity`)

The full log: search, operation and key-type filters, date range, export to
JSON or CSV, and deletion. The operation filter, the key-type filter and the
date range limit the list and both exports. The search matches the key label
or the device name and limits the list only.

When the log cannot be read, the screen says so (`StoredListNotice`) and keeps
the entries it already shows. If no read has succeeded, it hides the count card
and does not show the empty-log text.

#### Export

The JSON export escapes every value through `JSONObject`. The CSV export
writes every row, header included, through one encoder (`AuditCsv.field`),
for every column (id, key id, key type, device id, success and duration as
well as the text columns):

- each field is wrapped in double quotes, and a double quote inside it is
  doubled;
- a value starting with `=`, `+`, `-`, `@`, a tab or a carriage return is
  prefixed with `'`, so a spreadsheet opens it as text and never evaluates
  it as a formula;
- a null value is an empty quoted field.

`AuditCsvTest` (JVM) covers the quoting and every formula lead.

### Recent activity on the home screen (`MainActivity`)

The Audit Log card on the home screen (`cardAuditLog`) has a Recent
Activity section (`layoutRecentActivity`, rows in `layoutRecentActivityRows`).
`MainActivity.observeRecentActivity` collects `RecentActivityRows.observe`
while the activity is resumed. That flow combines
`AuditLogDao.observeRecent(RecentActivityRows.DEFAULT_LIMIT)` (5 entries,
read through `index_audit_logs_timestamp`), the stored key labels from
`KeyDao.observeAll`, and a one-minute ticker, so the section redraws when an
entry lands, a key is renamed, or a minute passes and the ages are out of date. Tapping the card opens the
audit screen. The card is hidden when the enterprise policy sets
`user_can_view_audit_log` to false or cannot be read (`auditLogVisible`).

`RecentActivityRows.build` (pure, JVM-tested in `RecentActivityRowsTest`)
maps the entries to rows, newest first, at most the limit:

- the operation label, from `AuditOperationLabels`, the same mapping the
  audit screen uses for its badges and filter chips;
- the key's label: the stored key's label for the entry's key id, else
  the logged label. Every candidate passes one filter inside
  `RecentActivityRows` that drops a blank value or a raw key id (the
  entry's own or any stored key's; keys created without a label and
  discovered general keys store their id as the label), falling back to
  no key text. `MainActivity` renders only the row's `keyLabel`. Never
  the key id or the `details` JSON;
- the outcome (succeeded or failed; a failure is drawn in the error colour);
- how long ago, against an injected `java.time.Clock`: just now, minutes,
  hours or days.

No entries give a single "No recent activity" row. When the entries or the
stored key labels cannot be read, `observe` gives the single row "Not
available" (`RecentActivityRow.Unavailable`). `MainActivity` shows it only when
no earlier read succeeded; otherwise the rows already shown stay.

## Retention

### Retention policy

`AuditLogger` applies two limits:

| Limit | Constant | Value | DAO call |
|-------|----------|-------|----------|
| Age | `AuditLogger.DEFAULT_RETENTION_MS` | 90 days | `deleteOlderThan(now - 90 days)` |
| Count | `AuditLogger.MAX_ENTRIES` | 10,000 entries | `deleteExceedingCount(10_000)` |

The policy runs on every `AuditLogger.initialize` call, application start
included; the logger's wiring happens only on the first call. It runs in the background on
`Dispatchers.IO`; a failure is logged and does not stop logging. The age limit
runs first, then the count limit, so the count applies to what is left.

- `deleteOlderThan(cutoff)` deletes entries with `timestamp < cutoff`
  (an entry exactly at the cutoff stays) and returns the number deleted.
- `deleteExceedingCount(n)` keeps the `n` newest entries by `timestamp` and
  deletes the rest, returning the number deleted. When entries tie on the
  timestamp at the limit, exactly `n` stay; which of the tied entries stay is
  not specified.

Neither limit is configurable.

### The audit screen's purge

The audit log screen (`AuditLogActivity`) has two manual deletions, both
separate from the 90-day policy and neither changing its limits:

| Action | Deletes | Call | Recorded as |
|--------|---------|------|-------------|
| Delete older | entries older than 30 days | `AuditLogger.pruneAuditLog` (`AuditLogDao.deleteOlderThanAndRecord`) | `AUDIT_LOG_PRUNED` |
| Clear all | every entry | `AuditLogger.clearAuditLog` (`AuditLogDao.deleteAllAndRecord`) | `AUDIT_LOG_CLEARED` |

Each action asks for confirmation in a dialog, then for the user's
biometric or device credential. A refused or cancelled prompt deletes nothing.
The delete and its entry are one database transaction: both commit or neither
does, so a cleared log always holds the record of its clearing. The entry's
details hold the number deleted (`deleted`) and, for Delete older, the cutoff
(`olderThan`). The screen shows the number deleted after Delete older only.
When the transaction fails, the screen says that nothing was deleted.
The prompt step (`AuditLogActivity.deleteConfirmation`) is swappable so
tests (`AuditLogMenuTest`, instrumented, and `PasswordAuditWriteFailureTest`,
JVM) can replace it.

### Tests

- `AuditRetentionConstantsTest` (JVM) pins the two constants above.
- `AuditRetentionTest` and `AuditLogDaoTest` (instrumented, in-memory
  `XKeyDatabase`) cover both DAO calls, tied timestamps, and the policy's two
  calls with the constants, and drive the policy through
  `AuditLogger.initialize` on the app database. `AuditLogDaoTest` also covers
  the two delete-and-record transactions, rollback included.
