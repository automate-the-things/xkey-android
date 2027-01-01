# Store sync architecture

> **Status: NORMATIVE** · Scope: trust store, OATH and password sync with a paired desktop · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> How xKey synchronizes its trust store, OATH credentials and passwords with a paired desktop.

## Summary

One class, `SyncEngine`, gathers (exports) and merges (imports) the three
synced stores: the trust store, OATH credentials and passwords. Both
directions use it:

- Inbound (`local.sync*`, desktop to phone): `RequestHandler` merges the
  desktop's items, then returns the phone's items in a `remote` array.
- Outbound (`remote.sync*`, phone to desktop): `RemoteSyncClient` sends the
  phone's items, then merges the desktop's reply, which comes back in a `local`
  array.

The DTO field names follow the go-xkms pairing contract
(`pkg/pairingproto/protocol_sync.go` at tag `xkey/v0.64.2-alpha`:
`SyncCertificate`, `SyncOATHCredential`, `SyncPassword`,
`RemoteSyncStatusResult`).

## Components

| Class | File | Role |
|-------|------|------|
| `SyncEngine` | `app/src/main/kotlin/com/automatethethings/xkey/sync/SyncEngine.kt` | Gather and merge for each store (`gatherCertificates`, `mergeCertificates`, `gatherOath`, `mergeOath`, `gatherPasswords`, `mergePasswords`), plus status (`deviceId`, `storeChecksums`, `lastSyncRfc3339`, `markSynced`) |
| `PasswordSync` | `app/src/main/kotlin/com/automatethethings/xkey/sync/PasswordSync.kt` | Password gather and merge, behind the password vault's lock (see [password-vault](../password-vault/architecture.md)) |
| `RemoteSyncClient` | `app/src/main/kotlin/com/automatethethings/xkey/remote/RemoteSyncClient.kt` | Phone-initiated sync: `syncAll`, `syncTrustStore`, `syncOath`, `syncPasswords`; the desktop's status: `syncStatus` (`DesktopSyncStatus`) |
| `RequestHandler` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Inbound handlers `handleSyncTrustStore`, `handleSyncOATH`, `handleSyncPasswords`, `handleSyncStatus` |
| `XKeyGattService` | `app/src/main/kotlin/com/automatethethings/xkey/ble/XKeyGattService.kt` | `syncNow()` builds the client from `connectedDesktop()` (BLE, then TCP, then USB; the sender is bound to that desktop's session) and runs `RemoteSyncClient.syncAll()`; `desktopSyncStatus()` runs `RemoteSyncClient.syncStatus()` |
| `MainActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/MainActivity.kt` | Calls `syncNow()`, then `desktopSyncStatus()`, from the Sync with Desktop card |
| `SyncStatusText` | `app/src/main/kotlin/com/automatethethings/xkey/ui/SyncStatusText.kt` | The result text: the totals and, when a store did not sync, which stores did and did not and why; then the line about the desktop's status: its last sync time in the phone's zone, never synced, or unavailable |
| `SyncCodec` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/SyncCodec.kt` | PEM/DER conversion, RFC 3339 times, store checksums |
| `SyncStateRepository` | `app/src/main/kotlin/com/automatethethings/xkey/settings/SyncStateRepository.kt` | Stores the last successful sync time |
| `TrustStoreRepository` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/TrustStoreRepository.kt` | The trust store read and written by the certificate leg |
| `OathRepository`, `OathSecretManager` | `app/src/main/kotlin/com/automatethethings/xkey/oath/` | The OATH store; secrets are decrypted for export and re-imported through an `otpauth://` URI |

## Wire methods

Method names are constants in `MethodNames` (`protocol/Messages.kt`).

| Method | Direction | Params | Result |
|--------|-----------|--------|--------|
| `local.syncTrustStore` | desktop to phone | `certificates` | `added`, `skipped`, `remote` |
| `local.syncOATH` | desktop to phone | `credentials` | `added`, `updated`, `skipped`, `remote` |
| `local.syncPasswords` | desktop to phone | `passwords` | `added`, `updated`, `skipped`, `remote` |
| `local.syncStatus` | desktop to phone | none | `last_sync`, `device_id`, `store_checksums` (`oath`, `passwords`, `trust_store`); `last_sync` is an empty string when the phone never synced |
| `remote.syncTrustStore` | phone to desktop | `certificates` | `local`, `added`, `updated` |
| `remote.syncOATH` | phone to desktop | `credentials` | `local`, `added`, `updated` |
| `remote.syncPasswords` | phone to desktop | `passwords` | `local`, `added`, `updated` |
| `remote.syncStatus` | phone to desktop | none (`{}`) | `last_sync` (RFC 3339; missing or empty is read as never synced), `device_id` (required), `store_checksums` (map of strings; `null` read as empty) |

`RemoteSyncClient.syncAll()` runs the three `remote.sync*` legs in turn.

### Why `remote.syncAll` is not sent

`MethodNames` defines `REMOTE_SYNC_ALL` (`remote.syncAll`), and the desktop
serves it, but the phone never sends it. go-xkms `RemoteSyncAllParams` carries
only the include flags (`include_trust_store`, `include_oath`,
`include_passwords`) and none of the phone's items, so the desktop could not
merge the phone's stores from it. Each
per-store `remote.sync*` call pushes the phone's items and pulls the desktop's
in one round trip, and lets the password leg be skipped on its own when the
vault is locked.

## Merge rules

- Certificates: skipped when the fingerprint is already in the trust store,
  the PEM does not decode, or `TrustStoreRepository.importSyncedCertificate`
  rejects it (self-signed, unparsable or not stored); otherwise imported with
  the `purpose` field as its label (`sync` when blank). The merge first
  repairs damaged trust store metadata, so that it is repaired also when every
  certificate is on the phone already. A repair that fails is logged and the
  merge goes on.
- OATH: an entry without an id, secret or account name is skipped, and so is
  one with an invalid field, such as a secret that is not Base32. A missing id
  or `account_name` is read from `name`. The rest go through
  `OathRepository.upsertStructured`. See [OATH merge rules](#oath-merge-rules).
- Passwords: `PasswordSync.merge` patches an existing entry in place or adds
  a new personal, non-expiring entry in the default tenant. An existing entry
  changes only when the incoming `updated_at` is later than the stored time; an
  older, equal or missing one is skipped. An entry without an id or password,
  or with an `updated_at` that is not RFC 3339, is skipped. An entry too
  large for the desktop's store is skipped. So is an entry that keeps changing
  on the phone during the merge. `PasswordSync.gather` leaves out entries with
  a non-default tenant, sharing or an expiry, because `SyncPassword` cannot
  carry them.
- An array item that is not a JSON object is ignored and is in none of the
  counts.
- Status: `storeChecksums` hashes OATH ids with counters, password ids with
  update times (read without decrypting a password) and trust-store
  fingerprints. It is not behind the password vault's lock.

### Password deletes, peer clocks and policy

- **Deletes:** deleting a password on the phone writes a record to
  `password_deletions` (schema 14). A synced copy of a deleted id is added back
  only if its `updated_at` is later than the delete; an older or equal copy is
  skipped. Records older than 180 days are dropped at the start of each merge.
- **Peer clock:** an `updated_at` more than 5 minutes ahead of the phone's
  clock is clamped to the phone's time. Because its real time is unknown, a
  clamped copy overwrites no existing entry and restores no deleted one; a new
  entry is added with the phone's time.
- **Policy:** sync writes only entries `gather` would send (default tenant,
  personal, no expiry). An existing entry with another tenant, sharing or an
  expiry is left unchanged and counted as skipped.
- `PasswordSync.mergeWithDetail` counts kept deletes, clamps and policy skips
  on top of the usual counts. The sync response does not carry these extra
  counts.

### OATH merge rules

The OATH wire item carries no created or updated time, so the merge cannot
tell which copy of a credential is newer. It therefore never lets a synced
item replace key material the phone holds:

- **Delete records.** Deleting a credential, on the phone or through
  `local.oathRemove`, records its id and the time in `oath_deletions` (schema
  version 14). A synced item with that id is skipped and never re-inserted; a
  row still stored under a deleted id is removed. A credential added on the
  phone gets a new random id, so a record never hides it.
- **Key material.** When an id is already stored and the incoming secret,
  type, algorithm, digits or period differ from the stored ones, the item is
  skipped, and a failed `OATH_SYNC_PERFORMED` audit entry names the credential
  id (never the secret). The phone's copy is kept unchanged. The conflict is
  part of the `skipped` count.
- **Labels and counter.** When the key material matches, the issuer and
  account name are taken from the incoming item, and the HOTP counter becomes
  the larger of the stored and the incoming one.

## Main flow

```mermaid
sequenceDiagram
    actor User
    participant UI as MainActivity
    participant Svc as XKeyGattService
    participant RSC as RemoteSyncClient
    participant Eng as SyncEngine
    participant Desk as Desktop

    User->>UI: Sync with Desktop
    UI->>Svc: syncNow()
    Svc->>Svc: connectedDesktop()
    Svc->>RSC: syncAll()
    Note over RSC: refused if policy forbids store sync
    RSC->>Eng: gatherCertificates()
    RSC->>Desk: remote.syncTrustStore {certificates}
    Desk-->>RSC: {local, added, updated}
    RSC->>Eng: mergeCertificates(local)
    RSC->>Eng: gatherOath()
    RSC->>Desk: remote.syncOATH {credentials}
    Desk-->>RSC: {local, added, updated}
    RSC->>Eng: mergeOath(local)
    RSC->>Eng: gatherPasswords()
    Note over Eng: refused if the password vault is locked
    RSC->>Desk: remote.syncPasswords {passwords}
    Desk-->>RSC: {local, added, updated}
    RSC->>Eng: mergePasswords(local)
    opt every store synced
        RSC->>Eng: markSynced()
    end
    RSC-->>UI: SyncResult (pushed / pulled and outcome per store)
    UI->>Svc: desktopSyncStatus()
    Svc->>RSC: syncStatus()
    RSC->>Desk: remote.syncStatus {}
    Desk-->>RSC: {last_sync, device_id, store_checksums}
    RSC-->>UI: DesktopSyncStatus
    UI->>User: sent / received, and the desktop's last sync time
```

The status request runs after the store legs and touches no phone store. A
failure there, including an unreadable reply (a missing `device_id` or a
wrongly typed field), is turned into no status by `SyncStatusText.fetch`: the
completed sync is still reported, with the desktop's status shown as
unavailable. The phone does not compare `store_checksums` with its own digests:
the two sides' digest inputs are not pinned to match.

The inbound flow is the mirror image: `RequestHandler` checks the enterprise
policy, calls the store's merge on a `SyncEngine`, then its gather, then
`markSynced()`, and answers with the counts and the `remote` array.

## Errors and refusals

- `syncNow()` and `desktopSyncStatus()` throw `IllegalStateException` when no
  desktop is connected. `MainActivity` checks first and shows a message instead
  of calling them.
- **Enterprise policy:** `EnterprisePolicyGate.checkStoreSync()` refuses every
  store leg when `phone_allow_store_sync` is false or the policy cannot be
  read, before anything is gathered, sent or merged. The outbound client throws
  `PolicyLockedException`; the inbound handlers answer
  `ErrorCodes.OPERATION_DENIED` (-32011). `local.syncStatus` and
  `remote.syncStatus` are not gated. See
  [enterprise-policy](../enterprise-policy/architecture.md).
- **Trusted computing:** when onboarding is required and the desktop has not
  completed it, or the trusted computing settings cannot be read, every
  `local.sync*` method answers `ErrorCodes.DEVICE_ATTESTATION_REQUIRED`
  (-32062).
- **App lock:** while the app is locked, `local.syncOATH` and
  `local.syncPasswords` answer `ErrorCodes.OPERATION_DENIED`, unless policy
  allows requests while locked. `local.syncTrustStore` and `local.syncStatus`
  are still served. A sealed app refuses every method. See
  [app-lock](../app-lock/architecture.md).
- `RemoteSyncClient` throws `ProtocolException` when the desktop returns an
  error, or with `ErrorCodes.INTERNAL_ERROR` when no reply arrives within
  `requestTimeoutMs` (30 s by default) or a `remote.syncStatus` reply is
  malformed.
- Request ids come from one counter shared by every `RemoteSyncClient`, so a
  status request from `desktopSyncStatus()` never reuses the id of a store leg
  still pending on the same router.
- A locked password vault throws `PasswordStoreLockedException` before anything
  is read or written. `syncAll()` catches it, logs it and still syncs the other
  stores. `handleSyncPasswords` answers `ErrorCodes.PASSWORD_STORE_LOCKED`
  (-32054). Each paired desktop has its own vault. For a request on a USB
  session, that session's vault decides (`SessionPasswordVault`). A request
  over BLE or TCP and a phone-initiated sync, also over USB, have no session
  vault: they are refused once any desktop's vault has a factor that unlocks it
  (`PasswordVaults.anyHasFactor`). When the vault factors cannot be read, the
  password leg fails and nothing is read or written.
- In `syncAll()` a failed trust-store leg is logged and the other legs still
  run. A failed OATH leg, or a password leg that fails for any reason other
  than a locked vault, ends the run with that error. `SyncResult` names the
  outcome of each store (`SYNCED`, `FAILED` or `SKIPPED_VAULT_LOCKED`), and
  `syncAll()` records the sync time only when every store is `SYNCED`: a run
  with a failed trust-store leg or a locked vault records none.
- Any other failure in an inbound sync handler answers
  `ErrorCodes.INTERNAL_ERROR` with the method name in the message.
- `markSynced()` logs and ignores a failure to record the sync time.

## Audit

Every trust-store, OATH and password leg that runs, in either direction, records
one summary audit entry, success or failure (see
[audit-log](../audit-log/architecture.md#sync-events)). A leg refused by policy
records one `POLICY_DENIED` entry instead. The entry in the table below sums up
the leg. Each OATH credential added and each certificate imported also records
its own entry, which does not name the desktop.

| Leg | Recorded by | Operation type | Device |
|-----|-------------|----------------|--------|
| `local.syncTrustStore` | `handleSyncTrustStore` | `TRUST_STORE_SYNC_PERFORMED`, `direction` `inbound` | as for `local.syncOATH` below |
| `local.syncOATH` | `handleSyncOATH` | `OATH_SYNC_PERFORMED`, `direction` `inbound` | the peer of the connection the request arrived on (none when it authenticated no peer; the served peer only for a request that names no connection) and its paired name |
| `local.syncPasswords` | `handleSyncPasswords` | `PASSWORD_SYNC_PERFORMED`, `direction` `inbound` | as above |
| `remote.syncTrustStore` | `RemoteSyncClient.syncTrustStore` | `TRUST_STORE_SYNC_PERFORMED`, `direction` `outbound` | as for `remote.syncOATH` below |
| `remote.syncOATH` | `RemoteSyncClient.syncOath` | `OATH_SYNC_PERFORMED`, `direction` `outbound` | the client's `peerDeviceId` / `peerDeviceName` (null when the caller passes none; `XKeyGattService.syncNow` passes none) |
| `remote.syncPasswords` | `RemoteSyncClient.syncPasswords` | `PASSWORD_SYNC_PERFORMED`, `direction` `outbound` | as above |

A locked vault is recorded as a failed password entry, inbound and outbound
(`syncAll()` still syncs the other stores). Entries hold counts, and a failed
one a description of the failure; an OATH conflict adds its own entry with the
credential id. No entry holds a secret or a password. The entry for an added
OATH credential names its issuer and account. A trust-store entry holds
`certificateCount`, `added` and `skipped`, never a certificate body.

A certificate merged through sync is stored with source `sync`: it shows in
the trust store and syncs back out, but never anchors
`verifyIDevIDChain` (endorsement-key / IDevID checks). Adding the same
certificate on the phone stores it again under the source of that action
(`manual` for `importCertificate`), which makes it an anchor.

## Tests

| Test class | Covers |
|------------|--------|
| `RemoteSyncClientTest` (`app/src/test/.../remote/`) | Outbound legs and push counts; `remote.syncStatus` params, result parsing and malformed replies; distinct ids for a status request beside a store leg; one outbound audit entry per trust-store, OATH and password leg; a failed trust-store leg does not stop the others |
| `SyncAuditTest` (`app/src/test/.../protocol/`) | One inbound audit entry per `local.syncOATH` / `local.syncPasswords`, failures and a locked vault included; no password data in the entry |
| `TrustStoreSyncHandlerTest` (`app/src/test/.../protocol/`) | `local.syncTrustStore` against a real store: synced CAs never anchor, per-certificate merge, one inbound audit entry |
| `RemoteClientInteropTest` (`app/src/test/.../remote/`) | Outbound client wire interop |
| `SyncEngineStatusTest`, `SyncEngineTrustStoreTest`, `SyncedTrustAnchorTest`, `PasswordSyncTest` (`app/src/test/.../sync/`) | Status checksums, certificate merge, synced certificates never anchoring, password gather and merge |
| `SyncEngineMergeOathTest`, `SyncEngineOtpauthUriTest`, `SyncEngineLastSyncTest` (`app/src/test/.../sync/`) | OATH merge, the `otpauth://` label encoding, the reported last sync time |
| `SyncChokePointTest` (`app/src/test/.../sync/`) | Source check on which code may call the raw OATH and password DAO statements |
| `SyncBackupPolicyTest` (`app/src/test/.../protocol/`), `RemoteClientPolicyTest` (`app/src/test/.../remote/`) | `phone_allow_store_sync` refusals, inbound and outbound |
| `AppLockedRequestTest`, `AppLockPolicyRequestTest` (`app/src/test/.../protocol/`) | Requests while the app is locked, without and with a policy that allows them |
| `SyncCodecTest` (`app/src/test/.../crypto/`) | Codec helpers |
| `SyncStatusTextTest` (`app/src/test/.../ui/`) | The desktop status line and its failure handling |
| `MainActivitySyncNowTest` (`app/src/test/.../ui/`) | What the Sync with Desktop card shows during, after and on failure of a sync |
| `RemoteSyncRoundTripTest` (`app/src/androidTest/.../sync/`) | Repeated outbound sync adds no second row |
| `SyncEngineTest` (`app/src/androidTest/.../sync/`) | Engine on a device database |
| `SyncStateRepositoryTest` (`app/src/androidTest/.../settings/`) | Last-sync time |
| `BleSyncLoopbackTest` (`app/src/androidTest/.../ble/`) | `local.sync*` over the BLE loopback |
| `ProtocolIntegrationTest` (`app/src/androidTest/.../e2e/`) | `local.sync*` end to end |
| `RequestHandlerErrorPathTest` (`app/src/androidTest/.../protocol/`) | Sync handler error paths |

## Related features

- [password-vault](../password-vault/architecture.md): the lock that guards the password leg
- [trust-store-bootstrap](../trust-store-bootstrap/architecture.md): the trust store the certificate leg syncs
- [desktop-backup-store](../desktop-backup-store/architecture.md): backups over the same paired transports
- [noise-pairing](../noise-pairing/architecture.md): the paired session sync runs on
