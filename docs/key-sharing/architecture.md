# Key sharing architecture

> **Status: NORMATIVE** · Scope: how a key's sharing policy is stored and enforced, and how the phone sends keys to a paired desktop · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Source paths on this page are relative to
`app/src/main/kotlin/com/automatethethings/xkey/` unless they start with `app/`.

## Sharing policy

Each row in the `keys` table (`KeyEntity`) has a `sharingPolicy`. The default is
`PRIVATE`:

- `PRIVATE`: the key is never shared.
- `ALL_PEERS`: any paired peer with a confirmed identity may receive it.
- `SELECTED_PEERS`: only peers granted in `key_sharing_policies` may receive it.

`SharePermission.canShare` (`protocol/SharePermission.kt`) makes this decision
for keys a desktop asks for, for keys the phone sends, and for the passkeys a
desktop may list or use. It reads the policy through `KeyPolicyStore.enforcedPolicy`, so a change that narrows the policy
stays enforced when writing it to the database failed.

`local.importSharedKey` in `protocol/Handler.kt` checks the policy through
`authorizeShare` and `canShareKeyWithPeer`, once before it reads the key and
again before it returns anything. The check needs a confirmed peer identity for
the session. A refusal answers `OPERATION_DENIED`, and an unknown key answers
`KEY_NOT_FOUND`.

A key generated with `shareable` set to true starts as `ALL_PEERS`, and so does
a passkey registered through the phone's Bluetooth FIDO authenticator
(`ble/fido/AndroidFidoCredentialBackend.kt`). The policy is changed from the
sharing sheet or with
[`local.setKeyPolicy`](../hardware-backed-keys/architecture.md#localsetkeypolicy),
which sets only `ALL_PEERS` or `PRIVATE`.
The sheet opens from Key Management and, for a FIDO2 key, from the key's detail
screen, where it sets which paired desktops may use the passkey: none, all or
selected ones. The sheet offers the policy choices only once it has read the
key and its peers. When a change cannot be stored, it says so and shows the
stored policy again.

An enterprise policy can limit both sides: `phone_allowed_sharing_policies`
limits which policies other than `PRIVATE` can be set, and
`phone_allow_key_export` can stop `local.importSharedKey` from returning key
material. See [enterprise policy](../enterprise-policy/architecture.md).

### KeySharingPolicy (`key_sharing_policies`)

Per-key, per-peer grants. They are read only when the key's policy is
`SELECTED_PEERS`, and a row grants access only when its `allowed` column is
true. The primary key is the pair `(key_id, peer_public_key_hex)`.

A row lives no longer than its key, its key's `SELECTED_PEERS` policy and its
peer's pairing:

- Deleting the key deletes its rows (foreign key onto `keys`, `ON DELETE CASCADE`).
- Changing the policy away from `SELECTED_PEERS` through `KeyPolicyStore`
  deletes the key's rows.
- A peer that stops being paired loses all its rows. Every removal path of
  `PairedDeviceRepository` (`removeDevice`, `clear()`, and the eviction of a
  stale entry when a device at the same Bluetooth address re-pairs under a new
  key) tells its removal listeners. `PairedDeviceGrantCleanup`, registered in
  `XKeyApplication`, then runs `KeySharingPolicyDao.clearPoliciesForPeer` on an
  IO coroutine. When it deletes rows, `AuditLogger.logPeerGrantsDropped` records
  the count as `KEY_SHARING_CHANGED` with details `reason=peer_unpaired` and
  `droppedGrants=<n>`. A desktop that is removed and pairs again under the same
  static key therefore starts with no `SELECTED_PEERS` grants. It still reaches
  `ALL_PEERS` keys, because that comes from the key's own policy and not from
  a row.
- The revocation is durable. The removed key goes into a pending set
  (`pending_grant_revocations` in the `xkey_paired_devices` preferences) in the
  same edit that removes the pairing, and leaves it only once the delete
  commits. A delete that failed is retried in the running app with a growing
  delay (1 second, doubling to at most 60 seconds) until 8 retries in a row
  have failed. A delete that failed or never ran is also retried at the next app
  start and when the key is paired again. Until it commits, `SharePermission`
  refuses `SELECTED_PEERS` keys to that peer, so the check fails closed.
- Pairing again under the same key without a removal keeps the rows when no
  revocation is pending.

| Index | Columns | Unique | Purpose |
|-------|---------|--------|---------|
| (primary key) | `key_id, peer_public_key_hex` | Yes | Policy lookup |
| `index_key_sharing_policies_key_id` | `key_id` | No | All grants for a key |
| `index_key_sharing_policies_peer_public_key_hex` | `peer_public_key_hex` | No | All keys granted to a peer |

### Schema version and migrations

The sharing tables are in the xKey Room database (`storage/XKeyDatabase.kt`,
schema version 16). These migrations concern them:

- `MIGRATION_3_4` adds `keys.sharing_policy` (default `PRIVATE`), sets it to
  `ALL_PEERS` for keys marked `shareable`, and creates `key_sharing_policies`.
- `MIGRATION_12_13` adds `keys.policy_revision` and the trigger that only lets
  it move forward.
- `migration14To15` creates `key_policies`, which holds one row of policy state
  per key: the stored policy, a narrowing whose write failed, the denial
  enforced until the next policy write, and whether the key's grants must still
  be deleted.

The full schema is in
[Storage](../storage/architecture.md), and all migrations are listed in its
[migration history](../storage/architecture.md#migration-history).

### Audit

`local.importSharedKey`, `local.shareSymmetric` and `local.sharePublicKey` are
audited with the peer's device id and name and no key bytes. The operation
types and details are in
[the audit log architecture](../audit-log/architecture.md#key-sharing-transfers).
A key sent from the sharing sheet writes one `KEY_EXPORTED` entry once the
transport has admitted the send, and none before that. It is a failed entry when
the desktop declines the key, the send fails or it is cancelled.

## Sending keys to the paired desktop

The sharing sheet (`ui/KeySharingBottomSheet.kt`) shows a "Paired desktop"
section while a desktop is connected. With no desktop the section is hidden.
The send goes through `DesktopKeyShare` in `remote/RemoteShareClient.kt`,
which asks `DesktopShareGate.decide` first, and again on the stored key record
just before the send enters the transport. Nothing reaches the wire unless
the gate allows it. The gate applies these rules:

1. The session must carry a confirmed peer identity.
2. `SharePermission.canShare` must admit that peer, as for
   `local.importSharedKey`. A key with no record is not shareable.
3. The phone's own identity keys (the `DeviceIdentity` enrollment keys, the
   user verification key and the device attestation key) and the ephemeral
   agreement keys of `FileEncryptor` are never shared.
   `local.importSharedKey` has no such exclusion.
4. A hardware (Keystore) key shares its public half only, through
   `remote.sharePublicKey`.
5. Software key material is a candidate only when both the key table and the
   software key store mark it exportable and shareable.

The sheet shows the gate's answer: the send button for a public key, or the
reason nothing will be sent (the `sharing_desktop_*` strings in
`app/src/main/res/values/strings_sharing.xml`). Software key material is zeroed
after the check or the send.

`SharePermissionLedger` closes the race between a share and a revoke. A share
takes a revision of the key before it reads any of the key's data, and the
transport checks that revision when it admits the message. This covers the send
from the sheet and the reply to `local.importSharedKey`. Changing a key's
policy, withdrawing a peer grant and deleting the key run through
`SharePermissionLedger.revoking`. A revoke that started before admission
refuses the share, and one that starts after admission is ordered after it.

Unpairing does not use the ledger. The pending revocation refuses the peer's
`SELECTED_PEERS` keys, and a send from the sheet also stops when its session is
no longer the current one.

### Why symmetric keys are not sent

`RemoteShareClient.shareSymmetric` implements `remote.shareSymmetric`. It
zeroes the caller's key bytes and the encoded request after the send, but the
sheet never offers it. At go-xkms xkey/v0.64.2-alpha the desktop bridge passes
`wrapped_key` to xkmsd's BYOK `ImportKey`, which expects key material wrapped
under the wrapping key and import token from `GetImportParameters`. The
pairing protocol has no method that gives the phone that key or token, so no
wrapping the phone can do matches what the desktop unwraps.
`DesktopShareGate.SYMMETRIC_WRAP_PATH_MATCHES` is false. An exportable
symmetric key gets the "cannot be sent to the desktop yet" status, and only
public keys are sent.

## Tests

Unit tests are under `app/src/test/kotlin/com/automatethethings/xkey/`, device
tests under `app/src/androidTest/kotlin/com/automatethethings/xkey/`.

| Test class | Covers |
|---|---|
| `protocol/SharePermissionChokePointTest` | Every share path takes its permission from `SharePermission` |
| `protocol/SetKeyPolicyHandlerTest` | When `local.setKeyPolicy` needs the owner's approval, and that a refusal leaves the policy alone |
| `protocol/SharingExportPolicyTest` | The enterprise limits on sharing policies and on key export |
| `protocol/ImportSharedKeyRefusalTest` | A refused `local.importSharedKey` keeps no key material |
| `protocol/PostPromptSharingRecheckTest` | A passkey's sharing is checked again after its prompt |
| `protocol/KeySharingPendingIntentHandlerTest` | A sharing change that cannot be written is refused; access it withdrew stays denied until a later change lands, also after a restart when the denial was stored |
| `protocol/LegacyGenerateKeyShareLedgerTest` | Replacing a key through `generateKey` withdraws shares of the old one |
| `protocol/LegacySignPasskeySharingTest` | `sign` and `listKeys` follow a passkey's sharing policy |
| `protocol/KeyShareAuditTest` | One audit entry per transfer, naming the caller, without key bytes |
| `storage/KeyPolicyStoreTest`, `storage/KeyPolicyMigrationTest` | Policy changes are written in one transaction; denials survive the database migration |
| `storage/ShareableKeyReadTest` | A share sends the key the id resolves to |
| `storage/entity/KeySharingPolicyTest` | The defaults of a grant row |
| `transport/ImportSharedKeyReplyAdmissionTest` | A reply is refused when sharing was withdrawn while it waited |
| `remote/ShareBaselineScopeTest`, `remote/SharingGatedReplySweepTest`, `remote/ReplyScopeTest` | How a share or a reply notices a change of permission |
| `remote/KeyMaterialRemovalShareTest` | A key removed while its share waits is not sent |
| `remote/DesktopKeyShareTest` | What the phone sends to a desktop: only the public half, only to an allowed peer |
| `remote/RemoteShareClientTest`, `remote/RemoteShareClientHelpersTest` | The `remote.sharePublicKey` and `remote.shareSymmetric` messages |
| `remote/ShareSessionChangesTest`, `remote/DesktopSectionRefreshTest` | The sheet's desktop section follows the session |
| `settings/PairedDeviceGrantCleanupTest` | Removing a paired device removes its grants |
| `ui/KeySharingPeersTest`, `ui/KeySharingBottomSheetDesktopSendTest`, `ui/KeySharingDesktopStatusTest` | The sheet's peer list, the send and its status lines |
| `ui/KeySharingWriteFailureTest` | A policy or grant that cannot be stored is reported, and the sheet shows the stored state again |
| `storage/dao/KeySharingPolicyDaoTest` (device) | The grant check in SQL |
| `ui/KeySharingBottomSheetFlowTest`, `ui/KeySharingRevocationFlowTest` (device) | Changing the policy on the sheet, and dropping the grants with it |

## Related features

- [Exportable symmetric keys](../exportable-symmetric-keys/architecture.md):
  the software keys whose material `local.importSharedKey` can return.
- [Noise pairing](../noise-pairing/architecture.md): the confirmed peer
  identity the checks rely on.
