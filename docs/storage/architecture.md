# Storage architecture

> **Status: NORMATIVE** · Scope: what the app stores and where: the Room schema and its migrations, the DataStore files, the encrypted preference files, the ordinary preference files and the app's own files · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The app keeps its data in a Room database, in Jetpack DataStore files for
settings, in EncryptedSharedPreferences files, in ordinary
SharedPreferences files, which the app does not encrypt, and in
[files of its own](#files-and-directories).
[Hardware-backed keys](../hardware-backed-keys/architecture.md) says where each
key lives. The [app architecture](../architecture.md) shows how the storage
layer fits with the rest of the app.

The Room schema is declared in `storage/XKeyDatabase.kt`, version 16, in the
database file `xkey_credentials.db`. [Migration history](#migration-history)
lists every migration.

## Entities

The database has 13 entities:

- `keys` -- unified key metadata for all key types
- `credential_metadata` -- legacy FIDO2 credential table
- `key_sharing_policies` -- per-key, per-peer sharing rules
- `audit_logs` -- security event log
- `certificates` -- X.509 certificates issued by the local CA
- `contacts` -- recipient public keys for encryption and verification
- `oath_credentials` -- TOTP/HOTP credentials with encrypted secrets
- `piv_slots` -- PIV smart card key slots
- `passwords` -- password manager entries with encrypted values
- `password_deletions`, `oath_deletions` -- ids deleted on the phone, so a sync does not add them back
- `key_policies` -- one row per key with its sharing policy state, written by `KeyPolicyStore`
- `key_deletions` -- tombstones for key rows deleted before their material is gone

## Entity-relationship diagram

```mermaid
erDiagram
    KeyEntity {
        long id PK
        string key_id UK
        string key_type
        string algorithm
        string label
        blob public_key_der
        blob public_key_cose
        int key_size_bits
        boolean strongbox_backed
        boolean biometric_required
        int auth_duration_seconds
        boolean exportable
        boolean shareable
        string sharing_policy
        long policy_revision
        string source
        string remote_backend
        long use_count
        long created_at
        long last_used_at
        string rp_id
        string rp_name
        string user_id
        string user_name
        string user_display_name
        boolean is_discoverable
        long sign_count
        boolean is_system_key
    }

    CredentialMetadataEntity {
        long id PK
        string credential_id UK
        string rp_id
        string rp_name
        string user_id
        string user_name
        string user_display_name
        blob public_key_cose
        boolean is_discoverable
        long sign_count
        long created_at
        long last_used_at
    }

    KeySharingPolicy {
        string key_id PK_FK
        string peer_public_key_hex PK
        boolean allowed
        long created_at
    }

    AuditLogEntity {
        long id PK
        long timestamp
        string operation_type
        string key_id
        string key_label
        string key_type
        string device_id
        string device_name
        boolean success
        string error_message
        string details
        long duration_ms
    }

    CertificateEntity {
        long id PK
        string serial_number UK
        string subject_dn
        string issuer_dn
        long not_before
        long not_after
        string profile
        string fingerprint
        string certificate_pem
        string chain_pem
        string key_id
        string device_id
        boolean revoked
        long revoked_at
        int revoked_reason
        boolean is_ca
        long created_at
    }

    ContactEntity {
        long id PK
        string name
        blob public_key_der
        string public_key_fingerprint UK
        string algorithm
        long imported_at
        string source
        string notes
    }

    OathCredentialEntity {
        long id PK
        string oath_id UK
        string oath_type
        string algorithm
        int digits
        int period_seconds
        long counter
        string issuer
        string account_name
        blob secret_encrypted
        string source
        string remote_device_id
        long created_at
        long last_used_at
        int use_count
    }

    PivSlotEntity {
        long id PK
        string slot_id UK
        string algorithm
        blob public_key_der
        blob certificate_der
        boolean has_key
        long created_at
        long last_used_at
        int use_count
    }

    PasswordEntity {
        long id PK
        string password_id UK
        string name
        string title
        string username
        blob password_encrypted
        string url
        string notes
        string folder_path
        string source
        long created_at
        long updated_at
        string expires_at
        boolean shared
        string tenant_id
    }

    PasswordDeletionEntity {
        string password_id PK
        long deleted_at
    }

    OathDeletionEntity {
        string oath_id PK
        long deleted_at
    }

    KeyPolicyEntity {
        string key_id PK
        long key_instance UK "FK to keys.id"
        string sharing_policy
        string pending_policy
        string denial
        boolean clear_grants
    }

    KeyDeletionEntity {
        string key_id PK
        long key_instance
        string source
        string generation
    }

    KeyEntity ||--o| KeyPolicyEntity : "has policy state"
    KeyEntity ||--o{ KeySharingPolicy : "has sharing policies"
    KeyEntity ||--o{ AuditLogEntity : "referenced in audit"
    KeyEntity ||--o{ CertificateEntity : "associated certificate"
    ContactEntity ||--o{ AuditLogEntity : "contact operations logged"
```

## Entity details

### KeyEntity (`keys`)

One metadata row per key of every type. Key material stays in Android
Keystore, or for software keys in encrypted storage; the row holds metadata,
usage counts and the sharing policy.

Key types: `fido2`, `tls`, `signing`, `encryption`, `secret`, `hmac`, `ca`, `attestation`.

Sources: `local`, `remote_ble`, `remote_usb`, `xkmsd`. A key a paired
computer makes with `local.generateKey`, exportable or not, is stored as
`remote_usb` when the request arrived over USB and as `remote_ble` when it
arrived over Bluetooth or TCP, which has no value of its own. A row stored
before this rule keeps `local`.

Sharing policies: `PRIVATE` (default), `ALL_PEERS`, `SELECTED_PEERS`.
`policy_revision` goes up on every policy change, so an approved policy write
can tell that the policy moved since the approval, even if it moved back. The
DAO's policy writers bump it themselves. The `keys_policy_revision_forward`
trigger covers the other path: a whole-row `@Update` written from an older
copy, which would otherwise put an old revision back.

## Migration history

This is the full list of the migrations in `XKeyDatabase`. `buildDatabase`
registers all of them, so a database of any earlier version is migrated step by
step to version 16. There is no destructive fallback. The exported schemas are in
`app/schemas/com.automatethethings.xkey.storage.XKeyDatabase/`, for versions 3
to 14 and 16.

```mermaid
graph LR
    V1["v1<br/>credential_metadata"] --> V2["v2<br/>+ keys table<br/>+ data migration"]
    V2 --> V3["v3<br/>+ is_system_key<br/>+ type renames"]
    V3 --> V4["v4<br/>+ sharing_policy<br/>+ key_sharing_policies"]
    V4 --> V5["v5<br/>+ audit_logs"]
    V5 --> V6["v6<br/>+ certificates"]
    V6 --> V7["v7<br/>+ contacts"]
    V7 --> V8["v8<br/>+ oath_credentials"]
    V8 --> V9["v9<br/>+ piv_slots"]
    V9 --> V10["v10<br/>+ passwords"]
    V10 --> V11["v11<br/>keys.source<br/>keychaind to xkmsd"]
    V11 --> V12["v12<br/>+ passwords policy columns"]
    V12 --> V13["v13<br/>+ keys.policy_revision"]
    V13 --> V14["v14<br/>+ password_deletions<br/>+ oath_deletions"]
    V14 --> V15["v15<br/>+ key_policies"]
    V15 --> V16["v16<br/>+ key_deletions"]
```

| Versions | Migration | Changes |
|----------|-----------|---------|
| v1 -> v2 | `MIGRATION_1_2` | Created unified `keys` table. Copied each `credential_metadata` row into `keys` with `key_type` `fido2`, `algorithm` `ES256` and `source` `local`; the `credential_metadata` table stays. Added indices on `key_id`, `key_type`, `algorithm`, `source`, `rp_id`. |
| v2 -> v3 | `MIGRATION_2_3` | Added `keys.is_system_key` (default `0`). Renamed `key_type` values: `ssh` -> `signing`, `symmetric` -> `secret`. Marked framework keys (`key_id` starting with `_androidx_`) as system keys. |
| v3 -> v4 | `MIGRATION_3_4` | Added `keys.sharing_policy` (default `PRIVATE`). Created `key_sharing_policies` table with primary key `(key_id, peer_public_key_hex)`, a cascading foreign key to `keys.key_id` and an index on each of the two columns. Keys with `shareable` set got `ALL_PEERS`. |
| v4 -> v5 | `MIGRATION_4_5` | Created `audit_logs` table with indices on `timestamp`, `operation_type`, `key_id`, `key_type`, `device_id`, `success`. |
| v5 -> v6 | `MIGRATION_5_6` | Created `certificates` table with indices on `serial_number` (unique), `profile`, `key_id`, `revoked`, `not_after`, `is_ca`, `fingerprint`. |
| v6 -> v7 | `MIGRATION_6_7` | Created `contacts` table with unique index on `public_key_fingerprint` and indices on `name` and `algorithm`. |
| v7 -> v8 | `MIGRATION_7_8` | Created `oath_credentials` table (defaults: `digits` 6, `period_seconds` 30, `counter` 0, `source` `local`, `use_count` 0) with unique index on `oath_id` and indices on `issuer` and `source`. |
| v8 -> v9 | `MIGRATION_8_9` | Created `piv_slots` table (`has_key` and `use_count` default `0`) with unique index on `slot_id` and index on `has_key`. |
| v9 -> v10 | `MIGRATION_9_10` | Created `passwords` table (`source` default `local`) with unique index on `password_id` and indices on `name` and `source`. |
| v10 -> v11 | `MIGRATION_10_11` | Data only: renamed the `keys.source` value `keychaind` to `xkmsd`, matching the renamed go-xkms daemon. |
| v11 -> v12 | `MIGRATION_11_12` | Added `passwords` columns `expires_at` (nullable text), `shared` (default `0`) and `tenant_id` (default `''`, the default tenant). Existing entries become personal entries of the default tenant. |
| v12 -> v13 | `MIGRATION_12_13` | Added `keys.policy_revision` (default `0`) and the `keys_policy_revision_forward` trigger, which moves the revision forward when an update would leave it in place or take it back. A fresh install creates the trigger in an `onCreate` callback (`CREATE_TRIGGERS`), since Room's schema does not carry triggers. |
| v13 -> v14 | `MIGRATION_13_14` | Created `password_deletions` and `oath_deletions`, each an id with a `deleted_at` time. Both start empty. |
| v14 -> v15 | `migration14To15` | Created `key_policies` with a unique index on `key_instance` and a cascading foreign key to `keys.id`, and gave every key a row with its stored policy. Policy denials recorded in the paired-device store move into it; a record that names another key row than the stored one is dropped. If those records cannot be read, every key is denied to every peer, and owes the deletion of its grants, until its next policy write. `MIGRATION_14_15` is the same migration with no recorded denials; the app does not register it. |
| v15 -> v16 | `MIGRATION_15_16` | Created `key_deletions` (`key_id`, `key_instance`, `source`, `generation`), the tombstones that let a failed or interrupted material delete be replayed. It starts empty. |

## Index strategy

### keys

| Index | Columns | Unique | Purpose |
|-------|---------|--------|---------|
| `index_keys_key_id` | `key_id` | Yes | Primary lookup by key identifier |
| `index_keys_key_type` | `key_type` | No | Filter by key type (signing, encryption, etc.) |
| `index_keys_algorithm` | `algorithm` | No | Filter by algorithm (ES256, RS256, etc.) |
| `index_keys_source` | `source` | No | Filter by origin (local, remote_ble, etc.) |
| `index_keys_rp_id` | `rp_id` | No | FIDO2 credential lookup by relying party |

## Database access

`XKeyDatabase.getInstance` is a singleton built with an `AtomicReference` and
double-checked locking. DAOs that feed a screen return `Flow<List<T>>`, for
example `AuditLogDao.observeRecent(limit)` for the recent activity list.

```kotlin
val database = XKeyDatabase.getInstance(context)
val keyDao = database.keyDao()
val contactDao = database.contactDao()
val auditLogDao = database.auditLogDao()
```

These components use the database, and so do the screens. The database always
comes from `XKeyDatabase.getInstance(context)`:

| Component | DAOs used | Operations |
|-----------|-----------|------------|
| `XKeyApplication` | `PasswordDao`, `OathCredentialDao`, `KeySharingPolicyDao` | Re-encrypt records for the app seal, and remove the grants of desktops no longer paired |
| `XKeyGattService` | `KeyDao`, `CredentialMetadataDao`, `KeySharingPolicyDao`, `CertificateDao`, `PivSlotDao`, `PasswordDao` | Passes them to `AndroidFidoCredentialBackend`, `SharePermission`, `PasskeySignCounter`, `AndroidCA`, `PivKeyManager` and `PasswordRepository` |
| `RequestHandler` | `KeyDao`, `CredentialMetadataDao`, `KeySharingPolicyDao`, `OathCredentialDao`, `ContactDao` | Serve the requests of a paired desktop |
| `SyncEngine` | `OathCredentialDao`, `PasswordDao` | Merge the synced stores and compute their checksums |
| `KeyPolicyStore` | `KeyPolicyDao` | Read and write each key's sharing policy state |
| `AuditLogger` | `AuditLogDao` | Write the audit log |
| `MediaSigningService` | `KeyDao` | Get signing key by ID |
| `CreateCredentialHandler`, `GetCredentialHandler` | `CredentialMetadataDao`, `KeyDao` | Store and read passkeys |

## Type converters

| Converter | Type | Storage |
|-----------|------|---------|
| `AuditOperationTypeConverter` | `AuditOperationType` enum | String (enum name) |

## DataStore files

Settings are kept in Jetpack DataStore:

| Repository | File | Settings |
|------------|------|--------------|
| `BiometricSettingsRepository` | `biometric_settings` | Auth mode, UV policy, time window, session length, attestation biometric policy, strict user verification |
| `BootstrapSettingsRepository` | `bootstrap_settings` | Auto-bootstrap enable, method order, time limit per method, and each method's enable and server settings |
| `TrustedComputingSettingsRepository` | `trusted_computing_settings` | Trusted computing enable, CA source and CA server, device identity (LDevID) and full attestation requirements, trust new devices, import to the system store, CA subject fields, validity in days of the certificates for a desktop's TPM keys |
| `UsbHsmSettingsRepository` | `usb_hsm_settings` | Native USB enable, ADB TCP enable |
| `MediaSigningSettingsRepository` | `media_signing_settings` | Auto-sign enable, signing key ID, photo/video toggles, and the times that mark how far signing got |
| `CredentialProviderSettingsRepository` | `credential_provider_settings` | Passkey provider enable/disable |
| `PinSettingsRepository` | `pin_settings` | SO PIN and user PIN: hashes and salts, attempt limit, failed attempts and lockouts |
| `SyncStateRepository` | `sync_state` | Time of the last sync |
| `AppLockSettingsRepository` | `app_lock_settings` | Idle timeout, lock on screen-off, seal timeout, seal on reboot |

## EncryptedSharedPreferences files

| File | Holds |
|------|-------|
| `xkey_noise_keys` | Noise_XX static key pair (X25519) |
| `xkey_ed25519_keys` | Legacy software Ed25519 private keys from earlier builds. Nothing writes new entries. The app lists them and can delete them. It reads an entry only to derive its public key, to check which key a row names, and to hash it, to notice that the entry changed. Such a key never signs |
| `xkey_paired_devices` | Paired desktops: device name, public key, BLE address, connection statistics, attestation state and settings, the device identity (LDevID) certificate this phone issued and trust level; also grant revocations still to finish (`PairedDeviceRepository`) |
| `xkey_enrolled_devices` | Enrolled devices, and the last refusal recorded for a device (`EnrolledDeviceRepository`) |

## SharedPreferences files

The app does not encrypt these files. They are private to it (`MODE_PRIVATE`).

| File | Class | Holds |
|------|-------|-------|
| `xkey_ca` | `ca/AndroidCA.kt` | The certificates of the local root and intermediate CA, with the subject and expiry date of each |
| `xkey_device_identity` | `ca/DeviceIdentity.kt` | The device's certificate from an external CA with its chain, fingerprint, expiry date and issuer; the generation number of the key in use and the Keystore alias of a key waiting for its certificate |
| `app_seal` | `XKeyApplication.kt` | Which stores have all their records in the app seal's record format (`AppSealMigration`) |
| `app_seal_startup` | `settings/AppLockSettings.kt` | A copy of the seal timeout and seal on reboot in force, which the app reads at start-up |
| `enterprise_managed_config` | `enterprise/ManagedConfigPolicySource.kt` | The SHA-256 of the last managed configuration values handled, so the same policy is not delivered again |
| `oath_desktop_links` | `ui/OathActivity.kt` | For each paired desktop, the desktop's credential ID of an OATH credential on the phone |

## Files and directories

These are in the app's private storage: in `filesDir`, or in `noBackupFilesDir`
where the table says so. The last column names the page with the details.

| Path | Holds | Details |
|------|-------|---------|
| `password_vault/<subject>/` | The enrolled unlock factors of one desktop's password vault, one file per factor. The subject is the SHA-256 of the desktop's Noise static key. The entries themselves are in the `passwords` table | [Password vault](../password-vault/architecture.md) |
| `password_vault_attempts/<subject>.json` | The failed-unlock counter of that vault | [Password vault](../password-vault/architecture.md) |
| `seal_store/` | Secrets that a desktop seals to the phone, each encrypted under a Keystore key, with its name in a file beside it | [Password vault RPCs](../password-vault-rpcs/engineering.md) |
| `software_keys/` | Exportable software keys, encrypted under a Keystore key, with their metadata | [Exportable symmetric keys](../exportable-symmetric-keys/architecture.md) |
| `pqc_keys/` | Software ML-DSA private keys, each encrypted under its own Keystore key | [PQC keys](../pqc-keys/architecture.md) |
| `backups/` | Backups that a desktop stores on the phone. The phone does not inspect or decrypt them | [Desktop backup store](../desktop-backup-store/architecture.md) |
| `enterprise_policy.bin` | The signed policy in force, encrypted under a Keystore key | [Enterprise policy](../enterprise-policy/architecture.md) |
| `trust_store` directory (`Context.getDir`) | Trusted certificates in DER, with `metadata.json` | [Trust store bootstrap](../trust-store-bootstrap/architecture.md) |
| `app_seal/` in `noBackupFilesDir` | The wrapped copies of the app seal's key (`AppSealKeyring`) | [App lock](../app-lock/architecture.md) |
| `media-signatures/` in `noBackupFilesDir` | Signatures of media the app may not write to, one file per content hash | [Media signing](../media-signing/architecture.md) |
| `fido_pending_key_deletions` in `noBackupFilesDir` | Ids of FIDO2 keys still to delete and of registrations not yet complete (`FilePendingKeyDeletions`) | |

At each start `removeRetiredVaultAtStartup` in `XKeyApplication.kt` removes what
earlier releases kept of their one password vault: `password_vault/factors.json`,
its temporary file, and its counter in the `pin_settings` DataStore.
