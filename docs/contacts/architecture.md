# Contacts architecture

> **Status: REFERENCE** · Scope: the `contacts` table and how a contact gets into it · Last verified: 2026-12-23

The `contacts` table is in the xKey Room database (`storage/XKeyDatabase.kt`,
schema version 16). `MIGRATION_6_7` creates the table and its three indexes; no
later migration changes it. All migrations are listed in
[hardware-backed keys](../hardware-backed-keys/architecture.md#migration-history).

A contact is someone else's public key. The phone uses it to encrypt files
for that person and to put a name on their signatures. There are four ways
in: scan their QR code, pick a key file, paste a PEM key, or have a paired
desktop push one with `local.sharePublicKey`.

## Importing a contact by QR

```mermaid
sequenceDiagram
    actor User
    actor Other as Other person
    participant OApp as Other's xKey
    participant CMA as ContactManagementActivity
    participant Cam as QrCodeScannerHelper (CameraX + ML Kit)
    participant DB as ContactDao

    Other->>OApp: Contacts, menu "Show My Public Key QR"
    OApp->>OApp: KeystoreManager.readOwnPublicKey for each key
    OApp->>OApp: Pick a key (skipped when there is only one)
    OApp->>OApp: Render the JSON envelope as a QR code (ZXing)
    Note over OApp: type=xkey-contact, v=1, label,<br/>algorithm, key_id, public_key_pem

    User->>CMA: Contacts, tap the add button
    CMA-->>User: Bottom sheet: file, QR, paste
    User->>CMA: "Scan QR Code"
    CMA->>Cam: Camera preview in a dialog
    User->>Cam: Point at the code
    Cam->>CMA: Decoded text

    CMA->>CMA: ContactImportCandidate.fromScannedPayload
    Note over CMA: PEM decoded, key parsed,<br/>algorithm detected, SHA-256 fingerprint
    CMA-->>User: Name prompt, pre-filled from label
    User->>CMA: Import

    CMA->>DB: insert(ContactEntity, source = qr)
    Note over DB: Unique index on the fingerprint<br/>refuses a key already stored
    CMA-->>User: "Contact imported"
```

## The entity

### ContactEntity (`contacts`)

| Column | Type | Notes |
|--------|------|-------|
| `id` | INTEGER | Primary key, auto-generated |
| `name` | TEXT | |
| `public_key_der` | BLOB | DER-encoded SubjectPublicKeyInfo |
| `public_key_fingerprint` | TEXT | Lowercase hex SHA-256 of `public_key_der`, unique |
| `algorithm` | TEXT | `ES256`, `ES384`, `ES512` or `RS256` for keys imported on the phone; a desktop push stores the value it sent, or `unknown` |
| `imported_at` | INTEGER | Epoch milliseconds |
| `source` | TEXT | `file`, `qr`, `paste` or `shared` |
| `notes` | TEXT | Nullable; only a desktop push fills it (its `backend`) |

## Indexes

| Index | Columns | Unique | Purpose |
|-------|---------|--------|---------|
| `index_contacts_public_key_fingerprint` | `public_key_fingerprint` | Yes | No duplicates; signer lookup |
| `index_contacts_name` | `name` | No | Lists ordered by name |
| `index_contacts_algorithm` | `algorithm` | No | No query filters by algorithm |
