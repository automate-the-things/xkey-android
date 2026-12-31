# Certificate authority architecture

> **Status: REFERENCE** · Scope: the phone's local X.509 and SSH certificate authority: keys, issuance, storage and screens · Last verified: 2026-12-28
> This page describes the phone's local certificate authority: its keys, what it issues, where certificates are stored, and the screens that drive it.
> Validity and revocation rules are in [engineering.md](engineering.md).

Short source paths on this page are relative to
`app/src/main/kotlin/com/automatethethings/xkey/`.

## Overview

`AndroidCA` (`ca/AndroidCA.kt`) is a two-level CA that runs on the phone. The
root signs one intermediate, and the intermediate signs issued certificates.

| Level | Keystore alias | Key | Validity | Default subject CN |
|-------|----------------|-----|----------|--------------------|
| Root | `xkey_root_ca` | EC P-256, SHA256withECDSA | 10 years, self-signed | `xKey Root CA` |
| Intermediate | `xkey_intermediate_ca` | EC P-256, SHA256withECDSA | 5 years, signed by the root | `xKey Intermediate CA` |

The subject comes from a `CASubject`. A common name that is not blank replaces
the default, and the country, state, locality, organization and
organizational unit are added when set.

Both keys are generated in the Android Keystore with `PURPOSE_SIGN` and
`PURPOSE_VERIFY` and no user authentication. `generateCAKey` asks for
StrongBox first. If that fails it deletes any half-created entry and
generates the key in the TEE. The CA certificates are kept as Base64-encoded
DER in the SharedPreferences file `xkey_ca`. When the `AndroidCA` has a
`CertificateDao`, each is also written to the `certificates` table with
profile `ca-root` or `ca-intermediate`.

SSH certificates are signed with a third key, `xkey_ssh_ca` (see
[SSH certificates](#ssh-certificates)).

`reset()` deletes the root and intermediate Keystore entries, then `xkey_ssh_ca`
with its marker, and then the stored CA certificates.
If a key or the marker cannot be deleted it throws `KeyDeletionException` and
keeps the stored certificates. Rows in the `certificates` table stay.

## Who uses it

- Settings (`ui/SettingsActivity.kt`) generates the root (`generateRootCA`)
  and then the intermediate (`generateIntermediateCA`) with the subject fields
  entered there, and tries to import each into the trust store. It shows the
  status, subject and expiry of the CA certificates, and resets the CA.
- Certificate management (`ui/CertificateManagementActivity.kt`) makes a new
  ES256 signing key (`createCertificateSigningKey` in
  `ui/CertificateSigningKey.kt`), creates a CSR for it (`createCSR`) and
  issues a certificate under a chosen profile (`issueCertificate`). It needs an
  initialised CA. The enterprise policy's key creation locks apply to the key.
  If issuing fails, the new key is discarded. The list can also revoke, export
  and delete a certificate.
- Certificate detail (`ui/CertificateDetailActivity.kt`) shows a certificate
  and, when the CA is initialised, checks its signature against the CA
  certificates. It revokes, exports and deletes the certificate. Both screens
  revoke through `CertificateDao.revoke`.
- The trust store screen (`ui/TrustStoreActivity.kt`) imports the CA
  certificates into the trust store and lists the trust store's certificates.
- Post-pairing enrollment, started by `performPostPairingEnrollment` in
  `ble/GattServer.kt`, issues IAK and IDevID certificates to a paired desktop.
  `ble/TcgEnrollmentCeremony.kt` issues both through `issueForPublicKey` with
  the `idevid` profile, and sends them with `getCABundle()` (the intermediate,
  then the root) as the chain over `remote.storeEnrollmentCerts`. It runs only
  when trusted computing is enabled and the certificate authority setting
  (`CertificateAuthoritySource` in `settings/TrustedComputingSettings.kt`) is
  `THIS_DEVICE`. With `XKMS` the desktop enrolls against that server, and
  with `NONE`, the default, nothing is issued. `XKeyGattService` builds the
  `AndroidCA` for this with the certificate DAO attached. The ceremony is
  described in
  [trusted computing enrollment](../trusted-computing-enrollment/architecture.md).

Both screens show the class of a certificate's signature algorithm:
"Classical", "Hybrid", or "Unknown" when the app does not know the algorithm.
The detail screen shows it in the "Signature class" line under the signature
algorithm; it is the class of the signature on the certificate, not of the key
in it. Certificate management shows the class of the root certificate on its
summary card, and in the issue dialog the class of the intermediate
certificate, whose key signs what the dialog issues. Each shows nothing while
its certificate is missing or cannot be read. The class comes from the
certificate's signature algorithm OID, which `certificateClass` of
`FormatAlgorithms` (`crypto/FormatAlgorithms.kt`) maps: ECDSA with SHA-256,
SHA-384 and SHA-512 through their names in the cryptographic agility contract
of go-xkms, and RSA with SHA-2 (PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512,
and PSS), which an imported certificate can carry, without a name. All of these
are "Classical", so every certificate this CA issues is shown as "Classical".

Every issuance path (`issueCertificate`, `issueIDevIDCertificate`, `signCSR`,
`issueCertificateWithProfile`) goes through `issueForPublicKey`.

## Profiles

`CertificateProfile` (`ca/CertificateProfile.kt`) sets key usage, extended key
usage and default validity.

| Profile | `profileName` | Default validity (days) |
|---------|---------------|-------------------------|
| `IDevID` | `idevid` | 365 |
| `TLSServer` | `tls-server` | 365 |
| `TLSClient` | `tls-client` | 365 |
| `CodeSigning` | `code-signing` | 365 |
| `Email` | `email` | 365 |
| `OCSPResponder` | `ocsp-responder` | 90 |
| `Timestamping` | `timestamping` | 365 |
| `SubordinateCA` | `subordinate-ca` | 1825 |

No certificate outlives the CA certificate that signs it (see
[engineering.md](engineering.md#certificate-validity)).

## Wire methods

`MethodNames` in `protocol/Messages.kt` defines `local.getCABundle`,
`local.getIDevIDCertificate` and `local.requestIDevIDIssuance`, with
parameter and result types, but `RequestHandler` does not route them. A
request for any of them that reaches dispatch gets
`ErrorCodes.METHOD_NOT_FOUND` (-32601). The CA is reached only through the
screens and the enrollment flow above.

## SSH certificates

`ca/SSHCertificateAuthority.kt` builds OpenSSH user and host certificates. The
default validity is 365 days for a user certificate and 730 days for a host
certificate. No screen, RPC or service calls it.

By default it signs with a key of its own, never with a key of the X.509 CA, so
the form of that CA does not matter to it:

| Keystore alias | Key | Made |
|----------------|-----|------|
| `xkey_ssh_ca` | EC P-256, SHA256withECDSA, no user authentication | On first use, in StrongBox, or in the TEE when StrongBox cannot make it |

The key is looked up, made and removed under one lock for the process, so two
first uses at the same time make one key. A caller can name another Keystore
alias, which must exist: only `xkey_ssh_ca` is ever made here.

The app keeps a marker for the key in the SharedPreferences file `xkey_ssh_ca`,
which no backup holds. It is `making` from before the generation, and `ready`,
with the public key, once the key has passed every check. A marker that cannot
be read or stored is an error. The marker and the Keystore entry together decide
what an issuance does:

| Marker | Keystore entry | What an issuance does |
|--------|----------------|-----------------------|
| none | absent | Makes the key |
| none | A key with its certificate, in hardware | Takes the key as it is and stores `ready` |
| none | Anything else | Fails; nothing is made or deleted |
| `making` | Any | Removes the entry, which has signed nothing, and makes the key again |
| `ready` | The key with the stored public key, in hardware | Signs |
| `ready` | Anything else, also an entry that is reported absent | Fails; nothing is made or deleted |

So a key that has signed is never replaced by an issuance. Only a reset of the
authority removes it, and the next issuance after the reset makes a new one.

The key is used only when its `KeyInfo` says that it is in the TEE or in
StrongBox. A key in software is refused, and so is one whose level cannot be
read. When the key was just made, it is deleted.

The enterprise policy is asked through `EnterprisePolicyGate`: before the key is
made, as an ES256 key that cannot be exported, again before the TEE is tried in
place of StrongBox, and on the level of the key that was made. A refusal, or a
policy that cannot be read, leaves no key, and a later issuance asks again.

`xkey_ssh_ca` is one of the app's internal aliases (`INTERNAL_ALIASES` in
`crypto/KeystoreAeadCipher.kt`): it is not listed as a user key, a sync does
not take it into the key store, and it is not deleted as a user key. `reset()`
of `AndroidCA` deletes it.

In the certificate, the options `force-command` and `source-address` always
carry a string, also when their value is empty. A flag such as `permit-pty`
carries no data.

The result, `IssuedSSHCertificate`, names the class of the signature on the
certificate: `algorithmClass` is `CLASSICAL`, taken from
`FormatAlgorithm.SSH_ECDSA_P256`, and `algorithmClassLabel` is its text,
"Classical".

## Storage

### CertificateEntity (`certificates`)

Certificates issued by the local CA and the CA's own certificates. The entity
lives in `ca/CertificateEntity.kt` and the DAO in `ca/CertificateDao.kt`. The
table was added in database version 6. The full schema and migration history
are in
[Storage](../storage/architecture.md#migration-history).

| Column | Type | Notes |
|--------|------|-------|
| `id` | INTEGER | Primary key, auto-generated |
| `serial_number` | TEXT | Hex serial, unique |
| `subject_dn` | TEXT | |
| `issuer_dn` | TEXT | |
| `not_before` | INTEGER | Epoch milliseconds |
| `not_after` | INTEGER | Epoch milliseconds |
| `profile` | TEXT | Profile name, or `ca-root` / `ca-intermediate` |
| `fingerprint` | TEXT | SHA-256, hex |
| `certificate_pem` | TEXT | |
| `chain_pem` | TEXT | Nullable |
| `key_id` | TEXT | Nullable; the `keys.key_id` of the certified key. No code sets it |
| `device_id` | TEXT | Nullable. No code sets it |
| `revoked` | INTEGER (boolean) | Default false |
| `revoked_at` | INTEGER | Nullable |
| `revoked_reason` | INTEGER | Nullable; RFC 5280 CRLReason code |
| `is_ca` | INTEGER (boolean) | Default false |
| `created_at` | INTEGER | Epoch milliseconds |

| Index | Columns | Unique | Purpose |
|-------|---------|--------|---------|
| `index_certificates_serial_number` | `serial_number` | Yes | Lookup by serial |
| `index_certificates_profile` | `profile` | No | Filter by profile |
| `index_certificates_key_id` | `key_id` | No | Certificates for a key |
| `index_certificates_revoked` | `revoked` | No | Active or revoked |
| `index_certificates_not_after` | `not_after` | No | Expiry checks |
| `index_certificates_is_ca` | `is_ca` | No | CA certificates |
| `index_certificates_fingerprint` | `fingerprint` | No | Lookup by fingerprint |

## Tests

Unit tests in `app/src/test/kotlin/com/automatethethings/xkey/ca/`, among
them `CertificateValidityTest`, `AndroidCAIssuanceValidityTest`,
`AndroidCARevocationTest`, `AndroidCAResetFailureTest`,
`AndroidCACertificateStoreTest` and `CertificateProfileTest`.
`SSHCertificateClassTest` covers the class of an SSH certificate and the key
`xkey_ssh_ca`: its marker, its security level, the enterprise policy and the
reset. `SSHCertificateOpenSshTest` gives issued certificates to
`ssh-keygen -L`; it needs the OpenSSH client and is skipped only in the
integration image, which sets `XKEY_INTEGRATION_IMAGE`.

Instrumented tests in
`app/src/androidTest/kotlin/com/automatethethings/xkey/ca/`: `AndroidCATest`,
`AndroidCAUninitializedTest`, `CertificateDaoTest` and
`SSHCertificateAuthorityTest`.
