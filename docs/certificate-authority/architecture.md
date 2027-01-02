# Certificate authority architecture

> **Status: NORMATIVE** · Scope: the phone's local X.509 and SSH certificate authority: keys, issuance, storage and screens · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.
>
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

`reset()` deletes `xkey_ssh_ca` with its record first, then the root and the
intermediate Keystore entry, and then the stored CA certificates. If the key
that signs SSH certificates or its record cannot be removed, nothing of the
X.509 CA is touched. If any of the keys or the record cannot be removed it throws
`KeyDeletionException` and keeps the stored certificates, and it can be run
again. Rows in the `certificates` table stay.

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
  `ble/GattServer.kt`, issues two certificates for keys in a paired desktop's
  TPM: a local attestation key (LAK) certificate for its IAK and a local device
  identity (LDevID) certificate for its IDevID key.
  `ble/TcgEnrollmentCeremony.kt` issues them through `issueForPublicKey` with
  the profiles `CertificateProfile.TcgIAK` and `CertificateProfile.TcgIDevID`,
  for the number of days of a setting (see [Profiles](#profiles)), and sends
  them with `getCABundle()` (the intermediate,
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
usage, certificate policies and default validity.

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
| `TcgIAK` | `idevid` | 365 |
| `TcgIDevID` | `idevid` | 365 |

`TcgIAK` and `TcgIDevID` are the two certificates of a desktop's TPM. Only the
enrollment ceremony issues them: each needs the name of a verified TPM, so
neither can be asked for by name, and `idevid` names the certificate screen's
`IDevID` profile. They are also the only profiles that set certificate policies
and a hardwareModuleName and permanentIdentifier in the subjectAltName (see
[the issued certificates](../trusted-computing-enrollment/architecture.md#the-issued-certificates)).

The 365 days of `TcgIAK` and `TcgIDevID` are
`CertificateProfile.DEFAULT_TPM_CERTIFICATE_DAYS`, the default of a setting:
`TrustedComputingSettingsData.tpmCertificateDays`, a whole number of days from 1.
The user sets it in the certificate authority's card in Settings, and the policy
field `phone_tpm_certificate_validity` replaces the user's value. One enrollment
reads it once and uses it for both certificates. A change applies to
certificates issued after it. A certificate is renewed by enrolling the desktop
again; there is no renewal protocol.

No certificate outlives the CA certificate that signs it (see
[engineering.md](engineering.md#certificate-validity)). A number of days that
reaches past the end of the CA certificate is cut to that end.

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

There is one lock for this key in the process. An issuance holds it from the
lookup of the key until the certificate is signed, and a reset holds it while it
removes the key. So two first uses at the same time make one key, and no reset
removes the key of a certificate that is being made. A caller can name another
Keystore alias, which must exist: only `xkey_ssh_ca` is ever made here, and
signing with another alias does not take the lock.

The app keeps a record of the key in the file `xkey_ssh_ca` in the directory for
files that no backup holds (`noBackupFilesDir`). It is `making` from before the
generation, `ready`, with the public key, once the key has passed every check,
and `removing` from before a reset deletes the key. A new record is written to a
file of its own, synced, and moved over the old one in one step, so a write that
ends halfway leaves the old record. Then the directory is synced, as it is after
a record is removed, so the change stays after a power loss. A sync that fails
is an error: the issuance or the reset fails, and the next one goes on from what
the record says. An issuance that finds `ready` syncs the directory before it
signs, because the process that stored the record may have ended before its
sync. So nothing is signed before the `ready` record is on the disk.

A link under the name of the record is not followed and is no record. The record
and the Keystore entry together decide what an issuance does:

| Record | Keystore entry | What an issuance does |
|--------|----------------|-----------------------|
| Nothing under the name | absent | Makes the key |
| Nothing under the name | An EC key on P-256 with its certificate, in hardware | Takes the key as it is and stores `ready` |
| Nothing under the name | Anything else, also a key on another curve or an RSA key | Fails; nothing is made or deleted |
| `making` | Any | Removes the entry, which has signed nothing, and makes the key again |
| `removing` | Any | Finishes the removal a reset has begun, and makes a new key |
| `ready` | The key with the stored public key, in hardware | Signs |
| `ready` | Anything else, also an entry that is reported absent | Fails; nothing is made or deleted |
| Anything else: a link, also one whose target is missing, or a file that cannot be read, is empty or cut short, or says something else | Any | Fails; nothing is made or deleted |

So a key that has signed is never replaced by an issuance on its own. Only a
reset of the authority removes it, whatever the record says, and the next
issuance after the reset makes a new one. When the Keystore refuses to delete
the key, the reset fails and a `ready` record is put back, without asking the
Keystore whether the key is still there: the key goes on signing until a reset
succeeds. If the key is gone all the same, an issuance reports it as missing
until a reset has cleared the record.

The key is used only when its `KeyInfo` says that it is in the TEE or in
StrongBox. A key in software is refused, and so is one whose level cannot be
read. When the key was just made, it is deleted.

The enterprise policy is asked through `EnterprisePolicyGate`: before the key is
made, as an ES256 key that cannot be exported, again before the TEE is tried in
place of StrongBox, and once more when the key was made, before its record says
`ready`: for the algorithm and for the level the key really has, under the
policy of that moment. A refusal, or a policy that cannot be read, leaves no key
and no record, and a later issuance asks again.

`xkey_ssh_ca` is one of the app's internal aliases (`INTERNAL_ALIASES` in
`crypto/KeystoreAeadCipher.kt`): it is not listed as a user key, a sync does
not take it into the key store, and it is not deleted as a user key. `reset()`
of `AndroidCA` deletes it.

In the certificate, the options `force-command` and `source-address` always
carry a string, for `force-command` also when its value is empty. The flags of
OpenSSH (`permit-X11-forwarding`, `permit-agent-forwarding`,
`permit-port-forwarding`, `permit-pty`, `permit-user-rc`, `no-touch-required`
and `verify-required`) carry no data, and one with a value is refused before
anything is signed. An option of any other name carries its value, or no data
when it has none. A `source-address` that is empty, or whose list has
an empty entry, is refused before anything is signed: sshd rejects a certificate
with such a list.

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
`xkey_ssh_ca`: its lock, its record, its security level, the enterprise policy
and the reset. `SSHCertificateOpenSshTest` gives issued certificates to
`ssh-keygen -L`; it needs the OpenSSH client, which the integration image has,
and fails where that program is missing.

Instrumented tests in
`app/src/androidTest/kotlin/com/automatethethings/xkey/ca/`: `AndroidCATest`,
`AndroidCAUninitializedTest`, `CertificateDaoTest`, `TcgEnrollmentIssuerTest` and
`SSHCertificateAuthorityTest`. They give the authorities names of their own for
the keys, the record and the stored certificates, through internal constructor
parameters whose defaults are the names on this page, so they leave the app's own
CA alone.
