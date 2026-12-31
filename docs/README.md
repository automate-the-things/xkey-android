# xKey documentation

> **Status: REFERENCE** · Scope: index of the folders in `docs/` · Last verified: 2026-12-27

To install, build or pair the app, start with the [project README](../README.md).

[SPEC.md](SPEC.md) is the requirements contract: every feature, its status and
its folder. Most folders below are named after a SPEC feature; `app-lock`,
`enterprise-policy` and `oidc` each hold a group of features. `architecture.md`
describes the design, components and data flow; `engineering.md`, where a
folder has one, is the implementation contract. The `architecture.md` of a group
folder also lists its work items. [reference](reference/README.md) lists the
implemented standards. [plans](plans/) holds one
implementation plan per issue, named by issue number.

## The app as a whole

These pages are not SPEC features.

- [architecture](architecture.md): the system context, the layers, the screens, the packages and the component map.
- [threat-model](threat-model.md): the security properties of the product design, and what it trusts.
- [storage](storage/architecture.md): the Room schema (version 16, declared in `XKeyDatabase.kt`), its migrations, and the DataStore and encrypted preference files.

## Pairing and transports

- [noise-pairing](noise-pairing/architecture.md): the identity exchange, the Noise_XX handshake, the JSON-RPC base methods and the pairing approval flow; [api](noise-pairing/api.md).
- [device-attestation](device-attestation/architecture.md): protocol version 2, the Device Attestation Key and the device fingerprint.
- [phone-initiated-pairing](phone-initiated-pairing/architecture.md): sessions the phone opens, `local.attestDevice` and the pairing SAS.
- [request-generation-echo](request-generation-echo/architecture.md): the per-request `generation` echoed in responses.
- [protected-memory](protected-memory/architecture.md): how `NoiseSession` zeroes key material, and the limits of that on Android.
- [ble-transport](ble-transport/architecture.md): the GATT service, the fragment protocol and the foreground service.
- [usb-transport](usb-transport/architecture.md): the USB accessory (AOA) transport and its length-prefixed framing. [engineering](usb-transport/engineering.md) is the procedure for a run on a test phone.
- [tcp-pairing](tcp-pairing/architecture.md): the loopback TCP server on port 8444 for emulators and ADB.

## Keys and verification

- [hardware-backed-keys](hardware-backed-keys/architecture.md): the `local.*` crypto methods, the key hierarchy, algorithms and signing flows.
- [pqc-keys](pqc-keys/): [architecture](pqc-keys/architecture.md) (ML-DSA signing keys and how software keys are sealed), [engineering](pqc-keys/engineering.md) (ML-DSA keys made in Android Keystore).
- [exportable-symmetric-keys](exportable-symmetric-keys/architecture.md): software-backed symmetric keys the desktop may share or sync.
- [key-sharing](key-sharing/architecture.md): `local.sharePublicKey`, `local.shareSymmetric`, `local.importSharedKey` and the per-key sharing policies.
- [user-verification](user-verification/architecture.md): authentication modes, the UV policy and the biometric prompt from the background service.
- [fido2-built-in-uv](fido2-built-in-uv/architecture.md): `local.verifyUser`, the biometric-gated user verification the desktop authenticator uses.
- [pin](pin/architecture.md): the `local.pin*` methods and the PIN Management screen.
- [piv](piv/architecture.md): PIV slots, `local.piv*` and `remote.piv*`.

## App lock and policy

- [app-lock](app-lock/architecture.md): the app lock, the seal and what each refuses; [user guide](app-lock/user.md).
- [enterprise-policy](enterprise-policy/architecture.md): the signed organization policy, its delivery and the transport defaults it can lock; [administrator guide](enterprise-policy/user.md).

## Passkeys and FIDO2

- [passkey-provider](passkey-provider/architecture.md): the Android Credential Provider service for create and get requests.
- [fido2-phone-backend](fido2-phone-backend/architecture.md): passkeys on the phone for a desktop, over the paired session and CTAP2 over BLE, and what `xkey fido2 --backend phone` uses.
- [oidc](oidc/architecture.md): how the phone is to help the desktop's OIDC logins; no request uses it yet.

## Stores and sync

- [oath](oath/architecture.md): TOTP and HOTP accounts, the `local.oath*` methods and QR import.
- [password-vault](password-vault/architecture.md): the password store, the vault that locks it for each paired desktop, its screen and its sync.
- [password-vault-rpcs](password-vault-rpcs/engineering.md): the `Password*` and `SealStore*` methods the desktop sends over USB.
- [store-sync](store-sync/architecture.md): `SyncEngine`, `local.sync*` and `remote.sync*`.
- [desktop-backup-store](desktop-backup-store/architecture.md): `local.createBackup` and `local.restoreBackup`.
- [remote-backup-password](remote-backup-password/architecture.md): the `password` on `remote.createBackup` and `remote.restoreBackup`.
- [remote-key-access](remote-key-access/architecture.md): `remote.*` calls from the phone to the desktop and the message router.
- [audit-log](audit-log/architecture.md): audited events, their storage, the Audit Log screen and export.

## Certificates and trust

- [certificate-authority](certificate-authority/): [architecture](certificate-authority/architecture.md) (the local CA, profiles and lifecycle), [engineering](certificate-authority/engineering.md).
- [trust-store-bootstrap](trust-store-bootstrap/architecture.md): fetching the platform CA bundle and verifying IDevID certificates.
- [trusted-computing-enrollment](trusted-computing-enrollment/architecture.md): the TCG IAK and IDevID enrollment of a paired desktop's TPM, the later check by a TPM quote, the refusals, and the `local.*` TPM methods answering `NOT_APPLICABLE`.

## Files and media

- [contacts](contacts/): [architecture](contacts/architecture.md) (the contact table and QR import), [engineering](contacts/engineering.md) (recipient key management).
- [file-operations](file-operations/): [architecture](file-operations/architecture.md) (ECIES and the sign, encrypt and decrypt flows), [engineering](file-operations/engineering.md) (Share sheet operations and file formats).
- [media-signing](media-signing/): [architecture](media-signing/architecture.md) (service wiring and the auto-sign flow), [engineering](media-signing/engineering.md) (`MediaSigningService`).
- [co-signing](co-signing/): [architecture](co-signing/architecture.md) (co-sign messages and flows), [engineering](co-signing/engineering.md) (the multi-party attestation protocol).
- [verified-media-viewer](verified-media-viewer/): [architecture](verified-media-viewer/architecture.md) (the viewing flow), [engineering](verified-media-viewer/engineering.md) (`VerifiedMediaViewerActivity`).

## Build

- [development](development.md): the make targets, the devcontainer, the test layers, the device suites and the output locations.
- [release-signing](release-signing/architecture.md): release signing credentials and the guard that refuses an unsigned release.
- [licence-allowlist](licence-allowlist): the licences a dependency may have.
- [play-store](play-store/owner-checklist.md): Google Play pre-release readiness, from the owner checklist; [versioning](play-store/versioning.md) (the release versionCode mapping and target API), and the drafts of the [store listing](play-store/store-listing.md), its [graphics](play-store/graphics/README.md), the [data-safety form](play-store/data-safety.md) and the [privacy policy](play-store/privacy-policy.md).
