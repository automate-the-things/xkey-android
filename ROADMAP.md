# xkey-android roadmap

> **Status: REFERENCE** · Scope: every feature, grouped by its status · Last verified: 2026-12-24
> Every item names its feature in [docs/SPEC.md](docs/SPEC.md), and the two agree.

## Mission

Android phone-as-HSM for the desktop: a Kotlin app whose keys stay in Android Keystore, StrongBox when available.
Serves the `xkey` CLI from go-xkey (`xkey device pair`, `xkey fido2 --backend phone`) and is the `phone` key backend of xkmsd from go-xkms.
Wire-compatible with `pkg/pairing` in go-xkey (Noise-XX + JSON-RPC), not a Go import.

## Milestones

- [Dev complete](../../milestone/1), a release candidate. Its release criteria are in [docs/SPEC.md](docs/SPEC.md#release-criteria).

The sections below follow the status of each feature in [docs/SPEC.md](docs/SPEC.md#features): shipped is Complete, in progress is Now or Next, planned is Later, future is Future.

## Complete

- **noise-pairing** — Noise-XX responder with the identity exchange, the JSON-RPC base methods and user approval of each pairing. [docs/noise-pairing/](docs/noise-pairing/)
- **ble-transport** — GATT peripheral with 7-byte fragment framing. [docs/ble-transport/](docs/ble-transport/)
- **usb-transport** — USB accessory (AOA) with 2-byte length framing. [docs/usb-transport/](docs/usb-transport/)
- **tcp-pairing** — Loopback server on port 8444 behind a Settings toggle. [docs/tcp-pairing/](docs/tcp-pairing/)
- **device-attestation** — A hardware-attested Device Attestation Key signs each pairing, and the device fingerprint is the SHA-256 of its public key. [docs/device-attestation/](docs/device-attestation/)
- **hardware-backed-keys** — The `local.*` crypto methods on Android Keystore keys, StrongBox preferred. [docs/hardware-backed-keys/](docs/hardware-backed-keys/)
- **ed25519-keys** — Ed25519 signing keys in Android Keystore from API 33. [docs/hardware-backed-keys/architecture.md](docs/hardware-backed-keys/architecture.md)
- **exportable-symmetric-keys** — Software-backed symmetric keys that may be shared or synced. [docs/exportable-symmetric-keys/](docs/exportable-symmetric-keys/)
- **key-sharing** — Sharing policies per key and per peer. [docs/key-sharing/](docs/key-sharing/)
- **user-verification** — Biometric authentication mode, user-verification policy and session duration. [docs/user-verification/](docs/user-verification/)
- **pin** — The `local.pin*` methods over every transport. [docs/pin/](docs/pin/)
- **piv** — PIV slots through `local.piv*` on the phone and `remote.piv*` on the desktop. [docs/piv/](docs/piv/)
- **oath** — The `local.oath*` methods, with TOTP codes that match the desktop's. [docs/oath/](docs/oath/)
- **passkey-provider** — Android Credential Provider service that creates passkeys and signs in with them. [docs/passkey-provider/](docs/passkey-provider/)
- **store-sync** — One `SyncEngine` for the trust store, OATH and passwords. [docs/store-sync/](docs/store-sync/)
- **desktop-backup-store** — The phone holds a paired desktop's backups. [docs/desktop-backup-store/](docs/desktop-backup-store/)
- **remote-key-access** — The phone uses xkmsd keys through the paired desktop with `remote.*`. [docs/remote-key-access/](docs/remote-key-access/)
- **trust-store-bootstrap** — Fetches the platform CA bundle and verifies IDevID certificates. [docs/trust-store-bootstrap/](docs/trust-store-bootstrap/)
- **certificate-authority** — A local CA that issues X.509 certificates by profile and tracks their lifecycle. [docs/certificate-authority/](docs/certificate-authority/)
- **password-vault** — The phone's password store, synced with the desktop. [docs/password-vault/](docs/password-vault/)
- **contacts** — Recipient public keys for encryption and signature verification. [docs/contacts/](docs/contacts/)
- **file-operations** — Sign, verify, encrypt and decrypt files from the Android Share sheet. [docs/file-operations/](docs/file-operations/)
- **media-signing** — Automatic signing of new photos and videos. [docs/media-signing/](docs/media-signing/)
- **co-signing** — Several phones sign the same media by QR exchange, and the phone answers `cosign.request` from a paired device. [docs/co-signing/](docs/co-signing/)
- **verified-media-viewer** — Shows media with the verification result of each signer. [docs/verified-media-viewer/](docs/verified-media-viewer/)
- **audit-log** — Security events recorded on the phone, with an audit screen. [docs/audit-log/](docs/audit-log/)
- **release-signing** — Release builds signed with credentials held outside version control. [docs/release-signing/](docs/release-signing/)
- **remote-backup-password** — The phone sends the password that remote backup create and restore require. [docs/remote-backup-password/](docs/remote-backup-password/)
- **phone-initiated-pairing** — The phone answers `local.attestDevice` on sessions it opens and shows the pairing SAS. [docs/phone-initiated-pairing/](docs/phone-initiated-pairing/)
- **request-generation-echo** — Pairing responses echo the generation of their request. [docs/request-generation-echo/](docs/request-generation-echo/)
- **fido2-built-in-uv** — `local.verifyUser`, a biometric-gated user verification for the desktop authenticator. [docs/fido2-built-in-uv/](docs/fido2-built-in-uv/)
- **protected-memory** — Noise keys are zeroed after use, as best-effort hygiene on the managed heap. [docs/protected-memory/](docs/protected-memory/)
- **key-algorithm-parity** — RSA 3072 and 4096, P-521, AES-192 and HMAC-SHA384 keys, on a par with the desktop. [docs/piv/architecture.md](docs/piv/architecture.md)
- **pqc-keys** — ML-DSA-44, ML-DSA-65 and ML-DSA-87 signing keys, in software or in Android Keystore hardware. [docs/pqc-keys/](docs/pqc-keys/)
- **tcp-adb-gate** — The TCP pairing server stays stopped while USB debugging is off. [docs/enterprise-policy/](docs/enterprise-policy/)
- **enterprise-policy-store** — Verifies the signed policy, pins its key, refuses a lower serial and applies the locks. [docs/enterprise-policy/](docs/enterprise-policy/)
- **policy-carriers** — The signed policy arrives by managed configuration, policy file or QR code. [docs/enterprise-policy/](docs/enterprise-policy/)
- **policy-desktop-push** — A paired desktop pushes the signed policy with `local.setPolicy`. [docs/enterprise-policy/](docs/enterprise-policy/)
- **app-lock** — The app opens locked and locks again after an idle timeout, on screen-off, from a Lock action and from a quick-settings tile. [docs/app-lock/](docs/app-lock/)
- **app-lock-memory-wipe** — Locking hides the secret screens and wipes in-memory secrets, and a locked app refuses desktop reads of stored secrets. [docs/app-lock/](docs/app-lock/)
- **app-seal** — A sealed app serves no key operation and no stored secret until the user unseals it with the device credential. [docs/app-lock/](docs/app-lock/)
- **app-lock-policy** — Policy fields for the idle timeout, the seal timeout, the screen-off lock and requests while locked. [docs/app-lock/](docs/app-lock/)
- **policy-golden-fixture** — A unit test on the phone parses the policy fixture shared with the desktop. The desktop side is [go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40). [docs/enterprise-policy/](docs/enterprise-policy/)
- **desktop-tcp-opt-in** — The phone parses both transport policy fields and keeps its TCP server off when the policy forbids it. The desktop side is [go-xkey issue 39](https://github.com/automate-the-things/go-xkey/issues/39). [docs/enterprise-policy/](docs/enterprise-policy/)
- **usb-host-probe** — The `make` targets that set up the phone for the desktop probe's USB mode. The desktop side is [go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122). [docs/enterprise-policy/](docs/enterprise-policy/)
- **oidc-dpop-signer** — A test pins the phone's `local.sign` contract that a generic DPoP signer relies on. The desktop side is [go-xkey issue 124](https://github.com/automate-the-things/go-xkey/issues/124). [docs/oidc/](docs/oidc/)

## Now

- **signed-policy-envelope** — The policy file becomes a JWS (RFC 7515); the envelope parser and the canonicalizer are replaced. [#695](https://github.com/automate-the-things/xkey-android/issues/695). The desktop side is [go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40). [docs/enterprise-policy/](docs/enterprise-policy/)
- **argon2-bouncycastle** — PIN and password-vault key derivation run Argon2 through Bouncy Castle, and its output is byte-identical to that of Signal's Argon2 library, so PIN hashes and vaults from either verify. Device timings are left. [docs/pin/](docs/pin/), [docs/password-vault/](docs/password-vault/), [#648](../../issues/648)
- **fido2-phone-backend** — Passkeys on the phone for `xkey fido2 --backend phone`, over the paired session and CTAP2 over BLE. The device check of CTAP2 over BLE against a client and against the desktop command is left. [docs/fido2-phone-backend/](docs/fido2-phone-backend/), [#281](../../issues/281)
- **password-vault-rpcs** — The phone answers the desktop's `Password*` and `SealStore*` methods over USB. The five `PasswordVault*` verbs are left. [docs/password-vault-rpcs/](docs/password-vault-rpcs/), [#55](../../issues/55)
- **trusted-computing-enrollment** — The phone, as certificate authority, enrolls the TPM of a paired desktop. It is tested against a software TPM fixture, and proof against a real TPM is left. [docs/trusted-computing-enrollment/](docs/trusted-computing-enrollment/), [#459](../../issues/459)
- **usb-desktop-scheme** — A `usb://` scheme in the desktop CLI for the store methods. The phone side is built; the desktop scheme and a live check are left. [docs/enterprise-policy/](docs/enterprise-policy/), [#445](../../issues/445)
- **oidc-phone-dpop-key** — A StrongBox DPoP key on the phone signs the desktop's token-refresh proofs. The check of the proof input is built, but no request handler calls it; the rest waits for [go-xkey issue 124](https://github.com/automate-the-things/go-xkey/issues/124). [docs/oidc/](docs/oidc/), [#453](../../issues/453)
- **sbom** — A signed CycloneDX SBOM for each released artifact, and a licence check on every pull request. `make sbom` writes the SBOM and `docs/licence-allowlist` lists the allowed licences; attaching a signed SBOM to a release and the pull request check are left. [docs/SPEC.md](docs/SPEC.md#features), [#650](../../issues/650)
- **play-prerelease** — A signed App Bundle from the release workflow, and the store listing, data-safety and privacy drafts for a Google Play testing track. The bundle in the release workflow, the `versionCode` from the release tag, the target API level and the drafts are built; the owner's Play Console steps and the first upload are left. [docs/play-store/](docs/play-store/), [docs/SPEC.md](docs/SPEC.md#features), [#655](../../issues/655)
- **docs-match-main** — The SPEC statuses, the feature folders, the README, the API and SDK reference and the operator guides describe what main does. [docs/README.md](docs/README.md), [#666](../../issues/666)
- **maintenance** — Dependency updates and CI configuration, as continuous work outside the release milestone. [docs/SPEC.md](docs/SPEC.md#features), [#317](../../issues/317)

## Next

None.

## Later

- **usb-live-run** — A live AOA run on a dedicated test phone; it needs the probe's USB mode, [go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122). [docs/enterprise-policy/](docs/enterprise-policy/), [#444](../../issues/444)
- **oidc-phone-passkey** — Documentation for signing in at an identity provider with the phone's passkey. [docs/oidc/](docs/oidc/), [#453](../../issues/453)
- **oidc-phone-gated-refresh** — Optional and built only on demand: the desktop's refresh token wrapped to a phone key, and unwrapped after the user approves. [docs/oidc/](docs/oidc/), [#454](../../issues/454)

## Future

None.

## Dependencies

- Up: none pinned (not a Go module); wire-compatible with the desktop pairing contract, `pkg/pairing` in go-xkey.
- Up: the go-xkms `local.verifyUser` wire; the desktop verifier and the pinUvAuthToken issued through it belong to go-xkms.
- Down: the xkmsd `phone` key backend in go-xkms; `xkey device *` pairing and `xkey fido2 --backend phone` in go-xkey.
