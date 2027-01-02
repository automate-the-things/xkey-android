# xkey-android roadmap

> **Status: REFERENCE** · Scope: every feature, grouped by its status · Last verified: 2026-12-25
> Every item names its feature in [docs/SPEC.md](docs/SPEC.md), and the two agree.

## Mission

Android phone-as-HSM for the desktop: a Kotlin app whose keys stay in Android Keystore, StrongBox when available.
Serves the `xkey` CLI from go-xkey (`xkey device pair`, `xkey fido2 --backend phone`) and is the `phone` key backend of xkmsd from go-xkms.
Wire-compatible with `pkg/pairing` in go-xkey (Noise-XX + JSON-RPC), not a Go import.

## Milestones

- [Dev complete](../../milestone/1), a release candidate. Its release criteria are in [docs/SPEC.md](docs/SPEC.md#release-criteria).
- [Dogfood](../../milestone/3): the smallest set of rows for daily use of go-xkms, go-xkey and xkey-android; play-prerelease is in it.

The sections below follow the status of each feature in [docs/SPEC.md](docs/SPEC.md#features): shipped is Complete, in progress is Now or Next, planned is Later, future is Future.

## Complete

- **ble-transport** — GATT peripheral with 7-byte fragment framing — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **usb-transport** — USB accessory (AOA) with 2-byte length framing — [#257](../../issues/257) — done
- **tcp-pairing** — Loopback server on port 8444 behind a Settings toggle — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **hardware-backed-keys** — The `local.*` crypto methods on Android Keystore keys, StrongBox preferred — [#254](../../issues/254) — done
- **ed25519-keys** — Ed25519 signing keys in Android Keystore from API 33 — [#390](../../issues/390) — done
- **exportable-symmetric-keys** — Software-backed symmetric keys that may be shared or synced — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **key-sharing** — Sharing policies per key and per peer — [#255](../../issues/255) — done
- **pin** — The `local.pin*` methods over every transport — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **piv** — PIV slots through `local.piv*` on the phone and `remote.piv*` on the desktop — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **oath** — The `local.oath*` methods, with TOTP codes that match the desktop's — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **passkey-provider** — Android Credential Provider service that creates passkeys and signs in with them — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **store-sync** — One `SyncEngine` for the trust store, OATH and passwords — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **desktop-backup-store** — The phone holds a paired desktop's backups — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **remote-key-access** — The phone uses xkmsd keys through the paired desktop with `remote.*` — [#256](../../issues/256) — done
- **tls13-only** — The app's own TLS clients use TLS 1.3 only, with no fallback — [#663](../../issues/663) — done
- **certificate-authority** — A local CA that issues X.509 certificates by profile and tracks their lifecycle — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **password-vault** — The phone's password store, synced with the desktop — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **contacts** — Recipient public keys for encryption and signature verification — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **file-operations** — Sign, verify, encrypt and decrypt files from the Android Share sheet — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **media-signing** — Automatic signing of new photos and videos — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **co-signing** — Several phones sign the same media by QR exchange, and the phone answers `cosign.request` from a paired device — [#259](../../issues/259) — done
- **verified-media-viewer** — Shows media with the verification result of each signer — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **audit-log** — Security events recorded on the phone, with an audit screen — [#253](../../issues/253) — done
- **release-signing** — Release builds signed with credentials held outside version control — [v0.1.12-alpha](../../releases/tag/v0.1.12-alpha) — done
- **remote-backup-password** — The phone sends the password that remote backup create and restore require — [#11](../../issues/11) — done
- **phone-initiated-pairing** — The phone answers `local.attestDevice` on sessions it opens and shows the pairing SAS — [#14](../../issues/14) — done
- **request-generation-echo** — Pairing responses echo the generation of their request — [#734](../../issues/734) — done
- **fido2-built-in-uv** — `local.verifyUser`, a biometric-gated user verification for the desktop authenticator — [#13](../../issues/13) — done
- **protected-memory** — Noise keys are zeroed after use, as best-effort hygiene on the managed heap — [#6](../../issues/6) — done
- **key-algorithm-parity** — RSA 3072 and 4096, P-521, AES-192 and HMAC-SHA384 keys, on a par with the desktop — [#333](../../issues/333) — done
- **pqc-keys** — ML-DSA-44, ML-DSA-65 and ML-DSA-87 signing keys, in software or in Android Keystore hardware — [#386](../../issues/386) — done
- **tcp-adb-gate** — The TCP pairing server stays stopped while USB debugging is off — [#441](../../issues/441) — done
- **policy-carriers** — The signed policy arrives by managed configuration, policy file or QR code — [#449](../../issues/449) — done
- **app-lock** — The app opens locked and locks again after an idle timeout, on screen-off, from a Lock action and from a quick-settings tile — [#455](../../issues/455) — done
- **app-lock-memory-wipe** — Locking hides the secret screens and wipes in-memory secrets, and a locked app refuses desktop reads of stored secrets — [#456](../../issues/456) — done
- **app-seal** — A sealed app serves no key operation and no stored secret until the user unseals it with the device credential — [#457](../../issues/457) — done
- **app-lock-policy** — Policy fields for the idle timeout, the seal timeout, the screen-off lock and requests while locked — [#458](../../issues/458) — done
- **policy-golden-fixture** — A unit test on the phone parses the policy fixture shared with the desktop, whose side is [go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40) — [#447](../../issues/447) — done
- **desktop-tcp-opt-in** — The phone parses both transport policy fields and keeps its TCP server off when the policy forbids it; the desktop side is [go-xkey issue 39](https://github.com/automate-the-things/go-xkey/issues/39) — [#442](../../issues/442) — done
- **usb-desktop-scheme** — Tests pin the names and errors of the store methods over USB and the accessory identity the phone accepts; the desktop's `usb://` scheme is [go-xkey issue 123](https://github.com/automate-the-things/go-xkey/issues/123) — [#445](../../issues/445) — done
- **usb-host-probe** — The `make` targets that set up the phone for the desktop probe's USB mode, whose side is [go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122) — [#443](../../issues/443) — done
- **oidc-dpop-signer** — A test pins the phone's `local.sign` contract that a generic DPoP signer relies on; the desktop side is [go-xkey issue 124](https://github.com/automate-the-things/go-xkey/issues/124) — [#452](../../issues/452) — done
- **user-verification** — Biometric authentication mode, user-verification policy and session duration — [#732](../../issues/732) — done

## Now

- **signed-policy-envelope** — The policy file becomes a JWS (RFC 7515), signed in the class policy selects (hybrid by default, as one composite signature), which replaces the envelope parser and the canonicalizer; the desktop side is [go-xkey issue 40](https://github.com/automate-the-things/go-xkey/issues/40) — [#695](https://github.com/automate-the-things/xkey-android/issues/695) — open
- **enterprise-policy-store** — Verifies the signed policy, pins its key, refuses a lower serial and applies the locks ([#448](../../issues/448)); the list of retired keys, which no managed configuration brings back, and the check of a first key against the managed one are left — [#951](../../issues/951) — open
- **policy-desktop-push** — A paired desktop pushes the signed policy with `local.setPolicy` ([#450](../../issues/450)); the question on the phone that shows the fingerprint of a first key is left — [#951](../../issues/951) — open
- **argon2-bouncycastle** — PIN and password-vault key derivation run Argon2 through Bouncy Castle, with output byte-identical to Signal's Argon2 library; an organization policy that uses Android's own PBKDF2 instead ([plan](docs/plans/709.md)) is built; the times of one phone are recorded; the same Argon2id computed faster, at or under 1 second for one PIN check, is left: the Argon2 reference implementation in C, compiled by the project's own build — [#648](../../issues/648), [#709](../../issues/709), [#934](../../issues/934) — open
- **fido2-phone-backend** — Passkeys on the phone for `xkey fido2 --backend phone`, over the paired session and CTAP2 over BLE — [#733](../../issues/733) — blocked: needs a device check against a CTAP2 BLE client and the desktop command; the level of CTAP 2.3 is open ([#1012](../../issues/1012), [plan](docs/plans/1012.md))
- **password-vault-rpcs** — The phone answers the desktop's `Password*` and `SealStore*` methods over USB, and each paired desktop has its own vault; sealing the entries in their vault, the phone's own vault and the five `PasswordVault*` verbs are left — [#55](../../issues/55) — blocked: needs key-wrap test cases generated by the desktop
- **trusted-computing-enrollment** — The phone, as certificate authority, enrolls the TPM of a paired desktop where no xkms server is configured, and shows it as verified by this phone, never as attested; with a server it enrolls no desktop; tested against a software TPM fixture; checking go-xkms's signed result and a policy that requires attested desktops are left (#723), and so is a run against a real TPM (#459) — [#459](../../issues/459), [#723](../../issues/723) — blocked: needs a run against a real TPM
- **oidc-phone-dpop-key** — A StrongBox DPoP key on the phone signs the desktop's token-refresh proofs; only the check of the proof input is built — [#453](../../issues/453) — open
- **sbom** — A CycloneDX SBOM and one signed release statement with every release, and a licence check on every pull request; releases carry the SBOM, and `make licence-check` is built; the release statement and the licence check in CI are left — [#650](../../issues/650) — open
- **play-prerelease** — A signed App Bundle from the release workflow and the store drafts for a Google Play testing track; the Play Console steps and the first upload are left — [#655](../../issues/655) — blocked: the first upload waits for encrypted-name-lookup ([#860](../../issues/860)) and the Play Console steps, which only the owner does
- **docs-match-main** — The SPEC statuses, the feature folders, the README, the API and SDK reference and the operator guides describe what main does — [#666](../../issues/666), [#774](../../issues/774) — open
- **maintenance** — Dependency updates and CI configuration, as continuous work outside the release milestone — [#889](../../issues/889) — open
- **noise-pairing** — The pairing channel becomes TLS 1.3 with pinned keys in place of Noise, with a dedicated hardware TLS key; minimum Android 12, for the TLS exporter — [#706](../../issues/706) — blocked: waits for go-truststrap's Kotlin SDK and merges together with the desktop's change
- **device-attestation** — The transcript binds to the TLS session and the Device Attestation Key signs it; the phone's ML-DSA key, held in hardware where the chip makes one, is proven on the same connection by an RFC 9261 exported authenticator — [#706](../../issues/706) — blocked: waits for go-truststrap's Kotlin SDK and merges together with the desktop's change
- **trust-store-bootstrap** — The CA bundle is fetched by go-truststrap's Kotlin client: DANE on validated DNS answers only, SPKI-pinned TLS and HTTPS; the Noise method is removed; names are looked up over DNS over TLS by default (encrypted-name-lookup, [#860](../../issues/860), which waits for nothing) — [#706](../../issues/706) — blocked: waits for go-truststrap's Kotlin SDK

## Next

- **phone-format-algorithms** — Signatures on photos and files and the phone's certificates become composite, and files for a contact are sealed by HPKE in the hybrid form — [#758](../../issues/758) — in progress: the certificates wait for the composite certificates of go-xkms, [go-xkms issue 3946](https://github.com/automate-the-things/go-xkms/issues/3946)

## Later

- **device-tests-keep-app-state** — A device test changes only what it made itself, and resets no certificate authority, identity, key, policy or log of the installed app — [#939](../../issues/939) — open
- **public-surface-stability** — Every public surface listed with its version and guarded — [#726](../../issues/726) — blocked: waits for go-xkey's row of the same name, [go-xkey issue 315](https://github.com/automate-the-things/go-xkey/issues/315)
- **phone-vault-read** — A paired desktop reads one named entry of the phone's own vault: the phone asks each time, or not at all for an entry its user marked for that desktop — [#759](../../issues/759) — blocked: builds on password-vault-rpcs; the policy field can be built now ([plan](docs/plans/759.md))
- **vault-factor-rule** — An organization can require that a vault on the phone opens only with a key used with its PIN — [#760](../../issues/760) — blocked: builds on password-vault-rpcs; the policy fields and the check of the evidence can be built now ([plan](docs/plans/760.md))
- **key-placement** — The phone's key stores are backends: a new key goes to the most secure one that can hold it, the user can name another, and every key shows where it is — [#942](../../issues/942), [plan](docs/plans/942.md) — open; naming a store from a desktop waits for [go-xkms issue 4649](https://github.com/automate-the-things/go-xkms/issues/4649)
- **usb-live-run** — A live AOA run on a dedicated test phone — [#444](../../issues/444) — blocked: waits for the probe's USB mode, [go-xkey issue 122](https://github.com/automate-the-things/go-xkey/issues/122)
- **oidc-phone-passkey** — Documentation for signing in at an identity provider with the phone's passkey — [#453](../../issues/453) — blocked: needs a check of the hybrid flow on a phone whose system passkey provider may be changed
- **fido2-hybrid-transport** — xKey answers a desktop browser's passkey QR code itself, over Bluetooth, with no Google Play services — [#1011](../../issues/1011), [plan](docs/plans/1011.md) — open; no channel through a server (the project owner's decision, company ruling 2515)
- **oidc-phone-gated-refresh** — The desktop's refresh token sealed to a hybrid key on the phone, and opened after the user approves — [#454](../../issues/454) — blocked: waits for go-xkms `phone-key-decapsulation`
- **encrypted-name-lookup** — A certificate download looks up the server's name over DNS over TLS by default, and sends no other lookup when that fails; it waits for nothing, and play-prerelease waits for it — [#860](../../issues/860), [plan](docs/plans/706.md) — open
- **repository-cleanup** — The documents, comments, names and helpers follow the project's conventions and unused files are removed, with no change to what the app does; a deletion of a feature, a code path, a package or data needs the project owner's approval by name — [#693](../../issues/693) — open

## Future

None.

## Dependencies

- Up: none pinned (not a Go module); wire-compatible with the desktop pairing contract, `pkg/pairing` in go-xkey.
- Up: the go-xkms `local.verifyUser` wire; the desktop verifier and the pinUvAuthToken issued through it belong to go-xkms.
- Down: the xkmsd `phone` key backend in go-xkms; `xkey device *` pairing and `xkey fido2 --backend phone` in go-xkey.
