# xkey-android roadmap

> **Status: REFERENCE** · Owner: xkey-android maintainers · Last verified: 2026-12-23
> Changes are proposed by docs-only PR. Every item names its feature in [docs/SPEC.md](docs/SPEC.md), and the two agree.

## Mission

Android phone-as-HSM companion to go-xkms: a Kotlin app whose keys stay in Android Keystore, StrongBox when available.
Serves as the xkmsd `phone` key backend behind `xkey device pair` and `xkey fido2 --backend phone`.
Wire-coupled to go-xkms through the pairing contract (Noise-XX + JSON-RPC), not a Go import.

## Milestones

- [Dev complete](../../milestone/23) — target kind RC — due 2026-11-16

## Complete

- **noise-pairing** — Noise-XX responder with identity exchange and JSON-RPC base methods — as built, no closing issue — done
- **ble-transport** — GATT peripheral with 7-byte fragment framing — as built, no closing issue — done
- **usb-transport** — USB accessory with 2-byte length framing — as built, no closing issue — done
- **tcp-pairing** — loopback `:8444` server behind the Settings toggle — as built, no closing issue — done
- **device-attestation** — pairing fingerprint bound to the attested key's SPKI — [#2](../../issues/2) — done
- **device-attestation** — DAK rotation surface decided — [#4](../../issues/4) — done
- **device-attestation** — unused `generateKeyWithAttestationChallenge` removed — [#5](../../issues/5) — done
- **hardware-backed-keys** — `local.*` crypto in Keystore, StrongBox preferred — as built, no closing issue — done
- **exportable-symmetric-keys** — software-backed shareable symmetric keys — as built, no closing issue — done
- **key-sharing** — per-key, per-peer sharing policies — as built, no closing issue — done
- **user-verification** — biometric auth mode, UV policy and session duration — as built, no closing issue — done
- **pin** — `local.pin*` over every transport — as built, no closing issue — done
- **piv** — `local.piv*` and `remote.piv*` — as built, no closing issue — done
- **oath** — `local.oath*` with TOTP matching the desktop — as built, no closing issue — done
- **passkey-provider** — Credential Provider service, proven against the go-xkms RP — as built, no closing issue — done
- **store-sync** — one `SyncEngine` for trust store, OATH and passwords — as built, no closing issue — done
- **desktop-backup-store** — `local.createBackup` and `local.restoreBackup` round-trip — as built, no closing issue — done
- **remote-key-access** — `remote.*` to xkmsd backends through the desktop bridge — as built, no closing issue — done
- **trust-store-bootstrap** — CA bundle fetch and IDevID verification — as built, no closing issue — done
- **certificate-authority** — local X.509 CA by profile — as built, no closing issue — done
- **password-vault** — phone password store synced through `syncPasswords` — as built, no closing issue — done
- **contacts** — recipient public keys — as built, no closing issue — done
- **file-operations** — Share-sheet sign, verify, encrypt, decrypt — as built, no closing issue — done
- **media-signing** — automatic signing of new photos and videos — as built, no closing issue — done
- **co-signing** — multi-party media signing by QR exchange, and `cosign.request` answered for a paired device — as built, no closing issue — done
- **verified-media-viewer** — media with one coloured row per signer giving its verification result — as built, no closing issue — done
- **audit-log** — security events in Room with an audit screen — as built, no closing issue — done
- **release-signing** — release builds signed from credentials outside version control — as built, no closing issue — done
- **phone-initiated-pairing** — phone-initiated attestation and pairing SAS display ([go-xkms#1306](../../../go-xkms/issues/1306)) — [#14](../../issues/14), PR #42 — done
- **request-generation-echo** — pairing responses echo per-request generation — [#10](../../issues/10), PR #42 — done
- **remote-backup-password** — password sent on remote backup create and restore ([go-xkms#690](../../../go-xkms/issues/690)) — [#11](../../issues/11), PR #61 — done
- **fido2-built-in-uv** — biometric-gated verify-user RPC for FIDO2 built-in UV ([go-xkms#1716](../../../go-xkms/pulls/1716)) — [#13](../../issues/13) — done
- **protected-memory** — Noise static, ephemeral and session keys zeroed with `fill(0)`, documented as best-effort hygiene on the managed heap — [#6](../../issues/6), PR #46 — done
- **app-lock** — L1: app lock with idle timeout, screen-off lock, Lock action and tile — [docs/app-lock/](docs/app-lock/), [#455](../../issues/455), PR #489 — done
- **app-lock-memory-wipe** — L2: nothing secret shown while locked, in-memory secrets wiped on lock, `FLAG_SECURE` on secret screens, desktop reads of stored secrets refused while locked — [docs/app-lock/](docs/app-lock/), [#456](../../issues/456), PR #486 — done
- **policy-carriers** — E4: managed configuration and user import — [docs/enterprise-policy/](docs/enterprise-policy/), [#449](../../issues/449), PR #553 — done
- **enterprise-policy-store** — E3: verify, pin, anti-rollback and apply the locks — [docs/enterprise-policy/](docs/enterprise-policy/), [#448](../../issues/448), PR #568 — done
- **policy-desktop-push** — E5: signed policy pushed from a paired desktop — [docs/enterprise-policy/](docs/enterprise-policy/), [#450](../../issues/450), PR #552 — done
- **tcp-adb-gate** — T1: TCP pairing server stopped while USB debugging is off; default stays off — [docs/enterprise-policy/](docs/enterprise-policy/), [#441](../../issues/441), PR #495 — done
- **app-seal** — L3: seal state and unseal with the device credential — [docs/app-lock/](docs/app-lock/), [#457](../../issues/457), PR #496 — done
- **app-lock-policy** — L4: lock and seal policy fields — [docs/app-lock/](docs/app-lock/), [#458](../../issues/458), PR #532, PR #545, PR #569 — done
- **key-algorithm-parity** — PIV RSA 3072/4096, `keySizeBits` on `local.generateKey`, P-521, RSA 3072, AES-192 and HMAC-SHA384 in Key Management, and the matching capabilities list; post-quantum keys are the pqc-keys row — [#333](../../issues/333), PR #336, PR #436 — done
- **pqc-keys** — post-quantum ML-DSA-44/65/87 signing keys, software-held (wrapped by a Keystore key) or Android Keystore hardware-backed, over `local.generateKey`, `local.sign`, `local.getPublicKey`, `local.deleteKey`, `local.getCapabilities`, `local.piv*` and the Key Management and PIV dialogs; ML-KEM out of scope — [#338](../../issues/338), PR #339, PR #387, PR #420 — done
- **ed25519-keys** — Ed25519 general keys in Android Keystore from API 33 (`EdDSA`); legacy software Ed25519 keys listed, refused for signing and deletable — [#390](../../issues/390), PR #400, PR #411 — done

Release-readiness checklist for [Dev complete](../../milestone/23), done; none of these is a SPEC.md feature:

- [x] `docs/` scrubbed for spec review — [#26](../../issues/26) — done
- [x] SPEC.md feature names in kebab-case — [#32](../../issues/32) — done
- [x] ROADMAP.md items in one item form — [#33](../../issues/33) — done
- [x] `docs/` files moved into feature folders — [#34](../../issues/34) — done
- [x] devcontainer image with JetBrains JDK 21 and the pinned Android platform and build-tools — [#35](../../issues/35) — done
- [x] CI Gate job on the `ci-gate` runners — [#36](../../issues/36) — done
- [x] test-suite audit — [#84](../../issues/84), PR #116 — done
- [x] trivy flags of the lz4-java CVE in the integration image on main — [#98](../../issues/98) — done
- [x] plain technical text in comments and docs — [#103](../../issues/103), PR #112, PR #117 — done
- [x] image build downloads retried on transient errors — [#109](../../issues/109), PR #110 — done
- [x] one preflight job for the changed-files detection and the architecture gates — [#114](../../issues/114), PR #115 — done

## Now

- **argon2-bouncycastle** — PIN and vault Argon2 through Bouncy Castle, without `org.signal:argon2` (GPL-3.0); existing PIN hashes and vaults verify unchanged; first priority — [#648](../../issues/648) — in progress: built and unit tested, device timings left
- **fido2-phone-backend** — CTAP2 over BLE for `xkey fido2 --backend phone`; `local.listFido2Credentials` and `local.signFido2Assertion` over the paired Noise session ship today — [#281](../../issues/281) — in progress: CTAP2 over BLE built and unit tested, `Ctap2KeystoreRoundTripTest` passed on a device; the check against a CTAP2 BLE client and `xkey fido2 --backend phone` left
- **maintenance** — standing row for dependency updates and CI configuration; never gates a release — [#317](../../issues/317)
- **trusted-computing-enrollment** — Android initiators for the TCG IDevID, credential-activation, quote and certificate-storage methods of the go-xkms pairing wire contract — [docs/trusted-computing-enrollment/](docs/trusted-computing-enrollment/), [#459](../../issues/459), PR #595 — in progress: built and tested against a software TPM fixture, proof against a real TPM left
- **password-vault-rpcs** — password store and seal store RPCs handled; the desktop-sent `Password*`/`SealStore*` handlers shipped in PR #42 (#12); the USB PasswordVault verbs wait on go-xkms serving them — [#55](../../issues/55), PR #574, PR #575 — in progress
- **signed-policy-envelope** — E1: signed security-officer policy file (ES256, serial, `phone_*` fields) — [docs/enterprise-policy/](docs/enterprise-policy/), [#446](../../issues/446), PR #502 — in progress: parsed and verified here, desktop side left
- **policy-golden-fixture** — E2: shared golden policy fixture parsed on both sides — [docs/enterprise-policy/](docs/enterprise-policy/), [#447](../../issues/447), PR #542 — in progress: parsed here, desktop side left (open issue [#446](../../issues/446))
- **oidc-phone-dpop-key** — O3: StrongBox DPoP key on the phone for refresh-time proofs — [docs/oidc/](docs/oidc/), [#453](../../issues/453), PR #504 — in progress: the proof input check is built and not called yet; depends on the desktop project's DPoP signer change (O2)
- **docs-match-main** — the SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides describe what main does today; [Dev complete](../../milestone/23) — [#666](../../issues/666) — planned

## Next

None.

## Planned

Work on these begins only after the testing of the current work above is complete. In order. What the phone side already has is in [docs/SPEC.md](docs/SPEC.md).

- **desktop-tcp-opt-in** — T2: desktop relay and TCP transport explicitly opt-in, with a policy lock — [docs/enterprise-policy/](docs/enterprise-policy/), [#442](../../issues/442) — planned: desktop side
- **usb-host-probe** — U1: USB mode of the desktop conformance probe and a udev rule for the AOA IDs — [docs/enterprise-policy/](docs/enterprise-policy/), [#443](../../issues/443) — planned: desktop side
- **usb-live-run** — U2: live AOA run on a dedicated test phone — [docs/enterprise-policy/](docs/enterprise-policy/), [#444](../../issues/444) — planned: needs U1
- **usb-desktop-scheme** — U3: `usb://` scheme in the desktop CLI for the store methods — [docs/enterprise-policy/](docs/enterprise-policy/), [#445](../../issues/445) — planned: phone side built, the desktop's `usb://` scheme and a live check left
- **oidc-phone-passkey** — O1: identity-provider sign-in with the phone's passkey, documentation — [docs/oidc/](docs/oidc/), [#451](../../issues/451), open issue [#453](../../issues/453) — planned
- **oidc-dpop-signer** — O2: DPoP proofs through a generic signer, TPM DPoP key on the desktop — [docs/oidc/](docs/oidc/), [#452](../../issues/452) — planned: depends on the desktop project's DPoP signer change
- **oidc-phone-gated-refresh** — O4: optional refresh token wrapped to a phone key — [docs/oidc/](docs/oidc/), [#454](../../issues/454) — planned: on demand only
- **continual-attestation** — the phone answers a server's attestation challenge, carried by the paired desktop, at every interval the server states — [#663](../../issues/663) — planned

## Later

- **sbom** — signed CycloneDX SBOM per released artifact; licence check on every PR against `docs/licence-allowlist` — [#650](../../issues/650) — planned
- **play-prerelease** — signed App Bundle from the release workflow, versionCode from the release, Play target API, store listing, data-safety and privacy policy drafts, owner checklist; nothing uploaded by an agent — [#655](../../issues/655) — planned
- nightly CI run — [#91](../../issues/91) — runs every night from `.github/workflows/nightly.yml`; not a SPEC.md feature

## Future

None.

## Dependencies

- Up: none pinned (not a Go module); wire-compatible with the go-xkms pairing contract, `go-xkms/xkey/pkg/pairing`.
- Up: go-xkms `local.verifyUser` wire (go-xkms#1716, main 109f9c16f); the desktop verifier and pinUvAuthToken via UV are go-xkms's.
- Down: go-xkms xkmsd `phone` key backend, `xkey device *` pairing and `xkey fido2 --backend phone`.
