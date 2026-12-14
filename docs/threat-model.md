# Threat model: xkey-android

**The phone authenticator and companion.** xkey-android is a Kotlin implementation of xkey's pairing protocol. It:

- serves `local.*` keystore operations to the desktop;
- reaches xkmsd backends through the desktop `Bridge` with `remote.*`;
- adds an Android-only `cosign` extension;
- proves its identity with attestation v2 on a Device Attestation Key (DAK) (handbook 12).

**Status:** design-level. Code verification is owed. Issue numbers marked go-xkms# were filed against the desktop side before the go-xkey split.

## Scope

- **In scope:**
  - `Noise_XX_25519_ChaChaPoly_SHA256` with an identity-bound prologue;
  - the transports: BLE GATT, USB AOA, and TCP `:8444` (loopback `TcpHsmServer`, behind the "TCP Pairing (ADB)" toggle);
  - the JSON-RPC families `local.*`, `remote.*` and `cosign.*`;
  - the key-sharing policy;
  - `SyncEngine`;
  - attestation v2: the DAK, its genesis challenge, the fingerprint, the signed transcript, the channel binding and downgrade refusal;
  - `verifyUser` (ruling 167).
- **Out of scope:**
  - the desktop verifier internals (go-xkey);
  - xkmsd (go-xkms).

## Assets

| Asset | Notes |
|---|---|
| M1: the DAK | EC P-256, `PURPOSE_SIGN`, StrongBox preferred with TEE fallback, non-exportable. It is the phone's identity. |
| M2: Keystore and StrongBox keys created through `local.generateKey` | Hardware keys share only their public half. |
| M3: exportable symmetric keys | Software-backed; the material may be synced when it is both `exportable` and `shareable`. |
| M4: the pairing record | `DeviceFingerprint` = SHA-256 of the DAK's SPKI, held on both sides. |
| M5: the reach into xkmsd backends through `remote.*` | listKeys, sign, decrypt, deriveKey, generateKey, deleteKey, attest. |
| M6: TOTP seeds, certificates and backups moved by sync | — |

## Actors

- **Legitimate:** the phone's owner, the paired desktop (go-xkey), and xkmsd behind the Bridge.
- **Adversaries:**
  - an attacker in BLE range;
  - a hostile USB host (a charging kiosk);
  - a hostile app on the same phone (it reaches loopback `:8444` when the toggle is on);
  - a rooted or unlocked phone;
  - a stolen phone;
  - a desktop-side attacker who replays a pairing;
  - **a compromised phone** that uses `remote.*` to reach xkmsd keys.

## Trust boundaries

1. **Radio and cable**: BLE, USB AOA and TCP carry Noise_XX frames (2-byte length prefix, 65535 cap).
2. **App to Keystore or StrongBox** (the TEE or secure element).
3. **Phone to desktop Bridge to xkmsd**: `remote.*` crosses two boundaries.
4. **Other apps on the phone to the loopback server.**

## Entry points

- The BLE GATT service.
- The USB accessory.
- TCP `:8444`.
- The pairing UI (QR code).
- Each JSON-RPC method.
- The `cosign.request` handler.
- Restoring a backup.

## Threats

| ID | STRIDE | Threat | Existing control (design) | Gap / question | Risk |
|---|---|---|---|---|---|
| XA-1 | S | **GUI pairing makes no attestation.** `PhoneService.Pair` writes no fingerprint, so a GUI-paired phone has no identity binding. | The GUI enforces liveness on connect. | **go-xkms#131:** an attacker device that pairs through the GUI is trusted with no hardware proof. | H |
| XA-2 | S | **An imported key passes as the DAK.** The TEE-enforced `Origin` and `Purpose` are not checked. | Chain to an Android hardware root; `MinSecurityLevel = TrustedEnvironment`. | **go-xkms#132:** a key imported into the secure hardware cannot be told from one generated there, which weakens "the key never left". | M |
| XA-3 | T | **Three hand-maintained mirrors of `devices.yaml`.** | — | **go-xkms#130 (b):** the CLI record, the GUI config mirror and the GUI view model can disagree on the binding the verifier reads. | M |
| XA-4 | S | **Relay inside one static key pair.** The channel binding is derived from the static keys and the prologue, not the Noise handshake hash (go-truststrap#22 exposes no accessor). | Nonce, purpose, fingerprint and domain in the signed transcript. | Two concurrent sessions on the same static pair share the binding (the residual recorded in handbook 12). A party holding the desktop static key could relay a phone's attestation into a parallel session. Close this when truststrap exposes `ChannelBinding()`. | M |
| XA-5 | E | **A rooted phone or unlocked bootloader.** | The verifier requires `RootOfTrust`, a **locked** bootloader and a **verified** boot state, and enforces their presence because the SDK passes when the field is absent. | Good. The verifier's set of trusted Android roots and how it tracks revocation (the Google attestation CRL). | L |
| XA-6 | T | **Downgrade to protocol v1.** | Refused in both directions (`ErrAttestProtocolDowngrade`). | Good. | L |
| XA-7 | S | **A hostile local app reaches `:8444`** when the ADB toggle is on. | Loopback only; behind a toggle; the Noise_XX handshake. | Noise_XX authenticates the static keys, but the pairing flow decides whom to trust: make sure the TCP path cannot start a *new* pairing without on-screen confirmation. Turn the toggle off when the app restarts, and in release builds. | M |
| XA-8 | S | **BLE pairing in range, or a hostile USB host.** | Noise_XX with an identity-bound prologue; QR pairing. | QR out-of-band authentication covers first pairing. Check that reconnect never falls back to an unauthenticated mode, and that AOA accessory filters are strict. | M |
| XA-9 | E | **A compromised phone uses `remote.*`** to sign, decrypt or delete keys in xkmsd. | The desktop Bridge. | What authorises each `remote.*` call on the desktop side: per-call presence, scope or rate limits. `deleteKey` and `generateKey` from a phone need policy. The phone is a second device, not a root of authority. | H |
| XA-10 | I | **Exportable symmetric keys synced** from the phone (software-backed). | Only when both `exportable` and `shareable`; asymmetric export refused. | The material exists outside the TEE. Label such keys as software keys in the UI and in xkms policy. | M |
| XA-11 | E | **`verifyUser` has no wire definition.** | Ruling 167: a dedicated Keystore key with `setUserAuthenticationRequired(true)`. | **xkey-android#13:** until it lands, "user verified" cannot be proved to the desktop. | M |
| XA-12 | E | **`cosign` extension** (Android-only, outside the desktop contract). | — | It is not covered by the desktop contract tests. Define who can request a co-signature and what the phone displays before it signs. | M |
| XA-13 | I | **Stolen phone.** | Keystore keys; StrongBox. | Keys that do not require authentication can be used while the phone is unlocked. Require user authentication for `sign` and `decrypt` on high-value keys. | M |
| XA-14 | D | **Oversized or malformed frames.** | 65535 cap. | Fuzz the JSON-RPC parser. | L |

## Related register and boundary items

- **Open issues:** go-xkms#130, #131, #132; xkey-android#13; go-truststrap#22.
- **Rulings:** ruling 167. No register item is open against xkey-android itself.
- **Missing phone initiators:** `remote.getTCGCSRIDevID`, `remote.activateCredential` and `remote.getAttestationQuote` have desktop responders but no Android initiator.

## Recommendations (InfoSec proposes; Software applies)

1. **Close #131:** the GUI pairing must run the same attestation as the CLI. Until it does, mark GUI pairings as unattested and deny them `remote.*` (XA-1, XA-9).
2. **Close #132:** check `Origin = GENERATED` and `Purpose` in the attestation extension.
3. **One source for `devices.yaml`** (#130): generate the mirrors, or read through one type.
4. **Desktop-side policy for `remote.*`:** destructive and signing calls require presence on the desktop, or a per-key allowlist for the phone.
5. **Make the TCP `:8444` toggle debug-only** in release builds.
6. **Switch the channel binding to the handshake hash** once go-truststrap#22 lands.

## Code verification owed

- [ ] The TCP `:8444` path cannot start a new pairing unattended (XA-7).
- [ ] The Bridge's authorisation of `remote.*` (XA-9).
- [ ] The `cosign` handler and its display (XA-12).
- [ ] Keystore key specs: which keys set `setUserAuthenticationRequired` (XA-13).

## Basis, method and common threats

### Basis and limits

- **What the models rest on.** They were built from the handbook (`../handbook/software/docs/` 00–23, and mostly 01, 04, 05, 07, 08, 10, 12, 15, 16, 17, 18, 22, 23) and from this repository's register.md. Each statement cites its section and register item (IS-n) or boundary-violation item (V-n, from handbook 18).
- **These models are design-level:** they were built from the design documents, not from a read of the source code. Each ends with a list of code verification still owed.
- **No secret values appear in any model.** Paths, shapes and evidence only.
- **Unconfirmed items stay here.** A threat in a model is a hypothesis until it is verified. Only a confirmed exposure goes into `register.md`, with a severity, an owner and a fix.

### Method

- **Decomposition.** For each model: the assets, the actors, the trust boundaries (handbook 04 §nesting: TP ⊃ quicbaas ⊃ xkms ⊃ qrdb ⊃ quicraft) and the entry points.
- **Threats.** STRIDE per boundary crossing and per entry point. Each threat names its existing control (as the design states it), its gap, and a risk rating.
- **Risk rating.** Impact × likelihood at the project's current stage (alpha, not yet exposed to customers unless stated):
  - **H**: key or tenant-data compromise, or a cross-tenant break, reachable by a realistic actor;
  - **M**: needs an insider, a prior foothold or an unusual configuration, or a lower-impact break;
  - **L**: defence in depth, or hygiene.
- **Recommendations** prefer go-enclave (in-memory material), go-xkms (keys and certificates), go-quicbaas (credentials resolved at use time) and go-trusted-platform (attestation decides who receives what), per `handbook/software/conventions/dogfooding.md`.

### Threats common to every model

These hold for all ten models and are not repeated in each one.

| ID | Threat | Evidence | Risk |
|---|---|---|---|
| C-1 | **Release tampering.** Releases are unsigned and replaceable, and a release tag has been moved once already. A consumer pinned by tag can receive different code. | IS-14 (go-xkms), IS-43 (go-qrdb) | H |
| C-2 | **Unsigned history on main.** The signatures rule was removed from the P1 rulesets, and one ruleset requires no signed commits. A forged or unsigned commit is not stopped at merge. | IS-44, IS-68 | M |
| C-3 | **Review gate not enforced.** A required check that the ruleset does not require can be bypassed by merge. | IS-65 (go-enclave). Check every P1 ruleset the same way. | M |
| C-4 | **Rewritten or hidden history still served.** Old lineages, blobs included, are still fetchable by SHA from GitHub, and fold refs sit outside the branch view. Secrets removed by a rewrite remain public. | IS-16, IS-61, IS-19 | M |
| C-5 | **CI host trust.** Host-local caches and shared builders written by PR jobs and read by main, and build entitlements on the host. | IS-60, IS-24 | M |
| C-6 | **Agentic SDLC injection.** Lane briefs and self-check lists can quote text from fork PRs and review titles, so a crafted title becomes an instruction to a coding agent. | N-7 and its addendum (report.md, relayed to Software) | M |
| C-7 | **Dependency vulnerabilities and private modules.** Known-vulnerable modules, and builds that need private modules (reproducibility and exposure). | IS-56 (mcp-go SSRF), IS-26 | M |
| C-8 | **Duplicated security primitives.** Parallel transports, storage engines, locked memory and SPKI-pin copies outside their owning project mean a fix in the owner does not reach the copy. | V23, V27, V31, V33, V41 (handbook 18) | M |
| C-9 | **FIPS posture drift.** FIPS is activated at runtime (handbook 04 FIPS ruling 1), so a non-FIPS curve or KDF can be selected silently when activation is missing. | handbook 04 rulings 1–8 | L |
