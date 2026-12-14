# xkey-android threat model

xkey-android is a phone authenticator and companion for go-xkey. It:

- serves keystore operations from the phone to a paired desktop (`local.*`);
- reaches go-xkms keys through the desktop's bridge (`remote.*`);
- adds a co-signing extension (`cosign.*`);
- proves its identity with hardware attestation from a Device Attestation Key (DAK).

This threat model is built from the product design. It covers the app as its users install and use it. A control marked **planned** is part of the design; do not rely on it until the release notes for your version say it is available.

## Security properties the product provides

- **A hardware-bound phone identity.**
  - The DAK is an EC P-256 signing key, generated in StrongBox where available, otherwise in the TEE.
  - It is non-exportable.
  - The desktop records the SHA-256 of its public key as the phone's fingerprint.
- **Attestation bound to the session.** Attestation v2 signs a transcript that carries a nonce, the purpose, the fingerprint and the domain, bound to the session. Downgrade to an older protocol is refused in both directions.
- **Verified device state.** The desktop verifier requires a hardware root of trust, a locked bootloader and a verified boot state. A missing field counts as a failure.
- **Encrypted transports.**
  - Every transport (BLE, USB and loopback TCP) carries `Noise_XX_25519_ChaChaPoly_SHA256` with an identity-bound prologue.
  - First pairing is authenticated out of band with a QR code.
- **Hardware keys stay in hardware.** Keys generated in Keystore or StrongBox share only their public half.
- **A sharing policy.** Only a symmetric key marked both exportable and shareable can be synced. Export of asymmetric keys is refused.
- **Bounded frames.** Frames carry a length prefix and are capped at 65,535 bytes.

## Scope

### Deployment models

- An Android phone paired with one or more desktops running go-xkey.
- Transports:
  - BLE GATT;
  - USB accessory mode;
  - a loopback TCP server on port 8444, behind a developer toggle that is off by default.

### Assets

| Asset | Notes |
|---|---|
| The DAK | The phone's identity. |
| Keystore and StrongBox keys | — |
| Exportable symmetric keys | They are software-backed. |
| The pairing record | The fingerprint, held on both sides. |
| Reach into go-xkms through `remote.*` | List keys, sign, decrypt, derive, generate, delete, attest. |
| Synced data | TOTP seeds, certificates, backups. |

### Actors

- **Legitimate:** the phone's owner, the paired desktop, and go-xkms behind the desktop bridge.
- **Adversaries:**
  - an attacker in BLE range;
  - a hostile USB host, such as a charging kiosk;
  - a hostile app on the same phone;
  - a rooted phone, or one with an unlocked bootloader;
  - a thief of the phone;
  - an attacker who replays a pairing;
  - a compromised phone that tries to use go-xkms keys.

### Trust boundaries

1. **Radio and cable:** BLE, USB and TCP carry Noise_XX frames.
2. **The app to Keystore or StrongBox.**
3. **The phone to the desktop bridge to go-xkms.**
4. **Other apps on the phone to the loopback server.**

### Entry points

- The BLE GATT service.
- The USB accessory.
- TCP port 8444, when the toggle is on.
- The pairing screen and its QR code.
- Each JSON-RPC method.
- Co-signing requests.
- Backup restore.

## Threats

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Spoofing | A device pairs without proving that it is genuine hardware. | Attested pairing (attestation v2) records the DAK fingerprint. **Planned:** every pairing path runs attestation, and any pairing that has not attested is refused `remote.*` operations. | A pairing that has not completed attestation carries no hardware binding. | Use the attested pairing flow, and compare the fingerprint shown on both screens. |
| T2 | Spoofing | A key imported into secure hardware is presented as the DAK. | The chain must lead to an Android hardware root, at TEE level or above. **Planned:** the verifier checks that the key's origin is "generated" and that its purpose matches. | — | None. |
| T3 | Spoofing | An attestation is relayed into a parallel session that uses the same static keys. | The signed transcript carries a nonce, the purpose, the fingerprint and the domain. **Planned:** the binding is taken from the Noise handshake hash. | Until then, a party that holds the desktop's static key could relay an attestation into a concurrent session. | Protect the desktop's pairing key, which go-xkey keeps under its barrier. |
| T4 | Elevation of privilege | A rooted phone, or one with an unlocked bootloader, poses as trusted. | The verifier requires a hardware root of trust, a locked bootloader and a verified boot state. **Planned:** revocation of attestation roots and keys is tracked. | A vulnerability in the device's own TEE or StrongBox is outside the app's control. | Keep phones on supported, patched Android releases. |
| T5 | Tampering | The protocol is downgraded to an older version. | Downgrade is refused in both directions. | — | None. |
| T6 | Spoofing | A hostile app on the phone uses the loopback TCP server. | Loopback only, behind a toggle that is off by default, and protected by the Noise_XX handshake. **Planned:** a new pairing over TCP needs on-screen confirmation; the toggle resets when the app restarts and is unavailable in release builds. | — | Leave the TCP toggle off unless you are debugging. |
| T7 | Spoofing | An attacker in BLE range, or a hostile USB host, tries to pair or connect. | Noise_XX with an identity-bound prologue, and out-of-band QR pairing. **Planned:** strict filters on USB accessories, and no fallback to an unauthenticated mode on reconnect. | — | Do not accept USB connections from untrusted hosts. |
| T8 | Elevation of privilege | A compromised phone uses `remote.*` to sign, decrypt or delete keys in go-xkms. | Every `remote.*` call goes through the desktop bridge and is authorised by go-xkms key policy. **Planned:** desktop-side policy that requires presence, or a per-key allowlist, for signing and destructive calls from a phone. | The phone is a second device, not a root of authority. | Limit which keys a paired phone may use, and remove the pairing of any lost phone. |
| T9 | Information disclosure | Exportable symmetric keys exist outside secure hardware. | Sync requires a key to be both exportable and shareable, and asymmetric export is refused. **Planned:** such keys are labelled as software keys in the app and in key policy. | — | Use non-exportable keys for high-value material. |
| T10 | Spoofing | The desktop cannot prove that the user, not just the phone, approved an operation. | **Planned:** user verification through a dedicated Keystore key that requires user authentication. | — | None. |
| T11 | Elevation of privilege | A co-signing request gets a signature the user did not intend. | **Planned:** a policy on who may request a co-signature, and a display of exactly what will be signed. | — | Approve co-signing only for content you can see. |
| T12 | Information disclosure | A stolen phone is used while it is unlocked. | Keystore and StrongBox keys, protected by the lock screen. | Keys that do not require user authentication can be used while the phone is unlocked. | Require user authentication on high-value keys. Use a strong screen lock. Remove a lost phone's pairing on the desktop. |
| T13 | Denial of service | Oversized or malformed frames are sent. | A cap of 65,535 bytes per frame. **Planned:** a fuzzed JSON-RPC parser. | — | None. |

## Out of scope

- The internals of the desktop verifier (go-xkey) and of the key service (go-xkms).
- Vulnerabilities in Android, the TEE or StrongBox, and in the hardware root of trust.
- The build and release process of the app.
