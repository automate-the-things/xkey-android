# xkey-android threat model

> **Status: REFERENCE** · Scope: the assets, actors, entry points and threats of the phone app · Last verified: 2026-12-31

xkey-android is a phone authenticator and companion for go-xkey. It:

- serves keystore operations from the phone to a paired desktop (`local.*`);
- reaches go-xkms keys through the desktop's bridge (`remote.*`);
- adds a co-signing extension (`cosign.*`);
- proves its identity with hardware attestation from a Device Attestation Key (DAK).

This threat model describes the product design. The release notes for your version list the controls it contains. It covers the app as its users install and use it.

## Security properties the product provides

- **A hardware-bound phone identity.**
  - The DAK is an EC P-256 signing key, generated in StrongBox where available, otherwise in the TEE.
  - It is non-exportable.
  - The desktop records the SHA-256 of its public key as the phone's fingerprint.
- **Attestation bound to the paired keys.** Attestation v2 signs a transcript with a fresh nonce, bound to the paired keys. Downgrade to an older protocol is refused in both directions.
- **Verified device state.** The desktop verifier requires a hardware root of trust, a locked bootloader and a verified boot state. A missing field counts as a failure.
- **Encrypted transports.**
  - Every transport (BLE, USB and loopback TCP) carries a Noise channel, `Noise_XX_25519_ChaChaPoly_SHA256`: X25519 for the key exchange and ChaCha20-Poly1305 for the encryption.
  - Neither X25519 nor ChaCha20-Poly1305 is FIPS-approved.
  - Once a paired desktop has attested the phone, the handshake prologue is bound to both identities.
  - First pairing is authenticated out of band by comparing a short authentication string (`NNNN-NNNN-NNNN`) shown on the phone and the desktop.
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
| Keystore and StrongBox keys | They are non-exportable. |
| Exportable symmetric keys | They are software-backed. |
| PINs and vault passphrases | The app stores a hash or a wrapped key, never the PIN or passphrase. While one is entered it is in the app's memory. |
| Software ML-DSA keys | They are non-exportable. The app signs with them in software and stores them sealed under Keystore keys. |
| The pairing record | The fingerprint, held on both sides. |
| Reach into go-xkms through `remote.*` | List keys, sign, verify, encrypt, decrypt, derive, generate, delete, attest, share keys, and list and sign with PIV slots. |
| Synced data | TOTP seeds, certificates, passwords, backups. |
| The pinned security officer (SO) key | It decides which enterprise policy the phone accepts. A policy signed by the pinned key can name the next one (`next_so_key_spki`). |
| The stored enterprise policy | The policy in force and its serial, sealed under a Keystore key. |

### Actors

- **Legitimate:**
  - the phone's owner;
  - the paired desktop, and go-xkms behind the desktop bridge;
  - the security officer who signs the [enterprise policy](enterprise-policy/architecture.md);
  - the organization's device management, which is a trust root for the pinned SO key.
- **Adversaries:**
  - an attacker in BLE range;
  - a hostile USB host, such as a charging kiosk;
  - a hostile app on the same phone;
  - a rooted phone, or one with an unlocked bootloader;
  - a thief of the phone;
  - an attacker who replays a pairing;
  - a compromised phone that tries to use go-xkms keys;
  - a compromised paired desktop;
  - someone who delivers a forged or an old enterprise policy.

### Trust boundaries

1. **Radio and cable:** BLE, USB and TCP carry Noise_XX frames.
2. **The app to Keystore or StrongBox.**
3. **The phone to the desktop bridge to go-xkms.**
4. **Other apps on the phone to the loopback server.**
5. **The carriers of an enterprise policy to the app:** device management, a file or QR code, and a paired desktop.

### Entry points

- The BLE GATT service.
- The FIDO2 (CTAP2) BLE GATT service, which needs a bonded, encrypted link.
- The USB accessory.
- TCP port 8444, when the toggle is on.
- The pairing confirmation dialog (`pairing.confirm`).
- Each JSON-RPC method.
- Co-signing requests.
- Backup restore.
- Managed configuration from the organization's device management.
- Import of an enterprise policy from a file or a QR code.
- Push of an enterprise policy from a paired desktop (`local.setPolicy`).
- The Android Credential Manager provider, for passkey requests from apps on the phone.
- Files that other apps share to the app or open in it.

## Threats

T11 is not in the table: the number was withdrawn and is not used again.

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Spoofing | A device pairs without proving that it is genuine hardware. | Attested pairing (attestation v2) records the DAK fingerprint. | The desktop asks for the attestation. A desktop that does not ask pairs without this proof. | Use the attested pairing flow, and compare the short authentication string shown on the phone and on the desktop. |
| T2 | Spoofing | A key imported into secure hardware is presented as the DAK. | The chain must lead to an Android hardware root, at TEE level or above. | The proof is as strong as the phone's secure hardware; see T4. | None. |
| T3 | Spoofing | An attestation is relayed into a parallel session that uses the same static keys. | The signed transcript carries a nonce, the purpose, the fingerprint, the domain and a channel binding, which is a hash over both static keys and the handshake prologue. | Whoever holds the desktop's pairing key can connect as that desktop. | Protect the desktop's pairing key, which go-xkey keeps under its barrier. |
| T4 | Elevation of privilege | A rooted phone, or one with an unlocked bootloader, poses as trusted. | The verifier requires a hardware root of trust, a locked bootloader and a verified boot state. | A vulnerability in the device's own TEE or StrongBox is outside the app's control. | Keep phones on supported, patched Android releases. |
| T5 | Tampering | The protocol is downgraded to an older version. | Downgrade is refused in both directions. | An older desktop that skips the identity step still connects, without the identity-bound prologue. | None. |
| T6 | Spoofing | A hostile app on the phone uses the loopback TCP server. | Loopback only, behind a toggle that is off by default. The server runs only while USB debugging is on, and is protected by the Noise_XX handshake. | While the toggle and USB debugging are on, any app on the phone can connect and ask to pair. | Leave the TCP toggle off unless you are debugging. |
| T7 | Spoofing | An attacker in BLE range, or a hostile USB host, tries to pair or connect. | Noise_XX, and out-of-band pairing by comparing the short authentication string. A desktop that is not paired can only ask to pair. The prologue is identity-bound once a paired desktop has attested the phone. | A user who approves without comparing the codes can pair an attacker. | Do not accept USB connections from untrusted hosts. |
| T8 | Elevation of privilege | A compromised phone uses `remote.*` to sign, decrypt or delete keys in go-xkms. | Every `remote.*` call goes through the desktop bridge and is authorised by go-xkms key policy. | The phone is a second device, not a root of authority. | Limit which keys a paired phone may use, and remove the pairing of any lost phone. |
| T9 | Information disclosure | Exportable symmetric keys exist outside secure hardware. | Sync requires a key to be both exportable and shareable, and asymmetric export is refused. | The app uses these keys in software, and a synced key also exists on the desktop. | Use non-exportable keys for high-value material. |
| T10 | Spoofing | The desktop cannot prove that the user, not just the phone, approved an operation. | User verification through a dedicated Keystore key that requires user authentication. | With user verification turned off in the settings, some operations run without a check. A signature made that way is not reported as verified. | None. |
| T12 | Information disclosure | A stolen phone is used while it is unlocked. | Keystore and StrongBox keys, protected by the lock screen. | Keys that do not require user authentication can be used while the phone is unlocked. | Require user authentication on high-value keys. Use a strong screen lock. Remove a lost phone's pairing on the desktop. |
| T13 | Denial of service | Oversized or malformed frames are sent. | A cap of 65,535 bytes per frame. On USB and TCP, a handshake that takes more than 10 seconds is ended. | The TCP server takes one connection at a time, so a peer can hold it until a deadline ends the connection. | None. |
| T14 | Spoofing | A forged enterprise policy reaches the phone. | On every route, the phone accepts only a policy whose ES256 signature verifies under the pinned SO key. A file or QR import brings no key and is refused while none is pinned. | Without a managed `so_key_pin`, the phone trusts the key that comes with the first policy. | Set `so_key_pin` through managed configuration before the first policy. |
| T15 | Tampering | The phone is rolled back to an older enterprise policy. | A policy needs a higher serial than the stored one. The stored policy is sealed with AES-256-GCM under a Keystore key. If it cannot be read, the strictest values apply. | A policy already applied stays in force after it expires. Wiping the app removes the policy, and also destroys the app's Keystore keys. | Give each new policy a higher serial. |
| T16 | Elevation of privilege | The pinned SO key is replaced through a managed configuration. | The new key must match `so_key_pin`, and must come with a policy that it signs and that has a higher serial. The replacement is recorded in the audit log. | The organization's device management is a trust root: whoever controls it can replace the key and set the policy. | Protect the device management account, and review the audit log. |
| T17 | Tampering | A tampered or foreign backup is restored to the desktop. | The desktop refuses a wrong password or a damaged backup. The phone never decrypts a backup and applies none to its own data. The restore dialog says whether the desktop lists the chosen backup. | The phone cannot tell what a backup holds or whether it was changed. | Use a strong backup password. Read what the restore dialog says about the backup before you restore it. |
| T18 | Spoofing | A desktop asks the phone to co-sign something other than what the user is shown. | Only a paired desktop can ask, and only for a `signing` key and a whole digest. Every request needs a biometric approval, and the approved key must be the one that signs. | The prompt names the first 8 hex characters of the hash, not the content. The user vouches for the hash that was sent. | Approve only a co-signing request that you started and expect. |
| T19 | Elevation of privilege | A compromised paired desktop uses the phone's keys to sign or decrypt. | Non-exportable keys stay on the phone. FIDO2 assertions, user verification and co-signing ask the user every time. Opening a key to all desktops needs an approval. The audit log records signing and decryption requests. | While it is paired, the desktop can use a key that needs no approval without asking the user. | Require user authentication on high-value keys. Review the audit log, and unpair a desktop you no longer trust. |
| T20 | Elevation of privilege | A memory error in the app's own C code, which hashes PINs and vault passphrases with Argon2id, runs in the app's process and gives access to its memory. | Little C code runs, on few inputs: one function with one caller, which takes the PIN or passphrase, the salt and room for the hash. The costs are fixed in the C code, and it refuses other lengths. The source is the published reference implementation, unchanged; every build compares it with a list of SHA-256 values. The app uses it only after a known answer in the same process, and overwrites its working memory after each hash. A test fails when other code of the app loads a library of the project's own or declares an external function. | An error in the reference implementation itself would be in the app. The PIN or passphrase is also in the app's managed memory while it is checked, where the app cannot erase every copy. | Keep the app up to date. |

## Out of scope

- The internals of the desktop verifier: see the [go-xkey](https://github.com/automate-the-things/go-xkey) repository.
- The internals of the key service: see the [go-xkms](https://github.com/automate-the-things/go-xkms) repository.
- Vulnerabilities in Android, the TEE or StrongBox, and in the hardware root of trust. See T2 and T4, which depend on them.
- The build and release process of the app. To verify a release, see [Certificates of a released app](release-signing/architecture.md#certificates-of-a-released-app) and the [release workflow](release-signing/architecture.md#release-workflow).
