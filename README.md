# xKey Android

> **Status: REFERENCE** · Scope: what the app does, and how to install, build and test it · Last verified: 2026-12-27

xKey turns an Android phone into a hardware security module for a desktop. The
keys live in Android Keystore on the phone, in its StrongBox or TEE. The desktop
never holds them: it sends a request over an encrypted pairing session, you
confirm with a fingerprint or face unlock on the phone, and the phone sends back
a signature, a decrypted block or a code.

The desktop side is the `xkey` CLI from the
[go-xkey](https://github.com/automate-the-things/go-xkey) repository. `xkey` pairs with
the phone (`xkey device pair`). The two projects share a wire protocol, not code:
`pkg/pairing` in go-xkey is the desktop half and this app is the phone half. A
change to one side has to be made on the other by hand.

The phone also works on its own. It is a passkey provider for browsers on
Android, an OATH authenticator, a password manager, and it signs, encrypts and
verifies files and photos.

[docs/SPEC.md](docs/SPEC.md) lists every feature with its status. This page
describes what is on `main`.

## Status

Pre-release. Signed alpha builds are on the releases page; features and data
formats may change between versions. [ROADMAP.md](ROADMAP.md) lists what is
done and what is left.

## Features

Each feature has a folder under `docs/` with the detail.

- **Hardware-backed keys**: generate keys, sign, decrypt, encrypt, and run ECDH and HMAC with keys in Android Keystore. [docs/hardware-backed-keys](docs/hardware-backed-keys/architecture.md)
- **Exportable symmetric keys**: software keys whose material can be shared or synced. [docs/exportable-symmetric-keys](docs/exportable-symmetric-keys/architecture.md)
- **Post-quantum keys**: ML-DSA signing keys, in software or in Android Keystore. [docs/pqc-keys](docs/pqc-keys/architecture.md)
- **Device attestation**: the phone proves to a desktop which device it is. [docs/device-attestation](docs/device-attestation/architecture.md)
- **Phone-initiated pairing**: the phone opens the Bluetooth session itself to check an enrolled desktop again. [docs/phone-initiated-pairing](docs/phone-initiated-pairing/architecture.md)
- **Request matching**: a response repeats the `generation` number of its request. [docs/request-generation-echo](docs/request-generation-echo/architecture.md)
- **Key sharing**: a sharing policy per key and per paired desktop. [docs/key-sharing](docs/key-sharing/architecture.md)
- **User verification**: a biometric per operation, per time window or per session. [docs/user-verification](docs/user-verification/architecture.md)
- **Verify user for the desktop**: `local.verifyUser`, a biometric check the desktop authenticator can verify. [docs/fido2-built-in-uv](docs/fido2-built-in-uv/architecture.md)
- **App lock and seal**: the app opens locked, and a sealed app serves no key operation and no stored secret. [docs/app-lock](docs/app-lock/architecture.md)
- **Organization policy**: a signed policy file that sets and locks settings. [docs/enterprise-policy](docs/enterprise-policy/architecture.md)
- **Passkey provider**: passkeys for browsers on the phone, on Android 14 and later. [docs/passkey-provider](docs/passkey-provider/architecture.md)
- **FIDO2 for the desktop**: a paired desktop can list and sign with the phone's passkeys; CTAP2 over BLE is built but not verified on a device. [docs/fido2-phone-backend](docs/fido2-phone-backend/architecture.md)
- **PIN**: a security officer PIN and a user PIN with lockout. [docs/pin](docs/pin/architecture.md)
- **PIV**: smart-card slots, each with a key and an optional certificate. [docs/piv](docs/piv/architecture.md)
- **OATH**: TOTP and HOTP codes the desktop can read. [docs/oath](docs/oath/architecture.md)
- **Passwords**: an encrypted password store, synced with the desktop. [docs/password-vault](docs/password-vault/architecture.md)
- **Password store over USB**: the `Password*` and `SealStore*` methods for a paired desktop. Each desktop has its own vault, which locks the password methods. [docs/password-vault-rpcs](docs/password-vault-rpcs/engineering.md)
- **Sync**: one engine merges the trust store, OATH accounts and passwords with the desktop. [docs/store-sync](docs/store-sync/architecture.md)
- **Backups**: the phone keeps encrypted backups for a paired desktop. [docs/desktop-backup-store](docs/desktop-backup-store/architecture.md)
- **Remote backup password**: the phone sends the password the desktop's backup methods require. [docs/remote-backup-password](docs/remote-backup-password/architecture.md)
- **Desktop keys from the phone**: the phone uses the keys of the paired desktop. [docs/remote-key-access](docs/remote-key-access/architecture.md)
- **Certificate authority**: a local CA that issues X.509 certificates by profile. [docs/certificate-authority](docs/certificate-authority/architecture.md)
- **Trust store**: fetches the platform CA bundle and verifies IDevID certificates. [docs/trust-store-bootstrap](docs/trust-store-bootstrap/architecture.md)
- **Trusted computing enrollment**: the phone enrolls the TPM of a paired desktop and can check it later by a TPM quote; tested against a software TPM only. [docs/trusted-computing-enrollment](docs/trusted-computing-enrollment/architecture.md)
- **Contacts**: other people's public keys, to encrypt to them and verify their signatures. [docs/contacts](docs/contacts/architecture.md)
- **Files**: sign, verify, encrypt or decrypt any file shared to xKey. [docs/file-operations](docs/file-operations/architecture.md)
- **Media signing**: a background service signs new photos and videos. [docs/media-signing](docs/media-signing/architecture.md)
- **Co-signing**: several phones sign one photo. [docs/co-signing](docs/co-signing/architecture.md)
- **Verified media viewer**: shows whether each signature of a picture checks out. [docs/verified-media-viewer](docs/verified-media-viewer/architecture.md)
- **Audit log**: key use, pairing, settings changes and authentication results, recorded on the phone. [docs/audit-log](docs/audit-log/architecture.md)

## Phones and Android versions

| | |
|---|---|
| Minimum | Android 9 (API 28), `minSdk` in `app/build.gradle.kts` |
| Target | Android 16 (API 36), `targetSdk`: Google Play's requirement for new apps ([docs/play-store/versioning.md](docs/play-store/versioning.md#target-api-level)) |
| Compile | API 37, `compileSdk` |
| Package | `com.automatethethings.xkey`; debug builds add `.debug` |

Some features need a newer release than the minimum:

- The passkey provider needs Android 14 (API 34), where Android added the
  credential provider API.
- `local.ecdh` needs Android 12 (API 31), the first release where Keystore EC
  keys can do key agreement. Below that the phone refuses the call and
  `local.getCapabilities` does not list ECDH.
- Ed25519 keys need Android 13 (API 33). Below that the phone refuses to make one.
- Keys bound to biometric authentication use `setUserAuthenticationParameters`
  on Android 11 (API 30) and later, and the older validity-duration call below
  that.

## Hardware

Bluetooth Low Energy is the one hard requirement: the manifest declares
`android.hardware.bluetooth_le` as required. Fingerprint, camera and
USB accessory support are declared optional.

**Key storage.** When the phone reports a StrongBox (`FEATURE_STRONGBOX_KEYSTORE`),
P-256, RSA 2048 and hardware ML-DSA keys are requested in it; other general keys
do not ask for it. Some phones report StrongBox and then fail to generate a key in
it. A P-256 or RSA 2048 signing key is then made in the TEE, unless an
organization policy requires StrongBox, which refuses the key. An RSA decryption key or a passkey is made in the TEE
only when StrongBox reports itself unavailable; any other failure is an error.
Each key records where it ended up (`software`, `tee` or `strongbox`, the
`securityLevel` on the wire), read from the key's own `KeyInfo` rather than from
what was requested. A passkey made through the Android credential provider is the
exception: its record says whether the phone has a StrongBox. Two kinds of usable key are kept in software: exportable
symmetric keys, and post-quantum (ML-DSA) keys that are not made in Keystore.

**Biometrics.** Requests from the desktop and the keys bound to them accept
Class 3 (`BIOMETRIC_STRONG`) biometrics only. Class 2 face unlock does not
qualify. The app unlock prompt, the Audit Log and the prompt that creates a passkey
also accept the device PIN, pattern or password (`DEVICE_CREDENTIAL`), and unsealing
the app accepts only that. Signing in with a passkey accepts it when the phone has no
Class 3 biometric enrolled, or when the passkey's key has a time window. On Android 9 and 10 a prompt that accepts the screen lock also
accepts a Class 2 biometric. A phone with no strong biometric enrolled can still run the
app with user verification turned off, but it cannot create keys that need a
Class 3 biometric.

**USB.** Native USB uses Android Open Accessory: the desktop is the USB host and
the phone is the accessory. No ADB is involved.

**NPU.** The app's own code does not use the NPU, GPU or any ML accelerator and
picks no compute backend; the only hardware choice it makes is StrongBox versus
TEE for keys. QR codes are read on the CPU with ZXing.

## Install

There is no store listing. Signed alpha builds are on the
[releases page](https://github.com/automate-the-things/xkey-android/releases); see
[how to check one](#from-a-release) below, or install the app from source.

### From source

You need git, make, curl, unzip and a JDK (21 works). Clone the repository and
install the Android SDK packages the build uses. Run these in bash on Linux:

```bash
git clone https://github.com/automate-the-things/xkey-android.git
cd xkey-android
. scripts/tool-pins.sh
export ANDROID_HOME="$HOME/Android/Sdk"
tools=$(mktemp -d)
curl -fLo "$tools/clt.zip" "https://dl.google.com/android/repository/commandlinetools-linux-${CMDLINE_TOOLS_BUILD}_latest.zip"
echo "$CMDLINE_TOOLS_SHA256  $tools/clt.zip" | sha256sum -c
unzip -q "$tools/clt.zip" -d "$tools"
sdkmanager="$tools/cmdline-tools/bin/sdkmanager"
"$sdkmanager" --sdk_root="$ANDROID_HOME" --licenses
"$sdkmanager" --sdk_root="$ANDROID_HOME" "platforms;$ANDROID_PLATFORM" "build-tools;$ANDROID_BUILD_TOOLS" platform-tools \
  "ndk;$ANDROID_NDK" "cmake;$ANDROID_CMAKE"
make build
make test
```

Set `ANDROID_HOME` in every new shell, or set `sdk.dir` in `local.properties`.
The NDK and CMake compile the Argon2 source in `app/src/main/cpp`.
The first build downloads Gradle, a Java 21 runtime and the dependencies.

Turn on USB debugging on the phone (Settings > Developer options), connect it
and accept the debugging prompt. Then build the debug APK and install it over ADB:

```bash
make install    # builds, then adb install -r app/build/outputs/apk/debug/app-debug.apk
```

`make install` finds `adb` through `ADB=`, `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`,
`sdk.dir` in `local.properties`, your `PATH`, then
`~/Android/Sdk/platform-tools/adb`, and stops early if no device is connected.
Release builds need signing credentials; see [docs/release-signing](docs/release-signing/architecture.md#signing-a-local-release-build).

### From a release

The release workflow (`.github/workflows/release.yml`) builds a signed APK
and a signed App Bundle for a `v*-alpha*` tag and publishes them as a GitHub
pre-release with five files:

| File | Content |
|---|---|
| `xkey-android-<tag>.apk` | the signed release APK |
| `xkey-android-<tag>.aab` | the signed App Bundle, for Google Play; it cannot be installed with adb |
| `xkey-android-<tag>.cdx.json` | the SBOM: every library in the app, with its version and licence, as CycloneDX JSON |
| `SHA256SUMS` | SHA-256 checksums of the other four files |
| `signer-cert-sha256.txt` | SHA-256 digest of the certificate that signed the APK and the App Bundle |

Download all five into one directory, then check
them before installing, with `<tag>` replaced by the release's tag:

```bash
sha256sum -c SHA256SUMS
"$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --print-certs xkey-android-<tag>.apk
cat signer-cert-sha256.txt
"$ANDROID_HOME/platform-tools/adb" install xkey-android-<tag>.apk
```

`apksigner` needs a JDK and the `build-tools;36.0.0` SDK package. `adb` comes from
the `platform-tools` package. The setup in [From source](#from-source) installs both.

`sha256sum` must report `OK` for all four files, and the certificate SHA-256 digest
that `apksigner` prints must equal the one in
`signer-cert-sha256.txt`. If you did not download the `.aab` or the
`.cdx.json`, the check fails unless you add `--ignore-missing`. The five files come from the same place, so these
checks catch a damaged or mismatched download, not a replaced release. For an
update, use `adb install -r`; Android refuses an APK signed with a different
certificate from the installed app's. The release app and the debug app have
different package names, so both can be installed at once.

To list the libraries in the app with their versions and licences, read the SBOM
with `jq`:

```bash
jq -r '.components[] | [.name, .version, (.licenses[] | .expression // .license.id // .license.name)] | @tsv' xkey-android-<tag>.cdx.json
```

### Permissions

Starting the BLE service asks for the Nearby devices permission (Bluetooth) on
Android 12 and later. The camera permission is asked for the first time you scan
a QR code. Turning on media signing asks for access to photos and videos, and on
Android 13 and later for notifications. Nothing else asks for the notification
permission: without media signing, on Android 13 and later, allow notifications
for xKey in system settings, or the service notification and the prompts that
bring up a biometric request while the app is in the background will not show.

## Quick start

1. Set a screen lock on the phone, and enrol a fingerprint if it has a reader.
   Without a screen lock the app stays locked.
2. Open xKey and unlock it with the biometric or the screen lock.
3. To use the phone with a desktop, turn on the BLE switch and allow Nearby
   devices. Then pair as described [below](#pairing-with-a-desktop), and tap Allow
   in the Pairing Request dialog. Signing on the phone needs no desktop.
4. Open Key Management, tap Create Key and choose the purpose Signing. Turn off
   Require biometric if the phone has no Class 3 biometric enrolled.
5. Share a file, such as a PDF, from another app to xKey File Operation. Choose
   Sign, select the key and tap Process.
6. Approve the prompt if one appears, and save the `.xkeysig` signature file. A
   JPEG has the signature embedded in the picture instead.

## Pairing with a desktop

Every transport runs the same protocol: a short identity exchange, then a
`Noise_XX_25519_ChaChaPoly_SHA256` handshake, then JSON-RPC 2.0 inside the Noise
session. The first time a desktop connects, the phone shows a pairing dialog and
nothing happens until you approve it. With Enable Trusted Computing on and Trust
New Devices off in Settings, a new desktop is refused. Paired desktops are listed
under Paired Devices, where you can revoke them. A refused desktop that is no
longer paired is listed there with the reason until you dismiss it.

`xkey` comes from the [go-xkey](https://github.com/automate-the-things/go-xkey)
repository and needs Go. From a go-xkey checkout,
`go run ./cmd/xkey device pair` runs it without installing it.

**Bluetooth.** Turn on the BLE switch on the home screen. A foreground service
(`XKeyGattService`) advertises the xKey GATT service and keeps advertising with
the screen off. Then, on the desktop:

```bash
xkey device pair
xkey device status
```

**USB.** Turn on Native USB Mode in Settings and plug the phone into the
desktop. When go-xkey opens the phone as an accessory, Android hands it to xKey
and the session starts over the cable. Unplugging ends the session; plugging back
in starts a new one. A few method families (the password store and seal store)
are served over USB only.

**TCP, for development.** TCP Pairing (ADB) in Settings starts a server on
loopback port 8444. The server runs only while the xKey service runs, so turn on
the BLE switch first. It exists for emulators and the end-to-end suites: forward
the port with `adb forward tcp:8444 tcp:8444` and point the desktop at it. The
server stays stopped while USB debugging is off on the phone. The desktop has its
TCP transport off by default: turn it on with the key
`phone.tcp_transport_enabled`, or with `--enable-tcp` on the commands that have
the flag.

## Configuration

Building and testing the debug app needs only `ANDROID_HOME`, or `sdk.dir` in
`local.properties`. The other inputs are optional or for releases.

| Variable | Purpose | Default | Required | Source |
|---|---|---|---|---|
| `ANDROID_HOME` | Android SDK directory | none | Yes, unless `sdk.dir` is set | none |
| `ANDROID_SDK_ROOT` | second place to look for `adb` | none | No | none |
| `ADB` | the `adb` to use | found in the SDK, then `PATH`, then `~/Android/Sdk` | No | none |
| `BUNDLETOOL` | bundletool jar for `make release-check` | the pinned version, downloaded | No | none |
| `GOXKMS` | go-xkey checkout for the live probe | `~/sources/go-xkey` | No | none |
| `GO_XKMS` | go-xkms checkout for the WebAuthn suite | `~/sources/go-xkms` | No | none |
| `WEBAUTHN_PORT` | port of the WebAuthn test server; the device test always uses `18443` | `18443` | No | none |
| `XKEY_KEYSTORE_FILE` | release keystore path | none | For a release build, unless in `keystore.properties` | release workflow |
| `XKEY_KEYSTORE_BASE64` | release keystore, base64-encoded | none | For the release workflow | release workflow secret |
| `XKEY_KEYSTORE_PASSWORD` | keystore password | none | For a release build, unless in `keystore.properties` | release workflow secret |
| `XKEY_KEY_ALIAS` | key alias in the keystore | none | For a release build, unless in `keystore.properties` | release workflow secret |
| `XKEY_KEY_PASSWORD` | key password | none | For a release build, unless in `keystore.properties` | release workflow secret |
| `DEVCACHE_APT_PROXY`, `DEVCACHE_GOPROXY`, `DEVCACHE_NPM_REGISTRY` | package caches for the image build | none | No | host environment |
| `CI_CGROUP_PARENT` | cgroup parent of the CI containers; empty for none | `ci.slice` | No | host environment |
| `IN_IMAGE_MAX_CPUS` | CPU limit of a CI container | `8` | No | host environment |

## Security model

Hardware keys are generated inside Keystore and their private halves cannot be
read out, by the app or anyone else. Only software keys marked `exportable` and
`shareable` can have their material shared or synced; `local.generateKey`
refuses an exportable asymmetric key.

Every transport carries Noise XX, and the phone answers nothing until you have
approved the desktop on the phone. The BLE characteristics of the pairing
service do not require Bluetooth link encryption; the Noise session is what
protects the traffic. The CTAP2 service requires an encrypted, authenticated
Bluetooth link. With protocol version 2 the phone proves itself with a Device Attestation Key
attested to the Android hardware root
([docs/device-attestation](docs/device-attestation/architecture.md)).

Signing for a desktop with an auth-bound key needs a Class 3 biometric on the
phone, at the frequency set in Settings. Android backup is off (`allowBackup="false"` and data
extraction rules), so the app's data does not go to cloud backup or
device-to-device transfer. `NoiseSession` zeroes key material once it is done
with it, which on a garbage-collected heap reduces copies but cannot rule them
out ([docs/protected-memory](docs/protected-memory/architecture.md)).

## Troubleshooting

Read the app's logs with `adb logcat | grep -i xkey`.

If a build fails on resources after switching branches, run `make clean` and
build again.

If `make install` says no device is reachable, check `adb devices` and that USB
debugging is on (Settings > Developer options > USB debugging).

If BLE will not start, grant the Nearby devices permission in the app's system
settings. The app asks for `BLUETOOTH_SCAN` with `neverForLocation`, so it does
not need location permission.

## Documentation

[docs/README.md](docs/README.md) indexes every folder under `docs/`.
[docs/SPEC.md](docs/SPEC.md) is the feature list with each feature's status.
[ROADMAP.md](ROADMAP.md) groups the features by what is done, in work and planned.

## Development

```bash
make build                              # debug APK
make test                               # JVM unit tests, no device
make ci-fast                            # lint, script tests, build and unit tests
make docker-run CMD="make build test"   # the same targets in the devcontainer image
```

[docs/development.md](docs/development.md) has the make targets and what they need,
the test layers, the suites that run on a phone, and the output locations.

Release builds are signed with credentials kept outside the repository. See
[docs/release-signing](docs/release-signing/architecture.md#signing-a-local-release-build).

## License

Dual-licensed: GNU Affero General Public License v3.0 ([LICENSE](LICENSE)) or
a commercial licence ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). See
[NOTICE](NOTICE) for third-party components.
