# xKey Android

> **Status: REFERENCE** · Scope: what the app does, and how to install, build and test it · Last verified: 2026-12-24

xKey turns an Android phone into a hardware security module for a desktop. The
keys live in Android Keystore on the phone, in StrongBox when the phone has one
and in the TEE otherwise. The desktop never holds them: it sends a request over
an encrypted pairing session, you confirm with a fingerprint or face unlock on
the phone, and the phone sends back a signature, a decrypted block or a code.

The desktop side is the `xkey` CLI from the
[go-xkey](https://github.com/automate-the-things/go-xkey) repository. `xkey` pairs with
the phone (`xkey device pair`). The two projects share a wire protocol, not code:
`pkg/pairing` in go-xkey is the desktop half and this app is the phone half. A
change to one side has to be made on the other by hand.

The phone also works on its own. It is a passkey provider for Android apps and
browsers, an OATH authenticator, a password manager, and it signs, encrypts and
verifies files and photos.

[docs/SPEC.md](docs/SPEC.md) lists every feature with its status. This page
describes what is on `main`.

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
- Keys bound to biometric authentication use `setUserAuthenticationParameters`
  on Android 11 (API 30) and later, and the older validity-duration call below
  that.

## Hardware

Bluetooth Low Energy is the one hard requirement: the manifest declares
`android.hardware.bluetooth_le` as required. Fingerprint, camera and
USB accessory support are declared optional.

**Key storage.** `KeystoreManager` checks `FEATURE_STRONGBOX_KEYSTORE` and asks
for a StrongBox-backed key when the phone reports one. Some phones report
StrongBox and then fail to generate a key in it; in that case the key is made
in the TEE instead, unless the caller asked for StrongBox only. Each key records
where it ended up (`software`, `tee` or `strongbox`, the `securityLevel` on the
wire), read from the key's own `KeyInfo` rather than from what was requested.
Two kinds of usable key are kept in software: exportable symmetric
keys, and post-quantum (ML-DSA) keys that are not made in Keystore.

**Biometrics.** Requests from the desktop and the keys bound to them accept
Class 3 (`BIOMETRIC_STRONG`) biometrics only. Class 2 face unlock does not
qualify. The app unlock prompt, the Audit Log and the passkey screens also accept
the device PIN, pattern or password (`DEVICE_CREDENTIAL`), and unsealing the app
accepts only that. A phone with no strong biometric enrolled can still run the
app with user verification turned off, but it cannot create keys that need a
Class 3 biometric.

**USB.** Native USB uses Android Open Accessory: the desktop is the USB host and
the phone is the accessory. No ADB is involved.

**NPU.** The app's own code does not use the NPU, GPU or any ML accelerator and
picks no compute backend; the only hardware choice it makes is StrongBox versus
TEE for keys. QR codes are read with the ML Kit barcode scanner, which the app
uses without choosing a backend for it.

## Installing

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
"$sdkmanager" --sdk_root="$ANDROID_HOME" "platforms;$ANDROID_PLATFORM" "build-tools;$ANDROID_BUILD_TOOLS" platform-tools
make build
make test
```

Set `ANDROID_HOME` in every new shell, or set `sdk.dir` in `local.properties`.
The first build downloads Gradle, a Java 21 runtime and the dependencies.

Turn on USB debugging on the phone (Settings > Developer options), connect it
and accept the debugging prompt. Then build the debug APK and install it over ADB:

```bash
make install    # builds, then adb install -r app/build/outputs/apk/debug/app-debug.apk
```

`make install` finds `adb` through `ADB=`, `$ANDROID_HOME`, `$ANDROID_SDK_ROOT`,
`sdk.dir` in `local.properties`, your `PATH`, then
`~/Android/Sdk/platform-tools/adb`, and stops early if no device is connected.
Release builds need signing credentials; see [Release signing](#release-signing).

### From a release

The release workflow (`.github/workflows/release.yml`) builds a signed APK
and a signed App Bundle for a `v*-alpha*` tag and publishes them as a GitHub
pre-release with four files:

| File | Content |
|---|---|
| `xkey-android-<tag>.apk` | the signed release APK |
| `xkey-android-<tag>.aab` | the signed App Bundle, for Google Play; it cannot be installed with adb |
| `SHA256SUMS` | SHA-256 checksums of the other three files |
| `signer-cert-sha256.txt` | SHA-256 digest of the certificate that signed the APK and the App Bundle |

Download all four into one directory, then check
them before installing, with `<tag>` replaced by the release's tag:

```bash
sha256sum -c SHA256SUMS
"$ANDROID_HOME/build-tools/36.0.0/apksigner" verify --print-certs xkey-android-<tag>.apk
cat signer-cert-sha256.txt
"$ANDROID_HOME/platform-tools/adb" install xkey-android-<tag>.apk
```

`apksigner` needs a JDK and the `build-tools;36.0.0` SDK package. `adb` comes from
the `platform-tools` package. The setup in [From source](#from-source) installs both.

`sha256sum` must report `OK` for all three files, and the certificate SHA-256 digest
that `apksigner` prints must equal the one in
`signer-cert-sha256.txt`. If you did not download the `.aab`, the check fails
unless you add `--ignore-missing`. The four files come from the same place, so these
checks catch a damaged or mismatched download, not a replaced release. For an
update, use `adb install -r`; Android refuses an APK signed with a different
certificate from the installed app's. The release app and the debug app have
different package names, so both can be installed at once.

### Permissions

Starting the BLE service asks for the Nearby devices permission (Bluetooth) on
Android 12 and later. The camera permission is asked for the first time you scan
a QR code. The app does not ask for the notification permission itself; on
Android 13 and later, allow notifications for xKey in system settings, or the
service notification and the prompts that bring up a biometric request while
the app is in the background will not show.

## First use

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

## Features

Each feature has a folder under `docs/` with the detail.

**Hardware-backed keys.** The `local.*` crypto methods generate, sign, decrypt,
encrypt, run ECDH and HMAC, and report key info and attestation. The algorithms
are ES256, ES384, ES512, RS256, RS384, RS512, AES-128, AES-192, AES-256,
HMAC-SHA256, HMAC-SHA384, HMAC-SHA512, ML-DSA-44, ML-DSA-65, ML-DSA-87 and, on
Android 13 (API 33) and later, EdDSA. Keys are managed from the Key
Management screen.
[docs/hardware-backed-keys](docs/hardware-backed-keys/architecture.md),
[docs/exportable-symmetric-keys](docs/exportable-symmetric-keys/architecture.md),
[docs/pqc-keys](docs/pqc-keys/architecture.md)

**Device attestation.** The phone proves which device it is with
`local.attestDevice`. To attest a paired desktop again from its detail screen,
the phone can open the Bluetooth session itself, after you compare a short code
shown on both sides.
[docs/device-attestation](docs/device-attestation/architecture.md),
[docs/phone-initiated-pairing](docs/phone-initiated-pairing/architecture.md)

**Request matching.** A response repeats the `generation` number its request
carried, so the desktop can match the two. Only the Bluetooth error for a message
the app could not process leaves it out.
[docs/request-generation-echo](docs/request-generation-echo/architecture.md)

**Key sharing.** A key's public half can be shared with a paired desktop, and
exportable symmetric keys can be shared or synced. The detail screen of a FIDO2 key
sets which paired desktops may use it: none, all or selected ones. Private halves
of hardware keys never leave the phone. [docs/key-sharing](docs/key-sharing/architecture.md)

**User verification.** Settings chooses when the phone asks for a biometric:
per operation, once per time window, or once per session. A session is one
connection: a desktop approved in that mode stays approved while its
connection is up, even with the app in the background or closed, and a
disconnect clears the approvals. User verification can also be turned off for
phones without an enrolled biometric.
[docs/user-verification](docs/user-verification/architecture.md),
[docs/fido2-built-in-uv](docs/fido2-built-in-uv/architecture.md)

**App lock and seal.** The app opens locked and unlocks with a biometric or the
device credential. It locks again after an idle timeout (5 minutes by default),
when the screen turns off, and from the Lock action or the quick-settings tile.
Sealing goes further: a sealed app gives out no key operation and no stored
secret until you unseal it with the device PIN, pattern or password. A paired
desktop can still confirm its pairing and, over USB, ask for the status of the
password and seal stores and lock the password store. [docs/app-lock](docs/app-lock/architecture.md)

**Organization policy.** The phone verifies a signed policy file, pins the
organization's signing key and applies the policy's locks. A policy arrives by
Android managed configuration, by import from a file or QR code, or from a
paired desktop over `local.setPolicy`.
[docs/enterprise-policy](docs/enterprise-policy/architecture.md)

**Passkey provider.** On Android 14 and later, xKey registers as a credential provider.
Apps and Chrome can create and use passkeys whose keys stay in xKey's Keystore.
[docs/passkey-provider](docs/passkey-provider/architecture.md)

**FIDO2 for the desktop.** A paired desktop can list and sign with the
phone's passkeys over the paired session (`local.listFido2Credentials`,
`local.signFido2Assertion`). `xkey fido2 --backend phone` uses `generateKey`,
`sign` and `loadKey` over the same session instead. A CTAP2-over-BLE authenticator is built and unit
tested but not yet verified on a device.
[docs/fido2-phone-backend](docs/fido2-phone-backend/architecture.md)

**PIN.** A security officer (SO) PIN and a user PIN with lockout after failed
attempts, managed on the PIN Management screen and over `local.pin*`. Set
the SO PIN first; setting the user PIN needs it. Each PIN is 6 to 63 bytes. These
PINs do not unlock the app. [docs/pin](docs/pin/architecture.md)

**PIV.** The PIV slots of NIST SP 800-73 (9A, 9C, 9D, 9E, the attestation slot
F9 and the twenty retired slots 82 to 95) each hold a Keystore key and an
optional certificate, on the PIV Smart Card screen and over `local.piv*`.
[docs/piv](docs/piv/architecture.md)

**OATH.** TOTP and HOTP codes, added by scanning an `otpauth://` QR code or by
hand; the desktop can read them over `local.oath*`. [docs/oath](docs/oath/architecture.md)

**Passwords.** A password store on the phone, encrypted under a Keystore key,
synced with the desktop. Over USB the desktop also reaches it through the
`Password*` methods. [docs/password-vault](docs/password-vault/architecture.md),
[docs/password-vault-rpcs](docs/password-vault-rpcs/engineering.md)

**Sync and backup.** One sync engine merges the trust store, OATH accounts and
passwords with the desktop, and the phone keeps encrypted backups for a paired
desktop. [docs/store-sync](docs/store-sync/architecture.md),
[docs/desktop-backup-store](docs/desktop-backup-store/architecture.md),
[docs/remote-backup-password](docs/remote-backup-password/architecture.md)

**Desktop keys from the phone.** The phone can call `remote.*` methods on the
paired desktop and use the keys it holds. They are listed under Desktop keys,
opened from the paired device's screen. [docs/remote-key-access](docs/remote-key-access/architecture.md)

**Certificates and trust store.** A local CA on the phone issues X.509 and SSH
certificates by profile. The trust store fetches the platform CA bundle and
verifies IDevID certificates.
[docs/certificate-authority](docs/certificate-authority/architecture.md),
[docs/trust-store-bootstrap](docs/trust-store-bootstrap/architecture.md)

**Trusted computing enrollment.** As the certificate authority of a newly paired
desktop, the phone can enroll the desktop's TPM (IAK and IDevID). It is built and
tested against a software TPM fixture, not against a real TPM.
[docs/trusted-computing-enrollment](docs/trusted-computing-enrollment/architecture.md)

**Contacts.** Other people's public keys, imported by QR code or file, used to
encrypt to them and to verify their signatures. [docs/contacts](docs/contacts/architecture.md)

**Files and media.** Share any file to xKey to sign, verify, encrypt or decrypt
it. A background service can sign new photos and videos as they land in the
gallery, several phones can co-sign one item, and a viewer shows whether a
picture's signature checks out.
[docs/file-operations](docs/file-operations/architecture.md),
[docs/media-signing](docs/media-signing/architecture.md),
[docs/co-signing](docs/co-signing/architecture.md),
[docs/verified-media-viewer](docs/verified-media-viewer/architecture.md)

**Audit log.** Key use, pairing, settings changes and authentication results are
recorded on the phone, shown on the Audit Log screen and in recent activity on
the home screen, and can be exported. [docs/audit-log](docs/audit-log/architecture.md)

## Building and testing

Builds run either on a machine set up as in [From source](#from-source) or in the
devcontainer image (`build/docker/devcontainer/`).
`make docker-run CMD="make build test"` runs build, unit-test and lint targets
inside the image. It needs Docker with Compose. Gradle runs offline in the
container, from the dependencies in the image.
Targets that use a device, the network, Docker or `python3` run on the host. Tool
versions and checksums are pinned in `scripts/tool-pins.sh`.

### Available targets

`make help` prints the targets that have a description, except those with a digit
in their name, such as `e2e-setup`. The ones you will use:

```bash
make build              # debug APK (./gradlew assembleDebug)
make test               # JVM unit tests, no device
make coverage           # unit tests plus a JaCoCo report; no threshold is enforced
make lint               # Android lint on the debug variant
make lint-gates         # actionlint and the tests of the repository's own scripts
make security           # trivy fs scan; make install-tools installs the pinned trivy
make ci-fast            # lint, lint-gates, build, test
make ci                 # ci-fast plus security
make release-check      # release APK and App Bundle signed with a throwaway key, checked with
                        # apksigner, jarsigner and bundletool
make release-version-test        # the release tag to versionName/versionCode mapping (in lint-gates)
make release-bundle-verify-test  # the App Bundle check, with stubbed tools (in lint-gates)
make store-graphics     # redraw the Play store graphics drafts from the app
make sbom               # CycloneDX JSON SBOM of the release APK's dependencies
make install            # build and install the debug APK over adb
make integration-test   # every instrumented test on a connected device or emulator
make protocol-test      # the wire-protocol suite only
make webauthn-test      # passkey ceremonies against the go-xkms relying party
make e2e-setup          # prepare a device for the go-xkey e2eprobe (checks $GOXKMS first)
make e2e-device         # the same device setup, without the checkout check
make e2e-setup-usb      # like e2e-setup, with Native USB Mode on and no adb forward
make e2e-device-usb     # like e2e-device, with Native USB Mode on and no adb forward
make docker-build       # build the toolchain and integration images
make it-jvm-test        # the unit suite inside the integration image
make clean              # remove build output
```

Some targets need more than the Android SDK:

- `make lint-gates`, `make ci-fast` and `make ci` need `actionlint`, `shellcheck`
  and `jq` on your `PATH`, plus `apt-get` and `java`. `make install-tools` does not
  install them. The devcontainer image has them all.
- `make install-tools` puts trivy in `~/.local/bin`. Add that directory to your
  `PATH` before `make security` or `make ci`.
- `make release-check` needs `keytool`, `jarsigner` and `java` on your `PATH` and
  `ANDROID_HOME` set. Its first run downloads the bundletool version pinned in
  `scripts/tool-pins.sh`, which needs `curl` and network access, unless you give
  `BUNDLETOOL=<jar>`. It stops if `keystore.properties` exists.
- `make sbom` needs `jq` on your `PATH`.

### Test layers

| Layer | Command | What it checks |
|-------|---------|----------------|
| Unit | `make test` | Codecs, crypto helpers, protocol shapes, handlers with fakes |
| Instrumented | `make integration-test` | Activities, Room, Keystore and the wire protocol on a device |
| Wire protocol | `make protocol-test` | The real pairing stack driven by a Kotlin copy of the desktop initiator |
| Live E2E | `make e2e-setup`, then the probe command it prints | Interop with the real go-xkey initiator |
| WebAuthn | `make webauthn-test` | Passkey ceremonies verified by the go-xkms relying party |

CI (`.github/workflows/ci.yml`) has no device. It runs lint, the build and the
unit tests with coverage in the devcontainer image and `make lint-gates`, and
ends in the `CI Gate` job that branch protection requires. The unit suite runs
again inside the hardened integration image on the full tier: the merge queue
run, a push to main, a manual dispatch, and a pull request labelled `ci:full`.
A pull request that changes only documentation runs neither the build nor the
unit tests. A pull request that is a draft, conflicts with main or carries
`needs-owner` is held and none of these jobs run. For a held pull request
`CI Gate` fails, unless the repository requires the merge queue (`CI_MERGE_QUEUE`
is `true`): then it passes, and does not run at all on a draft. The trivy scan
runs from `scans.yml`. Run the instrumented and end-to-end suites yourself before
merging a change to the Keystore code, Room or the wire protocol.

### Instrumented tests on a physical device

The instrumented suite installs and runs the app over adb only. It never
wipes, flashes, unlocks, enrolls or otherwise modifies the device; flashing
and enrollment tests need a dedicated device of their own. The only device
changes are the runner's temporary settings changes, restored after the run
(below).

The instrumented suite runs under `XKeyTestRunner`
(`app/src/androidTest/kotlin/com/automatethethings/xkey/XKeyTestRunner.kt`),
which makes an unattended run on a locked, everyday phone behave like one on
an emulator. Before the first test it:

- sets `window_animation_scale`, `transition_animation_scale` and
  `animator_duration_scale` to 0;
- wakes the screen, sets `stay_on_while_plugged_in` so the screen stays on
  while the phone is powered, and raises `screen_off_timeout` to 30 minutes;
- shows every activity of the app's test process over the keyguard and turns
  the screen on for it. A PIN, pattern or password lock is never removed or
  bypassed; only a swipe keyguard is dismissed.

After the last test it writes every changed setting back to the value it read
(or deletes it, if it had none). The original values sit in `Settings.Global`
under `xkey_test_saved_*` keys while the run lasts; if a run is killed before
it can restore them, the next run restores them instead. To put a phone back
by hand, read those keys with `adb shell settings list global | grep
xkey_test_saved_` and write each value back.

Keep the phone on USB power for the run. Tests that expect the biometric
prompt to fail at once (nothing enrolled, as on an emulator) are skipped on a
phone with a fingerprint or face enrolled, with the reason in the report.

### Wire-protocol suite

`make protocol-test` runs `ProtocolIntegrationTest`. It starts the app's own
pairing stack (`TcpHsmServer`, `StreamPairingSession`, `RequestHandler`) inside
the test process and drives it from `ProtocolTestClient`, a Kotlin version of
the go-xkey initiator that does the identity exchange, Noise XX and encrypted
JSON-RPC. It covers the base methods, key lifecycle with signatures verified
off the device, symmetric crypto, ECDH checked against a locally computed
secret, PIN, PIV, OATH, sync, backup, key sharing and attestation. It also
checks that hardware keys never export private material.

### Live E2E probe

`cmd/e2eprobe` in go-xkey drives the phone from the real Go initiator over an
adb-forwarded socket. You need Go and a
[go-xkey](https://github.com/automate-the-things/go-xkey) checkout at
`~/sources/go-xkey`, or set `GOXKMS` to its path and use that path below.

```bash
make e2e-setup                  # installs, turns on TCP pairing, forwards :8444
# open the app and turn BLE on
cd ~/sources/go-xkey && go run ./cmd/e2eprobe --enable-tcp localhost:8444
# approve the pairing dialog on the phone
```

`make e2e-setup` first checks that `GOXKMS` (default `~/sources/go-xkey`) is a
go-xkey checkout, and prints the probe command to run from it, with
`--enable-tcp` when that checkout has the flag. `make e2e-device` sets the phone
up only and needs no desktop checkout. Both also set user verification to Disabled, because an emulator
has no enrolled biometric and Keystore will not create auth-bound keys without
one. On a real phone with a fingerprint enrolled, turn it back on and approve
each prompt.

The same sweep over USB, on a dedicated test phone, is described in [docs/usb-transport/engineering.md](docs/usb-transport/engineering.md).

### WebAuthn against the go-xkms relying party

`make webauthn-test` runs a passkey registration and sign-in from Chrome on the
phone, through Android's credential manager into xKey, against the go-xkms
example relying party. The server checks the attestation and the assertion, so
a pass means the backend accepted real output.

`scripts/webauthn-backend.sh` builds `examples/webauthn/server` from the go-xkms
checkout in `GO_XKMS` (default `~/sources/go-xkms`), runs it
over plain HTTP, and uses `adb reverse` so the phone sees it at
`http://localhost`. WebAuthn treats localhost as a secure context, so no
certificate has to be installed on the phone. The script needs Go, curl and a
[go-xkms](https://github.com/automate-the-things/go-xkms) checkout. If `adb` is not
at `~/Android/Sdk/platform-tools/adb`, run `make webauthn-test ADB=/path/to/adb`.

Before the first run, open Chrome once on the phone to get through its first-run
screens. `scripts/webauthn-backend.sh provider` registers xKey as the credential
provider (the same as turning it on in system settings). The test skips, rather
than fails, when the backend is not running, so a plain `make integration-test`
still passes without it.

### Release signing

Release builds are signed with credentials kept out of the repository.
When a credential is missing, `assembleRelease` and `bundleRelease` stop with an
error that lists the four credentials, before anything is packaged or signed,
instead of producing an unsigned APK or bundle. The App Bundle also needs the
release's version, `-Pxkey.versionName=<name> -Pxkey.versionCode=<code>`, which
`scripts/release-version.sh <tag>` prints
([docs/play-store/versioning.md](docs/play-store/versioning.md)). For a local
release build, create
`keystore.properties` at the repository root (it is in `.gitignore`):

```properties
storeFile=release.jks
storePassword=...
keyAlias=xkey
keyPassword=...
```

`storeFile` is relative to the repository root. In CI, set
`XKEY_KEYSTORE_FILE`, `XKEY_KEYSTORE_PASSWORD`, `XKEY_KEY_ALIAS` and
`XKEY_KEY_PASSWORD` instead. If both are present, the properties file wins. To
create the keystore, see
[docs/release-signing](docs/release-signing/architecture.md#creating-the-keystore).

### Output locations

| Artifact | Path |
|----------|------|
| Debug APK | `app/build/outputs/apk/debug/app-debug.apk` |
| Release APK | `app/build/outputs/apk/release/app-release.apk` |
| Release App Bundle | `app/build/outputs/bundle/release/app-release.aab` |
| Unit test reports | `app/build/reports/tests/testDebugUnitTest/` |
| Instrumented test reports | `app/build/reports/androidTests/connected/` |
| Lint report | `app/build/reports/lint-results-debug.html` |
| Coverage report | `app/build/reports/jacoco/coverageReport/html/index.html` |
| SBOM | `app/build/reports/sbom/xkey-release.cdx.json` |

## Security model

Hardware keys are generated inside Keystore and their private halves cannot be
read out, by the app or anyone else. Only software keys marked `exportable` and
`shareable` can have their material shared or synced; `local.generateKey`
refuses an exportable asymmetric key.

Every transport carries Noise XX, and the phone answers nothing until you have
approved the desktop on the phone. The BLE characteristics do not require
Bluetooth link encryption; the Noise session is what protects the traffic. With
protocol version 2 the phone proves itself with a Device Attestation Key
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

## Licence

Dual-licensed: GNU Affero General Public License v3.0 ([LICENSE](LICENSE)) or
a commercial licence ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). See
[NOTICE](NOTICE) for third-party components.
