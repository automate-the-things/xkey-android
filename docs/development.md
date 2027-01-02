# Development

> **Status: REFERENCE** · Scope: building the app, the make targets, the test layers, the device suites and the output locations · Last verified: 2026-12-31

## Building

Builds run either on a machine set up as in [From source](../README.md#from-source) or in the
devcontainer image (`build/docker/devcontainer/`).
`make docker-run CMD="make build test"` runs the build and unit-test targets
inside the image. `CMD` can also name other targets, such as `make lint` or
`make ci-fast`. It needs Docker with Compose. Gradle runs offline in the
container, from the dependencies in the image.
Targets that use a device, the network, Docker or `python3` run on the host. Tool
versions and checksums are pinned in `scripts/tool-pins.sh`.

The app installs on Android 12 (API 31) or later, so a phone or an emulator for
`make install` and the instrumented tests needs that version or a newer one.

An APK also holds a native library, compiled from `app/src/main/cpp`. A build on
your own machine therefore needs the NDK and CMake besides the platform and the
build tools, in the versions of `scripts/tool-pins.sh`:

```bash
. scripts/tool-pins.sh
sdkmanager "platforms;$ANDROID_PLATFORM" "build-tools;$ANDROID_BUILD_TOOLS" \
  "ndk;$ANDROID_NDK" "cmake;$ANDROID_CMAKE"
```

`gradle/libs.versions.toml` names the same two versions for Gradle, and
`make tools-check-native` fails when they differ.

## The Argon2 source

`app/src/main/cpp/argon2/` holds files of the Argon2 reference implementation,
release 20190702, as its authors published them. Do not edit or format them.
`SHA256SUMS` beside them lists each file. Every Gradle build first compares the
two (`checkArgon2Source`) and stops when a file differs, is missing or is not in
the list. `argon2_jni.c` and `CMakeLists.txt` one folder up are ours. Nothing in
the app calls the library yet.

To compare the files with the published ones, in the root of the repository:

```bash
commit=62358ba2123abd17fccf2a108a301d4b52c01a7c
dir=$(mktemp -d)
curl -fsSL -o "$dir/argon2.tar.gz" \
  "https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/$commit"
echo "d177732879114c07a5ab7e6533e61d2c9dff204044335537c89ed16e7d3e4e2f  $dir/argon2.tar.gz" | sha256sum -c
tar -xzf "$dir/argon2.tar.gz" -C "$dir"
sums=$PWD/app/src/main/cpp/argon2/SHA256SUMS
(cd "$dir/phc-winner-argon2-$commit" && sha256sum -c "$sums")
```

`make argon2-reference-kat` compiles the files for your machine and checks that
they give the known answers.

## Available targets

`make help` prints every target that has a description. The ones you will use:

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
                        # apksigner, jarsigner and bundletool, and the native library in the APK
make release-version-test        # the release tag to versionName/versionCode mapping (in lint-gates)
make release-bundle-verify-test  # the App Bundle check, with stubbed tools (in lint-gates)
make argon2-reference-kat        # the Argon2 C source against its known answers (in lint-gates)
make tools-check-native          # the NDK and CMake versions in the two files that name them
make store-graphics     # redraw the Play store graphics drafts from the app
make sbom               # CycloneDX JSON SBOM of the release APK's dependencies and its Argon2 source
make install            # build and install the debug APK over adb
make integration-test   # every instrumented test on a connected device or emulator
make protocol-test      # the wire-protocol suite only
make webauthn-test      # passkey ceremonies against the go-xkms relying party
make e2e-setup          # prepare a device for the go-xkey e2eprobe (checks $GOXKEY_DIR first)
make e2e-device         # the same device setup, without the checkout check
make e2e-setup-usb      # like e2e-setup, with Native USB Mode on and no adb forward
make e2e-device-usb     # like e2e-device, with Native USB Mode on and no adb forward
make docker-build       # build the toolchain and integration images
make it-jvm-test        # the unit suite inside the integration image
make clean              # remove build output
```

Some targets need more than the Android SDK:

- `make lint-gates`, `make ci-fast` and `make ci` need `actionlint`, `shellcheck`
  and `jq` on your `PATH`, plus `apt-get`, `java`, and `gcc` with the C library's
  headers. `java` has to be a JDK that ships `include/jni.h`. `make install-tools`
  does not install them. The devcontainer image has them all.
- `make install-tools` puts trivy in `~/.local/bin`. Add that directory to your
  `PATH` before `make security` or `make ci`.
- `make release-check` needs `keytool`, `jarsigner` and `java` on your `PATH` and
  `ANDROID_HOME` set, with the NDK and the build tools in it. Its first run downloads the bundletool version pinned in
  `scripts/tool-pins.sh`, which needs `curl` and network access, unless you give
  `BUNDLETOOL=<jar>`. It stops if `keystore.properties` exists.
- `make sbom` needs `jq` on your `PATH`.

## Test layers

| Layer | Command | What it checks |
|-------|---------|----------------|
| Unit | `make test` | Codecs, crypto helpers, protocol shapes, handlers with fakes |
| Instrumented | `make integration-test` | Activities, Room, Keystore and the wire protocol on a device |
| Wire protocol | `make protocol-test` | The real pairing stack driven by a Kotlin copy of the desktop initiator |
| Live E2E | `make e2e-setup`, then the probe command it prints | Interop with the real go-xkey initiator |
| WebAuthn | `make webauthn-test` | Passkey ceremonies verified by the go-xkms relying party |

Test helpers that both the unit tests and the instrumented tests use are in
`app/src/sharedTest/kotlin`, which is compiled into both. A helper there can be
checked by a unit test, so CI runs that check without a device.

CI (`.github/workflows/ci.yml`) has no device. It runs lint, the build and the
unit tests with coverage in the devcontainer image and `make lint-gates`, and
ends in the `CI Gate` job that branch protection requires. The unit suite runs
again inside the hardened integration image on the full tier: the merge queue
run, a push to main, a manual dispatch, and a pull request labelled `ci:full`
that changes CI, the Docker images, the Gradle build, the Makefile or the tool
pins. A job whose result is already proven is skipped: the merge queue run skips
lint, build or unit tests that passed on a pull request run of the same tree,
and a push to main runs no tests when the merge queue run of that commit passed.
A pull request or a push to main that changes only documentation runs neither the
build nor the unit tests. A pull request that is a draft, conflicts with main,
has changes requested at its head commit or carries `needs-owner` is held and
none of these jobs run. For a held pull request
`CI Gate` fails, unless the repository requires the merge queue (`CI_MERGE_QUEUE`
is `true`): then it passes, and does not run at all on a draft. The trivy scan
runs from `scans.yml`. Run the instrumented and end-to-end suites yourself before
merging a change to the Keystore code, Room or the wire protocol.

## Instrumented tests on a physical device

The instrumented suite installs and runs the app over adb only. It never
wipes, flashes, unlocks, enrolls or otherwise modifies the device; flashing
and enrollment tests need a dedicated device of their own. On a phone the only
device changes are the runner's temporary settings changes, restored after the
run (below), and, when the WebAuthn backend is running, xKey's registration as a
credential provider, which stays. On an emulator with no screen lock, the app
seal tests set a PIN and remove it afterwards. They also make the keyring of the app
and delete it again. When the app already has a keyring or a record sealed by one,
they fail and change nothing.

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
  bypassed; only a swipe keyguard is dismissed;
- keeps the app's own lock open in the test process while
  `XKeyTestRunner.keepAppUnlocked` is true, which is the default. A test of the
  app lock sets it to false and back to true at its end.

After the last test it writes every changed setting back to the value it read
(or deletes it, if it had none). The original values sit in `Settings.Global`
under `xkey_test_saved_*` keys while the run lasts; if a run is killed before
it can restore them, the next run restores them instead. To put a phone back
by hand, read those keys with `adb shell settings list global | grep
xkey_test_saved_` and write each value back.

The app's own settings are not changed, so there is nothing to write back. Before
the app starts, the runner gives the run settings of its own (`RunSettings` in
`app/src/sharedTest`):

- Each store the app declares with `preferencesDataStore` is made over a file in
  one directory of the run, `cache/xkey-test-run-settings-<id>`. The settings
  start with their defaults, and every test, screen and service of the run shares
  them. A store the run does not know of fails the unit test
  `RunSettingsStoresTest`; a store that was used before the run could bind it
  stops the run with a message that names it.
- The copy of the seal settings that the app reads at start-up
  (`app_seal_startup`) is replaced by one of the run. While the app starts it
  still reads its own copy, so a keyring that starts sealed stays sealed in a
  run; only what it writes goes to the copy of the run.
- Both are deleted after the last test, or by the next run if a run is killed.

`scripts/settings-isolation-test.sh <emulator serial>` shows this on an emulator that
has the debug app and its test APK. It gives the app some settings, lets one run
that writes others finish and kills a second one, and checks after each that the app
still has its own. At the end it puts the defaults back.

Nothing else is kept apart. Keystore entries, the database, the app's other files
and its other preferences, such as the paired devices, are the app's own, so a test
gives what it makes there a name of its own and deletes only that
(`DeviceTestStateGuardTest` checks it).

A helper that sets up the app for later, such as `TcpHsmSettingEnabler`, needs the
app's own settings. Pass the instrumentation argument `settings` with the value
`app`, and the runner binds nothing:

```bash
adb shell am instrument -w -e settings app \
  -e class com.automatethethings.xkey.e2e.TcpHsmSettingEnabler \
  com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
```

`make e2e-device` and `make e2e-device-usb` do this. Started without the argument
the helper still passes, but its settings end with the run, and its output says so.
The default can be given as `settings run`; any other value stops the run before
the app starts. Do not run the whole suite with `settings app`: its tests change
settings.

Keep the phone on USB power for the run. Tests that expect the biometric
prompt to fail at once (nothing enrolled, as on an emulator) are skipped on a
phone with a fingerprint or face enrolled, with the reason in the report.

## Wire-protocol suite

`make protocol-test` runs `ProtocolIntegrationTest`. It starts the app's own
pairing stack (`TcpHsmServer`, `StreamPairingSession`, `RequestHandler`) inside
the test process and drives it from `ProtocolTestClient`, a Kotlin version of
the go-xkey initiator that does the identity exchange, Noise XX and encrypted
JSON-RPC. It covers the base methods, key lifecycle with signatures verified
off the device, symmetric crypto, ECDH checked against a locally computed
secret, PIN, PIV, OATH, sync, backup, key sharing and attestation. It also
checks that hardware keys never export private material.

## Live E2E probe

`cmd/e2eprobe` in go-xkey drives the phone from the real Go initiator over an
adb-forwarded socket. You need Go and a
[go-xkey](https://github.com/automate-the-things/go-xkey) checkout next to
this repository, or set `GOXKEY_DIR` to its path and use that path below.

```bash
make e2e-setup                  # installs, turns on TCP pairing, forwards :8444
# open the app and turn BLE on
cd ../go-xkey && go run ./cmd/e2eprobe --enable-tcp localhost:8444
# approve the pairing dialog on the phone
```

`make e2e-setup` first checks that `GOXKEY_DIR` (default `../go-xkey`) is a
go-xkey checkout, and prints the probe command to run from it, with
`--enable-tcp` when that checkout has the flag. `make e2e-device` sets the phone
up only and needs no desktop checkout. Both also set user verification to
Disabled and the attestation biometric policy to Never, because an emulator has
no enrolled biometric and Keystore will not create auth-bound keys without one.
On a real phone with a fingerprint enrolled, turn both settings back on and
approve each prompt.

The same sweep over USB, on a dedicated test phone, is described in [usb-transport/engineering.md](usb-transport/engineering.md).

## WebAuthn against the go-xkms relying party

`make webauthn-test` runs a passkey registration and sign-in from Chrome on the
phone, through Android's credential manager into xKey, against the go-xkms
example relying party. The server checks the attestation and the assertion, so
a pass means the backend accepted real output.

`scripts/webauthn-backend.sh` builds `examples/webauthn/server` from the go-xkms
checkout in `GOXKMS_DIR` (default `../go-xkms`, next to this repository), runs it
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

## Output locations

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
| Third-party notices | `app/src/main/res/raw/third_party_notices.md`; `make notices` writes the file, commit it |

After a change of a library or its version, run `make notices` and commit the
file. `make licence-check` fails and names each part that has no entry in it, and
each licence text that belongs to another licence, is cut short or is not closed.
[`scripts/licence-texts`](../scripts/licence-texts/README.md) says how to add a
licence text, or the notice of a work that a library carries.
