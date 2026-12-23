# Release signing architecture

> **Status: REFERENCE** · Scope: signing of release builds · Last verified: 2026-12-23
> As-built description of how `assembleRelease` and `bundleRelease` are signed from credentials kept outside version control, and how the release workflow supplies them.

## Summary

The release build type takes its signing config from four credentials read at
Gradle configuration time: first from `keystore.properties` at the repository
root, otherwise from environment variables. When any of the four is missing or
blank, no `release` signing config is created, and a `doFirst` check makes
`assembleRelease` and `bundleRelease` fail with a message naming both sources.
The check runs after the tasks these two depend on, so a refused build can
leave an unsigned artifact under `app/build/outputs/`, but it never reports
success.

The Release workflow signs the alpha APK this way in CI, with a keystore and
passwords from repository secrets.

## Components

| Element | File | Role |
|---------|------|------|
| `releaseSigningCredentials` (script value) | `app/build.gradle.kts` | Resolves `storeFile`, `storePassword`, `keyAlias`, `keyPassword`; null unless all four are set |
| `signingConfigs { create("release") }` | `app/build.gradle.kts` | Created only when the credentials resolved; `storeFile` is resolved against the repository root |
| `buildTypes.release.signingConfig` | `app/build.gradle.kts` | `signingConfigs.findByName("release")`, null when unconfigured |
| Release task guard (`tasks.matching { assembleRelease / bundleRelease }`) | `app/build.gradle.kts` | `doFirst { check(signingConfigured) }`; the Boolean is captured at configuration time so the configuration cache can serialize the task |
| `keystore.properties`, `*.jks`, `*.keystore` entries | `.gitignore` | Keep the credentials file and keystores out of version control |
| `**/keystore.properties`, `**/*.jks`, `**/*.keystore` entries | `.dockerignore` | Keep the credentials file and keystores out of Docker build contexts |
| [Release signing section](../../README.md#release-signing) | `README.md` | Operator instructions |
| `release-check` target | `Makefile`, `scripts/release-check.sh` | Builds `assembleRelease` with a throwaway keystore under `build/release-check/` and checks `apksigner verify --print-certs` reports that one certificate |
| Release workflow | `.github/workflows/release.yml` | Builds, signs, verifies and publishes the alpha APK for a `v*-alpha*` tag |
| Release on push workflow | `.github/workflows/release-on-push.yml` | After a green CI push run on `main`, tags the commit with the next alpha version and dispatches `release.yml` on that tag |

## Android entry points served

This feature has no wire methods or app entry points; it serves the Gradle
tasks `assembleRelease` and `bundleRelease`.

| Credential | `keystore.properties` key | Environment variable |
|------------|---------------------------|----------------------|
| Keystore path | `storeFile` | `XKEY_KEYSTORE_FILE` |
| Keystore password | `storePassword` | `XKEY_KEYSTORE_PASSWORD` |
| Key alias | `keyAlias` | `XKEY_KEY_ALIAS` |
| Key password | `keyPassword` | `XKEY_KEY_PASSWORD` |

Each credential is taken from the file when present and non-blank, otherwise
from the environment, so the two sources can be mixed per key; the file wins
where both are set.

## Creating the keystore

Create the keystore once and keep a backup of the file and its password. Android
refuses an update signed with a different certificate. Run this at the repository
root; the key algorithm, size and validity are an example, and the build does not
check them:

```bash
keytool -genkeypair -storetype PKCS12 -keystore release.jks -alias xkey \
  -keyalg RSA -keysize 4096 -validity 10000
```

`keytool` is part of the JDK and asks for the password. A PKCS12 keystore uses
one password, so `storePassword` and `keyPassword` are the same. `keyAlias` is
the `-alias` value.

## Release workflow

`release.yml` runs on a pushed `v*-alpha*` tag or on a manual dispatch, and
its jobs run only on a tag ref. The tag must point to a commit on `main`.

1. The build job reads four repository secrets: `XKEY_KEYSTORE_BASE64` (the
   base64-encoded keystore), `XKEY_KEYSTORE_PASSWORD`, `XKEY_KEY_ALIAS` and
   `XKEY_KEY_PASSWORD`. It decodes the keystore to a temporary file that is
   deleted when the step exits.
2. It runs `assembleRelease` in the toolchain image, without network, with the
   keystore mounted read-only and `XKEY_KEYSTORE_FILE` pointing at it. The
   Gradle configuration cache is off for this run.
3. It runs `apksigner verify --print-certs` on the APK and records the signer
   certificate's SHA-256 digest.
4. The publish job checks the checksums and the tag, then creates a GitHub
   pre-release with `xkey-android-<tag>.apk`, `SHA256SUMS` and
   `signer-cert-sha256.txt`.

The workflow does not run `bundleRelease`.

## Main flow

```mermaid
sequenceDiagram
    actor Dev as Developer / release workflow
    participant G as Gradle (app/build.gradle.kts)
    participant P as keystore.properties
    participant E as Environment
    participant T as assembleRelease / bundleRelease

    Dev->>G: ./gradlew assembleRelease
    G->>P: load if it exists
    G->>E: XKEY_* for keys missing or blank in the file
    alt all four credentials present
        G->>G: create signingConfigs "release"
        G->>T: release.signingConfig = release
        T-->>Dev: signed APK / AAB
    else any credential missing or blank
        G->>T: release.signingConfig = null
        T->>T: doFirst check(signingConfigured) fails
        T-->>Dev: "Release signing is not configured..." (build fails)
    end
```

## Errors and refusals

| Condition | Outcome |
|-----------|---------|
| Any of the four credentials missing or blank in both sources | `assembleRelease` / `bundleRelease` fail in `doFirst` with "Release signing is not configured. Create keystore.properties at the repository root ... or set XKEY_KEYSTORE_FILE, XKEY_KEYSTORE_PASSWORD, XKEY_KEY_ALIAS and XKEY_KEY_PASSWORD in the environment." |
| Debug builds and other tasks | Not guarded; the guard matches only the two release task names |
| Wrong password or alias, missing keystore file | Left to the Android Gradle Plugin's own signing errors; no project-specific handling |
| Release workflow: a signing secret is missing | The build step fails before the build with "Missing repository secret <name>: release signing refused, nothing is published" |
| Release workflow: `XKEY_KEYSTORE_BASE64` does not decode, or decodes to an empty file | The build step fails before the build |
| Release workflow: `apksigner` fails or prints no signer digest | The build step fails and nothing is published |

## Tests

`make release-check` (`scripts/release-check.sh`) makes a one-day PKCS12
keystore with a random password in `build/release-check/` (ignored by
`/build/*`, deleted when the script exits), exports the four `XKEY_*`
variables for it, and runs `assembleRelease`. It then runs
`apksigner verify --print-certs` (build-tools `ANDROID_BUILD_TOOLS` from
`scripts/tool-pins.sh` under `ANDROID_HOME` or `ANDROID_SDK_ROOT`, or
`APKSIGNER=`) and fails
unless the APK has exactly one signer whose certificate SHA-256 digest is
the throwaway certificate's. It refuses to run while `keystore.properties`
exists, since the file would override the throwaway key.
`RELEASE_CHECK_OMIT=<one of the four XKEY_* names>` leaves that variable unset, so the
target always fails. The script exits 1 with "release-check: release build
refused without <VAR>, as the guard requires" when `assembleRelease` exits
nonzero and its output carries the guard's "Release signing is not
configured." message, the expected outcome. It exits 2 with
"release-check: GUARD BROKEN: ..." when Gradle succeeds (an unsigned APK) or
fails for any other reason. `make` itself exits 2 on any failing recipe and
names the script's status in its `Error 1` / `Error 2` line. Gradle's output
is kept in `build/release-check/gradle.log`.

`make release-workflow-test` (`scripts/tests/release-workflow-test.py`) tests
the steps of `release.yml` and `release-on-push.yml` offline with stubbed
tools, including the refusal of a missing secret or an undecodable keystore.
`ci.yml` runs it.

No CI workflow runs `make release-check`; only `release.yml` runs
`assembleRelease`. Nothing runs or verifies `bundleRelease`.

## Related features

None: release signing is build configuration and shares no code with the app's
features.
