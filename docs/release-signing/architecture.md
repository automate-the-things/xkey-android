# Release signing architecture

> **Status: REFERENCE** · Last verified: 2026-12-22
> As-built description of how `assembleRelease` and `bundleRelease` are signed from credentials kept outside version control.

## Summary

The release build type takes its signing config from four credentials read at
Gradle configuration time: first from `keystore.properties` at the repository
root, otherwise from environment variables. When any of the four is missing or
blank, no `release` signing config is created, and a `doFirst` check makes
the release packaging and lifecycle tasks fail with a message naming both
sources, before anything is packaged or signed, instead of emitting an
`-unsigned.apk` that looks like a successful build. The App Bundle also needs
the release's version (`-Pxkey.versionName`, `-Pxkey.versionCode`, from
`scripts/release-version.sh <tag>`; see
[play-store/versioning.md](../play-store/versioning.md)).

## Components

| Element | File | Role |
|---------|------|------|
| `releaseSigningCredentials` (script value) | `app/build.gradle.kts` | Resolves `storeFile`, `storePassword`, `keyAlias`, `keyPassword`; null unless all four are set |
| `signingConfigs { create("release") }` | `app/build.gradle.kts` | Created only when the credentials resolved; `storeFile` resolved relative to the repository root |
| `buildTypes.release.signingConfig` | `app/build.gradle.kts` | `signingConfigs.findByName("release")`, null when unconfigured |
| `releaseVersion` (script value) | `app/build.gradle.kts` | `versionName` and `versionCode` from the Gradle properties `xkey.versionName` / `xkey.versionCode`; null when neither is set (development defaults), a build error when only one is set, one is blank or the code is outside 1..2100000000 |
| Release task guard (`releaseSigningTasks`: `assembleRelease`, `bundleRelease`, `packageRelease`, `packageReleaseBundle`, `signReleaseBundle`) | `app/build.gradle.kts` | `doFirst { check(signingConfigured) }`, and on the three bundle tasks `check(versionSet)`; the values are captured at configuration time so the configuration cache can serialize the task. The packaging tasks run before anything is signed, so a refused build leaves no release APK or bundle |
| `keystore.properties`, `*.jks`, `*.keystore`, `*.p12`, `*.pfx` entries | `.gitignore` | Keep the credentials file and keystores out of version control; only a `debug.keystore` may be tracked |
| `**/keystore.properties`, `**/*.jks`, `**/*.keystore`, `**/*.p12`, `**/*.pfx` entries | `.dockerignore` | Keep the credentials file and keystores out of Docker build contexts |
| Release signing section | `README.md` | Operator instructions |
| `release-check` target | `Makefile`, `scripts/release-check.sh` | Builds `assembleRelease bundleRelease` with a throwaway keystore under `build/release-check/`; checks the APK's one signer with `apksigner`, the bundle with `bundletool validate`, its versionCode and its one signer with `jarsigner`/`keytool` |
| `release-version-test` target | `Makefile`, `scripts/release-version-test.sh` | Tests the tag to versionName/versionCode mapping |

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

## Main flow

```mermaid
sequenceDiagram
    actor Dev as Developer / CI
    participant G as Gradle (app/build.gradle.kts)
    participant P as keystore.properties
    participant E as Environment
    participant T as assembleRelease / bundleRelease

    Dev->>G: ./gradlew assembleRelease
    G->>P: load if it exists
    G->>E: XKEY_* for keys the file lacks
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
| Any of the four credentials missing or blank in both sources | `packageRelease` / `packageReleaseBundle` (or the lifecycle tasks) fail in `doFirst`, before signing, with "Release signing is not configured. Create keystore.properties at the repository root ... or set XKEY_KEYSTORE_FILE, XKEY_KEYSTORE_PASSWORD, XKEY_KEY_ALIAS and XKEY_KEY_PASSWORD in the environment." |
| Bundle built without `xkey.versionName` and `xkey.versionCode` | `packageReleaseBundle` / `bundleRelease` fail with "Release version is not set. ..." |
| Only one version property, a blank one, or a versionCode outside 1..2100000000 | The build fails at configuration with a message naming the value |
| Debug builds and other tasks | Unaffected; the guard matches only the release task names above |
| Wrong password or alias, missing keystore file | Left to the Android Gradle Plugin's own signing errors; no project-specific handling |

## Tests

`make release-check` (`scripts/release-check.sh`) makes a one-day PKCS12
keystore with a random password in `build/release-check/` (ignored by
`/build/*`, deleted when the script exits), exports the four `XKEY_*`
variables for it, and runs `assembleRelease bundleRelease` with the version of
`RELEASE_CHECK_TAG` (default `v0.1.1-alpha`). It then runs
`apksigner verify --print-certs` (build-tools `ANDROID_BUILD_TOOLS` from
`scripts/tool-pins.sh` under `ANDROID_HOME`, or `APKSIGNER=`) and fails
unless the APK has exactly one signer whose certificate SHA-256 digest is
the throwaway certificate's; and on the bundle `bundletool validate`
(`BUNDLETOOL=<jar>`, or the jar pinned by `BUNDLETOOL_VERSION` and
`BUNDLETOOL_SHA256` in `scripts/tool-pins.sh`, fetched into
`build/release-check-tools/` and checked on every run), `bundletool dump
manifest` for the tag's versionCode, `jarsigner -verify` (without `-strict`;
its "jar verified." line is required) and
`keytool -printcert -jarfile`, which must show exactly one signer, with the
throwaway certificate. The bundle checks are in
`scripts/release-bundle-verify.sh`, which the release workflow runs too: the
signer is the first certificate of the one signer's chain; the issuer and
timestamp certificates after it are ignored, and a certificate whose name
holds a line break is refused. `make release-check` refuses to run while `keystore.properties`
exists, since the file would override the throwaway key.
`RELEASE_CHECK_OMIT=<one XKEY_* name>` leaves that variable unset, and
`RELEASE_CHECK_OMIT=VERSION` leaves out the version properties, so the
target always fails. The script exits 1 with "release-check: release build
refused without <VAR>, as the guard requires" when Gradle exits
nonzero, its output carries the guard's message ("Release signing is not
configured." or "Release version is not set.") and no release APK or bundle
was left behind (for `VERSION`, no bundle), the expected outcome. It exits 2 with
"release-check: GUARD BROKEN: ..." when Gradle succeeds (an unsigned APK) or
fails for any other reason, or leaves an artifact it should have refused. `make` itself exits 2 on any failing recipe and
names the script's status in its `Error 1` / `Error 2` line. Gradle's output
is kept in `build/release-check/gradle.log`.

On a release tag, `.github/workflows/release.yml` runs `assembleRelease` and
`bundleRelease` with the signing credentials from the repository secrets. On
pull requests that touch the release build, `.github/workflows/ci.yml` runs
`make release-check` with a throwaway key.

## Related features

None: release signing is build configuration and shares no code with the app's
features.
