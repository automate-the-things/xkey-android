# Release signing architecture

> **Status: NORMATIVE** · Scope: signing of release builds, the APK and the App Bundle, and the release version · Last verified: 2027-01-02
> Conflicts with this document are defects. Fix them here first.
>
> As-built description of how `assembleRelease` and `bundleRelease` are signed from credentials kept outside version control, and how the release workflow supplies them.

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

The Release workflow signs the alpha APK and the App Bundle this way in CI,
with a keystore and passwords from repository secrets.

## Components

| Element | File | Role |
|---------|------|------|
| `releaseSigningCredentials` (script value) | `app/build.gradle.kts` | Resolves `storeFile`, `storePassword`, `keyAlias`, `keyPassword`; null unless all four are set |
| `signingConfigs { create("release") }` | `app/build.gradle.kts` | Created only when the credentials resolved; `storeFile` is resolved against the repository root |
| `buildTypes.release.signingConfig` | `app/build.gradle.kts` | `signingConfigs.findByName("release")`, null when unconfigured |
| `releaseVersion` (script value) | `app/build.gradle.kts` | `versionName` and `versionCode` from the Gradle properties `xkey.versionName` / `xkey.versionCode`; null when neither is set (development defaults), a build error when only one is set, one is blank or the code is outside 1..2100000000 |
| Release task guard (`releaseSigningTasks`: `assembleRelease`, `bundleRelease`, `packageRelease`, `packageReleaseBundle`, `signReleaseBundle`) | `app/build.gradle.kts` | `doFirst { check(signingConfigured) }`, and on the three bundle tasks `check(versionSet)`; the values are captured at configuration time so the configuration cache can serialize the task. The packaging tasks run before anything is signed, so a refused build leaves no release APK or bundle |
| `keystore.properties`, `*.jks`, `*.keystore`, `*.p12`, `*.pfx` entries | `.gitignore` | Keep the credentials file and keystores out of version control; only a `debug.keystore` may be tracked |
| `**/keystore.properties`, `**/*.jks`, `**/*.keystore`, `**/*.p12`, `**/*.pfx` entries | `.dockerignore` | Keep the credentials file and keystores out of Docker build contexts |
| `release-check` target | `Makefile`, `scripts/release-check.sh` | Builds `assembleRelease bundleRelease` with a throwaway keystore under `build/release-check/`; checks the APK's one signer with `apksigner`, the bundle with `bundletool validate`, its versionCode and its one signer with `jarsigner`/`keytool` |
| `release-version-test` target | `Makefile`, `scripts/release-version-test.sh` | Tests the tag to versionName/versionCode mapping |
| `release-bundle-verify-test` target | `Makefile`, `scripts/release-bundle-verify-test.sh` | Tests `scripts/release-bundle-verify.sh`, the check of the App Bundle's signature, signer and versionCode |
| Release workflow | `.github/workflows/release.yml` | Builds, signs, verifies and publishes the alpha APK and App Bundle for a `v*-alpha*` tag, with the SBOM and the third-party notices of the tagged commit |
| `sbom` target | `Makefile`, `scripts/sbom-check.sh` | Writes the release APK's CycloneDX SBOM and checks its shape; `SBOM_VERSION_NAME` and `SBOM_VERSION_CODE` give it the release version |
| `licence-check` target | `Makefile`, `scripts/licence-check.sh` | Makes the SBOM, then fails on a part whose licence `docs/licence-allowlist` does not cover, or that has no entry with its whole licence text in `app/src/main/res/raw/third_party_notices.md` |
| `notices` target | `Makefile`, `scripts/notices.sh` | Writes that file from the SBOM and the files of each part. The app shows it under Settings, Licences, and a release publishes it |
| Release on push workflow | `.github/workflows/release-on-push.yml` | After each green CI push run on `main`, dispatches `release.yml` again for alpha tags still to be published, then tags the green commits of `main` that have no tag and dispatches `release.yml` on each new tag |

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

## Signing a local release build

Create `keystore.properties` at the repository root. It is in `.gitignore`.

```properties
storeFile=release.jks
storePassword=...
keyAlias=xkey
keyPassword=...
```

`storeFile` is relative to the repository root. In CI, set the four environment
variables instead.

`assembleRelease` needs nothing more. `bundleRelease` also needs
`-Pxkey.versionName=<name> -Pxkey.versionCode=<code>`;
`scripts/release-version.sh <tag>` prints both values.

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

### Certificates of a released app

| Where the app comes from | Signed by | Digest |
|---|---|---|
| The APK of a GitHub release | the release key, which is also the upload key for Google Play | `signer-cert-sha256.txt` of the release |
| Google Play | Google's app signing key (Play App Signing) | the Play Console, under App signing; every SHA-256 it lists |

The two are different apps to Android: a phone moves from one to the other only
by uninstalling, which deletes its keys. A desktop accepts the digests its
allow-list names, so an organization can accept one source and refuse the other.

## Release workflow

`release.yml` runs on a pushed `v*-alpha*` tag or on a manual dispatch, and
its jobs run only on a tag ref. The tag must point to a commit on `main`.
That exact commit must have a successful `ci.yml` run on `main`, started by a
push or by `workflow_dispatch`. Both are checked before anything is built or
signed.

1. The build job reads four repository secrets: `XKEY_KEYSTORE_BASE64` (the
   base64-encoded keystore), `XKEY_KEYSTORE_PASSWORD`, `XKEY_KEY_ALIAS` and
   `XKEY_KEY_PASSWORD`. All four must be set, or the run fails before anything
   is signed and publishes nothing. The key and its passwords are never stored
   in the repository.
2. `scripts/release-version.sh "$TAG"` gives `versionName` and `versionCode`
   ([play-store/versioning.md](../play-store/versioning.md)).
3. It downloads bundletool at `BUNDLETOOL_VERSION` and checks the jar against
   `BUNDLETOOL_SHA256`, both from `scripts/tool-pins.sh`.
4. It decodes the keystore to a temporary file that is deleted when the step
   exits.
5. In the toolchain image, without network, it runs
   `assembleRelease bundleRelease` with `-Pxkey.versionName` and
   `-Pxkey.versionCode`. The keystore is mounted read-only and
   `XKEY_KEYSTORE_FILE` points at it. The Gradle configuration cache is off for
   this run.
6. In the same container it runs `apksigner verify --print-certs` on the APK and
   `scripts/release-bundle-verify.sh <aab> <bundletool.jar>` on the bundle. That
   script runs `bundletool validate`, reads the `versionCode` from the bundle's
   manifest and runs `jarsigner -verify`. It requires that the signature covers
   every entry and has exactly one signer, and prints `versionCode=` and
   `signer=`.
7. The bundle's `versionCode` must be the tag's. The bundle's signer must be the
   certificate that signed the APK, which is the upload certificate.
8. A step of its own then runs `make licence-check`, which makes the SBOM first,
   with the tag's `versionName` and `versionCode` in the same toolchain image. This container has the network,
   because the licences come from each dependency's POM. It gets a copy of the
   tagged commit's files and nothing else: no signing secret, no keystore, no
   output of the signing step and no directory of the runner, so it cannot change
   the signed files. Only the SBOM file is copied back. The step runs
   `scripts/sbom-check.sh` on it and requires that its version is the tag's
   `versionName`. It takes the third-party notices from the files of the tagged
   commit, so they are the ones the app shows. It adds both files to the release
   files and to `SHA256SUMS`.
9. The publish job checks the checksums and the tag, then creates a GitHub
   pre-release with six files: `xkey-android-<tag>.apk`,
   `xkey-android-<tag>.aab`, `xkey-android-<tag>.cdx.json` (the SBOM),
   `third-party-notices-<tag>.md`, `SHA256SUMS` and `signer-cert-sha256.txt`.
   The release notes carry the SHA-256 of the APK, of the bundle, of the SBOM,
   of the notices and of the signer certificate. The required files are
   `SHA256SUMS` and every file it lists. When the tag already has a published release with every required
   file, the job leaves it as it is. A draft, or a release that lacks a file,
   gets every file of the new build, is checked again and is then published.

`release-on-push.yml` starts when a CI run on `main` completes. It does its work
only when a push started that run and the run succeeded. A green push of code to
`main` gets a release; a push that changes documentation only gets none. Each
run reconciles all of `main`:

1. It dispatches `release.yml` again for an alpha tag when no published release
   holds the APK, `SHA256SUMS` and `signer-cert-sha256.txt` fully uploaded, and
   also `xkey-android-<tag>.aab`, `xkey-android-<tag>.cdx.json` and
   `third-party-notices-<tag>.md`, each when the `release.yml` of that tag
   publishes one, the tagged commit is at most 14 days old and has a successful CI run on `main`,
   no release run for the tag is queued or running, and the tag has had fewer
   than 3 release runs. The documentation rule of step 2 does not apply to a tag
   that exists.
2. It tags, oldest first, every commit after the oldest `v*` tag that has a
   successful CI push run and no tag, and dispatches `release.yml` for each new
   tag. It looks for CI runs of the last 14 days at most. A commit that changes
   documentation only (`DOCS_ONLY_PATTERN`, the same as in `ci.yml`) gets no
   tag, because its CI run skips the build and the tests and is green on failed
   code too. There is one exception. Code that reached `main` in one push with
   later documentation commits has no CI push run of its own; the first later
   commit that has one is tagged when that run is green. When that run failed or
   has not ended, no later documentation commit is tagged for that code. A
   commit whose diff is empty or cannot be read counts as code. When GitHub does
   not answer whether a commit has a CI push run, the release run fails.

The next version is the highest `v*` tag with PATCH+1 and `-alpha`; the first is
`v0.1.0-alpha`. After PATCH 999 comes the next MINOR, and after MINOR 99 the
next MAJOR. A tag that `scripts/release-version.sh` refuses is not created, and
the run fails. A commit older than one already tagged gets `vX.Y.Z-alpha.N`,
where N, from 1 to 899, is its distance on `main` from the `vX.Y.Z-alpha` tag.
When there is no such number (N is over 899 or taken, or the nearest tag is not
an alpha), the commit stays untagged and the run prints a warning. While `main`
has no `v*` tag, only the commit whose CI run started the run is tagged. Tags
are never moved.

## Main flow

```mermaid
sequenceDiagram
    actor Dev as Developer / release workflow
    participant G as Gradle (app/build.gradle.kts)
    participant P as keystore.properties
    participant E as Environment
    participant T as packageRelease / packageReleaseBundle

    Dev->>G: ./gradlew assembleRelease bundleRelease -Pxkey.versionName=... -Pxkey.versionCode=...
    G->>P: load if it exists
    G->>E: XKEY_* for keys missing or blank in the file
    alt all four credentials present
        G->>G: create signingConfigs "release"
        G->>T: release.signingConfig = release
        T->>T: doFirst check(signingConfigured) passes
        T-->>Dev: APK packaged and signed
        alt release version set
            T->>T: doFirst check(versionSet) passes (bundle tasks)
            T-->>Dev: App Bundle packaged and signed
        else no release version
            T-->>Dev: "Release version is not set..." (bundle refused before packaging)
        end
    else any credential missing or blank
        G->>T: release.signingConfig = null
        T->>T: doFirst check(signingConfigured) fails, before packaging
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
| Release workflow: a signing secret is missing | The build step fails before the build with "Missing repository secret <name>: release signing refused, nothing is published" |
| Release workflow: `XKEY_KEYSTORE_BASE64` does not decode, or decodes to an empty file | The build step fails before the build |
| Release workflow: `scripts/release-version.sh` gives no version for the tag | The build step fails before the build; nothing is published |
| Release workflow: the bundletool jar does not match its pinned SHA-256 | The build step fails before the build; nothing is published |
| Release workflow: `apksigner` fails or prints no signer digest | The build step fails and nothing is published |
| Release workflow: the App Bundle was not verified | The build step fails with "The App Bundle was not verified", or with the error of `scripts/release-bundle-verify.sh`; nothing is published |
| Release workflow: the bundle's `versionCode` is not the tag's | The build step fails and names both codes; nothing is published |
| Release workflow: the bundle's signer is not the APK's | The build step fails and names both digests; nothing is published |
| Release workflow: the SBOM cannot be made, is not a regular file or fails `scripts/sbom-check.sh` | The SBOM step fails and names the reason; nothing is published |
| Release workflow: a part's licence is not on the allowlist, or the part has no entry with its licence text in the notices | The SBOM step fails and names the part; nothing is published |
| Release workflow: the tagged commit's notices are missing or not a regular file | The SBOM step fails with "The third-party notices of <tag> are not a regular file"; nothing is published |
| Release workflow: the SBOM's version is not the tag's `versionName` | The SBOM step fails and names both versions; nothing is published |
| Release workflow: the tagged commit has no successful CI run on `main` | The version step fails with "No successful CI run (a push or workflow_dispatch on main) for <sha>; release <tag> refused"; nothing is built |
| Release workflow: the CI runs cannot be listed | The version step fails with "Could not list the CI runs of <sha>; release <tag> refused"; nothing is built |
| Release workflow: the tag has more than one release | The publish step fails and names the release ids |
| Release workflow: a release still lacks a required file after the upload | The publish step fails and the release is not published |

## Tests

`make release-check` (`scripts/release-check.sh`) makes a one-day PKCS12
keystore with a random password in `build/release-check/` (ignored by
`/build/*`, deleted when the script exits), exports the four `XKEY_*`
variables for it, and runs `assembleRelease bundleRelease` with the version of
`RELEASE_CHECK_TAG` (default `v0.1.1-alpha`). It then runs
`apksigner verify --print-certs`. It takes `apksigner` from the first of these
that has one: `APKSIGNER=`, the build-tools `ANDROID_BUILD_TOOLS` from
`scripts/tool-pins.sh` under `ANDROID_HOME` or `ANDROID_SDK_ROOT`, the only
other installed build-tools with one, then `PATH`. It prints the path and
version it uses, and fails
unless the APK has exactly one signer whose certificate SHA-256 digest is
the throwaway certificate's; and on the bundle `bundletool validate`
(`BUNDLETOOL=<jar>`, or the jar pinned by `BUNDLETOOL_VERSION` and
`BUNDLETOOL_SHA256` in `scripts/tool-pins.sh`, fetched into
`build/release-check-tools/` and checked on every run), `bundletool dump
manifest` for the tag's versionCode, `jarsigner -verify` (without `-strict`;
its "jar verified." line is required) and
`keytool -printcert -jarfile`, which must show exactly one signer, with the
throwaway certificate. Every entry of the bundle must be signed, all by the
same signer. The bundle checks are in
`scripts/release-bundle-verify.sh`, which the release workflow runs too: the
signer is the first certificate of the one signer's chain; the issuer and
timestamp certificates after it are ignored, and a certificate whose name
holds a line break is refused. `make release-check` refuses to run while `keystore.properties`
exists, since the file would override the throwaway key.
`RELEASE_CHECK_OMIT=<one of the four XKEY_* names>` leaves that variable unset, and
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

`make release-workflow-test` (`scripts/tests/release-workflow-test.py`) tests
the steps of `release.yml` and `release-on-push.yml` offline with stubbed
tools, including the refusal of a missing secret or an undecodable keystore,
what the container that makes the SBOM is given, and the refusal of a bad SBOM
or of missing notices.
It also tests the version variables of `make sbom`.
`ci.yml` runs it.

The build job of `ci.yml` runs `make release-check` in the toolchain image,
without network, with a throwaway key and no repository secret. It does so on
pull requests and merge queue runs whose diff touches the release build: the
release workflows, the `Makefile`, `release-check`, `release-version`,
`release-bundle-verify`, `sbom-check`, `scripts/tool-pins.sh`, the Gradle build
files or the toolchain Dockerfile. A diff that is empty or cannot be read runs
it too. A merge queue run skips the build job when a green pull request run
tested the same tree. The runner first downloads the pinned bundletool jar into
`build/release-check-tools/`, because the container has no network. On the same
diffs the job then runs `make sbom`, in a container that has the network.

On a release tag, `.github/workflows/release.yml` runs `assembleRelease` and
`bundleRelease` with the signing credentials from the repository secrets.

## Related features

None: release signing is build configuration and shares no code with the app's
features.
