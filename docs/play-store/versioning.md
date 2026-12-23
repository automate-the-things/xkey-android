# Release versions and the target API

> **Status: REFERENCE** · Scope: the release version mapping and the target API level · Last verified: 2026-12-22
> How a release tag becomes the app's `versionName` and `versionCode`, and
> which API level the app targets for Google Play.

## versionName and versionCode

Every release is a git tag on `main`: `vMAJOR.MINOR.PATCH-alpha` for the
pre-release on each green push, `vMAJOR.MINOR.PATCH-alpha.N` for a numbered
pre-release, and `vMAJOR.MINOR.PATCH` for a final release.
[`scripts/release-version.sh`](../../scripts/release-version.sh) maps the tag:

| Field | Value |
|---|---|
| `versionName` | the tag without its leading `v` (`v0.1.1-alpha` → `0.1.1-alpha`) |
| `versionCode` | `MAJOR × 100000000 + MINOR × 1000000 + PATCH × 1000 + S` |
| `S` | `0` for `-alpha`, `N` for `-alpha.N` (1 to 899), `999` for a final release |

Examples:

| Tag | versionName | versionCode |
|---|---|---|
| `v0.1.0-alpha` | `0.1.0-alpha` | 1000000 |
| `v0.1.1-alpha` | `0.1.1-alpha` | 1001000 |
| `v0.1.1-alpha.2` | `0.1.1-alpha.2` | 1001002 |
| `v0.1.1` | `0.1.1` | 1001999 |
| `v1.2.3` | `1.2.3` | 102003999 |

Why this mapping:

- **It rises with every release.** Tags in semver order give codes in the
  same order: `-alpha` < `-alpha.N` < the final release, then the next PATCH,
  MINOR or MAJOR. Google Play refuses an upload whose `versionCode` is not
  above the one before it on the track.
- **It is never reused.** Each tag has one code and two tags never share
  one: leading zeros (`v0.01.0`) and `-alpha.0` are refused, so a version has
  one spelling.
- **It fits.** Play accepts codes up to 2100000000. The script refuses
  MAJOR over 20, MINOR over 99, PATCH over 999 and an alpha number over 899,
  and any tag that maps to 0. The automatic tags stay inside these limits:
  after PATCH 999 comes the next MINOR with PATCH 0, after MINOR 99 the next
  MAJOR, and above the highest MAJOR no tag is created and the run fails.

Late and repeated releases:

- **A late commit gets `-alpha.N`.** It is also the tag of a green commit
  whose CI ended after a newer commit was tagged. `N` is then its distance on
  `main` from the `-alpha` tag before it.
- **Its bundle can be too old for a track.** Such a tag has a lower
  `versionCode` than the newer tag, so Google Play refuses its bundle on a
  track that already holds the newer one.
- **A repeated release keeps its code.** A release that is dispatched again
  keeps its tag, so its `versionCode` is the same. Play takes one upload per
  code: a bundle that was uploaded once cannot be replaced by the rebuilt one.

The script prints `versionName=<name>` and `versionCode=<code>`, or exits 1
with a message and prints nothing. The release build passes both to Gradle:

```sh
eval "$(scripts/release-version.sh "$TAG")"
gradle bundleRelease -Pxkey.versionName="$versionName" -Pxkey.versionCode="$versionCode"
```

`app/build.gradle.kts` reads the two properties. Without them a build keeps
the development defaults (`versionCode` 1, `versionName` `1.0.0`), and the App
Bundle tasks (`bundleRelease`, `packageReleaseBundle`, `signReleaseBundle`)
refuse to run with "Release version is not set". Setting one property without
the other, a blank value or a code outside 1 to 2100000000 fails the build.
`make release-version-test` tests the mapping.

## Target API level

`targetSdk` is **36** (Android 16).

Source: Google Play's target API level requirements,
<https://developer.android.com/google/play/requirements/target-sdk>, read on
2026-12-22: "Starting August 31 2026: New apps and app updates must target
Android 16 (API level 36) or higher to be submitted to Google Play". The
exceptions it lists (Wear OS, Android Automotive OS, Android TV, Android XR)
do not apply to xKey, a phone app.

Before the first upload, read the page again: if the requirement has risen,
raise `targetSdk` in `app/build.gradle.kts` and the Robolectric framework jar
(`robolectricAndroidAll` in `gradle/libs.versions.toml`, the version
Robolectric maps that API level to) with it, and update this section.
