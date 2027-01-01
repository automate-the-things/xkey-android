# Verified media viewer

> **Status: NORMATIVE** · Scope: the media viewer's intents, rendering, overlay and audit entry · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> Engineering reference for `VerifiedMediaViewerActivity`: intents, rendering, the overlay rows, and the audit entry.

How the viewer finds signatures and decides each signer is in
[architecture.md](architecture.md).

## Intents

```xml
<activity
    android:name=".ui.VerifiedMediaViewerActivity"
    android:exported="true"
    android:label="@string/verified_viewer_title">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <data android:mimeType="image/*" />
    </intent-filter>
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <data android:mimeType="video/*" />
    </intent-filter>
</activity>
```

`resolveMediaUri` takes `intent.data`, or `EXTRA_STREAM` when there is no
data. The manifest has no `SEND` filter, so `EXTRA_STREAM` is used only by an
explicit intent. With neither, the activity finishes at once.

The MIME type is `ContentResolver.getType(uri)`, falling back to
`intent.type`. A type starting with `video/` plays as video; anything else is
shown as an image.

## Image rendering

`showImage` decodes on `Dispatchers.IO` in two passes. The first reads only
the bounds. `calculateInSampleSize` then picks the largest power of two that
keeps both decoded dimensions at or above 2048 px (`MAX_BITMAP_DIMENSION`), or
1 when none does, and the second pass decodes at that sample size. A 4000x3000
photo decodes at full size; an 8000x6000 photo decodes at 4000x3000. A decode
failure is logged and the image area stays empty.

## Video rendering

`showVideo` builds a Media3 `ExoPlayer`, attaches it to the layout's
`PlayerView`, sets `MediaItem.fromUri(uri)`, and starts playback at once
(`playWhenReady = true`). The player is released in `onDestroy`.

## Layout

`res/layout/activity_verified_viewer.xml` is a `FrameLayout` with:

| View ID | Use |
|---------|-----|
| `imageView` | The image |
| `playerView` | The video player |
| `formatChangeNoticeArea` | The file format notice at the top, until the user dismisses it. Its area ends where the panel begins and scrolls when it is smaller than the notice |
| `verificationOverlay` | Panel at the bottom, background `primary` at 80% alpha, set in code. It is as high as its content, up to the height of the screen, and scrolls when the content is higher. While the notice is shown, the panel leaves it the notice's own height, but at most half the screen. While nothing in it scrolls, touches on it go to the video player below |
| `textVerificationTitle` | "Verified Media", then "Signers (N)" once signatures are found. When a signer could not be checked and none failed: "The signatures could not be checked because the stored contacts or keys could not be read." |
| `signerListContainer` | One row per signer, built in code |
| `textNoSignatures` | "No signatures found in this file", or "The signatures of this file could not be checked" when a read failed |

## Signer rows

Each row in `signerListContainer` has, left to right:

| Part | Content |
|------|---------|
| Dot | 12 dp circle: `security_verified` for verified, `security_warning` for unknown and for not checked, `security_danger` for failed |
| Mark | ✓ for verified, ? for unknown and for not checked, ✗ for failed, in the same colour |
| Name | `Result.displayName`, bold. For a signer that was not checked, the name in the file or the first 16 fingerprint characters and `...` |
| Role | `CREATOR`, `WITNESS` or `ATTESTOR`, the `SignerRole` name. A missing or unknown role in the file reads as `CREATOR` |
| Time | The entry's timestamp as `yyyy-MM-dd HH:mm` in the local zone. An ISO 8601 instant or epoch milliseconds is parsed; anything else is shown as it is |

When `Result.claimedName` is set, an italic "Claims: <name>" line follows the
row. Under a signer that was not checked, because the stored contacts or keys
could not be read, the italic line is "Could not be checked". The row does not
show the signature algorithm.

## Audit entry

After the rows are shown, the viewer calls
`AuditLogger.logFileVerified(fileName, signerCount, verified)`, which writes a
`FILE_VERIFIED` entry. `fileName` is the URI's last path segment. `verified`
becomes the entry's `success` and is true only when every signer verified, so a
signer that was not checked makes it false.
Nothing is logged when no signatures were found or the check threw.

## Dependencies

| Library | Use |
|---------|-----|
| `androidx.media3:media3-exoplayer` | Video playback |
| `androidx.media3:media3-ui` | `PlayerView` |
| `androidx.exifinterface:exifinterface` | Reading the EXIF `UserComment` block |
