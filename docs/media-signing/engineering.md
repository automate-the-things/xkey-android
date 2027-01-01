# Media auto-signing

> **Status: NORMATIVE** · Scope: the media signing service's lifecycle, hashing, storage format, settings and limits · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> Engineering reference for `MediaSigningService`: lifecycle, hashing, storage format, settings, manifest entries and limits.

The flow is in [architecture.md](architecture.md).

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> CatchingUp: Auto-Sign Media switched on and access granted, or unlocked app opened with it on
    Observing --> Signing: MediaStore change for an unclaimed URI
    Signing --> Observing: Signed, skipped, or failed (logged)
    Observing --> Stopped: Switched off (stopService) or onDestroy
    Observing --> Paused: Daily time limit (onTimeout)
    Signing --> Paused: Daily time limit (onTimeout)
    Stopped --> Paused: Foreground start refused
    Paused --> CatchingUp: Unlocked app in the foreground
    CatchingUp --> Observing: Everything handled (pause ends), or something left (pause stays)
    Paused --> Stopped: Switched off
```

The service uses `CoroutineScope(SupervisorJob() + Dispatchers.IO)`. Each
newly claimed URI gets its own job, so several captures in a burst are hashed
and signed at the same time. `onDestroy` cancels all of them.

The service also observes new captures while it catches up. With nothing
missed, the catch-up ends at once.

Each signing attempt has one outcome:

| Outcome | When | Effect |
|---------|------|--------|
| `DONE` | Signed, or a failure that was audited | Later events for the URI are ignored |
| `SKIPPED` | Auto-sign or the type is off, the item counts as deleted, or its content already has a signature | Handled; a later event is looked at again |
| `RETRY` | No key, no row or path yet, or the content cannot be read | The capture stays unfinished |

## Limits

| Limit | Value |
|-------|-------|
| `dataSync` running time | 6 hours in 24 hours for the whole app, on Android 15 and later. The system sets it, and resets it when the user brings the app to the foreground |
| Pause time | 30 seconds before the oldest capture in flight or unfinished, or before the limit (`EVENT_LAG_MS`), because a change event arrives after its row is added |
| Catch-up query | 200 items (`CATCH_UP_PAGE`), repeated until none are left |
| Catch-up signing | 4 items at a time (`CATCH_UP_PARALLEL`) |
| Unreadable capture | Keeps the pause and is tried again at each start, until it is readable or deleted |
| Capture without a row | Counts as deleted 1 hour after its first event (`MISSING_ROW_MS`) |
| Unfinished captures in memory | 200 (`MAX_UNFINISHED`); the progress stays before one that did not fit, so a later catch-up lists it |

During a pause nothing is signed until the user opens and unlocks xKey. The
pause and the catch-up are described in
[architecture.md](architecture.md#pause-and-resume).

## Change events

| Detail | Value |
|--------|-------|
| Observed URIs | `MediaStore.Images.Media.EXTERNAL_CONTENT_URI`, `MediaStore.Video.Media.EXTERNAL_CONTENT_URI`, with descendants |
| Wait before hashing | 500 ms (`SIGN_DELAY_MS`), so the camera can finish writing |
| Duplicate guard | `AutoSignQueue` claims a URI when its first event arrives, before the wait, so a burst of events for one capture starts one signing job; an attempt that is skipped, throws or is cancelled releases its own claim, not that of a newer job |
| Set size | When it passes 1000 entries, 500 are removed in iteration order. The set is hash-based, so these are not the oldest |

The set lives in memory only, so a URI can come up again after a restart or
after the set was trimmed. Signing writes only the service's own `CREATOR` entry
and would replace what is there, co-signatures included. The service therefore
looks for signature data after hashing and before it uses the key, in this
order:

1. the file path: the EXIF block and the sidecar (`XmpMetadataHelper.readSignature`);
2. for a JPEG, the URI (`XmpMetadataHelper.readSignatureFromUri`);
3. the private store, by content hash.

| Found | Result |
|-------|--------|
| At least one signature for the present content hash, in any of these places | Not signed, `SKIPPED` |
| No such signature, and signature data that cannot be read or parsed | Not signed, nothing written; a failed key use is logged, `DONE` |
| Nothing, an empty signature list, or data for another content hash (the file was edited after signing) | Signed |

The check does not verify the signatures it finds. A file path that is missing
or not open to the app does not count as unreadable signature data, and neither
does a directory in the sidecar's place.

## Hashing

With a file path, `AutoSignHash.hashTypeForPath` decides the type from the
name or the first bytes (`MediaHasher.isJpegFile`). Without one, the service
uses the content resolver's MIME type. `AutoSignHash.contentHashUri` then
hashes the content:

| Content | Hash |
|---------|------|
| Type `image/jpeg` or `image/jpg`, or first bytes `FF D8 FF` | `MediaHasher.hashCanonical`: SHA-256 with the `APPn` and `COM` segments left out. A malformed JPEG is hashed whole. The file is read into memory, up to 32 MiB (`MAX_CANONICAL_JPEG_BYTES`); a larger one throws `TooLargeException` |
| Anything else | `MediaHasher.hashStream`: SHA-256 of the whole file, streamed |

The service turns the hex hash into bytes and signs those bytes with the JCA
algorithm for the key (`KeystoreManager.jcaSignatureAlgorithm`). That
algorithm hashes the content-hash bytes again with its own digest before
signing: SHA-256 for ES256 and RS256, SHA-384 for ES384 and RS384, SHA-512 for
ES512 and RS512. These six are the only algorithms the key spinner offers and
the only ones `SignatureVerifier` checks, with the same mapping.

## Signature block

The service writes one `ContentAuthenticityData` with one entry:

```json
{
    "version": 1,
    "contentHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "hashAlgorithm": "SHA-256",
    "signatures": [
        {
            "keyFingerprint": "a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890",
            "signerName": "Camera key",
            "algorithm": "ES256",
            "value": "MEUCIQDxE9vVU3r7KnYm+B8r8r5w...",
            "timestamp": "2026-11-23T14:30:00Z",
            "role": "CREATOR"
        }
    ]
}
```

| Field | Value from the service |
|-------|------------------------|
| `contentHash` | The hash above, in hex |
| `keyFingerprint` | SHA-256 of the public key DER under the general key alias |
| `signerName` | The key's label |
| `algorithm` | The key's algorithm from its `KeyDao` row |
| `value` | Base64 signature, no line wrap |
| `timestamp` | `Instant.now()` in ISO 8601 |
| `role` | `CREATOR` |

The full field list is in
[file operations](../file-operations/engineering.md#xkeysig-json-format).
Co-signatures added later go in the same `signatures` array; see
[co-signing](../co-signing/engineering.md).

## Storage

With a file path, `XmpMetadataHelper` decides with `MediaHasher.isJpegFile`, by
the file name or the first bytes, not by MIME type:

| File | Write | Read (`readSignature`) |
|------|-------|------------------------|
| Name ends in `.jpg` or `.jpeg`, or first bytes `FF D8 FF` | `ExifInterface` `TAG_USER_COMMENT` = `XKEY_SIG:` + JSON, then `saveAttributes()` | EXIF first, then the sidecar |
| Anything else | `<path>.xkeysig`, the JSON alone | Sidecar only |

Without a file path, the service decides by the content resolver's MIME type. A
JPEG gets the same EXIF block, written through the `ContentResolver`. Any other
item stays unfinished until its row has a path.

When the write is refused, `persistSignature` keeps the signature in
`PrivateSignatureStore`; see
[architecture.md](architecture.md#where-the-signature-goes).

`readSignatureFromUri` reads the EXIF block of a JPEG, then looks up the
content hash in the private store. It never looks for a sidecar, because a
content URI has no path to put `.xkeysig` after.
The [viewer](../verified-media-viewer/architecture.md#finding-the-signature-block)
looks for the sidecar itself, which works only for a `file://` URI or a
document URI. File operations ask the user to pick the `.xkeysig` file.

Both readers return null only when there is no signature. Media that does not
open, and signature data that is there but cannot be read or parsed, throw. An
error in one place does not stop the search: a signature in a later place is
returned, and the first error is thrown only when no place has one. The viewer,
co-signing and Verify in file operations then say that the signatures could not
be checked, and Verify still asks for the `.xkeysig` file.

The `XKEY_SIG:` prefix marks the comment as xKey's. A comment without it is
ignored, and writing a signature replaces whatever comment the photo had.

## Settings

`MediaSigningSettingsRepository` stores these in the DataStore file
`media_signing_settings`:

| Setting | Key | Default |
|---------|-----|---------|
| `autoSignEnabled` | `auto_sign_enabled` | `false` |
| `signingKeyId` | `signing_key_id` | none |
| `signPhotos` | `sign_photos` | `true` |
| `signVideos` | `sign_videos` | `true` |

The same file keeps four times, in epoch milliseconds. Turning auto-sign off
removes all of them.

| Key | Meaning |
|-----|---------|
| `paused_since` | Captures added since then may be unsigned. It stays while the service runs, until a catch-up has handled everything |
| `signed_up_to` | Captures added before then were handled. It never passes an unfinished capture. A refused start pauses from here, and so does a start that finds no pause |
| `photos_on_since` | When photos were last switched on after they had been off. The catch-up signs no photo added before then |
| `videos_on_since` | The same for videos |

Turning `autoSignEnabled` on or off writes a settings-changed audit entry
(`mediaAutoSign`). The other three are saved without one.

The settings screen section, built in `SettingsActivity`, has the Auto-Sign
Media switch, a Signing Key spinner, and Sign Photos and Sign Videos
switches. The spinner and the two switches show only while auto-sign is on.
The spinner lists keys whose type is `signing` or `fido2` and whose algorithm
is ES256, ES384, ES512, RS256, RS384 or RS512. The service signs only under
the general key alias. A FIDO2 credential registered on the phone is stored
under its credential alias, so choosing one leaves every new item unsigned. A
`fido2` key the desktop created with `local.generateKey` is under the general
alias and signs.

## Manifest entries

```xml
<uses-permission android:name="android.permission.READ_MEDIA_IMAGES" />
<uses-permission android:name="android.permission.READ_MEDIA_VIDEO" />
<uses-permission android:name="android.permission.READ_MEDIA_VISUAL_USER_SELECTED" />
<uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"
    android:maxSdkVersion="32" />
<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />
<uses-permission android:name="android.permission.WAKE_LOCK" />

<service
    android:name=".media.MediaSigningService"
    android:foregroundServiceType="dataSync"
    android:exported="false" />
```

The settings screen asks for these at run time, for the types that are on
(`MediaAccess.permissionsToRequest`):

| API level | Permissions |
|-----------|-------------|
| 28 to 32 | `READ_EXTERNAL_STORAGE` |
| 33 | `READ_MEDIA_IMAGES`, `READ_MEDIA_VIDEO`, `POST_NOTIFICATIONS` |
| 34 and later | The same, and `READ_MEDIA_VISUAL_USER_SELECTED` |

With `READ_MEDIA_VISUAL_USER_SELECTED` alone the app sees only the items the
user selected, so nothing new. The service treats that as no access. The steps
after the answer are in [architecture.md](architecture.md#permissions).

## Notification

| Property | Value |
|----------|-------|
| Notification ID | 2002 |
| Channel ID | `media_signing_channel` |
| Channel name | "xKey Media Signing" |
| Channel importance | Low |
| Title | "Media Signing Active" |
| Text | "Auto-signing new photos and videos" |
| Ongoing | Yes |
| Tap | Opens the app's launcher activity |

While signing is paused, this one takes its place on the same channel:

| Property | Value |
|----------|-------|
| Notification ID | 2003 |
| Title | "Media Signing Paused" |
| Text | "Auto-signing is paused. Open xKey to resume it and sign what it missed." |
| Ongoing | No |
| Tap | Opens the app's launcher activity |
| Removed | When the user taps it, the service runs again, or auto-sign is turned off |

## Audit events

| Event | When |
|-------|------|
| `MEDIA_AUTO_SIGNED` (`logMediaAutoSigned(keyId, label, uri)`) | After the signature is stored, in or beside the file or in the private store |
| Failed key use, operation `media_auto_sign` (`logKeyUsed`) | A JPEG is over 32 MiB, signature data that is already there cannot be read, or signing or storing the signature fails |
| Settings changed, `mediaAutoSign` | The Auto-Sign Media switch changes |
