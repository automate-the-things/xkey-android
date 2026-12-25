# Media signing architecture

> **Status: REFERENCE** · Scope: how new photos and videos are signed automatically · Last verified: 2026-12-23
> How `MediaSigningService` signs new photos and videos as they appear in `MediaStore`.

## Parts

Paths are under `app/src/main/kotlin/com/automatethethings/xkey/`.

| Part | Where | Job |
|------|-------|-----|
| `MediaSigningService` | `media/MediaSigningService.kt` | Foreground service that watches `MediaStore` and signs new items |
| `AutoSignQueue` | `media/MediaSigningService.kt` | Starts one signing job per URI for a burst of change events |
| `AutoSignHash` | `media/MediaSigningService.kt` | The content hash the service signs, with a size limit for JPEG |
| `MediaHasher` | `media/MediaHasher.kt` | Decides what is a JPEG. SHA-256 hashes: canonical for JPEG, whole-file for anything else |
| `KeyPolicyStore.withUsableKey` | `storage/KeyPolicyStore.kt` | Refuses a deleted key and holds off a delete while the key signs |
| `KeystoreManager.signApproved` | `crypto/KeystoreManager.kt` | Signs under the general key alias, checking the public key first |
| `XmpMetadataHelper` | `media/XmpMetadataHelper.kt` | `writeSignature` writes EXIF `UserComment` for a JPEG, a `<path>.xkeysig` sidecar for anything else. `persistSignature` falls back to the private store |
| `PrivateSignatureStore` | `media/XmpMetadataHelper.kt` | Signatures for media the app may not write to, in app-private storage |
| `MediaSigningSettingsRepository` | `settings/MediaSigningSettings.kt` | DataStore settings read by the service and the settings screen |
| `AuditLogger` | `audit/AuditLogger.kt` | `MEDIA_AUTO_SIGNED` on success, a failed key use when a capture is refused or fails |

## Starting and stopping

The "Auto-Sign Media" switch in the Media Signing section of `SettingsActivity`
saves `autoSignEnabled` and then starts the service with
`startForegroundService` or stops it with `stopService`. Apart from that, only
the resume after a pause (below) starts it. There is no boot receiver for it,
so after a reboot it stays off until the switch is turned on again, even
though the setting is still on.

On each `onStartCommand` the service:

1. Calls `startForeground` with type `dataSync` (passed explicitly on API 34
   and later).
2. Releases any wake lock and content observers left from an earlier start,
   so a second start does not leave two sets of observers.
3. Takes a partial wake lock with a 10-minute limit. It is not renewed.
4. Registers content observers on `MediaStore.Images.Media.EXTERNAL_CONTENT_URI`
   and `MediaStore.Video.Media.EXTERNAL_CONTENT_URI`, including descendants.
5. Signs what it missed, if signing was paused.
6. Returns `START_STICKY`.

`onDestroy` unregisters the observers, releases the wake lock and cancels
every signing job still running.

### Pause and resume

On Android 15 and later the `dataSync` services of an app may run for 6 hours
in 24 hours together. At the limit the system calls `onTimeout`, and the app
crashes if the service does not stop within a few seconds. The system can also
refuse a start (`ForegroundServiceStartNotAllowedException`, API 31 and
later): when the limit is used up, or when `START_STICKY` restarts the service
in the background.

In each case signing is paused:

- The service stops observing, releases the wake lock, cancels the jobs in
  flight and stops itself.
- The settings store records since when signing is paused. That time is before
  the oldest capture in flight. After a refused restart by the system it is
  the last time all captures were known to be handled.
- A notification that can be dismissed says that signing is paused and that
  opening xKey resumes it.
- "Auto-Sign Media" stays on. Turning it off ends the pause and removes the
  notification.

Signing resumes when the unlocked app is in the foreground again, which also
resets the daily time. `AppLockGate` sees every screen that resumes, so it
calls `MediaSigningService.resumeIfPaused`. If the setting is on and signing
is paused, the service starts and catches up:

1. It asks `MediaStore` for images and videos added or changed since the
   recorded time, 200 at a time. A recording that began before the pause and
   ended during it counts as changed.
2. It skips an item that already has a signature: embedded, in a sidecar, or
   in the private store.
3. Every other item takes the same path as a change event, four at a time.
4. When all are handled, the pause ends. If the catch-up is cut short or
   `MediaStore` cannot be read, the pause stays recorded and the next start
   catches up again.

## Signing one item

```mermaid
sequenceDiagram
    participant MS as MediaStore
    participant Svc as MediaSigningService
    participant AH as AutoSignHash
    participant KM as KeystoreManager
    participant XMP as XmpMetadataHelper
    participant AL as AuditLogger

    MS->>Svc: onChange(uri)
    Note over Svc: Skip a URI AutoSignQueue already holds
    Svc->>Svc: delay(500 ms)
    Svc->>Svc: Read settings: autoSignEnabled, signPhotos or signVideos, signingKeyId
    Svc->>Svc: KeyDao.getByKeyId(signingKeyId)
    Svc->>MS: Query the DATA column for a file path
    Svc->>AH: contentHashUri(contentResolver, uri, mimeType)
    Note over AH: JPEG: canonical hash, refused above 32 MiB<br/>Other: whole-file hash, streamed
    AH-->>Svc: Content hash (hex)
    Note over Svc,KM: Inside KeyPolicyStore.withUsableKey
    Svc->>KM: publicKeyDERAt(generalKeyAlias(keyId), permit)
    Svc->>KM: signApproved(alias, publicKeyDer, hashBytes, JCA algorithm)
    KM-->>Svc: Signature
    Svc->>Svc: SignatureEntry(role CREATOR), fingerprint = SHA-256(publicKeyDer)
    Svc->>XMP: persistSignature(data), which tries writeSignature first
    XMP-->>Svc: IN_FILE or PRIVATE_STORE
    Svc->>AL: logMediaAutoSigned(keyId, label, uri)
```

The service returns without signing, and without an audit entry, when:

- auto-sign is off, or the item's type (photo or video) is switched off;
- no signing key is set, or the key's row is gone;
- the item has no file path and its MIME type is not JPEG;
- the content cannot be read yet (a pending capture).

The URI is released, so a later change event for it tries again.

A JPEG over 32 MiB is refused. Any failure after hashing (a deleted key,
signing, or storing the signature) is final for that capture too. In both
cases the service logs a failed `media_auto_sign` key use in the audit log and
does not try the URI again.

The key signs with no prompt. `signApproved` checks that the public key under
the alias is the one just read and holds the alias gate while it signs; see
[co-signing](../co-signing/architecture.md). A key that needs user
authentication for each use cannot sign from the background, so such a key
leaves new media unsigned. A key whose authentication lasts for a set time
signs only within that time.

## Where the signature goes

`XmpMetadataHelper.writeSignature` picks the storage with
`MediaHasher.isJpegFile`:

| File | Storage |
|------|---------|
| Name ends in `.jpg` or `.jpeg`, or content starts with the JPEG bytes `FF D8 FF` | EXIF `UserComment` = `XKEY_SIG:` + JSON, written with `ExifInterface.saveAttributes` |
| Anything else (PNG, WebP, HEIC, MP4, MOV, MKV and others) | A `<path>.xkeysig` JSON file next to the media |

The hash the service stores is the one each place can be checked against
later. For a JPEG it is the canonical hash, which skips the `APPn` and `COM`
segments, so writing the EXIF block does not change it. For anything else it
is the whole-file hash, which the sidecar leaves untouched.

Without a file path, a JPEG is written through the `ContentResolver`.

The app declares no permission to write shared storage, and on API 30+ it may
not write to another app's media. When the write is refused with an
`IOException` or a `SecurityException`, `persistSignature` keeps the signature
in app-private storage (`noBackupFilesDir/media-signatures/<content hash>.json`).
`readSignatureFromUri` hashes the content it is shown and looks the hash up
there when the file carries no signature. Such a signature is verifiable on
this device only; it does not travel with a shared copy of the file.
