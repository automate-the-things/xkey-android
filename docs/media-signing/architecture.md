# Media signing architecture

> **Status: REFERENCE** · Scope: how new photos and videos are signed automatically · Last verified: 2026-12-23
> How `MediaSigningService` signs new photos and videos as they appear in `MediaStore`.

## Parts

Paths are under `app/src/main/kotlin/com/automatethethings/xkey/`.

| Part | Where | Job |
|------|-------|-----|
| `MediaSigningService` | `media/MediaSigningService.kt` | Foreground service that watches `MediaStore` and signs new items |
| `AutoSignQueue` | `media/MediaSigningService.kt` | Starts one signing job per URI for a burst of change events |
| `MediaAccess` | `media/MediaAccess.kt` | The media permissions: which to ask for, and which access was granted |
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
saves `autoSignEnabled`. Turning it on then asks for the permissions (below),
and the answer starts the service with `startForegroundService`. Turning it
off stops the service with `stopService`.

The unlocked app starts the service too, when auto-sign is on and signing is
paused or the service is not running (see
[Pause and resume](#pause-and-resume)). There is no boot receiver, so after a
reboot nothing is signed until xKey is opened and unlocked.

On each `onStartCommand` the service:

1. Calls `startForeground` with type `dataSync` (passed explicitly on API 34
   and later).
2. Takes a partial wake lock with a 10-minute limit. A second start takes a
   new one.
3. Registers content observers on `MediaStore.Images.Media.EXTERNAL_CONTENT_URI`
   and `MediaStore.Video.Media.EXTERNAL_CONTENT_URI`, including descendants. A
   second start keeps the observers it finds.
4. Signs what it missed, unless a catch-up is already running.
5. Returns `START_STICKY`.

`onDestroy` unregisters the observers, releases the wake lock and cancels
every signing job still running.

### Permissions

`MediaAccess` names the permissions and reads what was granted. The service
and the settings screen both use it. Access to a type is full, partial (only
the items the user selected, API 34 and later) or none. Partial access does not
show new captures, so it counts as no access.

The settings screen asks when auto-sign is turned on, and when a type is
turned on while auto-sign is on. The setting is saved first. After the answer:

| Access | What happens |
|--------|--------------|
| Full for every type that is on | The service starts |
| Missing for one type, full for the other | The type without access is turned off, and the service starts |
| Missing for every type that is on | Auto-sign is turned off, and the service stops |

A message says what was refused, with a button to the app's system settings
page. Refused notifications do not stop signing. If the system drops the
request without an answer, nothing is turned off, and the line below stays
until access is granted.

While auto-sign is on, a line under the switch shows the first of these that
is true: access is missing for a type that is on (a tap asks again), signing
is paused, or notifications are off.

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
  the oldest capture that is in flight or unfinished. After a refused start it
  is the last time all captures were known to be handled.
- A notification that can be dismissed says that signing is paused and that
  opening xKey resumes it.
- "Auto-Sign Media" stays on. Turning it off ends the pause and removes the
  notification.

Signing resumes when the unlocked app is in the foreground again, which also
resets the daily time. `AppLockGate` sees every screen that resumes, so it
calls `MediaSigningService.resumeIfPaused`. If the setting is on, and signing
is paused or the service is not running, the service starts and catches up.
A process that died without recording a pause is caught this way: the
catch-up then begins at the last time all captures were known to be handled,
and records a pause from there first.

1. For each type that is on and has full access, it asks `MediaStore` for
   items added or changed since the recorded time, 200 at a time. A recording
   that began before the pause and ended during it counts as changed. A type
   that is off is neither listed nor opened. When a type was switched off and
   on again, only items added after it was switched on are listed: what was
   made while it was off stays unsigned, and so does what was missed before.
2. It skips an item that already has a signature: embedded, in a sidecar, or
   in the private store. Signature data with an empty list is no signature.
   An item whose signature data cannot be read is not skipped here; step 3
   leaves it unsigned and records the failure.
3. Every other item takes the same path as a change event, four at a time.
   The catch-up waits for the results.

The pause ends when every type that is on was listed to the end and every item
the catch-up tried is handled. It stays recorded when a type has no full
access, when no signing key is set, when an item cannot be signed yet, or when
the catch-up is cut short. The next start goes on from there.

### Unfinished captures

A capture that cannot be signed yet is unfinished. The service keeps it in
memory, and neither the recorded progress nor a pause passes the oldest one. A
capture stops being unfinished when it is signed, when it is refused or fails
for good, when its type is turned off, or when it is deleted. If access is
missing, `MediaStore` hides items that are there, so a hidden item does not
count as deleted. With access it also hides an item that its owner still
writes, so an item without a row counts as deleted only an hour after its first
event. Until then it holds the recorded progress back, but does not keep a
pause.

The service keeps at most 200 unfinished captures. The recorded progress and a
pause do not pass one that did not fit either, and the next start lists the
items again to find it.

If the pause and the access did not change since the service last listed the
items, and every unfinished capture fitted, another start of the same service
tries only the unfinished captures.

One limit stays: a capture that can never be read keeps the pause, and each
start tries it again until it is deleted or auto-sign is turned off.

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
    Svc->>XMP: Look for signature data: stop if it has this hash or cannot be read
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
- the item was deleted, or has no row yet;
- the item has no file path and its MIME type is not JPEG;
- the content cannot be read yet (a pending capture);
- the content already has a signature, in the file, in its sidecar or in the
  private store. Signing would replace it, co-signatures included.

The URI is released, so a later change event for it tries again. Without a
key, a row, a path or readable content the capture is also
[unfinished](#unfinished-captures).

A JPEG over 32 MiB is refused. Any failure after hashing (signature data that is
there but cannot be read, a deleted key, signing, or storing the signature) is
final for that capture too. Unreadable signature data is left as it is. In all
these cases the service logs a failed `media_auto_sign` key use in the audit log and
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

## Notice about later versions

A card (`FormatChangeNotice`) at the top of the photo viewer, the file
operation screen and Settings says that a later version of the app does not
check photos and `.xkeysig` files signed by this one, and to sign them again
after the update. In the viewer it stays above the verification results and
scrolls when little space is left. "Got it" on one screen dismisses it on all
three. The notice reads and changes no signature.
