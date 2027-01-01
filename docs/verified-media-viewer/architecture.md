# Verified media viewer architecture

> **Status: NORMATIVE** · Scope: how the media viewer finds signatures and judges each signer · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> How `VerifiedMediaViewerActivity` finds a file's signatures, checks each signer, and shows the result over the image or video.

The viewer is `ui/VerifiedMediaViewerActivity.kt`. Gallery and file manager
apps reach it through `ACTION_VIEW` for `image/*` and `video/*`. No screen
inside xKey opens it.

## Viewing a signed file

```mermaid
sequenceDiagram
    actor User
    participant Gallery as Gallery or file manager
    participant VMA as VerifiedMediaViewerActivity
    participant XMP as XmpMetadataHelper
    participant MH as MediaHasher
    participant SV as SignerVerification

    User->>Gallery: Open with xKey
    Gallery->>VMA: ACTION_VIEW with the media URI
    VMA->>VMA: Show the image (BitmapFactory) or play the video (ExoPlayer)

    VMA->>XMP: readSignatureFromUri(uri, mimeType)
    Note over XMP: JPEG: EXIF UserComment block (in-band)<br/>Otherwise the app's private signature store
    alt No block, or the read failed
        VMA->>VMA: readSidecarBesideMedia(uri): "<name>.xkeysig" next to the file
    end
    alt Still nothing, or the read failed
        VMA->>XMP: readSignature(temp copy in cacheDir)
    end

    VMA->>MH: contentHashMatchesUri(uri, contentHash, source)
    loop Each SignatureEntry
        VMA->>VMA: ContactDao.getByFingerprint(fp), or every KeyDao row when no contact
        alt Contact and keys read
            VMA->>SV: verify(entry, storedContentHash, contentHashMatches, contact, localKeys)
            SV-->>VMA: Result(status, displayName, claimedName)
        else The read failed
            VMA->>VMA: Not checked, or failed when the content hash does not match
        end
    end
    VMA-->>User: One row per signer on the overlay
    VMA->>VMA: AuditLogger.logFileVerified(name, signerCount, allVerified)
```

## Finding the signature block

The viewer tries four places in order and stops at the first block it
finds. `XmpMetadataHelper.readSignatureFromUri` covers the first two.

1. **In-band.** For a JPEG, it reads the EXIF `UserComment` from the stream
   and accepts it when it starts with `XKEY_SIG:`. The content is a JPEG when
   its MIME type or its first three bytes say so (`MediaHasher.isJpeg`).
2. **Private store.** It hashes the content with `AutoSignHash.contentHashUri`
   and looks the hash up in `PrivateSignatureStore`, the app-private directory
   `media-signatures`. The media signing service keeps a signature there when
   it may not write to the media. A JPEG over 32 MiB is not looked up.
3. **Sidecar beside the file.** `readSidecarBesideMedia` opens
   `<name>.xkeysig` next to the media. It can do this only for a `file://`
   URI, or for a document URI inside a granted tree
   (`content://<authority>/tree/<id>/document/<id>`) whose provider gives the
   sibling an ID made by adding `.xkeysig`. For any other URI, such as a
   `content://media/` URI from a gallery or a document URI without a tree, it
   finds nothing.
4. **Temp copy.** The viewer copies the file to `cacheDir/verify_temp.<ext>`
   and calls `readSignature` on it, then deletes the copy. This reads the
   EXIF block of a JPEG by path. It cannot find a real sidecar, because it
   looks next to the temp copy.

A place that cannot be read does not end the search. That is media that does
not open, a damaged block, a stored signature that cannot be read, or a sidecar
that is there but does not open or parse. The viewer goes on to the next place
and uses the first block it finds. A sidecar document that does not open counts
as there when its provider returns a row for it, or when the provider answers
with no stream or an unexpected exception.

With no block and no such error, or a block with no signatures, the overlay
shows "No signatures found in this file". When no place had a block and at
least one could not be read, or when hashing the file fails, it shows "The
signatures of this file could not be checked".

## When a signer shows as verified

`SignerVerification.verify` (in `media/`) decides each row whose contact and
keys could be read. Verify in
[file operations](../file-operations/architecture.md) uses the same function.

1. The stored content hash must match the file
   (`MediaHasher.contentHashMatchesUri`). A block from the file itself or
   from the private store must match the canonical hash. A sidecar found
   beside the file may match the canonical hash or the whole-file hash. If
   neither matches, every signer fails: the signatures cover other content.
2. The public key comes from the contact whose fingerprint equals the
   entry's `keyFingerprint`. With no such contact, it comes from the local key
   whose public key DER hashes to that fingerprint. The signature is then
   checked against it (`SignatureVerifier.verifyEntry`): valid is verified,
   invalid is failed. The algorithms checked are ES256, ES384, ES512, RS256,
   RS384 and RS512. A signature with any other algorithm fails.
3. A signer with no public key the phone holds is unknown, never verified. A
   local key row without public key material never matches, even when its
   key ID equals the fingerprint, because the fingerprint comes from the file
   being checked.

When the stored contacts or keys cannot be read, `SignerVerification.verify`
is not called for that entry. The signer is then not checked, which never
counts as verified. If the content hash does not match either, the entry
fails: a signature over other content fails whoever signed it.

An exception in the signature check itself marks that entry failed.

## Where the row name comes from

The name of a checked signer comes from the key the signature was checked
against, not from the file (`SignerVerification.Result.displayName`):

| Case | Row name | Claim line |
|---|---|---|
| Verified or failed, contact matched | Contact name | Embedded name, if it differs |
| Verified or failed, local key matched | Local key label | Embedded name, if it differs |
| Unknown, or failed with no match | Embedded name, else the first 16 fingerprint characters and `...` | None |
| Contacts or keys could not be read | Embedded name, else the first 16 fingerprint characters and `...` | None |

A file signed by contact "Bob" that embeds signerName "Alice" shows a
verified row for "Bob" with "Claims: Alice" under it
(`Result.claimedName`, string `verified_viewer_claims`). Verify in file
operations shows `displayName` only.
