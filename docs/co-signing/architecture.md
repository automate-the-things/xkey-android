# Co-signing architecture

> **Status: NORMATIVE** · Scope: how a second signature is added to a signed photo · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> How xKey adds a second signature to a signed photo: the QR exchange in `CoSignActivity` and the `cosign.request` handler that answers a paired peer.

Co-signing adds an `ATTESTOR` entry to the signature data of a JPEG that xKey
has already signed (see [media signing](../media-signing/architecture.md)).
The parts are:

| Part | Where | Job |
|------|-------|-----|
| `CoSignActivity` | `ui/` | Phone-to-phone exchange by QR code: the owner shows a request, a witness signs it, the owner scans the answer back |
| `RequestHandler.handleCosignRequest` | `protocol/Handler.kt` | Answers `cosign.request` from a paired peer such as the desktop |
| `CoSignRequest`, `CoSignResponse` | `media/CoSignPayload.kt` | The two QR payloads |
| `CoSignPayload` | `media/CoSignPayload.kt` | Parses the payloads (`parseRequest`, `parseResponse`), checks a response against its request (`acceptResponse`), and adds the entry unless the signer is already present (`appendAttestor`) |
| `XmpMetadataHelper.appendSignature` | `media/` | Adds a `SignatureEntry` to the EXIF `UserComment` block of a photo that has one |
| `PrivateSignatureStore.put` | `media/` | Replaces the private entry of a photo whose signature is kept in the app's private storage |
| `CosignApprovalPrompts` | `protocol/` | The owner's biometric approval for a `cosign.request` |

The phone never sends `cosign.request`. `CoSignActivity` exchanges payloads
only by QR, and the protocol handler only answers requests that arrive from a
peer.

## Co-sign a photo by QR

`CoSignActivity` is not exported; it opens from the main screen. It has two
sections: "Request Co-Signatures" for the photo owner and "Co-Sign Media" for
the witness. The screen also has a "QR Code" / "Bluetooth" choice. The
Bluetooth choice only shows a waiting message; it sends and receives nothing.

```mermaid
sequenceDiagram
    actor Owner
    participant OApp as Owner's xKey
    actor Witness
    participant WApp as Witness's xKey

    Owner->>OApp: Pick a JPEG (OpenDocument, image/jpeg) and a key
    OApp->>OApp: readSignatureFromUri: EXIF UserComment "XKEY_SIG:" block, else the private entry
    OApp->>OApp: CoSignRequest.of(data, owner key fingerprint)
    OApp-->>Owner: Request QR {"v":1,"hash","alg","from"}
    OApp->>OApp: AuditLogger.logCoSignInitiated(contentHash)

    Witness->>WApp: Pick a key, scan the request QR
    WApp->>WApp: CoSignPayload.parseRequest (version, fields, hash length)
    WApp-->>Witness: Dialog "Sign this content as <key>?" with hash and owner key
    Witness->>WApp: Sign
    WApp->>WApp: signApprovedWithPrompt(general key alias, public key, hash bytes)
    WApp->>WApp: AuditLogger.logCoSignReceived(hash, fingerprint)
    WApp-->>Witness: Response QR {"v":1,"sig","fp","name","alg","hash","pub"}

    Owner->>OApp: Scan the response QR
    OApp->>OApp: CoSignPayload.parseResponse (refuses a response without "hash" or "pub")
    OApp->>OApp: acceptResponse: hash == shown request, fp == SHA-256(pub), sig verifies under pub
    OApp->>OApp: Copy to a cache temp file, read its block, else the private entry for its content
    OApp->>OApp: Check the hash in that data is the request's
    OApp->>OApp: appendAttestor (refuses a signer already present)
    alt The photo has a block
        OApp->>OApp: appendSignature, write back over the URI
    else The signature is in the private store
        OApp->>OApp: Replace the private entry, the photo is not written
    end
    OApp->>OApp: AuditLogger.logCoSignReceived(hash, fingerprint)
```

Things that follow from the code:

- The photo must be a JPEG that xKey has already signed. The picker accepts
  only `image/jpeg`, and the request comes from the existing signature data,
  so an unsigned photo cannot start a co-sign.
- A co-signature goes where the photo's signature is. When the photo has a
  block, the co-signature is added to it. When it has none and the app's
  [private storage](../media-signing/architecture.md) holds an entry for its
  content, the co-signature is added to that entry and the photo is not
  opened for writing. The block comes first: when writing the photo fails,
  the co-signature is not stored privately instead.
- Reading the signature data, the check for a signer already present and the
  write are one step, for the block in the photo and for the private entry.
  The co-sign screens, the signing of a file and the automatic signer take
  the same lock for the same content (`XmpMetadataHelper.withContentLock`),
  so of two answers that arrive together both are kept, and a second answer
  of the same witness is refused.
- A co-signature in the private entry stays on this device, as the signature
  it joins does. xKey shows and checks it here, but a shared copy of the
  photo carries neither.
- The owner picks a key as well. The SHA-256 of its public key is the `from`
  field. If the public key cannot be read, no QR is shown. Changing the photo
  or the key takes the QR down.
- The owner's picker asks for a persistable read and write grant, because the
  new signature of a photo with a block is written back over the same document
  (`openOutputStream` in `rwt` mode). If the document provider refuses the
  persistable grant, the screen uses the grant that came with the pick. No
  grant is used to write a signature kept in private storage into the photo.
  The temporary copy in `cacheDir` is deleted whether the append works or not.
- The witness signs the hash from the QR. It does not see the photo, so it
  vouches for whatever hash the owner shows.
- The witness approves in a confirmation dialog. A key that needs user
  authentication for every use then also shows an authentication prompt, and
  so does a key with an authentication time window that has run out. For any
  other key, or inside an open window, the dialog is the only approval.
- Both sections offer non-system keys of type `signing`, `fido2`, `tls` or
  `ssh` whose algorithm `SignatureVerifier` can check: ES256, ES384, ES512,
  RS256, RS384 and RS512. EdDSA and ML-DSA keys are not offered.
- The witness always signs under the general key alias. A FIDO2 credential
  registered on the phone is stored under `credentialAlias`, so it cannot
  co-sign here. A `fido2` key made by `local.generateKey` is stored under the
  general alias and can.
- The response stays at `"v":1`. `hash` is the request's hash as lowercase
  hex, and `pub` is the witness's public key as base64 SPKI DER. The owner's
  phone appends a response only if it has shown a request QR for the selected
  photo, `hash` equals that request's hash, `fp` is the hex SHA-256 of `pub`,
  and `sig` verifies under `pub` over the hash bytes
  (`CoSignPayload.acceptResponse`, `SignatureVerifier`). A response to
  another file's request is refused, and the selected file is not changed.
  A response without `hash` or `pub` comes from a witness app that is too old
  and is refused with a message saying so.
- Scanning goes through `QrScannerActivity` with the co-sign payload kind
  (`QrPayloadKind.COSIGN`).

## Answering `cosign.request`

| Method | Parameters | Result |
|--------|------------|--------|
| `cosign.request` | `hash` (hex), `hashAlgorithm` (default `SHA-256`), `keyId` (optional) | `signature` (base64), `keyFingerprint`, `algorithm`, `signerName` |
| `cosign.response` | `signature`, `keyFingerprint` | `{"status":"received"}` |

`cosign.request` is in the shared dispatch map, so every transport reaches the
same handler, behind the gates that apply to every method there. The handler
applies these rules:

1. **Paired peer.** A request that carries params must come from a paired peer.
   Otherwise the answer is `OPERATION_DENIED`. A request with no params gets
   `INVALID_PARAMS` before this check.
2. **Whole digest.** `hashAlgorithm` must be `SHA-256`, `SHA-384` or
   `SHA-512` (any case), and `hash` must decode to exactly that digest length:
   32, 48 or 64 bytes. A truncated or padded value is refused.
3. **Signing keys only.** A named `keyId` must be a `signing` key. Any other
   type, a FIDO2 credential included, is refused. Its algorithm must be one
   `SignatureVerifier` can check, so EdDSA and ML-DSA keys are refused too.
   Without `keyId` the phone takes the newest `signing` key with such an
   algorithm.
4. **Owner approval.** The phone shows a biometric prompt titled "Co-sign
   request" whose subtitle names the first 8 hex characters of the hash, with
   a notification when the screen is locked. Every co-signature prompts; there
   is no session cache. The prompt waits its turn in the process-wide queue
   (`PromptOwnership`) that FIDO2, attestation and signing prompts share. The
   wait for a turn has its own limit, and the 60 s approval timeout starts
   with the prompt. A request withdrawn before its prompt appears never shows.
5. **The approved key signs.** The phone records the key's row and its
   public key before the prompt and checks both again after approval. A key
   deleted meanwhile gives `KEY_NOT_FOUND`; one changed or replaced under its
   ID or alias gives `OPERATION_DENIED`. Once the key has signed, the phone
   checks again (`releasedAfterPrompt`) that the session is still a paired
   peer and the key row is unchanged and usable. If not, the signature is
   wiped and never returned.
6. **Per-use keys sign in the prompt.** A key with `authDurationSeconds` 0
   signs through a `CryptoObject` in the prompt itself. The phone returns the
   signature only if it verifies under the approved public key; otherwise the
   answer is `OPERATION_DENIED`.
7. **One alias from approval to signature.** Any other key signs through
   `KeystoreManager.signApproved` under the general key alias that the
   approval read. It holds `KeystoreManager.withAliasGate` for that alias
   while it checks, reads and signs, and key generation and deletion take the
   same gate, so the key cannot be swapped between the check and the
   signature. The gate entry for an alias is dropped once no thread holds or
   waits on it.

After signing, the handler calls `AuditLogger.logCoSignReceived` and returns
the result. `signerName` is the key's label, or its ID when it has none.

| Condition | Error |
|-----------|-------|
| No params, or empty `hash` | `INVALID_PARAMS` |
| Session is not a paired peer | `OPERATION_DENIED` |
| Unknown `hashAlgorithm`, `hash` not hex, or wrong digest length | `INVALID_PARAMS` |
| Named `keyId` not found, or no usable `signing` key stored | `KEY_NOT_FOUND` |
| Named `keyId` is not a `signing` key, or its algorithm cannot be checked | `OPERATION_DENIED` |
| The key's public key cannot be read | `KEY_NOT_FOUND` |
| No approval prompt available, owner cancels, authentication fails, or the prompt times out | `BIOMETRIC_FAILED` |
| Key deleted during the approval | `KEY_NOT_FOUND` |
| Key changed or replaced during the approval, or the peer no longer paired | `OPERATION_DENIED` |
| Keystore signing fails after approval | `SIGNING_FAILED` |

`cosign.response` on the phone only checks that `signature` and
`keyFingerprint` are present and acknowledges. It stores nothing and touches
no file.
