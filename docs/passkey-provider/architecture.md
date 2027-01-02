# Passkey provider architecture

> **Status: NORMATIVE** · Scope: the Android Credential Provider service for passkeys · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> As-built description of xKey's Android Credential Provider service.

## Summary

`XKeyCredentialService` is an Android 14 (API 34) `CredentialProviderService`.
It lets xKey create and use passkeys for the browsers on its allowlist, which
helps on devices without a platform passkey provider, such as GrapheneOS. An
app that is not on the allowlist is refused.
`res/xml/credential_provider_meta.xml` declares one capability,
`androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL`. The service, both handlers,
`CredentialPendingIntentHelper`, `CredentialSelectorActivity` and
`CredentialProviderEnableGate` are `@RequiresApi(34)`.

Passkeys are ES256 keys in the Android Keystore. Their metadata is kept in
the `credential_metadata` table and copied to the `keys` table as a `fido2`
row, so the phone backend (`local.signFido2Assertion`) and the Passkeys screen
see the same passkeys.

## Components

All paths are under `app/src/main/kotlin/com/automatethethings/xkey/credential/`.

| Component | File | Role |
|-----------|------|------|
| `XKeyCredentialService` | `XKeyCredentialService.kt` | Answers the begin create and begin get calls through the app seal check and the enable gate; `onClearCredentialStateRequest` only acknowledges the call |
| `CreateCredentialHandler` | `handler/CreateCredentialHandler.kt` | Begin phase: one `CreateEntry`. Final phase: makes the key, stores metadata, builds the attestation response |
| `GetCredentialHandler` | `handler/GetCredentialHandler.kt` | Begin phase: matching `PublicKeyCredentialEntry` items. Final phase: signs the assertion |
| `CredentialPendingIntentHelper` | `handler/CredentialPendingIntentHelper.kt` | Builds the PendingIntents that open `CredentialSelectorActivity` |
| `CallerOrigin` | `handler/CallerOrigin.kt` | Checks for every ceremony that the caller is a privileged browser whose verified origin fits the RP ID |
| `BrowserAllowlist` | `handler/BrowserAllowlist.kt` | Privileged browser list that `CallerOrigin` passes to `CallingAppInfo.getOrigin` |
| `CredentialSelectorActivity` | `ui/CredentialSelectorActivity.kt` | Runs the final phase, the user verification prompt and the result intent |
| `UvRequirement`, `UserVerificationCompliance` | `UserVerificationCompliance.kt` | Parses `userVerification`, refuses or allows an unverified ceremony, and builds the flag byte. The file also holds `UserVerificationRequiredException` |
| `RelyingPartyOrigin` | `RelyingPartyOrigin.kt` | Checks that the RP ID fits the caller's verified origin |
| `PasskeySignCounter` | `PasskeySignCounter.kt` | The one signature counter shared with the phone backend |
| `CredentialProviderSettingsRepository`, `CredentialProviderEnableGate` | `CredentialProviderSettings.kt` | The enable switch |
| `CredentialProviderException` and subclasses | `Errors.kt` | `InvalidRequestException`, `NoCredentialsFoundException`, `CredentialCreationException`, `CredentialAssertionException` and others |

## Create flow

1. `onBeginCreateCredentialRequest` accepts only a
   `BeginCreatePublicKeyCredentialRequest`. It answers one `CreateEntry` named
   after the user's display name, or the user name when that is empty, and
   described "Create passkey for <rp name>".
2. When the user picks it, `CredentialSelectorActivity` prompts for user
   verification (title "Create xKey Credential"), then calls
   `handleCreateCredential` with whether the user was verified. With no
   authenticator enrolled there is no prompt and the user counts as not
   verified.
3. The handler reads `rp`, `user` and `pubKeyCredParams`; a missing member is
   an `InvalidRequestException`. The request must offer ES256 (COSE -7).
4. `CallerOrigin.verify` checks the caller (see Origin checks). A refusal is a
   `CredentialCreationException`. If the caller gave no `clientDataHash`, the
   handler then writes `clientDataJSON` itself.
5. It applies the user verification rule (below). A credential in
   `excludeCredentials` that is stored for the same RP ID fails the request.
6. It makes a 32-byte random credential id and chooses the auth duration from
   `userVerification`: `required` needs authentication for every use,
   `preferred` allows 5 seconds, `discouraged` binds no authentication. With no
   strong biometric or device credential enrolled the key is never auth-bound.
7. `EnterprisePolicyGate.checkKeyCreation` must allow the key; a refusal is a
   `CredentialCreationException`. `generateKeyWithAuthDuration` then makes the
   Keystore key. It uses StrongBox when the device has it and falls back to
   the TEE when StrongBox is unavailable. When the enterprise policy requires
   StrongBox, a key that landed outside it, or whose security level cannot be
   read, is deleted and the request fails.
8. It inserts the `credential_metadata` row (if that fails, the key is
   deleted) and a `keys` row with `key_type` `fido2`, `biometricRequired` true
   only when the key really is auth-bound, `exportable` and `shareable` false.
   A failed `keys` insert is logged and ignored.
9. It audits the registration (`AuditLogger.logFido2Registration`) and answers
   a `none` attestation: a zero AAGUID, the flags UP, AT and UV (UV only when
   verified), counter 0, the COSE key, the SPKI public key, and `transports`
   `["internal"]`. The key is discoverable when `residentKey` is `required` or
   `preferred` (the default).

## Get flow

1. `onBeginGetCredentialRequest` looks at each
   `BeginGetPublicKeyCredentialOption`. With a non-empty `allowCredentials` it
   offers the RP's credentials in that list. Otherwise it offers the RP's
   discoverable credentials.
2. When the user picks one, `CredentialSelectorActivity` calls
   `handleGetCredential` straight away. Any prompt comes from the handler.
3. The handler loads the credential. It is a `NoCredentialsFoundException` when
   the metadata row is gone, when `KeystoreManager.soleKind` does not find the
   id in exactly one Keystore namespace, or when `KeyPolicyStore.requireUsable`
   reports the key as deleted. A missing `rpId`, or one that differs from the
   stored one, is an `InvalidRequestException`.
4. `CallerOrigin.verify` checks the caller, as on create; a refusal is a
   `CredentialAssertionException`. The handler builds `clientDataJSON` itself
   when the caller gave no hash.
5. It decides user verification before building authenticator data, because
   the UV bit is signed. Verification happens when the key is auth-bound, or
   when the RP asks `required` or `preferred` and a strong biometric or a
   screen lock (PIN, pattern or password) is available. The `keys` row says
   whether the key is auth-bound; with no readable row it is treated as not
   auth-bound.
6. A verified assertion runs in one turn of the prompt queue
   (`BiometricHelper.inOneTurn`), and the signature inside it runs through
   `KeyPolicyStore.withKeyUseInOneTurn`. A key that needs authentication for
   every use is unlocked by its own signing prompt. That prompt accepts the
   screen lock only when no strong biometric is available and the key was made
   to allow it. For any other key, including one with the 5-second window, the
   handler first shows an explicit prompt (title "Sign In"), so UV=1 is never
   claimed for a silent signature. The explicit prompt accepts the screen lock
   when the key is auth-bound or no strong biometric is available. An unverified assertion uses `signWithoutBiometric`; if the key turns out
   to be auth-bound the assertion fails instead of signing. A key deleted in
   the meantime is a `NoCredentialsFoundException` on both paths.
7. The counter comes from `PasskeySignCounter.next` inside the signing step.
   The signature covers `authenticatorData || clientDataHash`.
8. It records use in `keys`, audits the sign-in
   (`AuditLogger.logFido2Authentication`) and answers `authenticatorData`,
   `signature`, `userHandle` and, when it built one, `clientDataJSON`.

The activity reports any failure as `CreateCredentialUnknownException` or
`GetCredentialUnknownException` with the exception's message. A prompt the
user cancels (Cancel, Back or the negative button) ends with
`CreateCredentialCancellationException` or
`GetCredentialCancellationException`, so the caller does not retry. A prompt
that ends any other way (the system dismissed it, it timed out, a lockout, or
its turn in the prompt queue expired) ends with
`CreateCredentialInterruptedException` or
`GetCredentialInterruptedException`, which the caller may retry. The create
and signing prompts agree on a temporary or permanent lockout and on most
other prompt errors: each is an interruption. They differ when the prompt
itself reports no usable authenticator (none enrolled, no hardware, hardware
unavailable, or a security update required): the create prompt answers an
interruption, the signing prompt an unknown-type failure. A Keystore or
signing error after the user authenticated is an unknown-type failure too.

## User verification

The create prompt accepts `BIOMETRIC_STRONG` or `DEVICE_CREDENTIAL`. With
neither enrolled, the ceremony goes on unverified. `UvRequirement.fromJson`
reads `required` and `discouraged`; anything else is `preferred`.

`UserVerificationCompliance.enforce` fails a ceremony whose RP required
verification when none took place, with `UserVerificationRequiredException`,
while "strict user verification" is on. This is `strictUserVerification` in
`BiometricSettingsRepository` (DataStore key `strict_user_verification`),
which is on by default. No settings screen shows it. With it off the ceremony
goes on with UV=0 and a warning in the log. The UV flag always reports what
happened.

## Origin checks

`CallerOrigin.verify` runs for every create and get ceremony, whether or not
the caller supplied `clientDataHash`. The caller must have an origin that
`CallingAppInfo.getOrigin(BrowserAllowlist.PRIVILEGED_BROWSERS)` verifies, so
an app that is not on the browser list is refused.
`RelyingPartyOrigin.isRpIdValidForOrigin` then requires the RP ID to equal the
origin's host or be a suffix of it at a dot. Only `https` origins, and
`http://localhost`, qualify. IPv6 literal hosts do not.

When the caller supplies `clientDataHash`, the browser has written
`clientDataJSON`, and an assertion is signed over that hash. When it does not,
the handler builds `clientDataJSON` (`type`, `challenge`, `origin`,
`crossOrigin` false) with the verified origin. On create the `none`
attestation carries no signature, so a supplied hash is not used.

`BrowserAllowlist` lists Chrome (stable, beta, dev, canary), Firefox (release,
beta, Fenix nightly), Samsung Internet, Microsoft Edge and Vanadium, each with
its SHA-256 signing certificate fingerprint. The fingerprints are upper-case
hex pairs joined by colons, because `CallingAppInfo.getOrigin` writes the
caller's fingerprint that way and compares the two as text.

## Signature counter

`PasskeySignCounter.next(credentialId)` holds a per-credential mutex shared
across the process. It reads `credential_metadata.sign_count` and
`keys.sign_count`, writes max + 1 and the last-used time to both and returns
the count. A table with no row for the credential is left alone. The phone
backend and the BLE security key use the same counter, so the relying party sees one count that rises
whichever path signed. The counter advances before signing, so a failed
signature leaves a gap but never reuses a value. If the count cannot be
stored, the assertion fails before anything is signed.

## The enable switch

Settings > Platform Passkey Provider stores `credential_provider_enabled` in
the `credential_provider_settings` DataStore
(`CredentialProviderSettingsRepository`). The row is shown on API 34 and later.
The switch is off when nothing is stored. Turning it on opens the system
credential provider settings (`openSystemCredentialSettings`), where the user
selects xKey.

The service reads the switch before every begin request through
`CredentialProviderEnableGate`. While it is off, both begin calls answer an
empty response and the handlers are not called, so the system picker shows no
xKey entry and no new final phase starts. Turning it back on takes
effect on the next request. Stored passkeys are kept either way.

While the app is sealed (`appSealed` in `lock/AppSealState.kt`), both begin
calls answer an empty response before the switch is read.
`CredentialSelectorActivity` is exempt from the app lock screen and the unseal
screen (`AppLockGate.EXEMPT`).

## Tables

The passkey tables are in the Room schema of `XKeyDatabase.kt`, version 16.
The full schema and migration history are in
[Storage](../storage/architecture.md#migration-history).

### `credential_metadata` (`CredentialMetadataEntity`)

The table the provider finds passkeys in. New passkeys are also written to
`keys`, which the get flow reads for the key's authentication policy. Passkeys
made over BLE (`AndroidFidoCredentialBackend`) are written to both tables too.

| Column | Type | Notes |
|--------|------|-------|
| `id` | INTEGER | Primary key, auto-generated |
| `credential_id` | TEXT | Unique; base64url |
| `rp_id` | TEXT | Relying party ID |
| `rp_name` | TEXT | Relying party name |
| `user_id` | TEXT | |
| `user_name` | TEXT | |
| `user_display_name` | TEXT | |
| `public_key_cose` | BLOB | COSE-encoded public key |
| `sign_count` | INTEGER | Entity default 0 |
| `created_at` | INTEGER | Epoch milliseconds |
| `last_used_at` | INTEGER | Epoch milliseconds |
| `is_discoverable` | INTEGER (boolean) | Entity default true |

Every column is NOT NULL. The defaults are those of the Kotlin entity.

| Index | Columns | Unique |
|-------|---------|--------|
| `index_credential_metadata_credential_id` | `credential_id` | Yes |
| `index_credential_metadata_rp_id` | `rp_id` | No |
| `index_credential_metadata_user_id_rp_id` | `user_id`, `rp_id` | No |

### Passkey columns in `keys` (`KeyEntity`)

The `fido2` rows in `keys` carry the same relying party and user columns:
`rp_id`, `rp_name`, `user_id`, `user_name` and `user_display_name` (all
nullable), plus `is_discoverable` and `sign_count` (NOT NULL, entity defaults
false and 0).

## Tests

- Unit (`app/src/test`):
  - Service, settings and errors: `XKeyCredentialServiceTest`, `XKeyCredentialServiceSealTest`, `CredentialProviderEnableGateTest`, `CredentialProviderSettingsUnitTest`, `CredentialProviderErrorsTest`, `CredentialsLibraryUpgradeTest`.
  - Ceremonies: `PasskeyCeremonyTest` (a whole registration and the sign-ins after it, checked as a relying party checks them), `PasskeyCallerOriginTest`, `RelyingPartyOriginTest`, `BrowserAllowlistTest`, `BrowserAllowlistMatchTest`, `UserVerificationComplianceTest`, `PasskeyTimeWindowUvTest`, `PasskeyScreenLockTest`, `AttestationObjectCborLengthTest`, `CredentialPendingIntentHelperTest`. The callers in these tests are real `CallingAppInfo` objects, and the library's own check decides whether their origin counts.
  - Counter and storage: `PasskeySignCounterTest`, `PasskeySignCounterHandlerTest`, `AssertionSignCountTest`, `CredentialMetadataEntityTest`.
  - Activity: `CredentialSelectorRotationTest`, `CredentialSelectorStopTest`.
- Instrumented (`app/src/androidTest`): `CreateCredentialHandlerTest`, `GetCredentialHandlerTest`, `CredentialHandlerResidueTest`, `CredentialProviderSettingsRepositoryTest`, `CredentialSelectorErrorPathTest`, `CredentialSelectorActivityTest`, `WebAuthnE2ETest` (drives the system picker and turns the switch on in its setup).
