# User verification architecture

> **Status: NORMATIVE** · Scope: when and how the app asks for a biometric · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> This page describes when xKey asks for a biometric, how it raises the prompt
> from a background service, how prompts share the one screen, and how the
> time window and the length of a session are measured.

## Overview

A request that reaches a key needing user authentication can arrive while no
xKey screen is open. The service then starts a transparent activity that shows
`BiometricPrompt`, and every prompt in the app waits its turn in one queue.
The `local.verifyUser` RPC and its user verification key are covered in
[FIDO2 built-in UV](../fido2-built-in-uv/architecture.md).

## Policy and authentication modes

`BiometricSettingsRepository` in `settings/BiometricSettings.kt` stores these
settings in the DataStore named `biometric_settings`:

| Key | Values | Default |
|---|---|---|
| `uv_policy` | `REQUIRED`, `DISABLED` | `REQUIRED` |
| `auth_mode` | `PER_OPERATION`, `TIME_WINDOW`, `PER_SESSION` | `PER_OPERATION` |
| `time_window_seconds` | seconds; Settings offers 30, 60, 120, 300 and 600 | 120 |
| `session_length_seconds` | seconds; Settings offers 300, 900, 1800, 3600, 14400 and 28800. No value means "until the desktop disconnects". A stored value outside 300 to 28800 is brought into that range | no value |
| `attestation_biometric_policy` | `ALWAYS`, `PAIRED_DEVICES_SKIP`, `NEVER` | `ALWAYS` |
| `strict_user_verification` | `true`, `false` | `true` |

`SessionAuthManager.isBiometricRequired` decides whether a request needs a
prompt:

- `uv_policy` `DISABLED`: no prompt is required.
- `PER_OPERATION`: every operation prompts.
- `TIME_WINDOW`: a prompt is required once the window has passed.
- `PER_SESSION`: each connection prompts until it is approved. The approval ends
  when the session length has passed since the user was last verified on that
  connection, or when the desktop disconnects, whichever is first. With no
  length stored it ends at the disconnect. It lasts with the app in the
  background or closed. A disconnect clears the approvals. At most 64
  connections stay approved; past that the oldest approval is dropped.

A `generateKey` or `local.generateKey` that prompted the user approves its
connection in `PER_SESSION`, and nothing else: it opens no time window. One that
did not prompt approves nothing.

A prompt approves the connection only when `PER_SESSION` was in force before the
prompt was shown and neither the mode nor `uv_policy` has changed by the time the
answer is recorded. Otherwise the request itself goes on, and the next one that
needs the session prompts.

The Keystore keeps one authentication window for the whole phone, so a check made
for one connection also opens a key's own window for another. Decrypting,
encrypting, HMAC and ECDH with such a key therefore ask the session first: in
`PER_SESSION`, the first use on a connection without an approval prompts even
while the Keystore would allow it.

A `sign` request still prompts when no prompt was required but the Keystore
refuses to sign without one. `local.sign` does not: it answers
`BIOMETRIC_FAILED`.

An enterprise policy can override these values without changing what is
stored; its fields are listed in
[Enterprise policy](../enterprise-policy/architecture.md).

### How the settings work together

The settings apply in this order:

1. `uv_policy` says whether the modes are used at all.
2. `auth_mode` picks one mode. Only one is in force at a time.
3. `time_window_seconds` matters only in `TIME_WINDOW`, and
   `session_length_seconds` only in `PER_SESSION`.
4. A key's own requirement is checked as well, and can ask for the user when the
   settings do not.

A key created over the paired session takes its authentication window from the
settings in force when the key is made, which is after the prompt was answered
(`calculateAuthDuration`):

| Settings | Window given to the key |
|---|---|
| `uv_policy` `DISABLED` | -1: no requirement from the settings |
| `PER_OPERATION` | 0: no window |
| `TIME_WINDOW` | The chosen window, kept between 30 and 600 seconds |
| `PER_SESSION` | 300 seconds, or the session length when that is shorter, which only a policy limit makes it |

The key keeps this window when the settings change later.

An exportable AES or HMAC key is kept in software, with no Keystore to enforce
its window, so the handler checks it. It skips the prompt only while the settings
leave a time window or a session open and the key's own window since its last
check has not ended. A check of another key does not count. A key with window 0
asks on every use. A key with window -1 has no window of its own and follows the
settings alone. A software ML-DSA key with a window of 0 or more asks on every
`local.sign` request.

A FIDO2 assertion over the paired session does not use the modes to skip a
prompt. It asks every time. See
[FIDO2 phone backend](../fido2-phone-backend/architecture.md).

### Disabled mode

With `uv_policy` set to `DISABLED`:

- Creating a key over the paired session does not prompt, and the new key gets no
  requirement from the settings. An exportable key for which the desktop
  asked for user verification is checked again while `uv_policy` is `REQUIRED`.
- A key made earlier keeps its own requirement. What a request does then is
  described above for `sign` and `local.sign`.
- An attestation request does not prompt.
- A FIDO2 assertion still asks the user. It is a confirmation without a
  biometric, so the answer reports presence and not verification. It asks for the
  biometric when the passkey's key needs the user for every use, or as described
  under [Strict user verification](#strict-user-verification).
- A signature made without a check is not reported as verified.

The mode choices keep their stored values and apply again when verification is
turned back on.

### Strict user verification

`UserVerificationCompliance.enforce` decides what happens when a FIDO2 request
requires verification and none was performed:

- `strict_user_verification` on: the request is refused.
- Off: the request goes on, and the UV flag stays clear.

With the setting on, an assertion that requires verification asks for the
biometric even when `uv_policy` is `DISABLED`. Settings has no control for this
value.

### Settings controls

| Control | Setting | Shown |
|---|---|---|
| "Biometric Authentication" switch | `uv_policy`: on is `REQUIRED`, off is `DISABLED` | Always |
| "Per operation", "Time window", "Per session" | `auth_mode` | While the switch is on |
| Time window list | `time_window_seconds` | While the switch is on and "Time window" is chosen |
| Session length list | `session_length_seconds`: 5, 15 or 30 minutes, 1, 4 or 8 hours, or "Until the desktop disconnects", which stores no value | While the switch is on and "Per session" is chosen |
| Attestation choice | `attestation_biometric_policy` | Always |

A new session length also applies to the approvals that are still valid when it
is set: each is measured from its own verification. An approval that has run out
stays run out, whatever length is set afterwards, and so does one whose
connection was approved before another mode was in force or verification was
off. Every change of the length is an audit entry.

An enterprise policy that requires verification locks the switch. One that sets
the attestation policy locks that choice. Locked controls say "Set by your
organisation". A policy that cannot be read locks both. A policy limit on the time
window locks no control. It applies while `uv_policy` is `REQUIRED`:

| Mode | Under a limit |
|---|---|
| `TIME_WINDOW` | The shorter of the chosen window and the limit |
| `PER_SESSION` | The shorter of the chosen length and the limit; "until the desktop disconnects" becomes the limit. The approval still ends when the desktop disconnects |
| Either mode, limit under 30 seconds | Becomes `PER_OPERATION` |

When the limit cuts the session length to one that is not offered, the list
shows that length as an entry of its own. Choosing a time window or a session
length longer than the limit is refused, and so is "until the desktop
disconnects". While the policy cannot be read, any choice longer than the stored
one is refused. A write is compared with the policy inside its edit, so a policy
that arrives while the write waits applies to it.
`updateSettings`, which writes all the values at once, applies the same rule
when its session length differs from the stored one. `clearSettings` is refused
when it would remove a stored session length and the limit does not allow "until
the desktop disconnects". A refusal stores nothing, leaves an audit entry, and
the list goes back to the value in force.

## Inter-process communication

### XKeyGattService to TransparentBiometricActivity

`XKeyGattService` gives its `RequestHandler` a `BiometricActivityLauncher`.
When a request needs a generic biometric prompt, the handler uses it to start
a transparent overlay activity, whether or not an xKey screen is open. A
prompt bound to one signature goes the same way through
`CryptoSigningActivity`.

```mermaid
sequenceDiagram
    participant RH as RequestHandler
    participant BAL as BiometricActivityLauncher
    participant TBA as TransparentBiometricActivity
    participant BIO as BiometricPrompt

    RH->>RH: Key requires biometric auth
    RH->>BAL: requestAuthentication(title, subtitle)
    BAL->>TBA: startActivity(Intent) when the entry is ACTIVE
    TBA->>BIO: Show biometric prompt
    BIO-->>TBA: Success / Failure
    TBA-->>BAL: Result via broadcast
    BAL-->>RH: Authentication result
```

### The one prompt queue

There is one screen, so `PromptOwnership.process` holds one queue entry per
approval and lets one be ACTIVE at a time; the rest wait QUEUED in arrival
order. Every prompt in the app is raised from an ACTIVE entry, and
`PromptEntryPointsTest` fails on any raiser outside the files these entry
points live in.

| Entry point | Queue key | How it waits for its turn |
|---|---|---|
| `BiometricActivityLauncher` (generic, crypto) | `approval-<id>`, `signature-<id>` | starts its activity once the entry is ACTIVE |
| `TransparentBiometricActivity` | `approval-<id>` for a numeric intent id, otherwise the intent's id | shows a prompt only while `accept` finds that key ACTIVE |
| `CryptoSigningActivity` | `signature-<id>` | `CryptoSigningController.start` finishes the activity unless the entry is ACTIVE |
| `BiometricHelper.authenticate*` | `wake-biometric-<n>` | runs inside `PromptOwnership.turn`; `onTurn` gets the key first, so the caller can post the wake notification |
| `BiometricHelper.inOneTurn` | `wake-<operation>-<n>` | holds one turn for several prompts; `authenticate*` inside it takes no turn of its own |
| `local.verifyUser` injected prompt | `wake-verifyUser-<n>` | runs inside `PromptOwnership.turn` with its wake notification |
| `CredentialSelectorActivity` | `wake-credentialSelector-<n>` | `enqueue`s and prompts from `onActive`; ends the entry on answer or destroy, but keeps it over a configuration change |
| `BiometricNotificationHelper.showBiometricRequiredNotification` | the caller's key | refuses (throws) any key that is not ACTIVE |
| `CredentialPendingIntentHelper` | `wake-credentialSelector-<n>` | only puts the key in the pending intent; the activity it opens enqueues under that key |

A turn that has not come within the queue deadline (120 s) settles expired
and raises nothing. Callers of `BiometricActivityLauncher`, `BiometricHelper`
and `local.verifyUser` get `BiometricPrompt.ERROR_TIMEOUT`;
`CredentialSelectorActivity` ends its request as interrupted. The value is
`PendingAuthentications.QUEUE_DEADLINE_MILLIS` in
`auth/BiometricActivityLauncher.kt`. A launcher request whose prompt has not
come up within `ACTIVE_DEADLINE_MILLIS` (60 s) of its launch also settles with
`ERROR_TIMEOUT`. That is longer than the 30 s lock-screen notification and
shorter than the queue deadline.

## The time window, the session length and their clock

In the `TIME_WINDOW` auth mode, `SessionAuthManager` requires no prompt until
the window chosen in Settings has passed since the last successful
authentication. It reads the window as `effectiveTimeWindowSeconds`, which
keeps the stored value between 30 and 600 seconds. It measures the window on
`SystemClock.elapsedRealtime()`: milliseconds since boot, monotonic, and not
moved when the user or the network sets the wall clock. The window is
half-open: the prompt returns once exactly that many seconds have passed.
A key generation's prompt does not count as an authentication here. Before the
first authentication, and after `invalidateAuth`, there is no
recorded reading and the prompt is owed, even just after boot. A reading below
the recorded one counts as expired.

The session length is measured on the same clock and by the same rules, but
from a reading kept for each connection: the last time the user was verified on
it. Only a passed check moves that reading; a request that needs no prompt does
not. The length is read as `effectiveSessionLengthSeconds`. When there is none,
the clock is not consulted.

When the settings in force change, `dropEndedSessions` removes the approvals that
are not valid under the settings being replaced, so a later length cannot bring
one back.

The window's reading and the `PER_SESSION` approvals are in memory only. When a BLE
connection ends, `clearSession` drops the `PER_SESSION` approvals of every
connection and keeps the window. When the app seals, `invalidateAuth` drops
both.

## Tests

Unit tests are under `app/src/test/kotlin/com/automatethethings/xkey/`, device
tests under `app/src/androidTest/kotlin/com/automatethethings/xkey/`.

| Test class | Covers |
|---|---|
| `auth/SessionAuthManagerTest` | Each mode, verification turned off, the limits and clock of the window and of the session length, that an approval that ran out stays run out, what `clearSession` and `invalidateAuth` drop |
| `auth/PromptEntryPointsTest` | Every place that raises a prompt is listed and uses the one queue |
| `auth/PromptOwnershipTest` | One queue entry per approval; nothing changes a settled one |
| `auth/PendingAuthenticationsTest` | A result reaches only the request that waits for it |
| `auth/QueuedPromptIntentTest` | An activity started by the system takes its queue entry once |
| `auth/BiometricNotificationPrivacyTest` | The lock-screen notification names no relying party |
| `settings/BiometricSettingsDataTest` | Defaults, the values of the modes, windows and session lengths, and that the stored session length is read in one place |
| `settings/BiometricSettingsRepositoryJvmTest` | Storing and reading each setting, unknown stored values, audit entries |
| `settings/BiometricSettingsPolicyTest` | The enterprise policy over the settings, a limit as the length of a session, and refused changes: one value, all at once, clearing, and a write that waited while the policy arrived |
| `settings/TimeWindowChokePointTest` | The stored window is read in one place, which limits it |
| `settings/PerSessionDescriptionTest` | The "Per session" text says what the code does |
| `ui/SessionLengthSettingUiTest` | The session length list: when it is shown, the stored value, a choice, a refused choice, a length cut by the policy |
| `credential/UserVerificationComplianceTest` | Strict verification and the UV flag |
| `protocol/PerOperationKeyGenerationTest` | When `generateKey` and `local.generateKey` prompt and what they approve; a mode that changes under a prompt; a session and its keys under a policy limit |
| `protocol/SessionConnectionKeyUseTest` | A key with a window prompts once on each connection while the Keystore allows the use |
| `protocol/UserVerifiedEvidenceChokePointTest` | A prompt is recorded in one place, and `userVerified` comes from one check |
| `protocol/LegacySignUserVerificationTest` | A signature reports verification only when there was a check |
| `protocol/SoftwareKeyUserCheckTest`, `protocol/SoftwareKeyCheckPerKeyTest` | The user check of a software key, kept per key |
| `protocol/HmacKeyAuthPolicyTest` | A hardware HMAC key takes the settings policy |
| `protocol/PerSessionApprovalReattachTest` | A session approval belongs to one connection |
| `protocol/UserVerificationWireErrorTest` | The error a desktop gets when required verification did not happen |
| `protocol/Fido2AssertionUserCheckTest` | Every assertion asks the user, also inside an approved session |
| `auth/BiometricActivityLauncherTest`, `auth/BiometricNotificationHelperTest` (device) | Starting the prompt from the background and its notification |
| `protocol/RequestHandlerBiometricGateTest` (device) | Which requests prompt, and what happens when the prompt cannot be shown |
| `settings/BiometricSettingsRepositoryTest` (device) | Storage of the settings on a device |
| `ui/SettingsAuthenticationFlowTest`, `ui/SettingsPersistenceAndDisclosureFlowTest` (device) | The controls in Settings and the values they store |
