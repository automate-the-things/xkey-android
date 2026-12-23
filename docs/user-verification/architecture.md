# User verification architecture

> **Status: REFERENCE** · Scope: when and how the app asks for a biometric · Last verified: 2026-12-23
>
> This page describes when xKey asks for a biometric, how it raises the prompt
> from a background service, how prompts share the one screen, and how the
> session time window is measured.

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

`SessionAuthManager.isBiometricRequired` decides whether a request needs a
prompt:

- `uv_policy` `DISABLED`: no prompt is required.
- `PER_OPERATION`: every operation prompts.
- `TIME_WINDOW`: a prompt is required once the window has passed.
- `PER_SESSION`: each connection prompts until it is approved. At most 64
  connections stay approved; past that the oldest approval is dropped.

A `sign` request still prompts when no prompt was required but the Keystore
refuses to sign without one. `local.sign` does not: it answers
`BIOMETRIC_FAILED`.

An enterprise policy can override these values without changing what is
stored; its fields are listed in
[Enterprise policy](../enterprise-policy/architecture.md).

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

## The time window and its clock

In the `TIME_WINDOW` auth mode, `SessionAuthManager` requires no prompt until
the window chosen in Settings has passed since the last successful
authentication. It reads the window as `effectiveTimeWindowSeconds`, which
keeps the stored value between 30 and 600 seconds. It measures the window on
`SystemClock.elapsedRealtime()`: milliseconds since boot, monotonic, and not
moved when the user or the network sets the wall clock. The window is
half-open: the prompt returns once exactly that many seconds have passed.
Before the first authentication, and after `invalidateAuth`, there is no
recorded reading and the prompt is owed, even just after boot. A reading below
the recorded one counts as expired.

The window and the `PER_SESSION` approvals are in memory only. When a BLE
connection ends, `clearSession` drops the `PER_SESSION` approvals of every
connection and keeps the window. When the app seals, `invalidateAuth` drops
both.
