# App lock design

> **Status: PLANNED** · Last verified: 2026-12-02
> App lock and seal for the phone. No implementation starts until testing of the current code is complete.

## Summary

The app opens locked and unlocks with a biometric or the device credential.
It locks again after an inactivity timeout, when the screen turns off, and on
demand. While it is locked no secret is shown and in-memory secrets are wiped.
A stronger state, sealed, also drops the app's wrapping keys, so a sealed app
can serve nothing until the user unseals it with the device credential.

Keystore keys stay bound to user authentication per use, exactly as today
([user-verification](../user-verification/architecture.md)). The lock adds UI
and memory protection; it never opens a weaker key path, and an unlocked app
still asks for the per-use prompt a key requires.

## States

| State | Entered | Left | Shows | Serves paired desktops |
|---|---|---|---|---|
| Unlocked | Unlock or unseal | Idle timeout, screen-off, Lock action or tile | Everything | Yes, with each key's per-use prompt |
| Locked | App start, idle timeout, screen-off, Lock action, quick-settings tile | Biometric or device credential | Lock screen only | Key operations with their per-use prompt; stored-secret reads refused unless policy allows |
| Sealed | Seal timeout, reboot (when policy requires), or a Seal action | Device credential only | Unseal screen only | Nothing |

## L1: lock and unlock

- The app opens locked. Unlock uses `BiometricPrompt` with biometric or
  device credential.
- **Idle timeout:** default 5 minutes, range 1 to 60 minutes, set by the user
  in Settings. The enterprise policy can cap it (L4).
- **Screen-off:** the app locks when the screen turns off (on by default; the
  user may turn it off unless the policy locks it on).
- **On demand:** a Lock action in the app bar and a quick-settings tile.
- Each lock and unlock is an [audit-log](../audit-log/architecture.md) event.

## L2: what locking hides and wipes

- No key list, OATH code, vault entry or contact is shown while locked; every
  activity routes to the lock screen first.
- In-memory secrets are wiped on lock: OATH seeds, decrypted vault entries and
  cached session material are overwritten and dropped. On the managed heap
  this is best-effort, as described in
  [protected-memory](../protected-memory/architecture.md).
- Recents shows a blank screen: every screen that shows a secret sets
  `FLAG_SECURE`. Some already do (`app/src/main/kotlin/com/automatethethings/xkey/ui/SecureScreens.kt`,
  `app/src/main/kotlin/com/automatethethings/xkey/ui/OathActivity.kt:139`);
  L2 extends it to all of them.

## Paired-desktop requests while locked

Requests from a paired desktop still arrive while the app is locked:

- Key operations (sign, decrypt, FIDO2 assertions) need the same per-use
  biometric prompt they need today; the lock adds no bypass and no extra step.
- Requests that read stored secrets (password vault, OATH) are refused with an
  error that says the app is locked, until the user unlocks, unless the policy
  sets `phone_allow_requests_while_locked`.
- While sealed, every request is refused.

## L3: seal and unseal

- Sealing drops the app's wrapping keys from memory. They are re-derived only
  after an unlock with the device credential (a biometric alone does not
  unseal), so the stores they wrap cannot be opened until then.
- The policy can require a seal after a longer timeout (for example 8 hours)
  or on every reboot.
- Unsealing also unlocks.

## L4: policy fields

These are fields of the signed policy
([enterprise-policy](../enterprise-policy/design.md)); L4 depends on E1.

| Field | Effect |
|---|---|
| `phone_max_idle_timeout` | Caps the user's idle timeout (1 to 60 minutes) |
| `phone_seal_timeout` | Seals after this much idle time; `on_reboot` seals at every boot |
| `phone_lock_on_screen_off` | Forces screen-off lock on |
| `phone_allow_requests_while_locked` | Lets stored-secret reads from a paired desktop through while locked (each still with its prompt) |

## Testing

- Unit tests for the state machine with an injected clock: timeouts, range
  limits, the policy cap, screen-off and reboot.
- Unit tests that the in-memory stores are empty after lock and that sealed
  stores refuse to open.
- Device tests: lock and unlock through the prompt, blank recents, and a
  paired-desktop vault read refused while locked.
