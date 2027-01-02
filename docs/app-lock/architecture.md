# App lock architecture

> **Status: NORMATIVE** · Scope: app lock and seal states, what each hides, wipes and refuses, and the policy fields · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Code paths are relative to
`app/src/main/kotlin/com/automatethethings/xkey/`.

## Summary

The app opens locked and unlocks with a biometric or the device credential.
It locks again after an inactivity timeout, when the screen turns off, and on
demand. While it is locked no secret is shown and in-memory secrets are wiped.
A stronger state, sealed, also drops the app's data key, so a sealed app
can serve no key operation and no stored secret until the user unseals it with
the device credential.

Keystore keys stay bound to user authentication as each key's own policy says
([user-verification](../user-verification/architecture.md)). The lock adds UI
and memory protection; it never opens a weaker key path, and an unlocked app
still asks for the prompt a key requires.

## Work items

Work items, each a shipped [SPEC.md](../SPEC.md) row:

| Item | Feature | Content |
|---|---|---|
| L1 | app-lock | App lock with an idle timeout, screen-off lock, a Lock action and a quick-settings tile |
| L2 | app-lock-memory-wipe | Wipe in-memory secrets on lock; `FLAG_SECURE` on every screen with secrets |
| L3 | app-seal | Seal state and unseal with the device credential |
| L4 | app-lock-policy | Fields of the [enterprise policy](../enterprise-policy/architecture.md): max idle timeout, seal timeout, lock on screen-off, allow requests while locked |

## States

| State | Entered | Left | Shows | Serves paired desktops |
|---|---|---|---|---|
| Unlocked | Unlock or unseal | Idle timeout, screen-off, Lock action, tile, or a seal | Everything | Yes, with the prompt each key requires |
| Locked | App start, idle timeout, screen-off, Lock action, quick-settings tile | Biometric or device credential | Lock screen only | Key operations with the prompt each key requires; stored-secret reads refused unless policy allows |
| Sealed | Seal timeout, app start with seal on restart in force, or the Seal action | Device credential only | Unseal screen only | No |

`AppLockMachine` (`lock/AppLock.kt`) holds the lock state and `AppSealState`
(`lock/AppSealState.kt`) the seal state. Sealing also locks.

## L1: lock and unlock

- The app opens locked. `AppLockActivity` unlocks through `BiometricPrompt`
  with a biometric or the device credential. On a phone with no screen lock it
  shows a message and stays locked.
- `AppLockGate` puts the lock screen in front of every activity except the
  lock and unseal screens and the prompt hosts `TransparentBiometricActivity`,
  `CryptoSigningActivity` and `CredentialSelectorActivity`.
- **Idle timeout:** default 5 minutes, range 1 to 60 minutes, set by the user
  in Settings. The enterprise policy can cap it (L4). A touch or a key press in
  the app, its dialogs and its drop-down lists starts it again, and so does
  closing a popup menu; a paired-desktop request does not. A touch or key
  event in one of these places, or a choice in a popup menu, that comes after
  the timeout has passed locks the app and does not start the time again. It
  does not reach what is on the screen, except that a touch under way is
  cancelled.
- **Screen-off:** the app locks when the screen turns off (on by default; the
  user may turn it off unless the policy forces it on).
- **On demand:** a Lock action in the main screen's app bar and a
  quick-settings tile (`AppLockTileService`). The tile locks and never unlocks.
- Each lock (`APP_LOCKED`, with its reason) and unlock (`APP_UNLOCKED`) is an
  [audit-log](../audit-log/architecture.md) event.

`AppLockSettingsRepository` (`settings/AppLockSettings.kt`) stores the user's
settings in the DataStore `app_lock_settings`. A change applies at once.

| Key | Default | Range |
|---|---|---|
| `idle_timeout_minutes` | 5 | 1 to 60 |
| `lock_on_screen_off` | on | on or off |
| `seal_timeout_hours` | off (0) | off, or 1 to 24 |
| `seal_on_reboot` | off | on or off |

## L2: what locking hides and wipes

- No key list, OATH code, vault entry or contact is shown while locked. An
  activity opened while locked goes to the lock screen, and an activity already
  open has its content hidden.
- In-memory secrets are wiped on lock: `LockWipeRegistry` runs every registered
  wipe each time the app goes from unlocked to locked. The OATH list stops
  computing codes and drops those it shows, the OATH credential detail screen
  closes, dialogs shown through `SecureScreens` and an open popup menu close,
  and the password vault of each USB session locks. On the managed heap this is best-effort, as
  described in [protected-memory](../protected-memory/architecture.md).
- Recents shows a blank screen for each screen that shows a secret:
  `SecureScreens.protect` (`ui/SecureScreens.kt`) sets `FLAG_SECURE` on the
  key, passkey, password, OATH, PIN, PIV, contact and desktop-key screens, the
  signing prompt, and the lock and unseal screens. `SecureScreens.show` does
  the same for their dialogs.

## Paired-desktop requests while locked

Requests from a paired desktop still arrive while the app is locked:

- Key operations (sign, decrypt, FIDO2 assertions) need the same prompt they
  need while unlocked; the lock adds no bypass and no extra step.
- Requests that read stored secrets (password vault, OATH) are refused with
  `OPERATION_DENIED` (-32011) and the message "phone app is locked", until the
  user unlocks, unless the policy sets `phone_allow_requests_while_locked`.
- While sealed, every request is refused, on every transport, whatever the lock
  state and the policy say. That includes `pairing.confirm`, from a paired
  desktop and from a new one. The table below is for an app that is locked but
  not sealed.

| Methods | Locked | Locked, with `phone_allow_requests_while_locked` |
|---|---|---|
| `local.oathList`, `local.oathGenerate`, `local.syncOATH`, `local.syncPasswords` | Refused | Served |
| `local.createBackup` | Refused | Refused |
| USB password store and seal store: `PasswordGet`, `PasswordList`, `PasswordStoreUnlock`, `SealStoreGet`, `SealStoreList` | Refused | Served |
| USB password store and seal store: `PasswordStoreStatus`, `PasswordStoreLock`, `SealStoreStatus` | Served | Served |
| USB password store and seal store: every other method | Refused | Refused |

"Served" means that the app lock lets the request through. The password vault
has a lock of its own (`password/PasswordVault.kt`), which can still refuse
password reads and `local.syncPasswords` with `PASSWORD_STORE_LOCKED`. A
desktop connected over USB opens its vault with `PasswordStoreUnlock`. On the
other transports no vault can be opened, so `local.syncPasswords` is refused
once any desktop's vault has a factor that unlocks it.

Each request the policy lets through is audited as
`APP_LOCKED_REQUEST_ALLOWED`. `RequestHandler` (`protocol/Handler.kt`) holds
the gate for the `local.*` methods and `StreamPairingSession`
(`transport/StreamPairingSession.kt`) the one for the USB store methods.

While sealed, `RequestHandler` answers `OPERATION_DENIED` with the message
"App is sealed". `StreamPairingSession` answers the same for the USB store
methods, and `StreamPairingSession` and `GattServer` (`ble/GattServer.kt`) for
`pairing.confirm`: before its parameters are read, with no prompt and no change
to the paired devices. If the app seals while the pairing prompt is open, the
approval is refused too. `FidoGattServer` answers `CTAP2_ERR_OPERATION_DENIED`,
and `XKeyCredentialService` offers no credential and no place to create one.
All of them ask `appSealed()` (`lock/AppSealState.kt`), which first seals the
app if its seal timeout has passed.

## L3: seal and unseal

- `AppSealKeyring` (`crypto/AppSealKeyring.kt`) holds one random data key.
  The seal store, the software key stores, the password vault and the OATH
  secrets are encrypted under it, on top of their Keystore keys. Sealing drops
  the data key from memory, so these stores cannot be opened.
- `UnsealActivity` unwraps the data key after the user confirms the device
  credential; a biometric alone does not unseal. Unsealing also unlocks.
- The data key is made at the first app start with a phone screen lock set.
  Until then the app cannot be sealed.
- The app seals:
  - from the Seal action in the main screen's app bar, after a confirmation;
  - after a seal timeout with no activity (off by default, 1 to 24 hours);
  - at app start, when seal on restart is on (off by default). This is every
    start of the app's process, not only the first after a reboot.
- The policy can require a seal after a timeout (for example 8 hours) or at
  every start. The shorter of the user's and the policy's timeout applies.
- With seal on restart off, a second wrapped copy of the data key, which needs
  no user, lets an unsealed app start unsealed again, also after a reboot.
  Sealing deletes that copy, so a sealed app stays sealed across restarts.
- Removing the phone's screen lock while the app is sealed makes the data key,
  and the stores under it, unrecoverable. While the screen lock is removed from
  an unsealed app, the app refuses to seal and stays unsealed.
  With seal on restart on there may then be no other copy of the data key: if
  the app's process ends or the phone restarts before a screen lock is set
  again and the app is sealed, the stores cannot be opened again.
- A seal, and a sealed start after a reboot, is the audit event `APP_SEALED`
  with its reason; an unseal is `APP_UNSEALED`.

`AppSealMigration` moves each store to records under the data key when the app
unseals or starts unsealed. A store with records that do not open stays
unmarked, its old records still read, and the next run tries it again.

## L4: policy fields

These are fields of the signed policy
([enterprise-policy](../enterprise-policy/architecture.md)). `PhonePolicy`
(`policy/PolicyPayload.kt`) parses them, `AppLockPolicy`
(`settings/AppLockPolicy.kt`) checks their ranges, and
`AppLockSettingsData.effective` (`settings/AppLockSettings.kt`) applies them to
the user's settings.

| Field | Effect |
|---|---|
| `phone_max_idle_timeout` | Caps the user's idle timeout (1 to 60 minutes) |
| `phone_seal_timeout` | A duration, not shorter than `phone_max_idle_timeout`: seals after this much idle time and at every app start; `on_reboot` seals at every app start only |
| `phone_lock_on_screen_off` | `true` forces screen-off lock on |
| `phone_allow_requests_while_locked` | `true` lets stored-secret reads from a paired desktop through while locked, as listed under [Paired-desktop requests while locked](#paired-desktop-requests-while-locked). These reads show no prompt, locked or unlocked; key operations ask when the key requires it |

A value out of range refuses the whole policy.
`phone_allow_requests_while_locked` `true` relaxes the lock; the other fields only
tighten the user's settings. The user's settings stay stored and apply again when
a later policy leaves the field out.
Settings shows "Set by your organization" at each value the policy imposes
(`ui/AppLockPolicyUi.kt`): the capped idle timeout, the forced screen-off lock,
the seal timeout with the policy's time, and seal on restart, which shows on and
cannot be changed. The seal timeout button keeps the user's own value; the shorter
of the two applies. When the policy sets requests while locked, to `true` or
`false`, a line says whether they are allowed. `phone_lock_on_screen_off` `false`
imposes nothing and has no mark.

When the stored policy cannot be read, the strictest values apply: a 1 minute
idle timeout, screen-off lock on, seal on restart on, and no stored-secret
reads while locked.

## Testing

- Unit tests (`app/src/test/kotlin/com/automatethethings/xkey/`):
  `lock/AppLockMachineTest.kt` and `lock/AppSealTriggersTest.kt` for the state
  machines and their triggers, `settings/AppLockPolicyTest.kt` for the policy
  cap, `applock/LockWipeRegistryTest.kt` and `ble/UsbVaultLockWipeTest.kt` for
  the wipes, `crypto/KeystoreAeadCipherSealTest.kt` for stores that refuse to
  open while sealed, and `protocol/AppLockedRequestTest.kt`,
  `protocol/RequestHandlerSealTest.kt`,
  `transport/StreamPairingSessionSealedTest.kt` and
  `ble/GattServerSealedConfirmTest.kt` for refused requests.
- Device tests (`app/src/androidTest/kotlin/com/automatethethings/xkey/`):
  `ui/AppLockInstrumentedTest.kt` for lock and unlock through the prompt,
  `applock/AppLockHidesSecretsTest.kt` for hidden content,
  `ui/AppSealInstrumentedTest.kt` and `ui/AppSealRebootInstrumentedTest.kt` for
  the seal, and `enterprise/AppLockPolicyImportRequestTest.kt` for a request
  the policy lets through while locked.
