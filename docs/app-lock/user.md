# App lock and seal

> **Status: NORMATIVE** · Scope: locking and sealing xKey on the phone · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
>
> What the lock and the seal do, how to set them, and what xKey still answers.

xKey has two levels of protection:

- **Lock** hides the app's screens until you unlock it.
- **Seal** also takes the app's data key out of memory. xKey uses no key and
  gives out no stored secret until you unseal it.

[architecture.md](architecture.md) describes how both work.

## Before you start

Set a screen lock on the phone: a PIN, a pattern or a password. Without one you
cannot unlock xKey, and you cannot seal it.

## The lock

xKey opens locked and asks for your biometric or your screen lock. If you closed
that prompt, tap **Unlock** to see it again.

xKey locks again when:

- you choose **Lock xKey** at the top of the main screen, or in its menu,
- you tap the **Lock xKey** tile in quick settings,
- you have not used the app for the time set in **Lock after inactivity**,
- the screen turns off, if **Lock when the screen turns off** is on.

The settings are under **Settings**, **App lock**:

| Setting | Choices | At first |
|---|---|---|
| Lock after inactivity | 1 to 60 minutes | 5 minutes |
| Lock when the screen turns off | On or off | On |
| Seal after inactivity | Off, or 1 to 24 hours | Off |
| Seal on restart | On or off | Off |

Only your own use of the app counts as activity. Requests from a paired
computer do not.

## The seal

> **Warning: you can lose your keys.** Do not remove or reset the phone's
> screen lock while xKey is sealed. If you do, xKey can never again open the
> software keys, passwords, one-time code secrets and seal store entries it
> holds.

To seal, choose **Seal xKey** at the top of the main screen, or in its menu, and
confirm. The tile only locks. If xKey says it cannot seal yet, set a screen lock
and restart xKey.

To unseal, open xKey and enter your PIN, pattern or password when it asks. A
fingerprint or face does not unseal. If you cancel, xKey stays sealed; tap
**Unseal** to try again.
Unsealing also unlocks the app.

A sealed app stays sealed when the phone restarts.

### Seal after inactivity

xKey seals itself when you have not used it for the number of hours you choose.

### Seal on restart

With this on, xKey starts sealed every time it starts. That includes a restart
of the phone. It also includes a restart of the app alone, for example after
Android has closed it to free memory. So xKey can be sealed without you having
sealed it.

> **Warning.** With **Seal on restart** on, do not remove the phone's screen lock,
> also when xKey is unsealed. If you removed it, do not restart the phone or close
> xKey. Set a screen lock again, then choose **Seal xKey** and unseal it. If xKey
> stops before that, what it stores can be lost.

With this off, an app that was not sealed starts unsealed after a restart. It
still opens locked. After you turn the setting off, seal and unseal xKey once, so
that this takes effect.

If you remove the screen lock while xKey is unsealed, xKey stays unsealed, and it
cannot seal until you set a screen lock again. Until then **Seal xKey** still asks
you to confirm, but xKey does not seal and shows no message. What it stores is
safe only if **Seal on restart** was already off when you last unsealed xKey, and
your organization does not require a seal.

## What xKey still answers

| Request | Locked | Sealed |
|---|---|---|
| Passkey sign-in on this phone | Yes, with its usual prompt | No |
| Passkeys for a paired computer | Yes, with their usual prompt | No |
| Signing and decryption for a paired computer | Yes. xKey asks you when the key requires it | No |
| One-time codes, passwords and seal store entries read by a paired computer | No | No |
| Changes to the password store or the seal store by a paired computer | No | No |
| Sync of one-time codes and passwords asked for by a paired computer | No | No |
| A backup asked for by a paired computer | No | No |

Your organization's policy can allow a paired computer to read and sync one-time
codes and passwords, and to read seal store entries, while xKey is locked. It
cannot allow a backup or a change to the password store or the seal store. If a
paired computer has set a lock on its password store, passwords can be read or
synced only over USB, and a computer with such a lock must unlock its store first.

While xKey is locked but not sealed, a paired computer can ask over USB whether
the password store and the seal store are open, and can lock the password store.
A computer that is already paired can confirm its pairing. These answers contain
no key and no stored secret.

A sealed xKey answers none of these requests, and you cannot pair a new computer
until you unseal it.

## Settings from your organization

Your organization can shorten the time before the lock, turn on the lock at
screen-off, seal xKey after a time, and make it seal on restart. It can also set
whether a paired computer may read stored secrets while xKey is locked. The app
lock settings show "Set by your organization" at each of these:

| Setting | What you see |
|---|---|
| Lock after inactivity | You can choose any time up to your organization's limit |
| Lock when the screen turns off | On, and you cannot turn it off |
| Seal after inactivity | Your own choice, and below it the time your organization requires. The shorter one applies |
| Seal on restart | On, and you cannot turn it off |
| Reading stored secrets while xKey is locked | A line that says whether a paired computer is allowed to |

When your organization requires a seal after a time, xKey also seals on every
restart. Your own choices stay stored and apply again when your organization no
longer sets a value. If your organization has set a policy, follow the warning under
[Seal on restart](#seal-on-restart): do not remove the phone's screen lock.

## Problems

| What you see | What to do |
|---|---|
| "Set a screen lock (PIN, pattern or password) in the phone's settings to unlock xKey." | Set a screen lock, then tap **Unlock** |
| "xKey can seal once the phone has a screen lock and xKey has been restarted." | Set a screen lock, then restart xKey |
| "The screen lock changed while xKey was sealed, so its keys can no longer be opened." | The software keys, passwords, one-time code secrets and seal store entries that xKey stored cannot be opened again |
| "xKey could not be unsealed. Tap Unseal to try again.", each time you try | If the phone's screen lock was removed or reset while xKey was sealed, what xKey stored cannot be opened again |
| A paired computer says "phone app is locked" | Unlock xKey on the phone and try again |
| A paired computer says "App is sealed" | Unseal xKey on the phone and try again |
