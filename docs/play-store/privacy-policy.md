# Privacy policy

> **Status: REFERENCE** · Scope: the text of the app's privacy policy · Last verified: 2026-12-27
> The policy is published at <https://automatethethings.com/privacy/xkey-android/>,
> the address to enter in the Play Console. Everything below the line is the
> policy text, with the publisher's details as placeholders in angle brackets.
> Change it together with [data-safety.md](data-safety.md) and the published
> page.

---

# xKey privacy policy

Effective date: `<date of publication>`

This policy describes how the xKey Android app (package
`com.automatethethings.xkey`), published by `<publisher legal name>`
("we"), handles your information.

## Summary

xKey keeps your keys, contacts and logs on your phone, unless you share a key
with a paired computer or export a log. Passwords and one-time-password
secrets are stored on your phone. They are also copied to a computer you have
paired when you, or that computer, sync them. We do not run a server for the
app, have no account system and receive none of your data. Google can receive
two things: diagnostics that its ML Kit library sends, and the name of a
server you download CA certificates from (both below).

## What stays on your phone

- **Keys.** Private keys are created and used inside your phone's secure
  hardware (Android Keystore: StrongBox or the Trusted Execution Environment)
  and cannot be read out of it, with the exceptions below. The app makes or
  receives these keys itself, uses them in its own memory, and stores them in
  its private storage, encrypted under a key held in the Android Keystore:
  - post-quantum (ML-DSA) keys, when the phone's secure hardware cannot make
    them or when software storage is chosen;
  - symmetric keys (AES and HMAC) created as exportable. These can be sent
    only to a computer you have paired;
  - symmetric keys that a paired computer sends to the phone;
  - the key that identifies this phone to your paired computers.
- **Password vault, one-time-password secrets, passkeys and contacts.** Stored
  in the app's private storage. Passwords are encrypted under a Keystore key;
  usernames, web addresses and notes are kept in the app's private storage.
  One-time-password secrets are encrypted under a Keystore key too. A passkey's
  site, user name and display name, and the names and notes of contacts, are
  stored without encryption by the app. Passwords and one-time-password secrets
  are also copied to a computer you have paired when you, or that computer,
  sync them. "Contacts" are public keys of other people that you add; the app
  does not read your phone's address book.
- **PIN.** Your PIN is stored only as a salted hash, with the number of failed
  attempts and the lockout times.
- **Audit log.** A record of app activity such as key use, pairing and sync,
  kept for up to 90 days or 10,000 entries. It leaves the phone only if you
  export it.
- **Camera.** Used only to scan QR codes. Images are decoded on the phone and
  are never stored or sent.
- **Photos and videos.** If you turn on Auto-Sign Media, the app reads and
  signs every new photo and video of the types you select. The signature holds
  the key's name, the key's fingerprint and the time. Where Android lets the
  app write, it goes into a JPEG photo, or into an `.xkeysig` file beside any
  other file, and a signature inside a photo goes with it when you share it. On
  Android 11 and later the app usually cannot change files made by another app,
  such as the camera. The signature is then kept in the app's private storage.

Android's cloud backup and device-to-device transfer are turned off for the
app, so nothing in the app's own storage is copied to Google Drive or a new
phone by Android.

## What leaves your phone, and where it goes

- **Your paired computers.** When you pair the phone with the xKey desktop app
  over Bluetooth, USB or a local `adb` connection, requests and answers travel
  end to end encrypted (Noise) to that computer only, and the pairing is
  approved on the phone. FIDO2 over Bluetooth uses standard Bluetooth pairing
  and encryption. While the phone advertises over Bluetooth, it broadcasts its
  Bluetooth name. A paired computer receives your phone's model, its Android
  ID, the time of the last sync and checksums of the stores, and it can ask the
  phone to attest itself and its keys. When you, or that computer, start a
  sync, your passwords (with user name, address and notes), one-time-password
  secrets and trusted certificates are copied to it. It can also store named
  secrets on the phone over USB. When you create a backup, the app sends your backup password to
  that computer over the same encrypted connection. The computer encrypts the
  backup with it and returns it, and the app keeps the encrypted backup in its
  private storage on your phone. To restore, the encrypted backup goes back to
  a paired computer.
- **Servers you choose.** If you fetch CA certificates, the app downloads them
  from the server you enter, over HTTPS or an encrypted Noise connection. The
  server sees your IP address.
- **DNS.** When the app checks that server with DANE, which is the default, it
  looks up the server's name in DNS. By default the lookup goes unencrypted to
  Google Public DNS, which sees the name and your phone's IP address. For
  downloads started in Settings you can choose another DNS server or DNS over
  TLS. Downloads started on the Trust Store screen with DANE always use Google
  Public DNS.
- **Google ML Kit diagnostics.** The QR scanner uses Google's ML Kit barcode
  library, which runs on the phone. ML Kit sends Google
  diagnostic and usage data: device and app information (such as model, OS
  version, app version), a per-installation identifier that is not meant to
  identify you, performance metrics and error codes. It is sent over HTTPS
  and Google states it is not shared with third parties. See
  <https://developers.google.com/ml-kit/android-data-disclosure> and Google's
  privacy policy, <https://policies.google.com/privacy>.

We do not sell data, show ads, or use analytics or crash-reporting services
of our own.

## Your choices and deleting your data

Uninstalling the app, or clearing its storage in Android settings, deletes the
data in the app's own storage. Keys in the Android Keystore are deleted
with the app, and so are the encrypted backups the app stores. Signatures
written into or beside your photos and videos, and files you exported or saved
elsewhere, are not deleted. To remove them, delete the `.xkeysig` files, and
remove the photo's metadata or delete the photo. Copies you shared keep their
signature. Anything you sent to a paired computer has to be deleted there.

We hold no data about you, so there is nothing for us to delete on request.
We also cannot delete the diagnostics that Google's ML Kit library has already
sent to Google: the app has no way to request that. You can still write to us
at the address below.

## Children

xKey is not directed at children under 13 and does not knowingly handle
their data.

## Changes

We will post changes to this policy at this address and update the effective
date. A change that sends new data off the phone will be stated in the app's
release notes.

## Contact

`<publisher legal name>`, `<postal address>`, `<privacy contact email>`
