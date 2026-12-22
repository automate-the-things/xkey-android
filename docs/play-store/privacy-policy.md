# Privacy policy draft

> **Status: DRAFT** · Last verified: 2026-12-22
> For the owner to fill in the placeholders (in angle brackets), review and
> publish at a public URL, then enter that URL in the Play Console. Everything
> below the line is the policy text. It matches
> [data-safety.md](data-safety.md); change both together.

---

# xKey privacy policy

Effective date: `<date of publication>`

This policy describes how the xKey Android app (package
`com.automatethethings.xkey`), published by `<publisher legal name>`
("we"), handles your information.

## Summary

xKey keeps your keys, passwords, one-time-password secrets, contacts and logs
on your phone. We do not run a server for the app, have no account system and
receive none of your data. The one exception is anonymous diagnostics that
Google's ML Kit library sends when you scan a QR code (below).

## What stays on your phone

- **Keys.** Private keys are created and used inside your phone's secure
  hardware (Android Keystore: StrongBox or the Trusted Execution Environment)
  and cannot be read out of it. A key you choose to create as exportable can
  be sent only to a computer you have paired.
- **Password vault, one-time-password secrets, passkeys and contacts.** Stored
  in the app's private storage, with passwords encrypted under a Keystore key.
  "Contacts" are public keys of other people that you add; the app does not
  read your phone's address book.
- **PIN.** Only a salted, one-way hash of your PIN is stored.
- **Audit log.** A record of key operations, kept on the phone.
- **Camera.** Used only to scan QR codes. Images are decoded on the phone and
  are never stored or sent.
- **Photos and videos you choose to sign.** Read on the phone; the signature
  is saved on the phone.

Android's cloud backup and device-to-device transfer are turned off for the
app, so none of this data is copied to Google Drive or a new phone by Android.

## What leaves your phone, and where it goes

- **Your paired computers.** When you pair the phone with the xKey desktop app
  over Bluetooth, USB or a local `adb` connection, requests and answers travel
  end to end encrypted to that computer only. Every pairing is approved on
  the phone. Encrypted backups you create are encrypted with your backup
  password and kept by your paired computer.
- **Servers you or your organisation configure.** If you set up certificate
  enrolment, the app downloads a certificate-authority bundle from the server
  you or your organisation's policy names. The request carries no personal
  data.
- **Google ML Kit diagnostics.** The QR scanner uses Google's ML Kit barcode
  library, which runs on the phone. When it is used, ML Kit sends Google
  diagnostic and usage data: device and app information (such as model, OS
  version, app version), a per-installation identifier that is not meant to
  identify you, performance metrics and error codes. It is sent over HTTPS
  and Google states it is not shared with third parties. See
  <https://developers.google.com/ml-kit/android-data-disclosure> and Google's
  privacy policy, <https://policies.google.com/privacy>.

We do not sell data, show ads, or use analytics or crash-reporting services
of our own.

## Your choices and deleting your data

All app data is on your phone. Uninstalling the app, or clearing its storage
in Android settings, deletes it. Keys in the Android Keystore are deleted
with the app. Backups kept by your paired computer are deleted there. Since we
hold no data about you, there is nothing for us to delete on request; you can
still write to us at the address below.

## Children

xKey is not directed at children under 13 and does not knowingly handle
their data.

## Changes

We will post changes to this policy at this address and update the effective
date. A change that sends new data off the phone will be stated in the app's
release notes.

## Contact

`<publisher legal name>`, `<postal address>`, `<privacy contact email>`
