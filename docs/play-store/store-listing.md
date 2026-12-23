# Store listing draft

> **Status: DRAFT** · Last verified: 2026-12-23
> The Google Play store listing for xKey, for the owner to review and enter in
> the Play Console (Grow → Store presence → Main store listing). Placeholders
> are in angle brackets.

## App details

| Field | Limit | Draft |
|---|---|---|
| App name | 30 characters | `xKey: Hardware Security Key` |
| Short description | 80 characters | `Your phone as a hardware security key: passkeys, OTP, PIV and an offline vault.` |
| Default language | | English (United States), `en-US` |
| App or game | | App |
| Category | | Tools (alternative: Productivity) |
| Tags | up to 5 | Security, Password manager, Authenticator |
| Free or paid | | Free (cannot change from free to paid later) |

The app name is 27 characters and the short description 79.

## Full description

4000 characters at most; this draft is about 1900.

```text
xKey turns your Android phone into a hardware security key. Keys are created
inside the phone's secure hardware (StrongBox or the Trusted Execution
Environment) and never leave it, with these exceptions: post-quantum (ML-DSA)
keys kept in software, symmetric keys you make exportable, symmetric keys a
paired computer sends you and the key that identifies the phone to paired
computers. The app stores those encrypted under a key held in the Android
Keystore.

PASSKEYS AND SECURITY KEYS
• Sign in with passkeys in apps and browsers on the phone (Android Credential
  Manager provider).
• Use the phone as a FIDO2 security key for a paired computer over Bluetooth.

ONE-TIME CODES
• TOTP and HOTP codes for two-factor sign-in, added by scanning a QR code.

KEYS FOR YOUR COMPUTER
• Pair the phone with the xKey desktop app and use its keys for signing,
  encryption and PIV smart-card operations, over Bluetooth, USB or an
  adb-forwarded local connection.
• Every pairing is end-to-end encrypted (Noise protocol) and must be approved
  on the phone.

PASSWORD VAULT AND CONTACTS
• An encrypted password vault on the phone.
• Store other people's public keys to encrypt files for them and verify their
  signatures.

PRIVATE BY DESIGN
• No account, no sign-up, no ads, no tracking.
• Keys, the vault and contacts stay on the phone, unless you share a key with
  your own paired computer. Backups are encrypted with your password by that
  computer and kept in the app's private storage on the phone.
• App lock with a PIN or biometrics, and an audit log of every key operation.

FOR ORGANISATIONS
• Enterprise policy through managed configuration, and certificate
  enrolment against your own certificate authority.

xKey is open source under the GNU AGPL v3, with a commercial licence
available.

This is a pre-release for testing. Features and data formats may change
between versions.
```

## Contact details

| Field | Draft |
|---|---|
| Email (required, public) | `<support email>` |
| Website | `<project website>` |
| Phone | `<optional>` |
| Privacy policy URL | `<public URL of privacy-policy.md once published>` |

## Graphics

See [graphics/](graphics/README.md): the 512×512 icon, the 1024×500 feature
graphic and the phone screenshots, with their status.

## Before submitting

- Check every claim above against the build being uploaded; remove a feature
  line if the feature is not in that build.
- The content rating questionnaire and the data-safety form are separate
  console pages: answers for the second are in [data-safety.md](data-safety.md).
