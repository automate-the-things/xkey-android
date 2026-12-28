# Data-safety form answers

> **Status: REFERENCE** · Scope: the answers to the Play data-safety form and the code behind them · Last verified: 2026-12-27
> Draft answers, not yet submitted. The Google Play Console data-safety form (App content → Data safety),
> answered from what the app's code collects, stores and shares. Each answer
> names the code behind it. Re-check this page when a feature that sends data
> off the phone is added.

Play's definitions, which the answers follow: data is **collected** when it is
sent off the phone by the app or an SDK in it; data that stays on the phone,
or that the user sends to a destination of their own choice, is not.
**Shared** means passed to a third party. An answer marked "open" is for the
owner to decide; the questions are under [Before submitting](#before-submitting).

## Summary

| Question | Answer |
|---|---|
| Does your app collect or share any of the required user data types? | **Yes**: the ML Kit barcode scanner sends diagnostics to Google (below). Nothing else leaves the phone except to the user's own paired computers and servers, and for the DNS lookup of a CA download (below). Passwords (with user name, address and notes) and one-time-password secrets are copied to a paired computer when the user or that computer starts a sync. A paired computer can also read single passwords over USB, and the user can copy single one-time-password secrets to it. |
| Is all of the user data collected by your app encrypted in transit? | ML Kit sends over HTTPS. The DNS lookup of a CA download is unencrypted by default. **Open: for the owner to decide** |
| Do you provide a way for users to request that their data is deleted? | **No**: the only collected data is the diagnostics ML Kit sends to Google, and neither the app nor the publisher has a way to have those deleted. The publisher holds no data. Data in the app's own storage is deleted with the app or by clearing its storage. Signatures written into photos, `.xkeysig` files beside other media, and files the user exported stay on the phone until the user deletes them (see the privacy policy) |
| Data shared with third parties | **None** from ML Kit. By default the DNS lookup goes to Google Public DNS: **open: for the owner to decide** |

## DNS lookup of a CA download

The answers in this section hold from the first release that carries
[#860](https://github.com/automate-the-things/xkey-android/issues/860).
Until then the DNS lookup is unencrypted by default, and the form is not
submitted with them.

When the user starts a CA download, the app looks up the server's name in DNS:
its address, and with DANE, the default method, its TLSA records. The lookup
goes over DNS over TLS 1.3 to a server whose certificate is checked: the one the
phone's Private DNS names, else the one in the app's settings, else Google
Public DNS. If that server cannot be reached, the download fails; nothing is
sent unencrypted instead. No lookup happens unless the user starts a download.

| Question | Answer |
|---|---|
| What is sent | The name of the server the user entered, and the phone's IP address as the sender |
| Encrypted in transit | Yes, by default. A user can choose an unencrypted DNS server, or the phone's own resolver, which encrypts only where the phone's Private DNS does; the settings screen says so |
| Processed ephemerally | No: Google Public DNS keeps the IP address in temporary logs for 24 to 48 hours, and a sample of queries without it for longer (<https://developers.google.com/speed/public-dns/privacy>) |
| Required or optional | Optional: only when the user starts a CA download |
| Purpose | App functionality |
| Data type, collected, shared | Open: for Google's help to settle, see [Before submitting](#before-submitting) |

As with every HTTPS download, the network can see the address of the CA server
and its name in the TLS handshake. Code:
[`BootstrapSettings`](../../app/src/main/kotlin/com/automatethethings/xkey/settings/BootstrapSettings.kt),
[`DaneTlsa`](../../app/src/main/kotlin/com/automatethethings/xkey/bootstrap/DaneTlsa.kt),
[`TrustStoreActivity`](../../app/src/main/kotlin/com/automatethethings/xkey/ui/TrustStoreActivity.kt).

## Data collected

Apart from the open question above, only through the ML Kit barcode-scanning SDK
(`com.google.mlkit:barcode-scanning`, the bundled model), used by the QR
scanner: [`QrCodeScannerHelper`](../../app/src/main/kotlin/com/automatethethings/xkey/qr/QrCodeScannerHelper.kt).
Google's ML Kit data disclosure
(<https://developers.google.com/ml-kit/android-data-disclosure>) lists, for
bundled features: device
information, application information, per-installation identifiers,
performance metrics, API configuration, input and output sizes, feature
version, event types and error codes; encrypted in transit, not shared with
third parties.

| Data type (Play) | Collected | Shared | Processed ephemerally | Required or optional | Purposes |
|---|---|---|---|---|---|
| Device or other IDs (per-installation identifier) | Yes | No | No | Required (open: when it sends is not confirmed) | Analytics |
| App info and performance → Diagnostics | Yes | No | No | Required (open: when it sends is not confirmed) | Analytics |
| App info and performance → Other app performance data | Yes | No | No | Required (open: when it sends is not confirmed) | Analytics |

The camera image itself is decoded on the phone and is not sent: the bundled
model runs locally.

## Data the app handles but does not collect

Every type below stays on the phone or goes only to a destination the user
chooses, so none is declared. How Play classifies a sync to the user's own
computer and a download from a server the user chose is open: for the owner to
decide.

| Data | Where it is kept or sent | Code |
|---|---|---|
| Private keys | Created and used inside Android Keystore (StrongBox or the TEE) and never exported, except the keys in the next row | [`KeystoreManager`](../../app/src/main/kotlin/com/automatethethings/xkey/crypto/KeystoreManager.kt) |
| Keys made or received outside the Keystore | Kept in the app's private storage, encrypted under a Keystore key, and used in the app's process: software post-quantum (ML-DSA) keys; symmetric keys (AES, HMAC) created as exportable, which can be sent only to a paired computer; symmetric keys a paired computer sends; the phone's pairing key | [`PqcSoftwareKeyStore`](../../app/src/main/kotlin/com/automatethethings/xkey/crypto/PqcSoftwareKeyStore.kt), [`SoftwareKeyStore`](../../app/src/main/kotlin/com/automatethethings/xkey/crypto/SoftwareKeyStore.kt), [`NoiseSession`](../../app/src/main/kotlin/com/automatethethings/xkey/ble/NoiseSession.kt) |
| Passwords (vault) | The app's Room database on the phone. Passwords are encrypted under a Keystore key; usernames, web addresses and notes are kept in the app's private storage without encryption by the app. Passwords (with user name, address and notes) are copied to a paired computer when the user or that computer starts a sync. A computer paired over USB can also list, read, add, change and delete entries directly. Each paired computer has its own vault lock: over USB, the lock of that computer's vault decides. A sync started on the phone, or over Bluetooth or TCP, leaves the passwords out once any computer's vault has an unlock factor | [`PasswordVault`](../../app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVault.kt), [`PasswordRepository`](../../app/src/main/kotlin/com/automatethethings/xkey/password/PasswordRepository.kt), [`PasswordSync`](../../app/src/main/kotlin/com/automatethethings/xkey/sync/PasswordSync.kt) |
| Contacts (other people's public keys, names and notes the user gives them) | The app's Room database, without encryption by the app; the app does not read the phone's address book (no contacts permission) | [`ContactDao`](../../app/src/main/kotlin/com/automatethethings/xkey/storage/dao/ContactDao.kt), [`ContactManagementActivity`](../../app/src/main/kotlin/com/automatethethings/xkey/ui/ContactManagementActivity.kt) |
| One-time-password secrets | The app's Room database, encrypted under a Keystore key. The secrets, with issuer and account, are copied to a paired computer when the user or that computer starts a sync, and one at a time when the user copies an account to the computer. A paired computer can also list the accounts, ask for codes, and add and remove accounts | [`OathRepository`](../../app/src/main/kotlin/com/automatethethings/xkey/oath/OathRepository.kt), [`OathSecretManager`](../../app/src/main/kotlin/com/automatethethings/xkey/oath/OathSecretManager.kt), [`SyncEngine`](../../app/src/main/kotlin/com/automatethethings/xkey/sync/SyncEngine.kt) |
| Trusted certificates | The app's trust store; copied to a paired computer by a sync | [`SyncEngine`](../../app/src/main/kotlin/com/automatethethings/xkey/sync/SyncEngine.kt) |
| Phone details | A paired computer receives the phone's model, its Android ID, the last sync time and checksums of the stores, and can ask the phone to attest itself and its keys. The phone's Bluetooth name is broadcast while it advertises | [`SyncEngine`](../../app/src/main/kotlin/com/automatethethings/xkey/sync/SyncEngine.kt), [`Advertiser`](../../app/src/main/kotlin/com/automatethethings/xkey/ble/Advertiser.kt) |
| Named secrets from a paired computer | A paired computer can store them on the phone over USB; encrypted under a Keystore key in the app's private storage | [`SealStore`](../../app/src/main/kotlin/com/automatethethings/xkey/storage/SealStore.kt) |
| Passkeys | The app's database and Keystore, offered to apps on the phone through Android's Credential Manager. The site, user name and display name are stored without encryption by the app, in its private storage. A paired computer that asks for a site gets these details of the passkeys whose sharing setting allows it | [`credential/`](../../app/src/main/kotlin/com/automatethethings/xkey/credential/) |
| PIN | Stored only as a salted hash (Argon2id), with the failed-attempt counts and lockout times, on the phone | [`PinManager`](../../app/src/main/kotlin/com/automatethethings/xkey/pin/PinManager.kt), [`PinSettings`](../../app/src/main/kotlin/com/automatethethings/xkey/settings/PinSettings.kt) |
| Audit log | A record of app activity such as key use, pairing and sync, kept for up to 90 days or 10,000 entries. It leaves the phone only if the user exports it | [`AuditLogger`](../../app/src/main/kotlin/com/automatethethings/xkey/audit/AuditLogger.kt) |
| Pairing traffic (Bluetooth, USB, local TCP) | Pairing with the xKey desktop app is end-to-end encrypted (Noise) and approved on the phone. FIDO2 over Bluetooth uses standard Bluetooth pairing and encryption. The TCP server listens on the loopback address only, reached through `adb forward` | [`GattServer`](../../app/src/main/kotlin/com/automatethethings/xkey/ble/GattServer.kt), [`FidoGattServer`](../../app/src/main/kotlin/com/automatethethings/xkey/ble/fido/FidoGattServer.kt), [`UsbAccessoryServer`](../../app/src/main/kotlin/com/automatethethings/xkey/usb/UsbAccessoryServer.kt), [`TcpHsmServer`](../../app/src/main/kotlin/com/automatethethings/xkey/tcp/TcpHsmServer.kt), [`StreamPairingSession`](../../app/src/main/kotlin/com/automatethethings/xkey/transport/StreamPairingSession.kt) |
| Backups | The phone sends the backup password to the paired computer over the encrypted session. The computer encrypts the backup with it and returns the encrypted backup; the phone stores it in the app's private storage, deleted with the app, and sends it back to a paired computer to restore. A paired computer can also store a backup on the phone and read it back | [`RemoteBackupClient`](../../app/src/main/kotlin/com/automatethethings/xkey/remote/RemoteBackupClient.kt), [`BackupStore`](../../app/src/main/kotlin/com/automatethethings/xkey/backup/BackupStore.kt) |
| Camera images | Decoded on the phone for QR codes (CameraX and the bundled ML Kit model); never stored or sent | [`QrCodeScannerHelper`](../../app/src/main/kotlin/com/automatethethings/xkey/qr/QrCodeScannerHelper.kt) |
| Photos and videos | If the user turns on Auto-Sign Media (off by default), the app reads and signs every new photo and video of the types the user selects; this needs access to all photos or videos, not to selected ones. The signature holds the key's name, the key's fingerprint and the time. Where Android lets the app write, it goes into a JPEG photo, or into an `.xkeysig` file beside any other file, and a signature inside a photo goes with it when the user shares it. On Android 11 and later the app usually cannot change files made by another app, such as the camera. The signature is then kept in the app's private storage. Co-signing shows the content hash and the signer's key fingerprint, and in the answer the co-signer's signature, key name and public key, as QR codes for the other phone to scan | [`MediaSigningService`](../../app/src/main/kotlin/com/automatethethings/xkey/media/MediaSigningService.kt), [`XmpMetadataHelper`](../../app/src/main/kotlin/com/automatethethings/xkey/media/XmpMetadataHelper.kt) |
| CA certificates | If the user fetches CA certificates, the app downloads them from the server the user enters, over HTTPS or an encrypted Noise connection. The server sees the phone's IP address | [`CABundleFetcher`](../../app/src/main/kotlin/com/automatethethings/xkey/truststore/CABundleFetcher.kt), [`BootstrapClient`](../../app/src/main/kotlin/com/automatethethings/xkey/bootstrap/BootstrapClient.kt) |
| Enterprise policy | Read on the phone from Android managed configuration, a paired computer, a file or a QR code | [`ManagedConfigPolicySource`](../../app/src/main/kotlin/com/automatethethings/xkey/enterprise/ManagedConfigPolicySource.kt) |

Android Auto Backup is off (`android:allowBackup="false"`,
`android:fullBackupContent="false"` and the data extraction rules in
[`AndroidManifest.xml`](../../app/src/main/AndroidManifest.xml)), so no app
data goes to Google Drive backup or device-to-device transfer.

The app has no account, sign-in, advertising, analytics or crash-reporting
SDK of its own.

## Security practices

| Question | Answer |
|---|---|
| Data is encrypted in transit | Open: for the owner to decide. ML Kit sends over HTTPS; the DNS lookup of a CA download is unencrypted by default |
| Users can request that data be deleted | No: there is no way to request deletion of the diagnostics ML Kit sends to Google. Data in the app's own storage is deleted with the app or by clearing its storage. Signatures written into photos, `.xkeysig` files beside other media, and files the user exported stay on the phone until the user deletes them |
| Committed to Play Families Policy | Not applicable (not for children) |
| Independent security review | No (leave unchecked unless one is done) |

## Before submitting

- The answers depend on the dependency list: if an SDK that sends data is
  added (analytics, crash reporting, ads), or ML Kit is removed, update this
  page and the form.
- Keeping the QR scanner fully offline is an option: ZXing (already a
  dependency, used to draw QR codes) can also decode them, which would remove
  the ML Kit rows. The DNS lookup of a CA download would remain, and its answer
  is open. The app's own manifest does not declare `INTERNET`; the permission
  comes with a dependency. Before removing ML Kit, check the merged manifest
  and that the CA download still works.

Open: for the owner to decide:

- Does the unencrypted DNS lookup of a CA download change the "encrypted in
  transit", "collected" and "shared" answers?
- How does Play classify a sync to the user's own computer, and a download
  from a server the user chose?
- When does ML Kit send its diagnostics, and can that be turned off?
- Does Play accept the permissions it may ask about
  ([`AndroidManifest.xml`](../../app/src/main/AndroidManifest.xml)): access to
  all photos and videos, the data-sync foreground service, the full-screen
  intent and the battery-optimisation exemption?
