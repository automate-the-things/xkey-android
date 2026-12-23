# Data-safety form answers

> **Status: DRAFT** · Last verified: 2026-12-23
> The Google Play Console data-safety form (App content → Data safety),
> answered from what the app's code collects, stores and shares. Each answer
> names the code behind it. Re-check this page when a feature that sends data
> off the phone is added.

Play's definitions, which the answers follow: data is **collected** when it is
sent off the phone by the app or an SDK in it; data that stays on the phone,
or that the user sends to a destination of their own choice, is not.
**Shared** means passed to a third party.

## Summary

| Question | Answer |
|---|---|
| Does your app collect or share any of the required user data types? | **Yes**: the ML Kit barcode scanner sends diagnostics to Google (below). Nothing else leaves the phone except to the user's own paired computers and servers. |
| Is all of the user data collected by your app encrypted in transit? | **Yes** (ML Kit sends over HTTPS) |
| Do you provide a way for users to request that their data is deleted? | **No**: the only collected data is the diagnostics ML Kit sends to Google, and neither the app nor the publisher has a way to have those deleted. The publisher holds no data. All app data on the phone is deleted with the app or by clearing its storage (see the privacy policy) |
| Data shared with third parties | **None** |

## Data collected

Only through the ML Kit barcode-scanning SDK
(`com.google.mlkit:barcode-scanning`, the bundled model), used by the QR
scanner: [`QrCodeScannerHelper`](../../app/src/main/kotlin/com/automatethethings/xkey/qr/QrCodeScannerHelper.kt).
Google's ML Kit data disclosure
(<https://developers.google.com/ml-kit/android-data-disclosure>, last
modified 2025-05-14, read 2026-12-22) lists, for bundled features: device
information, application information, per-installation identifiers,
performance metrics, API configuration, input and output sizes, feature
version, event types and error codes; encrypted in transit, not shared with
third parties.

| Data type (Play) | Collected | Shared | Processed ephemerally | Required or optional | Purposes |
|---|---|---|---|---|---|
| Device or other IDs (per-installation identifier) | Yes | No | No | Optional: only when the user scans a QR code | Analytics |
| App info and performance → Diagnostics | Yes | No | No | Optional: only when the user scans a QR code | Analytics |
| App info and performance → Other app performance data | Yes | No | No | Optional: only when the user scans a QR code | Analytics |

The camera image itself is decoded on the phone and is not sent: the bundled
model runs locally.

## Data the app handles but does not collect

Every type below stays on the phone or goes only to a destination the user
chooses. None is collected or shared in Play's sense, so none is declared.

| Data | Where it is kept or sent | Code |
|---|---|---|
| Private keys | Created and used inside Android Keystore (StrongBox or the TEE) and never exported, except the keys in the next row | [`KeystoreManager`](../../app/src/main/kotlin/com/automatethethings/xkey/crypto/KeystoreManager.kt) |
| Keys made or received outside the Keystore | Kept in the app's private storage, encrypted under a Keystore key, and used in the app's process: software post-quantum (ML-DSA) keys; symmetric keys (AES, HMAC) created as exportable, which can be sent only to a paired computer; symmetric keys a paired computer sends; the phone's pairing key | [`PqcSoftwareKeyStore`](../../app/src/main/kotlin/com/automatethethings/xkey/crypto/PqcSoftwareKeyStore.kt), [`SoftwareKeyStore`](../../app/src/main/kotlin/com/automatethethings/xkey/crypto/SoftwareKeyStore.kt), [`NoiseSession`](../../app/src/main/kotlin/com/automatethethings/xkey/ble/NoiseSession.kt) |
| Passwords (vault) | Encrypted in the app's Room database on the phone | [`PasswordVault`](../../app/src/main/kotlin/com/automatethethings/xkey/password/PasswordVault.kt), [`PasswordRepository`](../../app/src/main/kotlin/com/automatethethings/xkey/password/PasswordRepository.kt) |
| Contacts (other people's public keys, names the user gives them) | The app's Room database; the app does not read the phone's address book (no contacts permission) | [`ContactDao`](../../app/src/main/kotlin/com/automatethethings/xkey/storage/dao/ContactDao.kt), [`ContactManagementActivity`](../../app/src/main/kotlin/com/automatethethings/xkey/ui/ContactManagementActivity.kt) |
| One-time-password secrets | The app's Room database | [`OathRepository`](../../app/src/main/kotlin/com/automatethethings/xkey/oath/OathRepository.kt) |
| Passkeys | The app's database and Keystore, offered to apps on the phone through Android's Credential Manager | [`credential/`](../../app/src/main/kotlin/com/automatethethings/xkey/credential/) |
| PIN | Only a salted Argon2id hash, on the phone | [`PinManager`](../../app/src/main/kotlin/com/automatethethings/xkey/pin/PinManager.kt) |
| Audit log | On the phone | [`AuditLogger`](../../app/src/main/kotlin/com/automatethethings/xkey/audit/AuditLogger.kt) |
| Pairing traffic (Bluetooth, USB, local TCP) | End-to-end encrypted (Noise) to a computer the user paired and approved on the phone; the TCP server listens on the loopback address only, reached through `adb forward` | [`GattServer`](../../app/src/main/kotlin/com/automatethethings/xkey/ble/GattServer.kt), [`UsbAccessoryServer`](../../app/src/main/kotlin/com/automatethethings/xkey/usb/UsbAccessoryServer.kt), [`TcpHsmServer`](../../app/src/main/kotlin/com/automatethethings/xkey/tcp/TcpHsmServer.kt), [`StreamPairingSession`](../../app/src/main/kotlin/com/automatethethings/xkey/transport/StreamPairingSession.kt) |
| Backups | Encrypted with the user's backup password by the paired computer, which returns the encrypted backup; the phone stores it in the app's private storage, deleted with the app, and sends it back to a paired computer to restore | [`RemoteBackupClient`](../../app/src/main/kotlin/com/automatethethings/xkey/remote/RemoteBackupClient.kt), [`BackupStore`](../../app/src/main/kotlin/com/automatethethings/xkey/backup/BackupStore.kt) |
| Camera images | Decoded on the phone for QR codes (CameraX and the bundled ML Kit model); never stored or sent | [`QrCodeScannerHelper`](../../app/src/main/kotlin/com/automatethethings/xkey/qr/QrCodeScannerHelper.kt) |
| Photos and videos the user picks to sign | Read on the phone; the signature is written next to the file on the phone | [`MediaSigningService`](../../app/src/main/kotlin/com/automatethethings/xkey/media/MediaSigningService.kt) |
| Enterprise CA bundle | Downloaded from a server the user or their organisation configures (HTTPS with a pinned key or DANE); the request carries no user data | [`CABundleFetcher`](../../app/src/main/kotlin/com/automatethethings/xkey/truststore/CABundleFetcher.kt), [`BootstrapClient`](../../app/src/main/kotlin/com/automatethethings/xkey/bootstrap/BootstrapClient.kt) |
| Enterprise policy | Read from Android managed configuration on the phone | [`ManagedConfigPolicySource`](../../app/src/main/kotlin/com/automatethethings/xkey/enterprise/ManagedConfigPolicySource.kt) |

Android Auto Backup is off (`android:allowBackup="false"`,
`android:fullBackupContent="false"` and the data extraction rules in
[`AndroidManifest.xml`](../../app/src/main/AndroidManifest.xml)), so no app
data goes to Google Drive backup or device-to-device transfer.

The app has no account, sign-in, advertising, analytics or crash-reporting
SDK of its own.

## Security practices

| Question | Answer |
|---|---|
| Data is encrypted in transit | Yes |
| Users can request that data be deleted | No: there is no way to request deletion of the diagnostics ML Kit sends to Google. Data on the phone is deleted with the app |
| Committed to Play Families Policy | Not applicable (not for children) |
| Independent security review | No (leave unchecked unless one is done) |

## Before submitting

- The answers depend on the dependency list: if an SDK that sends data is
  added (analytics, crash reporting, ads), or ML Kit is removed, update this
  page and the form.
- Keeping the QR scanner fully offline is an option: ZXing (already a
  dependency, used to draw QR codes) can also decode them, which would remove
  the ML Kit row and let the form answer "No data collected".
