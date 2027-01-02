# Application architecture

> **Status: REFERENCE** · Scope: the app as a whole: its context, layers, screens, services, packages and build settings · Last verified: 2026-12-27

This document describes the xKey app as a whole: a hardware-backed
security key for FIDO2/WebAuthn, file cryptography, media signing and
multi-party signing, reached over BLE, USB and TCP. The keys are described in
[Hardware-backed keys](hardware-backed-keys/architecture.md), and the database
and settings files in [Storage](storage/architecture.md).

## System context

xKey runs on an Android phone and answers desktop clients over BLE, USB or
TCP. Private keys stay in Android Keystore apart from the software keys
listed under the
[design principle](hardware-backed-keys/architecture.md#design-principle).

```mermaid
C4Context
    title xKey System Context

    Person(user, "User", "Device owner who manages keys and signs/encrypts files")

    System(xkey, "xKey Android App", "Hardware-backed security key with BLE/USB transports")

    System_Ext(desktop, "Desktop Client", "xkey CLI, xkmsd or browser requesting FIDO2, SSH, TLS operations")
    System_Ext(camera, "Camera App", "System camera producing photos and videos")
    System_Ext(apps, "Third-Party Apps", "Any app sharing files via Android Share sheet")
    System_Ext(keystore, "Android Keystore", "TEE / StrongBox hardware security module")
    System_Ext(mediastore, "Android MediaStore", "System media database for photos and videos")

    Rel(user, xkey, "Manages keys, signs/encrypts files, views verified media")
    Rel(xkey, desktop, "BLE GATT / USB AOA / TCP with Noise_XX encryption")
    Rel(camera, mediastore, "Writes new photos/videos")
    Rel(xkey, mediastore, "Observes new media, writes signatures to EXIF, a sidecar file or private storage")
    Rel(apps, xkey, "Shares files via ACTION_SEND intent")
    Rel(xkey, keystore, "All private key operations (sign, ECDH, encrypt)")
```

## Layers

The app has five layers. The diagram lists the main classes in each; the
full list of screens is in the next table.

```mermaid
graph TB
    subgraph Application["Application Layer"]
        MA[MainActivity]
        SA[SettingsActivity]
        KMA[KeyManagementActivity]
        CMA[ContactManagementActivity]
        FOA[FileOperationActivity]
        CSA[CoSignActivity]
        VMA[VerifiedMediaViewerActivity]
        KDA[KeyDetailActivity]
        PDA[PairedDevicesActivity]
        DDA[DeviceDetailActivity]
        TSA[TrustStoreActivity]
        ALA[AuditLogActivity]
        CertMA[CertificateManagementActivity]
    end

    subgraph Service["Service Layer"]
        GATT[XKeyGattService]
        MSS[MediaSigningService]
        CRED[XKeyCredentialService]
    end

    subgraph Protocol["Protocol Layer"]
        RH[RequestHandler]
        MSG[Messages / JSON-RPC]
        NS[NoiseSession]
        FR[FragmentReassembler]
        BMR[BidirectionalMessageRouter]
    end

    subgraph Crypto["Crypto Layer"]
        KM[KeystoreManager]
        FE[FileEncryptor]
        MH[MediaHasher]
        XMP[XmpMetadataHelper]
        SF[SignatureFormat]
        QR[QrCodeGenerator / Scanner]
    end

    subgraph Storage["Storage Layer"]
        DB[(XKeyDatabase v16)]
        DS[DataStore Repositories]
        ESP[EncryptedSharedPreferences]
        SP[SharedPreferences]
    end

    Application --> Service
    Application --> Crypto
    Application --> Storage
    Service --> Protocol
    Service --> Crypto
    Service --> Storage
    Protocol --> Storage
    Protocol --> Crypto
    Crypto --> Storage
```

## Screens

Most screens build their Material 3 views in code, many of them through
`PremiumCardFactory`. `MainActivity`, `SettingsActivity`, `DesktopKeysActivity`,
`QrScannerActivity`, `VerifiedMediaViewerActivity`,
`CredentialSelectorActivity`, `TransparentBiometricActivity` and
`CryptoSigningActivity` start from an XML layout in `app/src/main/res/layout/`.
Every activity below is in `ui/` unless a package is given, and is declared in
`app/src/main/AndroidManifest.xml`.

| Activity | Purpose |
|----------|---------|
| `MainActivity` | Home screen: BLE toggle, key summary, recent audit activity |
| `SettingsActivity` | Biometric policy, media signing, connectivity, device trust |
| `KeyManagementActivity` | List, create and delete keys |
| `KeyDetailActivity` | Key properties, public key export, sharing policy |
| `PasskeysActivity`, `PasskeyDetailActivity` | Passkeys and their details |
| `OathActivity`, `OathCredentialDetailActivity` | TOTP and HOTP codes, and one credential's details |
| `PasswordManagementActivity` | Password vault |
| `PinManagementActivity` | xKey's own SO PIN and User PIN |
| `PivActivity`, `PivSlotDetailActivity` | PIV slots |
| `ContactManagementActivity` | Import and manage recipient public keys, show your own public key as a QR code |
| `FileOperationActivity` | Sign, verify, encrypt and decrypt files received from the share sheet |
| `CoSignActivity` | Multi-party co-signing by QR code; the Bluetooth choice only shows a waiting card |
| `VerifiedMediaViewerActivity` | Media with signature verification badges |
| `PairedDevicesActivity` | Paired desktops |
| `DeviceDetailActivity` | One paired desktop: details and attestation state |
| `DesktopKeysActivity` | Keys held by the paired desktop's xkmsd backends, opened from the device detail screen |
| `TrustStoreActivity` | Trusted CA certificates |
| `CertificateManagementActivity`, `CertificateDetailActivity` | Certificates issued by the local CA |
| `AuditLogActivity` | Security audit log |
| `QrScannerActivity` | Camera QR scanner |
| `TransparentBiometricActivity` | Shows a biometric prompt, or a list of accounts to choose from, for a background service |
| `CryptoSigningActivity` | Runs a biometric prompt bound to a signature for a background service |
| `credential/ui/CredentialSelectorActivity` | Passkey picker for the Android Credential Manager |
| `UnsealActivity` | Asks for the device credential to open the sealed app data key |
| `AppLockActivity` | App lock screen (see [app-lock](app-lock/architecture.md)) |
| `PolicyImportActivity` | Enterprise policy import (see [enterprise-policy](enterprise-policy/architecture.md)) |

## Crypto layer

| Component | Responsibility |
|-----------|---------------|
| `KeystoreManager` | Android Keystore operations on the user's keys: key generation, signing, ECDH, AES-GCM, HMAC. PIV slots, the local CA, the device identity, `DeviceAttestationKey`, `UserVerificationKey` and the app data keys open Android Keystore themselves |
| `FileEncryptor` | Hardware-backed ECIES encryption/decryption for `.xkeyenc` files |
| `MediaHasher` | SHA-256 content hashes: a JPEG without its `APPn` and `COM` segments, other content whole, streamed via `DigestInputStream` or in memory |
| `XmpMetadataHelper` | Reads and writes `ContentAuthenticityData` in the EXIF user comment of a JPEG, a `.xkeysig` sidecar file for other files, or app-private storage when the media cannot be written |
| `SignatureFormat` | `ContentAuthenticityData` and `SignatureEntry` data model with JSON serialization |
| `QrCodeGenerator` | QR code bitmap generation via ZXing |
| `QrCodeScannerHelper` | QR scanning: camera frames from CameraX, decoded with ZXing |

## Packages

```
com.automatethethings.xkey
  /applock        AppLockState, LockWipeRegistry
  /audit          AuditLog, AuditLogger, AuditLogDao
  /auth           SessionAuthManager, BiometricActivityLauncher, BiometricNotificationHelper, PromptOwnership
  /backup         BackupStore
  /ble            XKeyGattService, GattServer, Advertiser, NoiseSession, FragmentReassembler
  /ble/fido       FidoGattServer, Ctap2Authenticator, AndroidFidoCredentialBackend
  /bootstrap      BootstrapClient, DaneTlsa
  /ca             AndroidCA, CertificateEntity, CertificateDao, CertificateProfile, DeviceIdentity, SSHCertificateAuthority
  /credential     XKeyCredentialService, handler/CreateCredentialHandler, handler/GetCredentialHandler
  /crypto         KeystoreManager, KeystoreCapabilities, FileEncryptor, BiometricHelper, CborEncoder, DeviceAttestationKey, UserVerificationKey, SoftwareKeyStore
  /enterprise     EnterprisePolicyStore, EnterprisePolicyGate, PolicyEnvelopeVerifier
  /lock           AppLock, AppLockGate, AppLockTileService, AppSealState
  /media          MediaSigningService, MediaHasher, XmpMetadataHelper, SignatureFormat
  /oath           OATH credentials and codes
  /password       Password vault
  /pin            SO PIN and User PIN
  /piv            PIV slots
  /policy         PolicyEnvelope, PolicyPayload, PolicySignature, CanonicalJson
  /protocol       RequestHandler (Handler.kt), Messages, AttestationHelper
  /qr             QrCodeGenerator, QrCodeScannerHelper
  /remote         RemoteKeyClient, BidirectionalMessageRouter, RemoteShareClient, RemoteSyncClient
  /settings       BiometricSettings, BootstrapSettings, MediaSigningSettings, PairedDeviceRepository, ...
  /storage        XKeyDatabase, KeyStoreSyncManager, SealStore, dao/, entity/
  /sync           SyncEngine, PasswordSync
  /tcp            TcpHsmServer
  /transport      StreamMessageFraming, StreamPairingSession
  /truststore     TrustStoreRepository, CABundleFetcher, IDevIDVerifier
  /ui             Activities, PremiumCardFactory, UIHelpers
  /usb            UsbAccessoryServer, UsbHsmSettings
  /util           JsonExtensions
```

## Build configuration

| Property | Value |
|----------|-------|
| `minSdk` | 31 (Android 12) |
| `targetSdk` | 36 (Android 16) |
| `compileSdk` | 37 |
| Required hardware | Bluetooth LE; fingerprint, USB accessory and camera are optional |
| Database | Room v16 (`xkey_credentials.db`) |
| License | `AGPL-3.0-only` (version 3 only) or commercial |
| Package | `com.automatethethings.xkey` |

## Component map

The diagram shows which components call which. It leaves out the newer
screens (passkeys, OATH, passwords, PIV) to stay readable.

```mermaid
graph TB
    subgraph Activities["Activities"]
        MA[MainActivity]
        SA[SettingsActivity]
        KMA[KeyManagementActivity]
        CMA[ContactManagementActivity]
        FOA[FileOperationActivity]
        CSA[CoSignActivity]
        VMA[VerifiedMediaViewerActivity]
        PDA[PairedDevicesActivity]
        ALA[AuditLogActivity]
    end

    subgraph Services["Services"]
        GATT[XKeyGattService]
        MSS[MediaSigningService]
        CRED[XKeyCredentialService]
    end

    subgraph Protocol["Protocol"]
        RH[RequestHandler]
        BMR[BidirectionalMessageRouter]
        NS[NoiseSession]
        FR[FragmentReassembler]
    end

    subgraph Crypto["Crypto"]
        KM[KeystoreManager]
        FE[FileEncryptor]
        MH[MediaHasher]
        XMP[XmpMetadataHelper]
    end

    subgraph Storage["Storage"]
        DB[(XKeyDatabase)]
        DS[DataStore]
        ESP[EncryptedSharedPreferences]
        AL[AuditLogger]
    end

    subgraph External["External"]
        KS[Android Keystore]
        MSDB[MediaStore]
        BIO[BiometricPrompt]
    end

    %% Activity -> Service bindings
    MA -->|bindService / startService| GATT
    SA -->|startService / stopService| MSS
    MA -->|observe StateFlow| GATT

    %% Activity -> Crypto
    FOA --> KM
    FOA --> FE
    FOA --> MH
    FOA --> XMP
    CSA --> KM
    CSA --> MH
    CSA --> XMP
    CMA --> KM
    VMA --> MH
    VMA --> XMP
    KMA --> KM

    %% Activity -> Storage
    FOA --> DB
    CSA --> DB
    VMA --> DB
    KMA --> DB
    CMA --> DB
    ALA --> DB
    PDA --> ESP

    %% Activity -> AuditLogger
    MA --> AL
    KMA --> AL
    FOA --> AL
    CSA --> AL
    CMA --> AL
    VMA --> AL
    ALA --> AL

    %% Service -> Protocol
    GATT --> RH
    GATT --> BMR
    GATT --> NS
    GATT --> FR

    %% Service -> Crypto
    GATT --> KM
    MSS --> KM
    MSS --> MH
    MSS --> XMP
    CRED --> KM

    %% Service -> Storage
    GATT --> DB
    GATT --> DS
    GATT --> ESP
    MSS --> DB
    MSS --> DS
    CRED --> DB

    %% Protocol -> Crypto and Storage
    RH --> KM
    RH --> DB

    %% Crypto -> External
    KM --> KS
    KM --> BIO
    FE --> KM

    %% Service -> External
    MSS --> MSDB

    %% Service -> AuditLogger
    GATT --> AL
    MSS --> AL
    CRED --> AL
    RH --> AL
```

## Services and KeystoreManager

| Component | KeystoreManager use |
|-----------|---------------------|
| `XKeyGattService` | Creates one `KeystoreManager` and hands it to `RequestHandler`, which uses it for the key and FIDO2 RPCs, and to the FIDO GATT service's credential backend. PIV RPCs use `PivKeyManager` |
| `MediaSigningService` | `publicKeyDERAt()`, `signApproved()` |
| `CreateCredentialHandler` (passkey provider) | `isStrongBoxAvailable()`, `generateKeyWithAuthDuration()`, `getPublicKey()`, `deleteKey()` |
| `GetCredentialHandler` (passkey provider) | `sign()`, `signWithoutBiometric()` |

Each component creates its own `KeystoreManager`. It holds a `KeyStore`
reference; the store of software ML-DSA keys, `PqcSoftwareKeyStore`, is one
instance for the whole app.

The DAOs each service uses are listed under
[Database access](storage/architecture.md#database-access).

## Shared singletons

| Singleton | Access Pattern | Thread Safety |
|-----------|---------------|---------------|
| `XKeyDatabase` | `getInstance(context)` with `AtomicReference` | Thread-safe (Room) |
| `AuditLogger` | Static methods, `SupervisorJob + Dispatchers.IO` | Async, thread-safe |
| DataStore repositories | Per-component instantiation | Thread-safe (DataStore) |
| `KeystoreManager` | Per-component instantiation | Thread-safe (Keystore is thread-safe) |
