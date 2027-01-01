# PIN architecture

> **Status: REFERENCE** · Scope: the phone's SO PIN and User PIN (the `local.pin*` wire family, hashing, lockout and storage) · Last verified: 2026-12-31

## Summary

The phone keeps two PINs on the PKCS#11 model: a Security Officer PIN
(`PinType.SO_PIN`), set first, and a User PIN (`PinType.USER_PIN`), which only
the SO PIN can provision. Each new PIN is stored as an Argon2id hash, or as a
PBKDF2 hash when the organization's policy asks for approved algorithms, with its own
salt and the [record of its derivation](#derivation-records), and each has its
own failed-attempt counter and lockout. The SO PIN can clear the User PIN's lockout. These PINs do not unlock the app. The desktop
drives this through the `local.pin*` methods; on the phone, `PinManagementActivity` uses the same
`PinManager`.

All transports share one `RequestHandler`, built in `XKeyGattService` with a
`PinManager` over `PinSettingsRepository(this)` and
`EnterprisePolicyGate.requiresApprovedAlgorithms`, and handed to the BLE
(`GattServer`), TCP (`TcpHsmServer`) and USB (`UsbAccessoryServer`) servers.
A `RequestHandler` built without a `PinManager` answers every `local.pin*`
call with `FEATURE_UNAVAILABLE`.

## Components

| Component | File | Role |
|-----------|------|------|
| `RequestHandler` (`handlePinStatus`, `handlePinVerify`, `handlePinSet`, `handlePinChange`, `handlePinResetLockout`) | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Wire handlers; map `PinManager` exceptions to error codes |
| `PinManager`, `PinType`, `LockoutStatus`, `PinException`, `PinLockedException`, `PinWithoutRecordException` | `app/src/main/kotlin/com/automatethethings/xkey/pin/PinManager.kt` | PIN lifecycle and lockout; every read-modify-write runs under one process-wide `pinStateMutex`, shared by all `PinManager` instances |
| `PinHasher` | `app/src/main/kotlin/com/automatethethings/xkey/pin/PinHasher.kt` | Argon2id v1.3, computed by `NativeArgon2` or, where that does not work, by Bouncy Castle's `Argon2BytesGenerator` (pure Java); see [Argon2id: which code computes it](#argon2id-which-code-computes-it): 64 MiB, 3 iterations, 4 lanes, 32-byte hash, 32-byte salt for a new record; a version 2 record goes to `ApprovedPbkdf2` instead; PIN length 6 to 63 UTF-8 bytes (`MIN_PIN_LENGTH`, `MAX_PIN_LENGTH`). The bytes of an entered PIN are cleared after each use. `derive` also serves the password vault's passphrase verifier and the passphrase key of `VaultKeyring`. Each derivation needs a 64 MiB matrix, so derivations run one at a time process-wide. The compiled code takes it from the system, Bouncy Castle from the managed heap, for which the app asks for `android:largeHeap`. Memory that cannot be had fails the PIN operation or unlock with `Argon2MemoryException` (nothing derived, no attempt counted). `PinManager` runs its derivations on `Dispatchers.Default` |
| `NativeArgon2` | `app/src/main/kotlin/com/automatethethings/xkey/pin/NativeArgon2.kt` | The only code of the app that loads a library of the project's own or declares an external function. It calls the Argon2 reference implementation in C, which the app's build compiles (`app/src/main/cpp`, [the Argon2 source](../development.md#the-argon2-source)), after a known answer in the same process. `PinHasher` is its one caller |
| `PasswordKeyParams`, `UnknownDerivationException` | `app/src/main/kotlin/com/automatethethings/xkey/pin/PasswordDerivation.kt` | The record of how a PIN hash or a passphrase key of `VaultKeyring` was derived; its text, its reading and its one check; see [Derivation records](#derivation-records) |
| `ApprovedPbkdf2`, `ApprovedDerivationException` | `app/src/main/kotlin/com/automatethethings/xkey/pin/ApprovedPbkdf2.kt` | The app's only call of Android's PBKDF2-HMAC-SHA-256, for a version 2 record. It destroys the platform's key object, where that can be done, once its bytes are read. It refuses input that is not UTF-8, and a platform that cannot compute it, and derives nothing then |
| `PinLockout` | `app/src/main/kotlin/com/automatethethings/xkey/pin/PinLockout.kt` | One lockout rule on a monotonic clock, with backoff and a permanent block, also used for the password vault's passphrase (`PasswordVault`, which keeps one counter for each desktop in files of its own through `VaultAttempts`); see [Lockout](#lockout). Only a success or a reset clears the count |
| `PinSettingsData`, `PinSettingsRepository` | `app/src/main/kotlin/com/automatethethings/xkey/settings/PinSettings.kt` | Jetpack DataStore persistence of the hashes and salts (Base64, `NO_WRAP`), the derivation records (`so_pin_derivation`, `user_pin_derivation`, absent when a hash has none, which `soPinWithoutRecord` and `userPinWithoutRecord` tell), attempt counters and each PIN's lockout state (time left plus a monotonic anchor, so a lockout survives a restart); defaults `maxPinAttempts = 5`, `lockoutDurationSeconds = 300`, `backoffEnabled = true`, which no screen or wire method changes |
| `PinManagementActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/PinManagementActivity.kt` | On-phone PIN screen over its own `PinManager`: set and change either PIN, reset the User PIN lockout. A notice above the lockout state names each PIN [stored without a record](#a-pin-stored-without-a-record) |
| `PinLockoutDisplay` | `app/src/main/kotlin/com/automatethethings/xkey/ui/PinLockoutDisplay.kt` | The lockout state that screen shows, built from `LockoutStatus` |
| `AuditLogger` (`logPinSet`, `logPinChanged`, `logPinVerificationSuccess`, `logPinVerificationFailed`, `logPinLockoutTriggered`, `logPinLockoutReset`) | `app/src/main/kotlin/com/automatethethings/xkey/audit/AuditLogger.kt` | Audit records for every PIN event |

### Argon2id: which code computes it

`PinHasher.derive` is the one place that computes Argon2id, for PINs and for
vaults. The Argon2 reference implementation in C computes it, with a thread for
each of the four lanes. The project's own build compiles it from the source in
the repository. Bouncy Castle computes the same bytes in Java where the compiled
code does not work.

The first derivation of a process loads the library and has it compute a known
answer, inside the lock that lets one derivation run at a time. Only a library
that gives the right answer is used. So the first PIN entry or vault unlock after
the app starts takes two derivations. The app does not do this when it starts,
because most starts need no derivation.

| What happens | What the app does |
|--------------|-------------------|
| The library does not load | Bouncy Castle computes this hash and every later one in the process |
| The known answer is wrong | The same |
| A thread cannot be started or joined | The same: the library is not called again in this process. The C code returns only when each of its threads has ended and is joined, or detached where it cannot be joined, and it has overwritten the 64 MiB and given them back |
| The system does not give the 64 MiB | `Argon2MemoryException`: nothing is derived, no attempt is counted, and Bouncy Castle is not tried, as it needs as much. The next derivation tries the library again |
| The input is empty, which the library does not take | Bouncy Castle computes this one hash; the library stays in use |

A failure is not logged, and no hash that is wrong or only partly computed is
returned. The C code overwrites its working memory before it gives it back.
`NativeArgon2` refuses any version, memory, passes, lanes or output length other
than those of `PinHasher`.

The library is found by name: the C function is named after the class
`com.automatethethings.xkey.pin.NativeArgon2` and its method. A rule in
`app/proguard-rules.pro` keeps both names in a release build.

### Argon2id answers and timings

PIN hashes and vault verifiers are byte-identical to those of Signal's Argon2
JNI library 13.1 for the same parameters and salt, so a hash or verifier
from either one verifies with the other. The fixtures in
`app/src/test/resources/argon2-kat/` hold known answers that
`scripts/argon2-kat/signal-jni-kat.sh` reproduces with the Signal library
itself; `Argon2KnownAnswerTest` checks them against `PinHasher` and
`Argon2PassphraseHasher`.
`ExistingInstallUpgradeTest` puts the same PIN hashes in the settings file of
an install made with the Signal library and verifies them through `PinManager`.
It opens no vault: it checks that start-up removes the factor file and the
counter of that install's one vault, and keeps the PIN settings and the
desktops' vaults.

`PinHasherInstrumentedTest.pinHashAndVaultVerifierTimingsOnThisDevice`
measures one PIN hash and one vault verifier on a device (median of 5 after a
warm-up) and reports them as instrumentation status (`pinHashMs`,
`vaultVerifierMs`) and in logcat under `XKeyArgon2Timing`.
`storedPinCheckAndVaultVerifierTimingsWithTheCompiledCode` measures what a user
waits for: `PinManager`'s check of a stored PIN (`pinCheckMs`) and one vault
verifier (`vaultVerifierMs`), in the same way. It fails when a check gives the
wrong answer and when any timed run was not exactly one derivation by the
compiled code. With the instrumentation argument `argon2Target=true` it also
fails when a median is over 1 second. That is the target for the phone of the
table and not for every device, so without the argument the test only reports
the times.

`make argon2-timing` runs these tests on a connected phone, with that argument,
in the build type `minified`: shrunk and optimised with the release's rules, not
debuggable, signed with the debug key, and with an application id of its own
(`com.automatethethings.xkey.minified`), so that it changes no data of an
installed app. It is never published. The tests call the app through one small
class that only this build type has (`Argon2TestEntry`), and its keep rules name
that class and not the hashing code behind it, which R8 inlines and renames as
in a release.

The Argon2 numbers are fixed by constants in `PinHasher`: `MEMORY_COST_KIB`
(65536), `TIME_COST` (3), `PARALLELISM` (4) and `HASH_LENGTH` (32). A new salt
of a PIN or of a vault passphrase factor is `SALT_LENGTH` in `PinHasher`, 32
bytes; a stored salt keeps its own length, 16 bytes or more. The salt of a
vault's key factor and of its recovery factor is
`VaultFactorRecord.SALT_SIZE`, 16 bytes. The timings do not select these numbers: every device
uses the same ones, and a stored hash or verifier verifies only under the
memory, iterations, lanes and hash length it was made with.

The table holds one row for each measured device and build. Its last three
columns are the fields `pinHashMs`, `pinCheckMs` and `vaultVerifierMs`. A PIN
hash is the derivation alone; the check of a stored PIN also reads the settings
and writes the result.

| Device | Android API | Computed by | Build | PIN hash (ms) | Check of a stored PIN (ms) | Vault verifier (ms) |
|--------|-------------|-------------|-------|---------------|----------------------------|---------------------|
| a phone | 37 (Android 17) | Bouncy Castle | not debuggable, compiled ahead of time in full | 5725 | not measured | 5714 |
| a phone | 37 (Android 17) | Bouncy Castle | not debuggable, compile state reset to that of an install | 5693 | not measured | 5667 |
| a phone | 37 (Android 17) | Bouncy Castle | debug, not compiled ahead of time | 73576 | not measured | 88478 |
| a phone | | the compiled code | `minified` | not measured yet | not measured yet | not measured yet |

The three measured builds had no code shrinking. Each figure is a median of 5
after a warm-up, so a first derivation can take longer. The debug figures are
over the test's limit of 30 seconds. A check of a stored PIN or a vault verifier
by the compiled code that takes more than 1 second goes to the project owner.

### Derivation records

Beside each PIN hash the settings hold the record of its derivation, in the
JSON text go-xkms writes for its `PasswordKeyParams`:

```json
{"version":1,"algorithm":"Argon2id","salt":"<base64>","time":3,"memory_kib":65536,"threads":4,"key_length":32}
```

The text has these members in this order and no spaces, and the salt is standard
base64 with padding. A version stands for one algorithm with one set of costs:

- **Version 1** is Argon2id with the numbers above. Every new record is version 1
  unless the policy asks for version 2.
- **Version 2** is PBKDF2-HMAC-SHA-256 with 600000 iterations and a 32-byte
  result. Every new record is version 2 while the organization's policy has
  `phone_require_approved_algorithms` `true`, or cannot be read
  (`EnterprisePolicyGate.requiresApprovedAlgorithms`, asked at each derivation).

```json
{"version":2,"algorithm":"PBKDF2","salt":"<base64>","iterations":600000,"hash":"SHA-256","key_length":32}
```

`ApprovedPbkdf2` computes PBKDF2 through Android's own `SecretKeyFactory`
(`PBKDF2WithHmacSHA256`) and names no provider; the app registers none. PBKDF2
is an approved algorithm, but the code that computes it is not a validated
module. If the phone does not have the algorithm, or its code fails, the
derivation is refused with `ApprovedDerivationException`. Argon2id never takes
its place, and the PIN's counter, lockout and record stay as they were.
`ApprovedPbkdf2InstrumentedTest` checks Android's PBKDF2 against known answers;
it has not been run on a phone.

- **A new PIN** stores its hash, its salt and its record in one write.
- **A check** reads the record first and takes the algorithm and the salt from it.
  A record of another version or algorithm, with other costs, with a salt under
  16 bytes, with a member missing or added, or one that is not JSON is refused with
  `UnknownDerivationException`: nothing is derived or compared, no attempt is
  counted, and no setting changes.
- **A hash without a record** is refused; see
  [A PIN stored without a record](#a-pin-stored-without-a-record).
- **A correct entry against a version 1 record while the policy asks for version
  2** replaces the hash, the salt and the record by those of version 2, in the
  write that clears the counter and before the entry is answered. After that no
  check of this PIN runs Argon2id. If PBKDF2 or the write fails, the entry fails,
  the old record stays and no attempt is counted. A wrong entry converts nothing. A PIN that the same call replaces is
  not converted first.
- **A PIN nobody enters** keeps its version 1 record until its own correct entry.
- **Nothing converts back.** Without the policy a version 2 record still
  verifies, and new records are version 1.

An entry that converts runs Argon2id for the check and then PBKDF2 for the new
record, so it takes longer that one time. How long has not been measured.

A vault's passphrase factor holds the same record; see
[Password vault](../password-vault/architecture.md#one-vault-for-each-desktop).

#### A PIN stored without a record

An earlier version of the app stored a PIN's hash and salt without a record. Such
a PIN can no longer be used. A check of it, with the right PIN or a wrong one, is
refused with `PinWithoutRecordException`, which names the PIN type. The stored hash
and salt are not decoded or compared, nothing is derived, no attempt is counted, no
setting changes and nothing is deleted. A PIN that is locked or blocked keeps that
answer. A desktop gets `INTERNAL_ERROR`.

The PIN screen says so when it opens, also for a locked PIN, and every PIN dialog
shows the same text in place of an answer.

- **User PIN.** A paired desktop sets a new one with `local.pinSet` and the SO PIN,
  if the SO PIN has a record. The phone's own screen cannot: it changes a User PIN
  only with the present one.
- **SO PIN.** Only clearing the app's data makes it possible to set a new one. That
  deletes everything the app holds, its keys and vaults included. A User PIN that
  has a record still verifies and can be changed.

## Wire methods served

| Method | Constant | Params | Result |
|--------|----------|--------|--------|
| `local.pinStatus` | `MethodNames.LOCAL_PIN_STATUS` | none | `soPinSet`, `userPinSet`, `initialized`, `soLocked`, `userLocked` |
| `local.pinVerify` | `LOCAL_PIN_VERIFY` | `pin`, `pinType` (`USER_PIN` default, or `SO_PIN`) | `verified: true` |
| `local.pinSet` | `LOCAL_PIN_SET` | `pinType`, `newPin`; `currentPin` for an SO PIN that is already set; `soPin` for `USER_PIN` | `success: true` |
| `local.pinChange` | `LOCAL_PIN_CHANGE` | `pinType`, `currentPin`, `newPin` | `success: true` |
| `local.pinResetLockout` | `LOCAL_PIN_RESET_LOCKOUT` | `soPin` | `success: true` (clears the User PIN counter and lock, a permanent block included) |

## Main flow

```mermaid
sequenceDiagram
    participant D as Desktop
    participant H as RequestHandler
    participant M as PinManager
    participant Hs as PinHasher
    participant S as PinSettingsRepository

    D->>H: local.pinSet {pinType SO_PIN, newPin}
    H->>M: setSOPIN(null, newPin)
    M->>Hs: validatePinLength, generateSalt, hashPinWith
    M->>S: updateSettings(soPinSet, hash, salt, derivation record, counters 0)
    H-->>D: {success: true}

    D->>H: local.pinSet {pinType USER_PIN, soPin, newPin}
    H->>M: setUserPIN(soPin, newPin)
    M->>M: verifyPinInternal(SO_PIN)
    M->>Hs: validatePinLength, generateSalt, hashPinWith
    M->>S: updateSettings(userPinSet, hash, salt, derivation record, counters 0)
    H-->>D: {success: true}

    D->>H: local.pinVerify {pin}
    H->>M: verifyUserPIN(pin)
    M->>M: PinLockout.isLocked? throw PinLockedException
    M->>M: read the derivation record, throw PinWithoutRecordException if there is none, UnknownDerivationException if unknown
    M->>Hs: verifyPinWith(record, pin, hash), throw ApprovedDerivationException if PBKDF2 is refused
    alt correct
        opt the policy asks for approved algorithms and the record is not version 2
            M->>Hs: generateSalt, hashPinWith(version 2)
        end
        M->>S: reset counter, with the new hash, salt and record if the PIN was converted
        H-->>D: {verified: true}
    else wrong
        M->>S: counter + 1, lockout state from PinLockout
        H-->>D: error PIN_INCORRECT
    end
```

## Lockout

`PinLockout` is the one failed-attempt rule for both PINs. Each PIN keeps its
own consecutive failure count; a correct PIN, a newly stored PIN or a lockout
reset clears it. An attempt made while the PIN is locked is refused without
checking the PIN and is not counted.

- **First lockout.** The failure that brings the count to `maxPinAttempts`
  locks the PIN for `lockoutDurationSeconds`.
- **Escalation.** With `backoffEnabled` (the default), each further failure
  doubles the previous lockout, capped at 24 hours (`MAX_LOCKOUT_MS`, or the
  base duration when that is longer). Without backoff every lockout is the
  base duration.
- **Permanent block.** At 15 consecutive failures
  (`PERMANENT_BLOCK_ATTEMPTS`, or `maxPinAttempts` when that is higher) the
  PIN is blocked until it is reset; no amount of time ends it. A blocked User
  PIN is cleared by `local.pinResetLockout` with the SO PIN; a blocked SO PIN
  only by a full reset of the PIN settings. No screen or wire method performs
  that reset; clearing the app's data does.
- **Monotonic clock.** The stored state is the failed count, the time left
  and an anchor: `elapsedRealtime` and the boot identifier at which the time
  left was measured. On the same boot the time left runs down with elapsed
  realtime; after a reboot the stored remainder resumes whole and is
  re-anchored. Moving the wall clock forward or back neither ends nor
  extends a lockout. A stored wall-clock deadline that has no time left beside
  it is converted once, by the wall clock.

`LockoutStatus` reports `permanent` for a blocked PIN. Its `lockoutUntil`,
also sent as `lockoutUntil` in the `PIN_LOCKED` error data, is an
informational wall-clock deadline only (`Long.MAX_VALUE` when blocked); the
lock itself never reads it.

The password vault passphrase uses the same clock-safe rule and backoff, but
without the permanent block, which would make the vault unrecoverable.

## Reset a locked User PIN

1. Open Settings and tap "Manage PINs".
2. Tap "Reset Lockout". It shows only while the User PIN is locked.
3. Enter the SO PIN and tap "Reset".

The User PIN stays the same. To set a new one on the phone, tap "Change User
PIN" and enter the current User PIN. If it is forgotten, a paired desktop can set
a new one with `local.pinSet` and the SO PIN. The same holds for a User PIN
[stored without a record](#a-pin-stored-without-a-record). A blocked SO PIN is cleared only by
clearing the app's storage, which deletes all of the app's data.

## Errors and refusals

| Condition | Error code |
|-----------|------------|
| Handler built without a `PinManager` | `FEATURE_UNAVAILABLE` ("PIN support is not available on this transport") |
| Missing params, missing `newPin` on set or change, unknown `pinType` (an absent `pinType` on verify is the User PIN) | `INVALID_PARAMS` |
| New PIN outside 6 to 63 UTF-8 bytes (`PinHasher.validatePinLength`, checked before the `PinManager` is called) | `INVALID_PARAMS` |
| Empty `pin` on verify; missing `currentPin` on change; missing `soPin` on User PIN set or reset | `PIN_REQUIRED` |
| PIN not set (or its hash not stored); SO PIN already set and set without `currentPin` (`PinRequiredException`) | `PIN_REQUIRED` |
| Wrong PIN (`PinIncorrectException`; the failed attempt is counted) | `PIN_INCORRECT` |
| Locked PIN on verify, set, change or reset lockout | `PIN_LOCKED` with `lockoutUntil` and `failedAttempts` in the error data |
| Supplied `pin`, `currentPin` or `soPin` outside 6 to 63 UTF-8 bytes (not counted as an attempt) | `INTERNAL_ERROR` |
| Too little memory to derive the hash (`Argon2MemoryException`; nothing is derived or stored, and no attempt is counted) | `INTERNAL_ERROR`, never `PIN_INCORRECT` |
| PIN hash stored without a derivation record (`PinWithoutRecordException`; nothing is derived or stored, and no attempt is counted) | `INTERNAL_ERROR`, never `PIN_INCORRECT` |
| Stored derivation record the app does not know (`UnknownDerivationException`; nothing is derived or stored, and no attempt is counted) | `INTERNAL_ERROR`, never `PIN_INCORRECT` |
| PBKDF2 the phone cannot compute, for the check of a version 2 record, for a new one or for the conversion of a version 1 record (`ApprovedDerivationException`; nothing is derived or stored, and no attempt is counted) | `INTERNAL_ERROR`, never `PIN_INCORRECT` |
| Any other exception | `INTERNAL_ERROR` |

The request gates that apply to every method run before these handlers: a
sealed app answers `OPERATION_DENIED`, and a desktop that trusted computing
requires to onboard first gets `DEVICE_ATTESTATION_REQUIRED`. The app lock
does not refuse the `local.pin*` methods.

## Tests

- Unit (`app/src/test`): `PinLockoutTest` (wall-clock changes, escalation, permanent block), `PinManagerTest` (also version 2 under the policy, the conversion, and the refusal of a PIN without a record), `PasswordDerivationTest` and `PasswordDerivationAndroidJsonTest` (the derivation record, also with Android's JSON parser), `ApprovedPbkdf2Test` (known answers and refusals of PBKDF2), `ApprovedPbkdf2ChokePointTest` (one call of PBKDF2, no security provider registered), `PinHasherTest`, `PinHasherVerifyTest`, `NativeArgon2Test` (the known answer, and what each failure of the library leads to), `NativeArgon2ChokePointTest` (one library, one external function, one caller), `Argon2KnownAnswerTest`, `ExistingInstallUpgradeTest`, `PinSettingsDataTest`, `ProtocolConstantsTest`, `PinOathHandlerErrorsTest` (the handler error codes), `VaultAttemptsTest` (the password vault's counters), `PinLockoutDisplayTest`, `PinManagementActivityErrorTest` (a heap failure and a failure of PBKDF2 are reported, and a PIN without a record is announced), `PinManagementActivitySecureTest` (the screen and its dialogs are `FLAG_SECURE`).
- Instrumented (`app/src/androidTest`): `PinLockoutPersistenceTest` (lockout and block survive a restart), `PinHasherInstrumentedTest` (also that the compiled code is what computes, its answers and its time; those not run on a phone yet), `ApprovedPbkdf2InstrumentedTest` (Android's PBKDF2 against known answers; not run on a phone yet), `PinSettingsRepositoryTest`, `RequestHandlerPinAndDataFamilyTest`, `RequestHandlerErrorPathTest`, `ProtocolIntegrationTest`, `PinManagementActivityUiTest`, `PinManagementFlowTest`.

## Related features

- [PIV](../piv/architecture.md): the other smart-card style family served next to it.
- [User verification](../user-verification/architecture.md)
- [Audit log](../audit-log/architecture.md)
- [Password vault RPCs](../password-vault-rpcs/engineering.md): shares the `PinLockout` rule for the vault passphrase.
