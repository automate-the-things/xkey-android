# Hardware-backed ML-DSA keys

> **Status: NORMATIVE** · Scope: ML-DSA keys in the Android Keystore · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

xKey makes ML-DSA keys in two places: in software (Bouncy Castle, sealed
by a Keystore AES key) on every device, and in the Android Keystore (TEE or
StrongBox) on devices that make them. This page covers the Keystore half,
`crypto/KeystorePqcBackend.kt`, which implements `PqcHardwareBackend` from
`crypto/PqcKeys.kt` and is registered as `PqcHardware.backend` in
`XKeyApplication.onCreate`.

## Platform API

The backend uses these platform names:

| Name | Used for |
|------|----------|
| `KeyProperties.KEY_ALGORITHM_ML_DSA` (`"ML-DSA"`) | Key generation, for every set |
| `KeyProperties.KEY_ALGORITHM_ML_DSA_65` | Key generation, ML-DSA-65 |
| `KeyProperties.KEY_ALGORITHM_ML_DSA_87` | Key generation, ML-DSA-87 |
| `NamedParameterSpec(String)` | Choosing the set, by its wire name |
| `KeyInfo.securityLevel` | Reading where the key lives |

`KeystorePqcBackend.MIN_SDK` is 37. Below it the backend reports nothing and
runs no probe.

- A key is generated with
  `KeyPairGenerator.getInstance("ML-DSA", "AndroidKeyStore")` and
  `KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)
  .setAlgorithmParameterSpec(NamedParameterSpec("ML-DSA-<n>"))`. If the
  generic name is refused, the backend asks for `"ML-DSA-65"` or
  `"ML-DSA-87"` by name. ML-DSA-44 has only the generic name.
- `jcaSignatureAlgorithm` returns `"ML-DSA"` for every set, and signing uses
  `Signature.getInstance` with that name.
- ML-DSA-44 is probed like the other sets, and is reported only if its key
  comes back in the TEE or StrongBox.

The JVM tests do not reach a real Keystore. Only
`KeystorePqcBackendDeviceTest` does, on an API 37 device that makes ML-DSA
keys.

## The probe

`startProbe` probes once per backend, however often it is called, and the app
registers one backend per process. The probe runs on `Dispatchers.IO` in an
application-lifetime scope that `onCreate` starts and never waits for. For
each set, once in the TEE and once in StrongBox, it:

1. generates a throwaway key under `xkey_pqc_probe_ml_dsa_44`,
   `xkey_pqc_probe_ml_dsa_65` or `xkey_pqc_probe_ml_dsa_87` (deleting a
   leftover from a killed process first), with no user authentication;
2. checks that the public key is a SubjectPublicKeyInfo with the set's OID
   and size;
3. reads the private key's `KeyInfo.securityLevel`
   (`isInsideSecureHardware` is not needed: the probe only runs on API 37+);
4. deletes the key, in a `finally`, whatever happened.

A set is supported if either probe's level is `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`
or `SECURITY_LEVEL_STRONGBOX`, and the backend remembers which of the two
locations came back in hardware. Software, unknown, null and any exception
make that location unsupported; one failing set does not hide the others. The
supported sets and their hardware locations are each published once, in an
`AtomicReference`.

`supportedParameterSets()` never blocks: it returns the published set,
empty until the probe ends. So the Key Management and PIV dialogs offer no
hardware ML-DSA option, and `keyBacking: "hardware"` is refused, until the
probe has finished.

## Generating

`generate(alias, set, authDurationSeconds, preferStrongBox)` refuses a set
the probe did not report with `UnsupportedAlgorithmException`. Otherwise it
deletes any entry under the alias, generates a `PURPOSE_SIGN` key with the
EC keys' authentication rule (negative: none; zero: every use; positive:
that many seconds, biometric strong) in the locations the probe found the
set in hardware only: StrongBox first when preferred or when it is the only
one, then the TEE only if the TEE probed hardware. A key whose KeyInfo level
is not TEE or StrongBox, or whose SubjectPublicKeyInfo is not the set's (OID
and size), is deleted and the next location tried; when none is left it
throws `KeyGenerationException` and leaves no key under the alias. It returns
the kept key's SubjectPublicKeyInfo DER. It blocks on the
Keystore, so callers run it off the main thread.

## Tests

- `KeystorePqcBackendTest` (JVM, injected SDK level, probe and generator): no
  probe below API 37; only TEE and StrongBox sets are reported; a throwing
  set does not hide others; empty and non-blocking while the probe runs; the
  probe runs once; `generate` refuses unreported sets, uses only the
  locations the probe found in hardware, and keeps no software-level key; the
  signature name; the probe aliases; the SPKI check against Bouncy Castle
  keys of each set.
- `KeystorePqcBackendDeviceTest` (device; skipped below API 37 or when the
  probe finds nothing): the probe keys are gone; for each supported set,
  generate, check the SPKI OID and size, read the KeyInfo level (TEE or
  StrongBox), sign with the Keystore key, check the signature size, verify
  with Bouncy Castle `MLDSASigner` from the SPKI, and delete; a second
  generate replaces the entry; `generate` with `preferStrongBox` returns a key
  of the set; `generate` refuses unreported sets;
  `KeystoreCapabilities.hardwareAlgorithms()` lists the probed sets.

## Out of scope

Attestation of ML-DSA keys, and ML-KEM.
