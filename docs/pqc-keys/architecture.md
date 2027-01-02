# Post-quantum ML-DSA keys

> **Status: NORMATIVE** · Scope: ML-DSA signing keys, software and hardware · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

xKey makes ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) signing keys. Each
key has one of two backings:

- **Software**: generated and used with Bouncy Castle, and stored only wrapped
  by its own non-exportable Android Keystore AES-256-GCM key. Every device
  has it.
- **Hardware**: an Android Keystore key, from API 37, on devices whose Keystore
  makes the parameter set in the TEE or StrongBox. The Keystore backend is
  described in [engineering.md](engineering.md).

An ML-DSA key is never exportable and never a FIDO2 credential, whatever its
backing.

ML-KEM is out of scope: no app path decapsulates (`local.decrypt` is
RSA-OAEP, `local.ecdh` is ECDH, `.xkeyenc` is ECIES), and a wire method only
one side implements is a defect. ML-KEM does not fit `local.decrypt`: that
method takes an RSA-OAEP ciphertext and returns the plaintext, while ML-KEM
decapsulation takes a KEM ciphertext and returns a shared secret, so it would
be a new method with a new result. ML-KEM does not fit `local.ecdh` either:
ECDH combines the phone's private key with a peer public key the caller
sends, while ML-KEM decapsulation needs a ciphertext the peer encapsulated
to the phone's key, not a peer public key.

`KeystorePqcBackendDeviceTest` is the only test of the hardware backend
against a real Keystore. The JVM tests use injected probes and generators.

## Parameter sets

`crypto/PqcKeys.kt`, `MlDsaParameterSet`:

| Set | COSE | SPKI OID (no parameters) | Public key | Signature |
|-----|------|--------------------------|------------|-----------|
| ML-DSA-44 | -48 | 2.16.840.1.101.3.4.3.17 | 1312 bytes | 2420 bytes |
| ML-DSA-65 | -49 | 2.16.840.1.101.3.4.3.18 | 1952 bytes | 3309 bytes |
| ML-DSA-87 | -50 | 2.16.840.1.101.3.4.3.19 | 2592 bytes | 4627 bytes |

`fromWireName` ignores case, `-` and `_`, so `ML-DSA-65`, `MLDSA65` and
`ml_dsa_65` all name ML-DSA-65. `keySizeBits` for an ML-DSA key is the raw
public key size in bits. Signatures are pure ML-DSA with an empty context,
over the message itself.

## Software key store

`crypto/PqcSoftwareKeyStore.kt` keeps one file per Keystore-style alias:
`filesDir/pqc_keys/<sha256-hex(alias)>.key`, written to a `.tmp` file and
renamed into place. Beside it, `<sha256-hex(alias)>.gen` holds the alias's
generation (an 8-byte long), which delete keeps and advances.

The `.key` file is:

```
"XPQ3" | UTF alias | UTF set name | int len | SPKI DER | UTF wrap key id | int len | sealed
```

The wrap key id is 32 lowercase hex characters (16 random bytes), fresh for
each key. `sealed` is
`KeystoreAeadCipher("xkey_pqc_wrap_" + wrap key id).encrypt(plaintext)`
(AES-256-GCM, IV prepended): every record has its own non-exportable
AndroidKeyStore wrap key (`KeystoreWrapKeyring`). When an `AppSealKeyring` is
installed, the cipher first encrypts the plaintext with AES-256-GCM under the
app data key (`"XKS2" | IV | ciphertext`), inside the Keystore layer. While
the app is sealed, encrypt and decrypt throw `AppSealedException`, so no
record opens (see [../app-lock/architecture.md](../app-lock/architecture.md)).
`PqcSoftwareKeyStore.reencryptAll` seals existing records again with the
inner layer.

The plaintext is
`int len | alias | int len | set name | int len | SPKI DER | long generation | int auth policy | PKCS#8 private key`.
Records that start with `XPQ1` or `XPQ2` do not open and are not migrated.

- `delete` removes the record file, then its `xkey_pqc_wrap_<id>` key, then
  advances `.gen`. `generate` deletes the key under the alias the same way
  before it writes the new one. A record whose wrap key is gone is refused
  with `PqcKeyRecordException` ("ML-DSA key was deleted"), so a copy of the
  old record put back never signs.
- If the wrap key cannot be removed, the store tries to write the record back
  and `delete` throws `IOException`. If `.gen` cannot be advanced, `delete`
  also throws `IOException`, but the key no longer signs.
- A record whose sealed generation is below the alias's `.gen` value is
  refused, as is a record whose `.gen` file is missing, unreadable or not 8
  bytes long.
- `xkey_pqc_wrap` (`PqcSoftwareKeyStore.WRAP_KEY_ALIAS`) seals no record. It
  is in `KeystoreAeadCipher.INTERNAL_ALIASES`, so a key under it is never
  listed or deleted as a user key, and tests use it as the single injected
  cipher. `xkey_pqc_wrap_<id>` aliases are internal too.
- No private key byte is written unsealed or logged. Every plaintext copy the
  store makes (the PKCS#8 encoding, the sealed plaintext, the opened
  plaintext) is zeroed after use.
- A record is read only under the alias it names. A file copied under another
  alias is ignored.
- `openRecord` is the one place a record is opened. It needs a `KeyUsePermit`
  for the alias, except in `reencryptAll`, which never uses the key.
  `recordedPublicKeyDer` reads the clear public key without opening the record.
- Before a key is used, the store checks that the sealed alias, set and public
  key match the record and that the private key is an ML-DSA key of that set
  whose public key is the record's. A record that holds another record's
  sealed blob is refused with `PqcKeyRecordException`.
- The size fields of the record are capped at 64 KiB, and trailing bytes are
  refused.

The auth policy is the `authDurationSeconds` the key was made with, sealed
with the private key so no caller can drop it: -1 is no user authentication,
0 is per use, and a positive value is a window in seconds. `sign` takes the
time of the caller's last user authentication
(`PqcSoftwareKeyStore.userAuthenticationTime()`, elapsed-realtime). It opens
the record to read the policy, and throws `BiometricRequiredException`
before it signs when that time is missing, in the future, or older than the
window. A per-use key allows 30 seconds, the time between the prompt and the
signature. `local.sign` prompts for every software key whose policy is not
-1, whatever the request's flags, and passes the prompt's time.

One store serves the process: app code builds it only in
`PqcSoftwareKeyStore.registerShared`. `KeystoreAeadCipher` creates a wrap key
under a process-wide lock per alias, so two first uses never make two wrap
keys. A full sync (`KeyStoreSyncManager`) keeps a row whose record is present
(`KeystoreManager.holdsAnyKey`), and deleting a key's row deletes its record.

## Backing rules

`PqcHardware.backend` is the registered `PqcHardwareBackend`.
`PqcHardware.supported()` is the set of parameter sets it reports, and is
empty when no backend is registered.

| Request | Result |
|---------|--------|
| no `keyBacking` | hardware when `supported()` has the set, else software |
| `keyBacking: "software"` | software |
| `keyBacking: "hardware"`, set supported | hardware |
| `keyBacking: "hardware"`, set not supported | `FEATURE_UNAVAILABLE` |
| `keyBacking` not a string, or not `hardware`/`software` | `INVALID_PARAMS` |
| `keyBacking` on a non-ML-DSA algorithm | `INVALID_PARAMS` |
| `exportable: true` with ML-DSA | `INVALID_PARAMS` |
| ML-DSA for a FIDO2 credential | `INVALID_ALGORITHM` |

The backing is checked before the approval prompt and checked again when the
key is made, because the backend can change in between.

An enterprise policy can refuse a request the table accepts: a set that
`phone_allowed_key_algorithms` does not list, and, with
`phone_require_strongbox`, every software key, every hardware key outside
StrongBox and every PIV slot key (see
[../enterprise-policy/architecture.md](../enterprise-policy/architecture.md)).

`KeystoreManager` routes every general-key path through both backings:

- `generateMlDsaKey`
- `generalKeyExists` and `pqcSoftwareKeyExists`
- `getPublicKeyDER` and `publicKeyDERAt`
- `generalKeySecurityLevel`
- `deleteGeneralKey`
- `signApprovedMlDsa`

A software key reports `securityLevel` `software`. A hardware key reports
`strongbox` or `tee`. Deleting a key removes it from either backing and
audits it.

The app makes general ML-DSA keys through `generateMlDsaKeyAndCommit`
(`crypto/MlDsaKeyCommit.kt`). It audits the new key once the row is stored,
and discards the key when storing the row fails.

`signApprovedMlDsa` refuses a key whose public key changed since approval, or
whose set is not the requested set. It signs under the alias gate, except for
a per-use hardware key: that key signs through the prompt's `CryptoObject`,
and the signature is checked against the approved public key.

## Wire

| Method | ML-DSA behavior |
|--------|-----------------|
| `local.generateKey` | `algorithm` is a name or COSE id (-48, -49, -50); optional `keyBacking`; returns `publicKeyDer` (SPKI) and `securityLevel` |
| `local.sign` | Pure ML-DSA. An `algorithm` that names another set than the key's is `INVALID_ALGORITHM` |
| `local.getPublicKey` | `der` or `pem` SubjectPublicKeyInfo. `ssh` and `cose` are `UNSUPPORTED_FORMAT` |
| `local.deleteKey` | Deletes and audits either backing |
| `local.getCapabilities` | `algorithms` lists the three names. `hardwareAlgorithms` lists the sets the backend makes |
| `local.pivGenerateKey` | `algorithm` `ML-DSA-44/65/87`. Optional `keyBacking`, with the rules above. Returns the `keyBacking` used |
| `local.pivSign`, `local.pivListSlots` | Sign with, and report the public key of, either backing of the slot key |

`local.generateKey` trims `keyBacking` and ignores its case.
`local.pivGenerateKey` takes only the exact strings. In both, a JSON null
counts as no `keyBacking`.

A desktop peer must know the ML-DSA names, `keyBacking` and
`hardwareAlgorithms` to send or read them.

PIV slot keys use the slot's alias (`xkey_piv_<slot>`, the slot's two-character
hex id). ML-DSA slot keys are made with no user authentication. The slot
detail screen deletes either backing. SP 800-78 has no
ML-DSA algorithm id, so peers name these keys only by wire name (see
[../piv/architecture.md](../piv/architecture.md)).

`PivKeyManager` instances built without a store (the GATT service and the
slot detail screen) use `PqcSoftwareKeyStore.shared`. `XKeyApplication.onCreate`
registers it at process start, next to the Keystore backend, so a slot detail
screen restored alone after process death still finds the software store.

## Dialogs

Key Management lists ML-DSA under the signing, TLS and SSH purposes, without
the sets the enterprise policy does not allow. While an ML-DSA entry is
selected, a Storage spinner shows `KeyCreationAlgorithms.storageOptions(set,
PqcHardware.supported())`: "Hardware" first (the default) when the device
makes the set, then "Software (encrypted with a Keystore key)". If only
software is available, only software is listed. The PIV generate dialog
follows an ML-DSA pick with the same choice, and skips it when software is
the only option. A hardware option never appears for a set the backend does
not report.

## Bouncy Castle

The store uses the lightweight ML-DSA classes of Bouncy Castle 1.87 in
`org.bouncycastle.crypto.{generators,params,signers,util}`. It uses no JCA
provider, and `app/proguard-rules.pro` has no Bouncy Castle keep rule.
