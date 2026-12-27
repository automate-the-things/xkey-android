# Trust store and bootstrap architecture

> **Status: REFERENCE** · Scope: fetching, storing and using trusted CA certificates · Last verified: 2026-12-27
> How xKey fetches CA certificates from a server, keeps them in its trust store, and checks device certificate chains against them.

## Summary

The trust store is the set of CA certificates the phone keeps. It lives in
`TrustStoreRepository`, which stores each certificate as a file in the app's
private `trust_store` directory, with metadata. A certificate already present
(same fingerprint) is skipped. Self-signed certificates are refused, except
the phone's own CA certificates.

Certificates reach the store in four ways:

- Bootstrap (`BootstrapClient`): fetch the CA bundle from a server, trusting
  the connection by DANE, Noise_NK, an SPKI pin or the system trust store.
  The three HTTPS methods read `/v1/ca/bootstrap`.
- URL import (`CABundleFetcher`): fetch `/acme/ca-bundle` from a given base
  URL and import each certificate.
- File or built-in import: `importCertificate` for the certificates in a file
  picked on the trusted-CA screen, and `importInternalCACertificate` for the
  xKey root and intermediate CAs.
- Sync with the desktop (`importSyncedCertificate`, see
  [store-sync](../store-sync/architecture.md)).

The store is then used to check chains: `verifyIDevIDChain` runs PKIX
validation (revocation checking off) against the stored CAs that may sign
certificates and are valid now, leaving out those that came by sync. TPM enrollment uses it on the endorsement key (EK)
certificate, through `IDevIDVerifier`.

## Components

| Class | File | Role |
|-------|------|------|
| `BootstrapClient` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/BootstrapClient.kt` | `fetchCABundle` (every enabled method in turn), `fetchWithMethod` (one method); `parsePemBundle`; `BOOTSTRAP_PATH`, `MAX_RESPONSE_SIZE` (1 MB), `MAX_BUNDLE_CERTIFICATES` (64) |
| `CABundleResult` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/CABundleResult.kt` | Bootstrap result: `certificates` (DER), `bundlePEM`, the `method` that succeeded and `fetchedAt` |
| `DnsTlsaResolver`, `TlsaRecord`, `DaneVerifier`, `DaneTlsaException` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/DaneTlsa.kt` | TLSA lookup over UDP (TCP on truncation) or DNS-over-TLS, with the DNSSEC AD flag required when configured; DANE-EE and DANE-TA chain checks |
| `TlsPolicy` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/TlsPolicy.kt` | TLS 1.3 only for `BootstrapClient`, `CABundleFetcher` and the DNS-over-TLS resolver; `failureMessage` adds the reason when the phone or the server lacks TLS 1.3 |
| `BootstrapException` and subclasses | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/BootstrapExceptions.kt` | Typed bootstrap failures |
| `BootstrapMethod`, `BootstrapSettingsData`, `BootstrapSettingsRepository` | `app/src/main/kotlin/com/automatethethings/xkey/settings/BootstrapSettings.kt` | Methods `DANE`, `NOISE`, `SPKI`, `DIRECT`; per-method config (`daneConfig`, `noiseConfig`, `spkiConfig`, `directConfig`), `methodOrder`, `timeoutSeconds`, `getEnabledMethods()`, `hasConfiguredMethod()`; the repository stores them and has `deriveSettingsFromUrl` |
| `CABundleFetcher`, `CABundleFetchException` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/CABundleFetcher.kt` | `fetchBundle(baseUrl)`: GET `/acme/ca-bundle` (30 s connect and read timeouts), with the same 1 MB and 64-certificate limits as `BootstrapClient`; a content type other than `application/pem-certificate-chain` is only logged. Declares its own `CABundleResult` |
| `TrustStoreRepository`, `TrustedCA`, `VerificationResult`, `ImportResult`, `ClearResult` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/TrustStoreRepository.kt` | Store: `importCertificate`, `importFromURL`, `importInternalCACertificate`, `importSyncedCertificate`, `getAllCertificates`, `getCertificateDER`, `hasCertificate`, `deleteCertificate`, `clearAll`, `getExpiringCertificates`, `getExpiredCertificates`, `refreshSystemInstallStatus`, `updateSystemInstalled`, `verifyIDevIDChain` |
| `removeTrustedCertificate`, `clearTrustStore` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/TrustStoreDeletion.kt` | Delete from the store, then delete the database row only of a certificate that is no longer trusted. The certificate screens call `removeTrustedCertificate` through `deleteTrustedCertificate` (in `TrustStoreActivity.kt`), which turns a failure into an outcome the screen shows |
| `IDevIDVerifier`, `IDevIDVerificationResult` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/IDevIDVerifier.kt` | `verify(certificateChain)`, built on `verifyIDevIDChain`; `isIDevIDStillValid`, which checks a stored earlier result, expiry and self-signing without the trust store |
| `SettingsActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/SettingsActivity.kt` | "Fetch CA Bundle" button: derives server addresses from the CA URL, runs `fetchCABundle`, imports the result. "Run Bootstrap Now" button: the same with the stored settings |
| `TrustStoreActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/TrustStoreActivity.kt` | Trusted-CA screen: bootstrap with one chosen method, URL import, file import, built-in xKey CAs |
| `TcgEnrollmentCeremony` | `app/src/main/kotlin/com/automatethethings/xkey/ble/TcgEnrollmentCeremony.kt` | TPM enrollment: `verifyEndorsementKey` checks the EK certificate with `IDevIDVerifier.verify`; only `Trusted` continues |
| `GattServer` | `app/src/main/kotlin/com/automatethethings/xkey/ble/GattServer.kt` | Runs the ceremony and hands it the `IDevIDVerifier` |

## Android entry points

No wire method makes the phone fetch or import a CA bundle. `Messages.kt`
declares `local.getCABundle` and its payload types, but no handler answers it.
`local.syncTrustStore` and `remote.syncTrustStore` are described in
[store-sync](../store-sync/architecture.md).

Bootstrap runs only when the user starts it:

- `SettingsActivity`, "Fetch CA Bundle":
  `BootstrapSettingsRepository.deriveSettingsFromUrl(url)`, which stores the
  server address of all four methods and leaves the other settings as they
  are. A URL that is not http or https with a host is refused and nothing is
  saved. Derived web addresses always use https, even when the URL is http.
  The Noise port is 8445 when the URL's port is 443 or absent, otherwise the
  URL's port plus 2. The URL is then saved as the XKMS endpoint (`updateXkmsEndpoint`),
  before `BootstrapClient(settings).fetchCABundle()` runs. Each certificate
  goes to `importCertificate` with the label `Bootstrap (<method displayName>)`;
  one that is refused is left out of the imported count.
- `SettingsActivity`, "Run Bootstrap Now": the same fetch and import with the
  stored settings (`getSettings()`). It stops with a message when
  `hasConfiguredMethod()` is false.
- `TrustStoreActivity`, bootstrap dialog: `deriveFromUrl(url)` with only the
  chosen method enabled, `fetchWithMethod(selectedMethod)`, then
  `importCertificate`.

The other imports are in `TrustStoreActivity`: `importFromURL(url, label)`;
`importCertificate` for each certificate in a picked PEM or DER file; and
`importInternalCACertificate` for "xKey Root CA" and "xKey Intermediate CA",
each time the list loads. `SettingsActivity` also imports those two.

## Bootstrap methods

`fetchCABundle` tries the enabled methods in `methodOrder` and returns the first
success. The default order is DANE, NOISE, SPKI, DIRECT, and only DANE is
enabled by default. Each method has a time limit of `timeoutSeconds` (default
15), which is also the connect, read and write timeout of the HTTPS clients and
the read timeout of the Noise socket. The limit does not interrupt a blocking
network call, so a method can run longer before it fails.

| Method | How the server is trusted | Transport |
|--------|---------------------------|-----------|
| `DANE` | TLSA records for `_<port>._tcp.<host>`. DANE-EE (usage 3) matches the leaf with no name check; DANE-TA (usage 2) needs the anchor in the chain, PKIX validation and a hostname match | HTTPS GET `<serverUrl>/v1/ca/bootstrap` |
| `NOISE` | Noise_NK against the configured server static key (`NoiseNKSession`) | TCP, 2-byte length-framed messages; sends `{"method":"get_ca_bundle"}` encrypted and takes the certificates from the base64 `certificates` array of the reply; `bundle_pem` is only copied to `CABundleResult.bundlePEM` |
| `SPKI` | `spkiPinSha256` (64 hex characters) must equal the SPKI SHA-256 of the leaf, or of a certificate in the presented chain that the leaf chains to. The hostname must match; there is no PKIX validation | HTTPS GET `<serverUrl>/v1/ca/bootstrap` |
| `DIRECT` | The system trust store | HTTPS GET `<serverUrl>/v1/ca/bootstrap` |

The three HTTPS methods and the DNS-over-TLS lookup use TLS 1.3 only, with no
fallback to TLS 1.2 (`TlsPolicy`). On an Android version without TLS 1.3
(Android 9) they fail, and so does the URL import over https. `NOISE` does not
use TLS.

A response body over `MAX_RESPONSE_SIZE` is refused. `parsePemBundle` refuses a
bundle with more than `MAX_BUNDLE_CERTIFICATES` certificates and skips blocks
that do not decode; the Noise `certificates` array has the same limit.

## Main flow

```mermaid
sequenceDiagram
    actor User
    participant UI as SettingsActivity
    participant BC as BootstrapClient
    participant Srv as CA server
    participant TS as TrustStoreRepository
    participant GS as TcgEnrollmentCeremony
    participant IV as IDevIDVerifier

    User->>UI: Fetch CA Bundle (server URL)
    UI->>UI: BootstrapSettingsRepository.deriveSettingsFromUrl(url)
    UI->>UI: updateXkmsEndpoint(url)
    UI->>BC: fetchCABundle()
    loop each enabled method, in methodOrder
        BC->>Srv: fetchWithMethod(method)
        alt success
            Srv-->>BC: PEM bundle (NOISE: certificates array)
            BC->>BC: parse certificates
        else failure
            BC->>BC: record MethodAttemptError, try next
        end
    end
    BC-->>UI: CABundleResult (certificates, method)
    loop each certificate
        UI->>TS: importCertificate(der, "Bootstrap (method)")
        TS->>TS: refuse self-signed, skip duplicate fingerprint
    end

    Note over GS,TS: later, TPM enrollment
    GS->>IV: verify([EK certificate])
    IV->>TS: verifyIDevIDChain([EK certificate])
    TS-->>IV: Valid / NoTrustAnchors / SelfSigned / Invalid
    IV-->>GS: Trusted (continue) / SelfSigned / Untrusted / Error (refuse)
```

## Errors and refusals

Bootstrap (`BootstrapException` subclasses):

| Exception | Meaning |
|-----------|---------|
| `NoMethodsConfiguredException` | No bootstrap method is enabled |
| `BootstrapFailedException` | Every enabled method failed; carries one `MethodAttemptError` per method, which `SettingsActivity` shows |
| `DANEException` | DANE not configured, a bad URL, a failed TLSA lookup, a chain that does not match, a failed HTTPS fetch or a bundle with no valid certificate |
| `NoiseBootstrapException` | Noise not configured, handshake or framing failure, or a bad reply |
| `SPKIException` | The SPKI server URL or pin is not set, or the pin does not match |
| `BootstrapConfigException` | The SPKI pin is not 64 characters long |
| `DirectException` | `DIRECT` has no server URL, or the HTTPS fetch of `DIRECT` or `SPKI` failed (network, HTTP status, empty or oversized body) |
| `CertificateParseException` | Too many certificates in a PEM bundle, or no valid certificate from `SPKI` or `DIRECT` |

URL import: `CABundleFetchException` for a network error, a non-success HTTP
status, an empty body, a body over 1 MB, more than 64 certificates, or a body
with no valid certificate.

Trust store:

- `importCertificate` throws `IllegalArgumentException` for a self-signed
  certificate and returns `null` for one already stored. A certificate that
  came by sync is stored again under the new source, and can then anchor a
  chain.
- `importInternalCACertificate` accepts a self-signed certificate.
- `importSyncedCertificate` returns `null` for a certificate that is
  self-signed, already stored or does not parse.
- `importFromURL` returns an `ImportResult` (`imported`, `skipped`, `errors`);
  a self-signed certificate is skipped with an error entry.
- `verifyIDevIDChain` returns `VerificationResult`: `Valid(trustLevel)`,
  `Invalid(error)`, `SelfSigned` or `NoTrustAnchors`. A stored certificate
  anchors a chain when it is a CA, has keyCertSign if it carries a KeyUsage
  extension, is valid at the time of the check, and did not come by sync. A
  store without such a certificate answers `NoTrustAnchors`; the others stay
  stored and shown. A stored intermediate CA anchors a chain whether the
  chain ends with that intermediate or with the certificate it issued.

Deleting on a certificate screen (`deleteTrustedCertificate`) ends as `DELETED`,
`STILL_TRUSTED` (the store did not remove it), `RECORD_LEFT` (no longer trusted,
but its database row could not be deleted) or `FAILED` (the store threw).
"Clear all" goes on past a row it cannot delete, and the screen says when
certificates are still trusted or rows are left.

`IDevIDVerifier.verify(certificateChain)` wraps `verifyIDevIDChain` and
returns `IDevIDVerificationResult`: `Trusted`, `SelfSigned`,
`Untrusted(reason)` (which includes `NoTrustAnchors`), `NoCertificate` or
`Error(message)` (a parse failure or a chain check that threw).

Its caller is TPM enrollment: `TcgEnrollmentCeremony.verifyEndorsementKey`
checks the EK certificate through the `IDevIDVerifier` that `XKeyGattService`
builds over the `TrustStoreRepository` and `GattServer` passes on. Only
`Trusted` lets enrollment continue. Every other result, and a missing
verifier, refuses with `EnrollmentRefusal.UntrustedEndorsement` and the
reason, never the certificate bytes. TPM enrollment is therefore refused until
the store holds a CA certificate that the EK certificate chains to, that may
sign certificates and is valid now, added on the phone and not by sync. The other refusals are in
[trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md).

## Tests

| Test class | Covers |
|------------|--------|
| `BootstrapClientTest`, `BootstrapResultTest` (`app/src/test/.../bootstrap/`) | Method order, failures, bundle parsing and limits |
| `BootstrapDaneFetchTest`, `BootstrapDaneTlsTest`, `DaneVerifierTest`, `DaneChainVerificationTest`, `DnsTlsaResolverTest` (`app/src/test/.../bootstrap/`) | DANE fetch, TLSA lookup, DANE-EE and DANE-TA checks |
| `DnsRandomMessageTest` (`app/src/test/.../bootstrap/`) | Damaged and random DNS answers are parsed or refused |
| `Tls13OnlyTest` (`app/src/test/.../bootstrap/`) | TLS 1.3 only in the HTTPS clients and the DNS-over-TLS resolver, and the failure messages |
| `BootstrapNoiseTest`, `BootstrapNoiseTamperTest` (`app/src/test/.../bootstrap/`) | Noise_NK bootstrap against honest and tampering test responders |
| `BootstrapSpkiTlsTest` (`app/src/test/.../bootstrap/`) | SPKI pinning over a real TLS handshake |
| `BootstrapSettingsDataTest`, `BootstrapSettingsRepositoryJvmTest` (`app/src/test/.../settings/`) | Enabled methods, stored settings, URL derivation |
| `CABundleFetcherTest` (`app/src/test/.../truststore/`) | `/acme/ca-bundle` fetch |
| `TrustStoreRepositoryTest`, `TrustStorePersistenceTest` (`app/src/test/.../truststore/`) | Import, refusals, persistence, chain checks, which stored certificates anchor |
| `TrustStoreDeletionTest` (`app/src/test/.../truststore/`), `TrustStoreScreenDeleteTest`, `TrustCertificateWriteFailureTest` (`app/src/test/.../ui/`) | Deletion, a delete that fails, and a row that cannot be deleted |
| `TrustStoreDetailSheetLayoutTest` (`app/src/test/.../ui/`) | The buttons of the certificate detail sheet stay reachable |
| `IDevIDVerifierTest` (`app/src/test/.../truststore/`) | `IDevIDVerifier` results |
| `GattServerEndorsementVerifierTest` (`app/src/test/.../ble/`) | TPM enrollment continues only on `Trusted` |
| `SyncEngineTrustStoreTest`, `SyncedTrustAnchorTest` (`app/src/test/.../sync/`) | Certificate merge through the store; synced certificates never anchor |
| `SettingsActivityBootstrapRefusalTest` (`app/src/test/.../ui/`) | A malformed SPKI pin or Noise key is refused on the settings screen |
| `BootstrapSettingsRepositoryTest` (`app/src/androidTest/.../settings/`) | Stored bootstrap settings |
| `TrustStoreSystemInstallTest` (`app/src/androidTest/.../truststore/`) | System-install status |
| `SettingsBootstrapFlowTest` (`app/src/androidTest/.../ui/`) | Bootstrap method settings, and the refusals of both bootstrap buttons |
| `SettingsTrustAndConnectivityFlowTest` (`app/src/androidTest/.../ui/`) | Opening the trusted-CA screen from settings |
| `TrustStoreActivityUiTest`, `TrustStoreBranchTest`, `TrustStoreFlowTest`, `TrustStoreImportOutcomeTest` (`app/src/androidTest/.../ui/`) | Trusted-CA screen |

## Related features

- [store-sync](../store-sync/architecture.md): syncing the trust store with the desktop
- [certificate-authority](../certificate-authority/architecture.md): the CA side of the certificates fetched here
- [noise-pairing](../noise-pairing/architecture.md): the Noise protocol also used by the `NOISE` method
- [trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md): the enrollment that checks EK certificates against this store
