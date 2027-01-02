# Trust store and bootstrap architecture

> **Status: NORMATIVE** · Scope: fetching, storing and using trusted CA certificates · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.
>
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
| `BootstrapClient` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/BootstrapClient.kt` | `fetchCABundle` (every enabled method in turn), `fetchWithMethod` (one method); `parsePemBundle`; `BOOTSTRAP_PATH`, `MAX_RESPONSE_SIZE` (1 MB), `MAX_BUNDLE_CERTIFICATES` (64). Looks every name up by the stored `NameLookup` |
| `CABundleResult` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/CABundleResult.kt` | Bootstrap result: `certificates` (DER), `bundlePEM`, the `method` that succeeded, `fetchedAt` and `malformed` (certificates that could not be read) |
| `DnsTlsaResolver`, `TlsaRecord`, `DaneVerifier`, `DaneTlsaException` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/DaneTlsa.kt` | TLSA lookup, for a bootstrap through an `EncryptedDns`, with the DNSSEC AD flag required when configured; DANE-EE and DANE-TA chain checks. The resolver can also ask over UDP (TCP on truncation), which no bootstrap uses |
| `EncryptedDns`, `EncryptedDnsException` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/EncryptedDns.kt` | Name lookup over DNS over TLS for the clients of a CA download: an OkHttp `Dns` that asks for A and AAAA records and has no other way to look a name up |
| `NameLookup`, `NameLookupException` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/NameLookup.kt` | The lookup the user chose, for one download: over TLS (`EncryptedDns`), in clear text or by the phone's resolver. `of(settings, context)` reads the phone's Private DNS server at each lookup; `stored(context)` reads the stored settings |
| `DnsTlsServer`, `DnsTlsConnection` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/DnsTlsServer.kt` | A DNS server as text (address, optional port, optional name), read without a resolver; one DNS exchange over TLS 1.3, closed at a deadline, for `EncryptedDns` and `DnsTlsaResolver`. The servers of a lookup in clear text are read the same way |
| `DnsMessage` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/DnsMessage.kt` | DNS queries and the checks of an answer, for `EncryptedDns`, the lookup in clear text and `DnsTlsaResolver` |
| `TlsPolicy` | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/TlsPolicy.kt` | TLS 1.3 only for `BootstrapClient`, `CABundleFetcher` and the DNS-over-TLS resolver; `failureMessage` adds the reason when a lookup of a `NameLookup` failed, or when the phone or the server lacks TLS 1.3 |
| `BootstrapException` and subclasses | `app/src/main/kotlin/com/automatethethings/xkey/bootstrap/BootstrapExceptions.kt` | Typed bootstrap failures |
| `BootstrapMethod`, `BootstrapSettingsData`, `BootstrapSettingsRepository` | `app/src/main/kotlin/com/automatethethings/xkey/settings/BootstrapSettings.kt` | Methods `DANE`, `NOISE`, `SPKI`, `DIRECT`; per-method config (`daneConfig`, `noiseConfig`, `spkiConfig`, `directConfig`), `methodOrder`, `timeoutSeconds`, `nameLookup` (`NameLookupChoice`), `dnsServers`, `getEnabledMethods()`, `hasConfiguredMethod()`; the repository stores them, refuses DNS servers that cannot be read and has `deriveSettingsFromUrl` |
| `CABundleFetcher`, `CABundleFetchException` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/CABundleFetcher.kt` | `fetchBundle(baseUrl)`: GET `/acme/ca-bundle` (30 s connect and read timeouts), with the same 1 MB and 64-certificate limits as `BootstrapClient` and the stored name lookup; a content type other than `application/pem-certificate-chain` is only logged. Declares its own `CABundleResult`, also with `malformed` |
| `parsePemCertificates`, `PemCertificates` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/PemCertificates.kt` | The one PEM bundle parser, used by `BootstrapClient`, `CABundleFetcher` and the file import: the certificates that parse and the number of blocks that do not |
| `TrustStoreRepository`, `TrustedCA`, `VerificationResult`, `ImportResult`, `ClearResult` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/TrustStoreRepository.kt` | Store: `importCertificate`, `importFromURL`, `importInternalCACertificate`, `importSyncedCertificate`, `getAllCertificates`, `getCertificateDER`, `hasCertificate`, `deleteCertificate`, `clearAll`, `getExpiringCertificates`, `getExpiredCertificates`, `refreshSystemInstallStatus`, `updateSystemInstalled`, `verifyIDevIDChain`; `hasCertificateFile` (is the file there, whatever the metadata says), `repairDamagedMetadata` |
| `removeTrustedCertificate`, `clearTrustStore` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/TrustStoreDeletion.kt` | Delete from the store, then delete the database row only of a certificate that has neither a metadata row nor a file left. The certificate screens call `removeTrustedCertificate` through `deleteTrustedCertificate` (in `TrustStoreActivity.kt`), which turns a failure into an outcome the screen shows |
| `IDevIDVerifier`, `IDevIDVerificationResult` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/IDevIDVerifier.kt` | `verify(certificateChain)`, built on `verifyIDevIDChain`; `isIDevIDStillValid`, which checks a stored earlier result, expiry and self-signing without the trust store |
| `SettingsActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/SettingsActivity.kt` | "Fetch CA Bundle" button: derives server addresses from the CA URL, runs `fetchCABundle`, imports the result. "Run Bootstrap Now" button: the same with the stored settings. Holds the bootstrap settings, with the name lookup and its DNS servers |
| `TrustStoreActivity` | `app/src/main/kotlin/com/automatethethings/xkey/ui/TrustStoreActivity.kt` | Trusted-CA screen: bootstrap with one chosen method, URL import, file import, built-in xKey CAs |
| `TcgEnrollmentCeremony` | `app/src/main/kotlin/com/automatethethings/xkey/ble/TcgEnrollmentCeremony.kt` | TPM enrollment: `verifyEndorsementKey` checks the EK certificate with `IDevIDVerifier.verify`; only `Trusted` continues |
| `importAll`, `importOutcomeMessage` | `app/src/main/kotlin/com/automatethethings/xkey/ui/TrustImportOutcome.kt` | Import a bundle and turn the counts of imported, skipped, rejected and failed certificates into the message both screens show |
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
  before `BootstrapClient(settings, context).fetchCABundle()` runs. Each certificate
  goes to `importCertificate` with the label `Bootstrap (<method displayName>)`;
  the message names those that were refused or failed (see
  [Errors and refusals](#errors-and-refusals)).
- `SettingsActivity`, "Run Bootstrap Now": the same fetch and import with the
  stored settings (`getSettings()`). It stops with a message when
  `hasConfiguredMethod()` is false.
- `TrustStoreActivity`, bootstrap dialog: `deriveFromUrl(url)` with only the
  chosen method enabled, `fetchWithMethod(selectedMethod)`, then
  `importCertificate`. Of the stored settings it uses the name lookup, the DNS
  servers and the time limit, and no server, key or pin.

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
| `DANE` | TLSA records for `_<port>._tcp.<host>`. DANE-EE (usage 3) matches the leaf with no name check; DANE-TA (usage 2) needs the anchor in the chain, PKIX validation and a hostname match. Needs the name lookup over TLS | HTTPS GET `<serverUrl>/v1/ca/bootstrap` |
| `NOISE` | Noise_NK against the configured server static key (`NoiseNKSession`) | TCP, 2-byte length-framed messages; sends `{"method":"get_ca_bundle"}` encrypted and takes the certificates from the base64 `certificates` array of the reply; `bundle_pem` is only copied to `CABundleResult.bundlePEM` |
| `SPKI` | `spkiPinSha256` (64 hex characters) must equal the SPKI SHA-256 of the leaf, or of a certificate in the presented chain that the leaf chains to. The hostname must match; there is no PKIX validation | HTTPS GET `<serverUrl>/v1/ca/bootstrap` |
| `DIRECT` | The system trust store | HTTPS GET `<serverUrl>/v1/ca/bootstrap` |

The three HTTPS methods, the DNS-over-TLS lookup and the URL import over https
use TLS 1.3 only, with no fallback to TLS 1.2 (`TlsPolicy`). `NOISE` does not
use TLS.

A response body over `MAX_RESPONSE_SIZE` is refused. `parsePemBundle` refuses a
bundle with more than `MAX_BUNDLE_CERTIFICATES` certificates; the Noise
`certificates` array has the same limit. A block that does not decode, or has
no END line, does not stop the others: it is counted in `malformed` and
reported as a failure of the import. So is a Noise entry that is not base64.

## Name lookup

Bootstrap and the URL import look names up as the setting "Name lookup"
(`nameLookup`) says. It stands below the bootstrap methods in the settings, with
the field "DNS servers" (`dnsServers`), and is shown while Auto-Bootstrap is off
too, since a download the user starts uses it as well:

| Choice | Who is asked | How |
|--------|--------------|-----|
| `TLS`, "DNS over TLS" (default) | The server named by Android's Private DNS; without one the DNS servers of the setting; without any, Google Public DNS (`dns.google`) | DNS over TLS 1.3, port 853 if the entry gives none |
| `PLAIN`, "Plain DNS" | The DNS servers of the setting; without any, the addresses of Google Public DNS. Private DNS is not used | Clear text over UDP, and TCP for an answer cut off; port 53 if the entry gives none. The network sees the name |
| `PHONE`, "Phone's resolver" | Whom Android asks | As Android does it: encrypted only where its Private DNS is |

Up to four DNS servers can be set, as `address[:port][#name]`, all of one
operator. They are asked in their order, the next one only where the one before
accepted no connection or, with `PLAIN`, sent no answer. An entry without an address, one that
cannot be read and a fifth one are refused, and nothing is stored. A stored
entry that cannot be read later fails the download with a message that names the
setting: nobody else is asked in its place. Private DNS on "automatic" names no
server and changes nothing here. An unknown stored choice is read as `TLS`. A
DNS server stored for DANE by an earlier version is not used. A changed choice
and changed servers are one entry each in the audit log, with the old and the
new value.

A query over UDP that gets no answer is sent again, unchanged and from the same
socket, after 1 s and then every 2 s, until the server's share of the time limit
is used up. Only then is the next server asked. A datagram from another sender
is dropped and changes nothing in these times.

For all three choices:

- Every name is looked up that way: the server of each method, the host of a
  redirect and the Noise server.
- All lookups of one method share its time limit, which also ends a blocked
  connection to the DNS server. The URL import has a limit of 30 s for them.
- A failed lookup ends the whole download: no other method is tried, the choice
  stays as it is, and the name is not looked up in another way. The message
  names the DNS server, if one was asked, and says that another DNS server or
  the phone's resolver can be chosen in Settings. If enabled methods were left
  over, it says that the lookup failed and the download stopped, not that all
  methods failed.
- Behind a proxy that the phone's network sets, only the name of the proxy is
  looked up for an HTTPS download. The proxy gets the name of the server and
  looks it up itself, so it learns that name. The server's certificate is
  checked as without a proxy. A proxy whose name only the private network knows
  is reached with the phone's resolver.

`DANE` needs `TLS`. With `PLAIN` and `PHONE` it is refused before anything is
asked, with a message that names the setting. Its TLSA records are always asked
for at the DNS server itself, also behind a proxy.

With `TLS`:

- The Private DNS server is read from the active network at each lookup and
  asked on port 853. If it cannot be read, or that server fails, no other one is
  asked. Without an active network, or if the properties of that network cannot
  be read, the app does not know whether a server is named, so the lookup fails.
- The DNS server's certificate must be valid for its name, or for its address
  when the entry has no name. Only an address that accepts no connection leads
  to the next address of the same server.
- Each query asks the server to pass on no part of the phone's address (EDNS
  client subnet with prefix length 0).
- A TLSA answer without one record the app can use is a failed lookup. The app
  can use the usages 2 and 3, the selectors 0 and 1 and the matching types 0, 1
  and 2. Beside a usable record the others are passed over: they match no
  certificate.
- An answer with a CNAME whose name does not fill its record data is refused, in
  whichever section the CNAME is. Only CNAMEs of the answer section decide which
  other names the records may belong to.

The rules for the client subnet and for CNAMEs also hold for `PLAIN`.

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
            BC->>BC: record MethodAttemptError, try next (a failed name lookup ends the loop)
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
| `BootstrapFailedException` | Every enabled method failed, or a failed name lookup ended the download; carries one `MethodAttemptError` per method tried, which `SettingsActivity` shows |
| `DANEException` | DANE not configured, a name lookup other than over TLS, a bad URL, a failed TLSA lookup, a chain that does not match, a failed HTTPS fetch or a bundle with no valid certificate |
| `NoiseBootstrapException` | Noise not configured, handshake or framing failure, or a bad reply |
| `SPKIException` | The SPKI server URL or pin is not set, or the pin does not match |
| `BootstrapConfigException` | The SPKI pin is not 64 characters long |
| `DirectException` | `DIRECT` has no server URL, or the HTTPS fetch of `DIRECT` or `SPKI` failed (network, HTTP status, empty or oversized body) |
| `CertificateParseException` | Too many certificates in a PEM bundle, or no valid certificate from `SPKI` or `DIRECT` |

URL import: `CABundleFetchException` for a failed name lookup, a network error, a non-success HTTP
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
- `importFromURL` returns an `ImportResult` (`imported`, `skipped`, `errors`,
  `rejected`, `failures`). A self-signed certificate is in `skipped` and
  `rejected`, with an error entry. `failures` holds the storage errors and one
  entry for each malformed block; `errors` holds those too.
- An import whose metadata write fails removes the new certificate file. When
  that fails too, the `IOException` says so and carries the first error as its
  cause. The certificate is not trusted: the next write lists the file as
  recovered.
- `verifyIDevIDChain` returns `VerificationResult`: `Valid(trustLevel)`,
  `Invalid(error)`, `SelfSigned` or `NoTrustAnchors`. A stored certificate
  anchors a chain when it is a CA, has keyCertSign if it carries a KeyUsage
  extension, is valid at the time of the check, and did not come by sync. A
  version 1 certificate does not anchor, because a CA here means an X.509 v3
  certificate with BasicConstraints cA=true. A store without such a
  certificate answers `NoTrustAnchors`; the others stay stored and shown. A
  stored intermediate CA anchors a chain whether the chain ends with that
  intermediate or with the certificate it issued.

The trust store keeps no trust it cannot account for:

- A metadata row whose source is missing, not a text, empty, blank or
  `unknown` is read as recovered (`sync:recovered`). Like a synced certificate
  it is stored and shown, but anchors no chain until it is imported again on
  the phone. That includes a certificate whose row an earlier version wrote
  with `unknown`: it must be imported again to anchor a chain.
- `metadata.json` counts as damaged when it does not parse or when a
  fingerprint in it is not 64 characters 0-9 or a-f. The list is then rebuilt
  from the certificate files, each as recovered, by the next write or by the
  next sync.
- A file whose bytes are not a certificate is left out of the rebuilt list. A
  file that cannot be read makes the rebuild fail and leaves `metadata.json`
  as it is, so that a later try still lists the certificate.

After an import the screen names what happened to the certificates that were
not stored: how many were rejected as untrusted, the first failure, or both
with their counts. "Already imported" is shown only when every certificate of
the bundle is stored and nothing failed.

Deleting on a certificate screen (`deleteTrustedCertificate`) ends as `DELETED`,
`STILL_TRUSTED` (the store did not remove it, or its file is still there), `RECORD_LEFT` (no longer trusted,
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
sign certificates and is valid now, added on the phone and not by sync. The
other refusals are in
[trusted-computing-enrollment](../trusted-computing-enrollment/architecture.md).

## Tests

| Test class | Covers |
|------------|--------|
| `BootstrapClientTest`, `BootstrapResultTest` (`app/src/test/.../bootstrap/`) | Method order, failures, bundle parsing and limits |
| `BootstrapDaneFetchTest`, `BootstrapDaneTlsTest`, `DaneVerifierTest`, `DaneChainVerificationTest`, `DnsTlsaResolverTest` (`app/src/test/.../bootstrap/`) | DANE fetch, TLSA lookup, DANE-EE and DANE-TA checks |
| `DnsRandomMessageTest` (`app/src/test/.../bootstrap/`) | Damaged and random DNS answers are parsed or refused |
| `Tls13OnlyTest` (`app/src/test/.../bootstrap/`) | TLS 1.3 only in the HTTPS clients and the DNS-over-TLS resolver, and the failure messages |
| `EncryptedDnsTest`, `DnsTlsServerTest` (`app/src/test/.../bootstrap/`) | Name lookup over DNS over TLS: refused servers and answers, the choice of server, the time limit; DNS servers read from text |
| `BootstrapNameLookupTest` (`app/src/test/.../bootstrap/`) | Every bootstrap method and a redirect with each choice of the name lookup, DANE refused without TLS, downloads behind a proxy, and the messages when a lookup fails |
| `NameLookupTest` (`app/src/test/.../bootstrap/`) | The lookup in clear text, also when datagrams are lost, and by the phone's resolver, the Private DNS server and the order of the servers, stored entries that cannot be read |
| `BootstrapNoiseTest`, `BootstrapNoiseTamperTest` (`app/src/test/.../bootstrap/`) | Noise_NK bootstrap against honest and tampering test responders |
| `BootstrapSpkiTlsTest` (`app/src/test/.../bootstrap/`) | SPKI pinning over a real TLS handshake |
| `BootstrapSettingsDataTest`, `BootstrapSettingsRepositoryJvmTest` (`app/src/test/.../settings/`) | Enabled methods, stored settings, URL derivation, defaults of the name lookup, refused DNS servers, audit entries |
| `CABundleFetcherTest` (`app/src/test/.../truststore/`) | `/acme/ca-bundle` fetch, and its name lookup |
| `PemCertificatesTest` (`app/src/test/.../truststore/`) | The shared PEM parser: order, malformed and cut-off blocks, the block limit |
| `TrustStoreNameLookupTest`, `TrustStoreBootstrapDialogTest`, `BootstrapDialogSettingsTest` (`app/src/test/.../ui/`) | The bootstrap dialog and the URL import of the trusted-CA screen use the stored name lookup; the settings the dialog starts from |
| `TrustImportOutcomeTest`, `TrustStoreScreenImportTest` (`app/src/test/.../ui/`) | The message after an import, and the file, URL and bootstrap import of the trusted-CA screen |
| `TrustStoreRepositoryTest`, `TrustStorePersistenceTest` (`app/src/test/.../truststore/`) | Import, refusals, persistence, damaged metadata, chain checks, which stored certificates anchor |
| `TrustStoreDeletionTest` (`app/src/test/.../truststore/`), `TrustStoreScreenDeleteTest`, `TrustCertificateWriteFailureTest` (`app/src/test/.../ui/`) | Deletion, a delete that fails, and a row that cannot be deleted |
| `TrustStoreDetailSheetLayoutTest` (`app/src/test/.../ui/`) | The buttons of the certificate detail sheet stay reachable |
| `IDevIDVerifierTest` (`app/src/test/.../truststore/`) | `IDevIDVerifier` results |
| `GattServerEndorsementVerifierTest` (`app/src/test/.../ble/`) | TPM enrollment continues only on `Trusted` |
| `SyncEngineTrustStoreTest`, `SyncedTrustAnchorTest` (`app/src/test/.../sync/`) | Certificate merge through the store; synced certificates never anchor |
| `SettingsActivityBootstrapRefusalTest` (`app/src/test/.../ui/`) | A malformed SPKI pin, Noise key or DNS server is refused on the settings screen; the choice of the name lookup, its texts and its place outside the Auto-Bootstrap switch; the import message of both bootstrap buttons |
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
