# Trusted computing enrollment architecture

> **Status: REFERENCE** · Last verified: 2026-12-10
> How the phone, acting as the certificate authority of a freshly paired desktop, runs TCG IAK and IDevID enrollment against the desktop's TPM, how it refuses, and why the phone's own `local.*` TCG methods answer `NOT_APPLICABLE`.

## Summary

When a desktop pairs and trusted computing is on with this phone as its
certificate authority, the phone runs the single-pass IAK and IDevID
enrollment of TCG "TPM 2.0 Keys for Device Identity and Attestation". It asks
the desktop for its enrollment package, checks it, challenges the desktop's
TPM with credential activation, asks for a quote over a nonce it chose, checks
that the IDevID key is certified by the IAK, and only then issues an IAK and an
IDevID certificate from its own CA, hands them back and records the desktop as
enrolled with trust level `full-attestation`.

Each check refuses by name. A refusal is written to the audit log and kept
beside the enrollment list, where the device's own screen shows it. Nothing is
issued before every check has passed.

The phone has no TPM, so it does not serve the mirror ceremony: the five
`local.*` TPM methods answer `NOT_APPLICABLE`.

## Where it lives

All paths are under `app/src/main/kotlin/com/automatethethings/xkey/`.

- `ble/TcgEnrollmentCeremony.kt`: `TcgEnrollmentCeremony.run(publicKeyHex,
  deviceName)` holds the seven steps. It talks to the desktop only through
  `EnrollmentRequester` (`suspend fun request(method, params): JSONObject`),
  and every request goes through one private function, `ask`.
- `ble/GattServer.kt`: `performPostPairingEnrollment` holds the settings gate
  and is the only production caller. It builds the ceremony with
  `sendRequestAndWaitForResponse(session, …)` as the requester and
  `isCurrent(session)` as the check that the desktop is still paired on the
  session it paired on. It runs as a request of that session after pairing is
  accepted; a failure is logged and does not break pairing.
- `ca/EnrolledDeviceRepository.kt`: `enroll`, `recordRefusal` and the
  `EnrollmentRefusal` cases.
- `ca/AndroidCA.kt`: `issueForPublicKey` with `CertificateProfile.IDevID()`,
  and `getCABundle` for the chain.
- `truststore/IDevIDVerifier.kt`: checks the EK certificate against the trust
  store's TPM vendor roots (see
  [trust-store-bootstrap](../trust-store-bootstrap/architecture.md)).
- `crypto/TcgCsrIDevID.kt`, `crypto/TpmMakeCredential.kt`,
  `crypto/TpmAttest.kt` (`TpmQuoteVerifier`, `TpmCertifyVerifier`),
  `crypto/TpmPublicArea.kt`: the TPM2 structures and checks.
- `protocol/Messages.kt`: the four `remote.*` request and result types,
  `MethodNames` and `ErrorCodes`.
- `protocol/Handler.kt`: `refuseTpmOnlyMethod`, the `local.*` refusal.
- `settings/TrustedComputingSettings.kt`: `TrustedComputingSettingsData`.

## The settings gate

`performPostPairingEnrollment` runs the ceremony only when all of these hold:

- a `TrustedComputingSettingsRepository` is configured and its
  `TrustedComputingSettingsData.enabled` is true (default false);
- `caSource` is `CertificateAuthoritySource.THIS_DEVICE` (default `NONE`).
  With `XKMS` the desktop enrolls against that server itself, and with `NONE`
  there is nothing to issue;
- an `AndroidCA` and an `EnrolledDeviceRepository` are configured.

Otherwise it logs and returns: nothing is asked, refused or recorded.

## The ceremony

The phone sends four requests to the desktop. In this protocol the namespace
names the enrollee, so the requests are `remote.*`: the desktop is enrolled.

| Step | What happens | Request |
|------|--------------|---------|
| 1 | Ask for the enrollment package: the TCG-CSR-IDEVID, the IAK and IDevID public areas, and the EK certificate. | `remote.getTCGCSRIDevID` |
| 2 | Verify the package: the CSR parses; the IAK and IDevID public areas beside it equal the ones inside it; its self-signature verifies; the EK certificate is present, the copies inside and beside the CSR agree when both are sent, it parses, is in date, and `IDevIDVerifier` returns `Trusted`. | none |
| 3 | Credential activation: a random secret is wrapped to the endorsement key and bound to the IAK's Name with `TpmMakeCredential.make`, under the profile `TpmMakeCredential.ekProfile` takes from the EK certificate's key (RSA 2048 and ECC P-256: SHA-256, AES-128; RSA 3072 and ECC P-384: SHA-384, AES-256; ECC P-521: SHA-512, AES-256), with RSA-OAEP for an RSA EK and ECDH plus KDFe for an ECC EK; the desktop must return exactly that secret. | `remote.activateCredential` |
| 4 | Quote: a fresh 32-byte random nonce, PCRs 0 to 7, in the PCR bank of the IAK's name algorithm. The quote must echo the nonce, carry every requested PCR and verify under the IAK (`TpmQuoteVerifier`). | `remote.getAttestationQuote` |
| 5 | The IDevID must be certified by the IAK: the certify structure in the CSR is checked with `TpmCertifyVerifier`. | none |
| 6 | If the desktop is still paired on its session, issue the IAK certificate and the IDevID certificate with the IDevID profile. | none |
| 7 | Hand both certificates and the CA bundle back. Then, if the desktop is still paired, record it with `enroll` (EK fingerprint and certificate, both issued certificates, the quote, its signature and PCR values) and update the paired device's IDevID with `updateDeviceIDevID`. | `remote.storeEnrollmentCerts` |

Activation (step 3) is what gives the EK certificate meaning: everything else
in the package is public. The quote (step 4) shows the IAK signs this TPM's
current state now. Certification (step 5) is what ties the IDevID to the same
TPM; the CSR's self-signature alone only shows that someone holds the IDevID
private key, which a software key satisfies.

## The desktop counterpart and interoperability

The desktop side of the ceremony is go-xkms release `xkey/v0.66.0-alpha`: its
handlers in `xkey/pkg/pairing/bridge_attestation.go` answer the four
`remote.*` requests from the desktop's TPM. The shapes of the four requests
and results, and the enrollment error codes, are those of that release.

They are kept as fixture files in this repository, under
`app/src/test/resources/tcg-enrollment/`: one file per message, named for its
method and direction (for example `remote.activateCredential.request.json`
and `remote.activateCredential.result.json`), two result variants for the
desktop's `omitempty` cases (`remote.getTCGCSRIDevID.result.without-ekCert.json`,
`remote.storeEnrollmentCerts.result.not-stored.json`), and `error-codes.json`.
The `README.md` beside them names the desktop release they are pinned to.

One suite reads the files today:

- this repository's `protocol.TcgEnrollmentWireContractTest` (JVM, in CI): the
  phone parses every result file, builds every request file exactly, its
  `ErrorCodes` match `error-codes.json`, and the release the README names
  equals the release the test is pinned to. It pins the phone's messages to
  the files; it does not run the desktop.

The proof that the phone and the desktop interoperate is planned and not
built yet: the desktop's integration suite is to pair over TCP with a
software TPM and drive the desktop's enrollment handlers with these
fixtures. The desktop repository has no reader for them today, and the row
does not ship until that suite runs green against the release the README
names. A desktop release that changes the wire changes the README's release
line, the test's constant and the fixtures together.

## Refusals

A refusal ends the ceremony through `refuseEnrollment`. It writes the audit
event `logDeviceEnrollmentRefused` with the case name and detail, then records
an `EnrollmentRefusalRecord` with `recordRefusal`, which replaces any earlier
refusal for the same desktop. The device detail screen reads that record. The
detail never carries certificate or reply bytes.

| Case (audit name) | Recorded when |
|-------------------|---------------|
| `MalformedPackage` (`malformed-package`) | Step 1 reply does not parse (for example a missing `csr`); the CSR does not parse; a public area beside the CSR differs from the one inside it; the CSR self-signature fails; an EK certificate copy does not parse or the two copies disagree; the IAK's name algorithm has no PCR bank. |
| `UntrustedEndorsement` (`untrusted-endorsement`) | No EK certificate; it is not currently valid; no `IDevIDVerifier` is configured; the verifier answers self-signed, untrusted, no certificate or error. |
| `ActivationUnsupported` (`activation-unsupported`) | The desktop answers an error, or gives no answer, at step 1, 3, 4 or 7; the step 3 or step 7 reply does not parse; the EK's key is outside the EK templates; the challenge cannot be built. |
| `ActivationMismatch` (`activation-mismatch`) | The desktop returns a different secret at step 3: it does not hold the endorsement key it presented. |
| `QuoteInvalid` (`quote-invalid`) | The step 4 reply does not parse; the quote echoes another nonce, carries no PCR values, omits a requested PCR, or fails verification. |
| `SigningKeyNotCertified` (`signing-key-not-certified`) | Step 5: the IDevID is not certified by the IAK. |

A desktop error answer or a missing reply reaches `ask` as a
`ProtocolException`. The detail then names the method, the desktop's code (for
example `ATTESTATION_UNSUPPORTED`, -32010, for a desktop with no usable TPM or
EK certificate) and at most 200 characters of the desktop's message. A desktop
with no TPM therefore leaves a recorded `ActivationUnsupported` refusal with
the desktop's reason.

At step 7 the certificates have already been issued. An error answer or an
unparseable reply there (including a missing or non-boolean `stored`) is a
fault, not an answer: it is refused with `ActivationUnsupported`, and nothing
is enrolled. Only a well-formed reply carrying `stored = false` is a negative
answer; the desktop is then still enrolled, with a warning in the log.

### What escapes unrecorded

These end the ceremony with no refusal record and no audit refusal event:

- `PeerNotPairedException`: the desktop was unpaired or its session replaced
  before issue (step 6), before recording (step 7), or during a request.
  Before step 6 nothing is issued; between step 6 and recording, the issued
  certificates are not recorded.
- `IOException` from the transport, and cancellation (unpairing cancels the
  session's requests).
- Any other exception, for example from the CA while issuing.

`GattServer` logs each of them as a failed post-pairing enrollment.

## The `local.*` refusal

Refusal is the decided outcome for these methods: the phone does not
implement them, now or later.

The mirror methods, in which the phone would be the TPM-holding enrollee, are
`local.getTCGCSRIDevID`, `local.activateCredential`,
`local.getAttestationQuote`, `local.getIAKPublicKey` and
`local.storeEnrollmentCerts`. A phone has no TPM and no endorsement key, so
`RequestHandler.refuseTpmOnlyMethod` answers all five with
`ErrorCodes.NOT_APPLICABLE` (-32036) and a message pointing the caller to
`local.getDeviceEnrollmentRequest`, which proves hardware backing with Android
Keystore attestation instead. A successful-looking answer would be worse than
none: credential activation is the step that proves the enrollee holds the
hardware it claims.

## Known limits

These are the current behaviour, not plans:

- An endorsement key outside the TCG EK Credential Profile templates above
  (for example RSA 1024, or a curve other than P-256, P-384 and P-521) is
  refused with `ActivationUnsupported` before any challenge is sent.
- The five `local.*` TPM methods answer `NOT_APPLICABLE` (-32036): the phone
  does not implement them, because it has no TPM. This is the decided
  outcome, not a gap.
- A well-formed `stored = false` at step 7 still enrolls the desktop.
- `requireTrustedIDevID`, `requireFullAttestation` and `trustNewDevices` in
  `TrustedComputingSettingsData` are stored and shown in the settings screen,
  but nothing reads them to refuse a connection: they are not enforced.
- Event logs are not checked: `initialEventLog` is recorded as null.
- Enrollment against an xkms server (`CertificateAuthoritySource.XKMS`) is out
  of scope; the phone does not run the ceremony then.
- The phone side is proven against a software TPM fixture and the pinned wire
  fixtures; the run against the desktop's handlers is to be the desktop's
  integration suite, with its own software TPM, which is not built yet.
  Neither the phone's tests nor that planned suite runs a hardware TPM.

## Tests

Unit tests (JVM, `app/src/test`), run in CI:

- `ble.TcgEnrollmentCeremonyTest`: the whole ceremony against `SoftwareTpm`,
  every refusal above, desktop error answers and missing replies, the step 7
  cases, and unpairing during the ceremony.
- `protocol.TcgEnrollmentWireContractTest`: the four requests and results and
  the enrollment error codes against the fixture files in
  `app/src/test/resources/tcg-enrollment/`, and the fixtures' pinned desktop
  release against the test's `DESKTOP_RELEASE`.
- `crypto.SoftwareTpmTest`: the test TPM fixture itself.
- `crypto.TpmMakeCredentialTest`: the credential challenge, recovered by
  `SoftwareTpm.activateCredential`.
- `protocol.HandlerTpmOnlyRefusalTest`: the five `local.*` methods answer
  `NOT_APPLICABLE`.
- `ble.GattServerEndorsementVerifierTest`: the EK certificate checks of
  `verifyEndorsementKey`.

```
./gradlew :app:testDebugUnitTest --tests '*TcgEnrollmentCeremonyTest' \
  --tests '*TcgEnrollmentWireContractTest' --tests '*SoftwareTpmTest' \
  --tests '*TpmMakeCredentialTest' --tests '*HandlerTpmOnlyRefusalTest' \
  --tests '*GattServerEndorsementVerifierTest'
```

Instrumented tests (`app/src/androidTest`, `make integration-test` on an
emulator; no CI job runs them): `ble.GattServerTcgEnrollmentTest`,
`ble.GattServerEnrollmentRefusalTest` and `ble.GattServerEnrollmentTest`
cover the settings gate and the first request; `ca.TcgEnrollmentIssuerTest`
covers issuance over real Keystore keys.
