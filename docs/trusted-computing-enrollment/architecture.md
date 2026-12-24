# Trusted computing enrollment architecture

> Status: reference. Last checked against main on 2026-12-09.
> This page describes how the phone, as the certificate authority of a freshly paired desktop, enrols that desktop's TPM: the TCG IAK and IDevID installation over the `remote.*` enrollment methods, and why the phone refuses the `local.*` TPM family.

## Overview

After a desktop pairs over BLE, the phone can run the single-pass IAK and
IDevID installation of TCG "TPM 2.0 Keys for Device Identity and
Attestation", section 6.2, against the desktop's TPM. The phone is the
initiator: it sends four `remote.*` requests on the paired session, verifies
every answer, and issues the IAK and IDevID certificates from its own
certificate authority only after the desktop has proved, by credential
activation and a fresh quote, that it holds the TPM its endorsement key (EK)
certificate names.

The ceremony is dormant on both sides. On the phone it runs only when the
user turns trusted computing on and picks this phone as the certificate
authority (`TrustedComputingSettingsData.enabled` and `caSource =
CertificateAuthoritySource.THIS_DEVICE`; both default off). On the desktop
the four `remote.*` methods are answered by go-xkms (`xkey/pkg/pairing`)
from its TPM; until the desktop uses them, nothing runs.

In this protocol the namespace names the enrollee, not the sender. The phone
has no TPM, so it never enrols as a TPM device: the five `local.*` TPM methods
are refused with `NOT_APPLICABLE`, and the phone-as-enrollee path is
`local.getDeviceEnrollmentRequest` and `local.storeDeviceCredential`, which
prove the phone with Keystore attestation instead.

## Components

| Component | File | Role |
|-----------|------|------|
| `GattServer.performPostPairingEnrollment` | `app/src/main/kotlin/com/automatethethings/xkey/ble/GattServer.kt` | The settings gate; builds the ceremony with the session's outbound request path (`sendRequestAndWaitForResponse`) and `isCurrent(session)`. The only production caller |
| `EnrollmentRequester` | `app/src/main/kotlin/com/automatethethings/xkey/ble/TcgEnrollmentCeremony.kt` | `suspend fun request(method, params): JSONObject`, the seam between the ceremony and the session |
| `TcgEnrollmentCeremony` | `app/src/main/kotlin/com/automatethethings/xkey/ble/TcgEnrollmentCeremony.kt` | `run(publicKeyHex, deviceName)`: steps 1 to 7 below; `verifyEndorsementKey`, `refuseEnrollment`, `enrollmentSubject`, `serializePCRValues`; `EnrollmentRefusedException` |
| `TcgCsrIDevID` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/TcgCsrIDevID.kt` | `parse`, `parseCertificate`, `verifySelfSignature`; the IAK and IDevID public areas and the IDevID certification |
| `TpmMakeCredential` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/TpmMakeCredential.kt` | The phone's half of TPM2 credential activation: a software `TPM2_MakeCredential` sealing a random secret to the RSA EK, bound to the IAK's Name |
| `TpmQuoteVerifier`, `TpmCertifyVerifier` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/TpmAttest.kt` | Verify the quote under the IAK (nonce, bank, PCR digest) and the IDevID's certification by the IAK |
| `TpmPublicArea`, `TpmAlg` | `app/src/main/kotlin/com/automatethethings/xkey/crypto/TpmPublicArea.kt` | `TPMT_PUBLIC` parsing, `name()`, `TpmAlg.bankName` |
| `IDevIDVerifier` | `app/src/main/kotlin/com/automatethethings/xkey/truststore/IDevIDVerifier.kt` | Chains the EK certificate to the trust store's TPM vendor roots (see [trust-store-bootstrap](../trust-store-bootstrap/architecture.md)) |
| `AndroidCA.issueForPublicKey`, `getCABundle` | `app/src/main/kotlin/com/automatethethings/xkey/ca/AndroidCA.kt` | Issue the IAK and IDevID certificates (`CertificateProfile.IDevID`) and the chain (see [certificate-authority](../certificate-authority/architecture.md)) |
| `EnrolledDeviceRepository` | `app/src/main/kotlin/com/automatethethings/xkey/ca/EnrolledDeviceRepository.kt` | `enroll`, `recordRefusal`, the `EnrollmentRefusal` cases |
| `PairedDeviceRepository.updateDeviceIDevID` | `app/src/main/kotlin/com/automatethethings/xkey/settings/PairedDeviceRepository.kt` | Records the IDevID certificate and trust level on the paired desktop |
| `RequestHandler.refuseTpmOnlyMethod` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Handler.kt` | Answers the five `local.*` TPM methods with `ErrorCodes.NOT_APPLICABLE` |
| `Remote*Params`, `Remote*Result`, `MethodNames` | `app/src/main/kotlin/com/automatethethings/xkey/protocol/Messages.kt` | The enrollment request and response bodies |

## Wire methods

Sent by the phone (the desktop answers):

- `remote.getTCGCSRIDevID`: the enrollment package. Result: the TCG-CSR-IDEVID,
  the IAK and IDevID public areas, the EK certificate (optional beside the
  CSR), platform manufacturer, model and serial.
- `remote.activateCredential`: params `credentialBlob`, `encryptedSecret`;
  result `decryptedSecret`.
- `remote.getAttestationQuote`: params `nonce` (32 random bytes),
  `pcrIndices` (0 to 7), `pcrBank` (the IAK's name algorithm bank); result
  `quoted`, `signature`, `nonce`, `pcrBank`, `pcrValues`.
- `remote.storeEnrollmentCerts`: params `iakCert`, `idevidCert`, `chain`;
  result `stored`.

Served by the phone, all refused with `ErrorCodes.NOT_APPLICABLE` (-32036)
on every transport that reaches `RequestHandler`: `local.getTCGCSRIDevID`,
`local.activateCredential`, `local.getAttestationQuote`,
`local.getIAKPublicKey`, `local.storeEnrollmentCerts`. The message names the
method and points the caller to `local.getDeviceEnrollmentRequest`.

## Main flow

```mermaid
sequenceDiagram
    participant Desk as go-xkms desktop (TPM)
    participant GS as GattServer
    participant Cer as TcgEnrollmentCeremony
    participant CA as AndroidCA
    participant Repo as EnrolledDeviceRepository

    Desk->>GS: pairing complete
    GS->>GS: settings gate (enabled, caSource = THIS_DEVICE)
    GS->>Cer: run(publicKeyHex, deviceName)
    Cer->>Desk: remote.getTCGCSRIDevID
    Desk-->>Cer: CSR, IAK and IDevID public areas, EK certificate
    Cer->>Cer: parse CSR, compare public areas, self-signature, EK chain (IDevIDVerifier)
    Cer->>Cer: TpmMakeCredential.make(EK, IAK name)
    Cer->>Desk: remote.activateCredential
    Desk-->>Cer: decryptedSecret (must equal the secret)
    Cer->>Desk: remote.getAttestationQuote (fresh nonce, PCR 0-7, IAK bank)
    Desk-->>Cer: quote
    Cer->>Cer: TpmQuoteVerifier, TpmCertifyVerifier (IDevID by IAK)
    Cer->>CA: issueForPublicKey (IAK), issueForPublicKey (IDevID)
    Cer->>Desk: remote.storeEnrollmentCerts
    Desk-->>Cer: stored
    Cer->>Repo: enroll (trust level full-attestation)
    Cer->>GS: PairedDeviceRepository.updateDeviceIDevID
```

1. Ask for the enrollment package.
2. Verify it: the CSR parses; the IAK and IDevID public areas beside it equal
   the ones inside it; its self-signature verifies; the EK certificate (one
   copy, or two that agree) parses, is in date and chains to a trusted TPM
   vendor root through `IDevIDVerifier`.
3. Credential activation: a random secret sealed to the RSA EK and bound to
   the IAK's Name; the desktop must return the same secret.
4. A quote over PCRs 0 to 7 in the IAK's bank, bound to a fresh 32-byte nonce,
   verified under the IAK; every requested PCR must be present.
5. The IDevID's certification by the IAK (from the CSR) is verified, so the
   signing key is proved to live in the same TPM.
6. Only then, and only if the desktop is still paired on this session, the
   IAK and IDevID certificates are issued.
7. The certificates and chain go back; the desktop is recorded as enrolled
   with the EK fingerprint, the verified quote and its PCRs.

## Errors and refusals

Each refusal is written to the audit log and beside the enrollment list
(`EnrolledDeviceRepository.recordRefusal`), then ends the ceremony with
`EnrollmentRefusedException`. Nothing is issued before step 5 passes.

- `MalformedPackage`: the CSR does not parse or its self-signature fails; a
  public area disagrees with the CSR; an EK certificate copy does not parse or
  the two copies disagree; the IAK's name algorithm has no PCR bank.
- `UntrustedEndorsement`: no EK certificate; it is out of date, self-signed,
  does not chain to a trusted root, cannot be verified, or no verifier is
  configured.
- `ActivationUnsupported`: the EK is not RSA (an EC EK cannot be challenged
  here) or the challenge could not be built.
- `ActivationMismatch`: the desktop returned a different secret.
- `QuoteInvalid`: the quote echoes another nonce, has no PCR values, omits a
  requested PCR, or fails verification.
- `SigningKeyNotCertified`: the IDevID is not certified by the IAK.
- A desktop unpaired during the ceremony (`isCurrent()` false) is issued
  nothing and not recorded: `PeerNotPairedException`.
- A desktop that answers `remote.storeEnrollmentCerts` with `stored = false`
  is still recorded as enrolled; the phone logs a warning.

Not covered: the event log (`initialEventLog` stays null), re-enrollment and
revocation, enrollment against an xkms server (`CertificateAuthoritySource.XKMS`),
and EC endorsement keys. `requireTrustedIDevID`, `requireFullAttestation` and
`trustNewDevices` are stored and shown in the settings screen; the ceremony
does not read them.

## Tests

- JVM (`app/src/test/kotlin/com/automatethethings/xkey/`):
  `ble/TcgEnrollmentCeremonyTest` runs the whole ceremony against
  `crypto/SoftwareTpm` (a software TPM with a test-issued RSA EK, IAK and
  IDevID that can be told to answer wrongly), one case per refusal above;
  `ble/GattServerEndorsementVerifierTest` covers `verifyEndorsementKey`;
  `crypto/SoftwareTpmTest`, `crypto/TpmMakeCredentialTest` (activation
  round trip and reference vectors), `crypto/TcgCsrIDevIDTest`,
  `crypto/TcgCsrIDevIDBoundsTest`, `protocol/TcgAttestationMessagesTest`;
  `protocol/HandlerTpmOnlyRefusalTest` pins the five `local.*` refusals.
- Instrumented (`app/src/androidTest/kotlin/com/automatethethings/xkey/`, run
  by `make integration-test` on an emulator, not by CI):
  `ble/GattServerTcgEnrollmentTest`, `ble/GattServerEnrollmentRefusalTest`,
  `ble/GattServerEnrollmentTest` (the settings gate and the first request);
  `ca/TcgEnrollmentIssuerTest` (issuance over real Keystore keys).
- No test in this repository runs against a real TPM; the desktop side's own
  suite is the interoperability check.

## Related features

- [certificate-authority](../certificate-authority/architecture.md): the CA that issues the certificates.
- [trust-store-bootstrap](../trust-store-bootstrap/architecture.md): the TPM vendor roots behind `IDevIDVerifier`.
- [remote-key-access](../remote-key-access/architecture.md): the outbound request path the ceremony uses.
- [noise-pairing](../noise-pairing/architecture.md): the pairing that starts the ceremony and the refused `local.*` methods.
