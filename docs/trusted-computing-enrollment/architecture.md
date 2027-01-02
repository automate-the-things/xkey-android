# Trusted computing enrollment architecture

> **Status: REFERENCE** · Scope: TCG enrollment with the phone as CA · Last verified: 2026-12-27
> How the phone, acting as the certificate authority of a freshly paired desktop, runs TCG IAK and IDevID enrollment against the desktop's TPM, how it refuses, and why the phone's own `local.*` TCG methods answer `NOT_APPLICABLE`.

## Summary

When a desktop pairs and trusted computing is on with this phone as its
certificate authority, the phone runs the single-pass IAK and IDevID
enrollment of TCG "TPM 2.0 Keys for Device Identity and Attestation". It asks
the desktop for its enrollment package, checks it, challenges the desktop's
TPM with credential activation, asks for a quote over a nonce it chose, checks
that the IDevID key is certified by the IAK, and only then issues a certificate
for each of the two keys from its own CA, hands them back and records the
desktop as enrolled with trust level `full-attestation`.

IAK and IDevID are the names of the two TPM keys. The certificates this phone
issues for them are local ones: a local attestation key (LAK) certificate for
the IAK and a local device identity (LDevID) certificate for the IDevID key. An
IDevID certificate is the one a maker issues. Profile names, message names and
stored fields keep `IAK` and `IDevID`.

Each check refuses by name. A refusal is written to the audit log and kept
beside the enrollment list, where the device's own screen shows it. A refused
desktop that is no longer paired is listed in Paired Devices with its refusal.
Nothing is issued before every check has passed.

The phone has no TPM, so it does not serve the mirror ceremony: the five
`local.*` TPM methods answer `NOT_APPLICABLE`.

## Where it lives

All paths are under `app/src/main/kotlin/com/automatethethings/xkey/`.

- `ble/TcgEnrollmentCeremony.kt`: `TcgEnrollmentCeremony.run(publicKeyHex,
  deviceName)` holds the seven steps. It talks to the desktop only through
  `EnrollmentRequester` (`suspend fun request(method, params): JSONObject`),
  and every request goes through one private function, `ask`.
- `ble/DesktopQuoteCheck.kt`: the request for a quote and the checks of the
  answer, used by the ceremony and by the later check.
- `protocol/AttestationHelper.kt`: `checkDesktop`, the later check.
- `ble/DesktopConnectionCheck.kt`: starts the later check when a desktop
  connects. `ble/XKeyGattService.kt` runs it while the service has its
  components.
- `ble/GattServer.kt`: `performPostPairingEnrollment` holds the settings gate
  and is the only production caller. It builds the ceremony with
  `sendRequestAndWaitForResponse(session, …)` as the requester and
  `isCurrent(session)` as the check that the desktop is still paired on the
  session it paired on. It runs as a request of that session after pairing is
  accepted; a failure is logged and does not break pairing unless the policy
  requires onboarding.
- `ca/EnrolledDeviceRepository.kt`: `enroll`, `recordRefusal` and the
  `EnrollmentRefusal` cases. One process-wide lock guards every
  read-modify-write, and device keys compare without regard to case.
  `refusalChanges` tells open screens to reload. Enrolling a device replaces
  its record and clears its refusal in one write. Removing a device removes
  both in one write. If the preferences cannot be read, or a stored list cannot
  be decoded, the change fails and nothing is written. The paired-device store
  treats its list the same way: a damaged list is an error, not an empty list,
  and no pairing or unpairing replaces it.
- `ui/EnrollmentRefusalLabel.kt`: the labels the screens show for the refusal
  cases.
- `ca/AndroidCA.kt`: `issueForPublicKey` with `CertificateProfile.TcgIAK` and
  `CertificateProfile.TcgIDevID`, and `getCABundle` for the chain.
- `ca/TcgDeviceIdentityName.kt`: the name of the desktop's TPM, built from its
  verified EK certificate, which both certificates carry (see
  [The issued certificates](#the-issued-certificates)).
- `truststore/IDevIDVerifier.kt`: checks the EK certificate against the trust
  store's TPM vendor roots (see
  [trust-store-bootstrap](../trust-store-bootstrap/architecture.md)). A stored
  certificate counts only when it is a CA that may sign certificates and is
  valid at the time of the check.
- `crypto/TcgCsrIDevID.kt`, `crypto/TpmMakeCredential.kt`,
  `crypto/TpmAttest.kt` (`TpmQuoteVerifier`, `TpmCertifyVerifier`),
  `crypto/TpmPublicArea.kt`: the TPM2 structures and checks.
- `protocol/Messages.kt`: the four `remote.*` request and result types,
  `MethodNames` and `ErrorCodes`.
- `protocol/Handler.kt`: `refuseTpmOnlyMethod`, the `local.*` refusal, and
  `requireOnboarded`, the policy's request gate.
- `settings/TrustedComputingSettings.kt`: `TrustedComputingSettingsData`.
- `settings/TrustedComputingPolicy.kt`: what each policy setting refuses.
- `ble/NewDevicePairingGate.kt`: `trustNewDevices` before the pairing prompt.

## The settings gate

`performPostPairingEnrollment` runs the ceremony only when all of these hold:

- a `TrustedComputingSettingsRepository` is configured and its
  `TrustedComputingSettingsData.enabled` is true (default false);
- `caSource` is `CertificateAuthoritySource.THIS_DEVICE` (default `NONE`).
  With `XKMS` the desktop enrolls against that server itself, and with `NONE`
  there is nothing to issue;
- an `AndroidCA` and an `EnrolledDeviceRepository` are configured.

Otherwise it logs and returns: nothing is asked, refused or recorded, unless
the policy below requires onboarding, in which case the desktop is refused.

The authority can change while the ceremony runs. So the ceremony reads the
settings again at three points and asks whether an xkms server is configured:
before it issues the first certificate (step 6), before it sends the two
certificates to the desktop and before it records the desktop (both step 7).
The first reading is made through `daysToIssueFor`, which also gives the number
of days both certificates are valid, or null when a server is configured: one
reading decides whether the phone issues and for how long. The two later ones
are made through `xkmsServerConfigured`. If a server is configured, the ceremony
ends with
`XkmsServerConfiguredException`: neither the enrollment list nor the paired
record gets an entry. At the first point nothing has been issued; at the second
the certificates are issued but not sent. Settings that cannot be read end the
ceremony too. Each of these is a failure of the ceremony: when the policy below
requires onboarding, the desktop is refused, with a reason that names the
configured server, and unpaired.

A failure acts only on the pairing the ceremony ran in. When the desktop was
unpaired and paired again in the meantime, the later pairing keeps its record
and gets no refusal; a refusal is then only written to the audit log.

## Policy

Three settings of `TrustedComputingSettingsData` are enforced while `enabled`
is true. `settings/TrustedComputingPolicy.kt` decides what each refuses. With
trusted computing disabled all three are ignored, whatever their values.

| Setting | Enforced in | Refusal |
|---------|-------------|---------|
| `trustNewDevices` = false | Before the pairing prompt, for a desktop the paired-device store does not know: `GattServer.handlePairingConfirmIfNeeded` (BLE) asks `NewDevicePairingGate.refuses`; the TCP and USB transports get the prompt wrapped by `NewDevicePairingGate.guarding` in `XKeyGattService`; a connection the phone opens (`BleClient`) to a desktop the paired-device store does not know asks the gate before it dials or writes anything. Only desktops already paired may connect: the trust store holds CA certificates only, and a desktop pairing for the first time presents none, so a new desktop cannot be pre-provisioned. | The pairing is answered `PAIRING_REJECTED` (BLE) or refused like a declined prompt (TCP, USB); a connection the phone opens fails. No prompt, no key material, no paired record, no ceremony. One `logPairingDenied` row with reason `new_devices_not_trusted`. |
| `requireTrustedIDevID` = true | `RequestHandler` dispatch, once per request, after the app lock and before the key gate, for every method except `RequestHandler.ONBOARDING_EXEMPT_METHODS` (the liveness check, capabilities, device attestation and the `local.*` TPM family, which pairing and the ceremony need). | Until the ceremony has completed for the desktop (its paired record holds the LDevID certificate the ceremony issued, at trust level `full-attestation`), each such request is answered `DEVICE_ATTESTATION_REQUIRED`, with one `logDeviceEnrollmentRefused` row, case `requireTrustedIDevID`. |
| `requireFullAttestation` = true | The same gate, and the ceremony (`TcgEnrollmentCeremony` with `onboardingRequired`, set by `performPostPairingEnrollment`). | As above, with case `requireFullAttestation`. Any failure of the ceremony also refuses and unpairs the desktop, which ends its session. A refusal the ceremony decides is recorded, then the desktop is unpaired. After any other failure the enrolled record, if one was written, is removed first, then the refusal is audited and recorded once as `ActivationUnsupported` ("the enrollment ceremony did not complete"), then the desktop is unpaired, also when the refusal cannot be stored. A step that fails is logged and does not stop the next one. The ceremony still ends with its original error. When the desktop was unpaired and paired again meanwhile, the later pairing stays and the refusal is only audited; an enrolled record is removed only when it is the one of the pairing the ceremony ran in. When the ceremony cannot run at all (`caSource` is not `THIS_DEVICE`, or no CA is configured), the desktop is refused and unpaired the same way. |

Either requirement makes the ceremony's failure handling apply; the request
gate names `requireTrustedIDevID` when both are on. Settings that cannot be
read refuse: a first-time pairing with reason
`trusted_computing_settings_unreadable`, and a request with case
`trustedComputingSettingsUnreadable`.

The connection this phone opens to a desktop is gated the same way: `BleClient.connect` asks `NewDevicePairingGate.refuses` (through `refusesFirstTimePairing`) before it dials or writes anything when the desktop's pinned key is absent or not in the paired-device store, and a refusal throws `BleClientException` with one `logPairingDenied` row.

## The ceremony

The phone sends four requests to the desktop. In this protocol the namespace
names the enrollee, so the requests are `remote.*`: the desktop is enrolled.

| Step | What happens | Request |
|------|--------------|---------|
| 1 | Ask for the enrollment package: the TCG-CSR-IDEVID, the IAK and IDevID public areas, and the EK certificate. | `remote.getTCGCSRIDevID` |
| 2 | Verify the package: the CSR parses and has the two structure versions the phone reads (0x01000100 for the request, 0x00000100 for its content); the IAK and IDevID public areas beside it equal the ones inside it; its self-signature verifies; the EK certificate is present, the copies inside and beside the CSR agree when both are sent, it parses, is in date, and `IDevIDVerifier` returns `Trusted`. Then build the TPM's name from that certificate, which needs its TPM manufacturer, authority key identifier and positive serial number. Last, the PCR bank of the IAK's name algorithm must be allowed (see [The PCR bank of the quote](#the-pcr-bank-of-the-quote)); if it is not, the desktop is refused and its TPM is asked nothing. | none |
| 3 | Credential activation: a random secret is wrapped to the endorsement key and bound to the IAK's Name with `TpmMakeCredential.make`, under the profile `TpmMakeCredential.ekProfile` takes from the EK certificate's key (RSA 2048 and ECC P-256: SHA-256, AES-128; RSA 3072, RSA 4096 and ECC P-384: SHA-384, AES-256; ECC P-521: SHA-512, AES-256), with RSA-OAEP for an RSA EK and ECDH plus KDFe for an ECC EK; the desktop must return exactly that secret. | `remote.activateCredential` |
| 4 | Quote: a fresh 32-byte random nonce, PCRs 0 to 7, in the PCR bank of the IAK's name algorithm. That bank is checked again directly before the request, because the policy can have changed since step 2; if it is no longer allowed, the desktop is refused and not asked for a quote. The quote must echo the nonce, carry every requested PCR, name the IAK as its signer and verify under the IAK (`TpmQuoteVerifier`; see [The signer's name](#the-signers-name)). | `remote.getAttestationQuote` |
| 5 | The IDevID must be certified by the IAK: the certify structure in the CSR is checked with `TpmCertifyVerifier`. It must name the IAK as its signer, as in step 4, and the IDevID as the certified object. | none |
| 6 | If no xkms server is configured by now (see [The settings gate](#the-settings-gate)) and the desktop is still paired on its session, issue the LAK certificate for the IAK and the LDevID certificate for the IDevID key, each with its own profile and both with the one name of step 2 and the same number of days (see [The issued certificates](#the-issued-certificates)). | none |
| 7 | If there is still no xkms server configured, hand both certificates and the CA bundle back. Then, if there is still no xkms server configured and the desktop is still paired, record it with `enroll` (EK fingerprint and certificate, both issued certificates, the IAK's public area, the number of the pairing the ceremony ran in, the quote, its signature and PCR values) and update the paired device with `updateDeviceIDevID`: its LDevID certificate and, in the same write, the check of the quote (see [The recorded check](#the-recorded-check)). | `remote.storeEnrollmentCerts` |

Activation (step 3) is what gives the EK certificate meaning: everything else
in the package is public. The quote (step 4) shows the IAK signs this TPM's
current state now. Certification (step 5) is what ties the IDevID to the same
TPM; the CSR's self-signature alone only shows that someone holds the IDevID
private key, which a software key satisfies.

### The PCR bank of the quote

The enterprise policy can limit the banks with `allowed_pcr_banks` (see
[Allowed PCR banks](../enterprise-policy/architecture.md#allowed-pcr-banks)).
Without a policy, or without that field, SHA-256, SHA-384 and SHA-512 are
allowed. SHA-1 never is. A policy that cannot be read allows no bank.

One function, `DesktopQuoteCheck.refusalBeforeAsking`, decides it for the
ceremony and for every later check. It reads the policy each time:

- In the ceremony, after the package is verified and before the credential
  challenge of step 3 is built. The bank is a property of the IAK, which the
  package holds, so an activation that could not lead to an enrollment is never
  asked for.
- In the ceremony and in every later check, directly before the desktop is
  asked for the quote. This finds a policy that changed during the activation.

Both places in the ceremony refuse with the same case and text: `QuoteInvalid`
for a bank that is not allowed, and `MalformedPackage` for an IAK whose name
algorithm has no PCR bank.

A desktop that is refused has to create an IAK with another name algorithm and
enroll again, or the policy has to allow its bank.

### The issued certificates

Both certificates follow TCG "TPM 2.0 Keys for Device Identity and
Attestation", Version 1.1 (23 April 2025), section 8, so that a verifier can
tell which TPM they belong to and which of the two kinds each one is.

The subjectAltName, not critical, has two `otherName` entries, the same in both
certificates:

| Entry | Value |
|-------|-------|
| hardwareModuleName 1.3.6.1.5.5.7.8.4 (RFC 4108) | `hwType` 2.23.133.1.2 (a TPM 2.0); `hwSerialNum`: the TPM manufacturer, the EK certificate's authority key identifier and its serial number, joined with colons, for example `id:49465800:0A1BCD00EF:1234` |
| permanentIdentifier 1.3.6.1.5.5.7.8.3 (RFC 4043) | the SHA-256 digest of the EK certificate in lower-case hexadecimal, assigner 2.23.133.12.1 |

The manufacturer is the attribute 2.23.133.2.1 of the EK certificate. It is
looked for in the subject, then in the subjectDirectoryAttributes, then in a
directory name of the subjectAltName. The hexadecimal digits of `hwSerialNum`
are upper-case, two for each byte, and the serial number has no leading zero
byte.

| | LAK certificate (`TcgIAK`) | LDevID certificate (`TcgIDevID`) |
|---|-----|--------|
| Certificate policies, not critical, without qualifiers | 2.23.133.11.1.1 (verified TPM residency), 2.23.133.11.1.3 | 2.23.133.11.1.1 (verified TPM residency), 2.23.133.11.1.2 |
| Key usage | `digitalSignature` | `digitalSignature` |
| Extended key usage | none | client authentication |

`TcgDeviceIdentityName` takes the EK certificate that step 2 has verified and
nothing else. The name the desktop gives itself appears only in the subject. A
certificate issued before this form is not rewritten: the desktop keeps its
pairing, and its next enrollment issues the new form.

Both certificates are valid for the same number of days,
`TrustedComputingSettingsData.tpmCertificateDays`. The ceremony reads it once,
before it issues the first one. The default is 365. The user can set another
whole number of days, and the policy field `phone_tpm_certificate_validity`
replaces the user's value, whether it is longer or shorter. A policy that cannot
be read keeps the user's value up to 365 days and lowers a longer one to 365.
Validity that reaches past the end of the CA certificate that signs is cut to
that end. There is no setting for a certificate without an end.

A change applies to certificates issued after it. Certificates already issued,
and the end dates stored for them, stay as they are. A certificate is renewed by
a new enrollment, which issues both again; there is no renewal protocol.

### The signer's name

A TPM writes the Qualified Name of the signing key into a quote and into a
certify structure (`qualifiedSigner`), not the key's plain Name. The Name covers
only the key's public area. The Qualified Name also covers where the key sits in
the TPM: it is the digest of the parent's Qualified Name and the key's Name. The
parent of a primary key is its hierarchy.

Both verifiers compare the field with
`TpmPublicArea.endorsementQualifiedName`: the Qualified Name of the IAK as a
primary key of the endorsement hierarchy, which is where the TCG template puts
it and where the desktop creates it. No other place is accepted. A structure
that carries the plain Name, the Qualified Name under another hierarchy or that
of another key is refused. The phone cannot work out the Qualified Name of an
IAK below another key, because it does not have the parent's.

The certified object's Name in a certify structure is a plain Name, and is
compared as one.

## The recorded check

A completed ceremony records a check for the desktop in its paired record
(`PairedDeviceData`): the time at which this phone verified the quote as
`lastAttestationTime`, and `tpm` as `securityLevel`. It records no boot hash and
leaves `bootStateVerified` false: the quote shows the TPM's PCR values, and this
phone has nothing to compare them with. A ceremony that fails at any step, also
after the quote, records no check and leaves an earlier one as it was.

A later check that verifies records the same (see
[The later check](#the-later-check)). Nothing else records a check. A later
check whose answer is rejected removes the recorded one and stores the rejection
in its place: its time (`lastRejectedCheckTime`) and the start of its reason
(`lastRejectedCheckReason`). The next check that verifies, or a completed
ceremony, removes the rejection.

The paired record is the only place that holds a check or a rejection. The
enrolled record holds what the ceremony proved, and a later check writes nothing
there. The result of a later check counts only when it is on disk. If the write
of a verified check fails, the record is put back as it was. If the write of a
rejection fails, the earlier check still does not come back while the app runs.
A rejection is kept over a restart of the app once its write has reached the
disk.

Each stored check carries the version of the rule it was recorded under
(`attestationVersion`). When a record with no version or an older one is loaded,
its check time, boot hash, boot state and security level are dropped; the
pairing, its settings, the reconnect fingerprint and a stored rejection are
kept.

Two settings use the check: `requireAttestationForKeyUse`, off by default, and
`requireAttestationForKeyAttestation`, on by default. Each is set per desktop,
on its detail screen, as is the accepted age of a check: the number of minutes
it stays recent (`attestationGracePeriodMinutes`, 5 by default).
`PairedDeviceData.hasCheckWithinAcceptedAge` is the one place that compares a
check with it; the request gate, the badge in Paired Devices and the remaining
time on the detail screen all ask it. A check dated later than now, as after the
phone's clock was set back, is not within any accepted age.

The last entry of the accepted-age list, "Fresh check at every operation"
(`freshCheckForEveryOperation`, off by default), makes no recorded check recent
enough for an operation. The minutes stay stored under it, and the badge and the
remaining time still follow them. Choosing a number of minutes turns it off.

With a setting on, a request it covers is served when the recorded check is
within the accepted age and no fresh check is chosen. Otherwise the phone makes
a check at that moment, where it can (see
[A check at an operation](#a-check-at-an-operation)), and refuses the request
with `DEVICE_ATTESTATION_REQUIRED` unless that check verifies. The ceremony runs
once, right after a pairing over BLE. A desktop with no completed ceremony
cannot be checked, so it cannot meet a setting that requires a check.

## The later check

"Re-attest Now" on a desktop's detail screen checks an enrolled desktop again,
and so does an operation that needs a newer check than the recorded one (see
[A check at an operation](#a-check-at-an-operation)). A new connection of a
desktop whose recorded check is too old starts one too (see
[A check when a desktop connects](#a-check-when-a-desktop-connects)); a timer
never does. `AttestationHelper.checkDesktop`
(`protocol/AttestationHelper.kt`) is the one entry point, for a desktop that is
connected and for a session the phone opens
(see [phone-initiated-pairing](../phone-initiated-pairing/architecture.md)).

It sends the desktop one request, `remote.getAttestationQuote`, and only when all
of these hold:

- the desktop is paired, and no server is configured as the certificate
  authority. A server is configured when `caSource` is `XKMS` and its address is
  set, also with trusted computing switched off
  (`TrustedComputingSettingsData.xkmsServerConfigured`);
- the desktop completed a ceremony in its current pairing, and the IAK's public
  area is stored with it. The ceremony is complete when the paired record is at
  trust level `full-attestation` and holds the same LDevID certificate as the
  enrolled record: the ceremony writes the paired record last;
- that public area parses, and its key is the one in the stored LAK certificate;
- the PCR bank of that key is allowed (see
  [The PCR bank of the quote](#the-pcr-bank-of-the-quote)).

If one of the first three does not hold, the desktop is asked nothing, the
recorded check stays as it is and the screen shows which one it is. These are the
phone's own records, so the screen asks `AttestationHelper.refusalFor` before it
looks for a session: the reason is shown with no connection and no instructions
for making one.
`checkDesktop` looks again before it asks the desktop. If a record cannot be
read, the outcome is `Failure`, not a missing pairing or enrollment. A desktop
enrolled without a stored public area has to enroll again: unpair it, then pair
it again over Bluetooth.

A bank that is not allowed is different. The desktop is asked nothing either,
but the outcome is a rejected quote: the recorded check is removed and the reason
is stored. `refusalFor` does not look at the bank, so the screen shows this
reason only after a check.

The request and the checks of the answer are those of step 4 of the ceremony,
with a new nonce each time; both use `ble/DesktopQuoteCheck.kt`. There are three
outcomes:

| Outcome | When | What is stored |
|---------|------|----------------|
| `Verified` | The quote passes every check of step 4 under the enrolled IAK. | The time and `tpm` in the paired record, as after a ceremony. An earlier rejection is removed. |
| `NotVerified` | The answer does not parse, has a `result` that is not an object, echoes another nonce, omits a requested PCR or fails verification; or the desktop's PCR bank is not allowed; or nothing was asked, for one of the other reasons above. | An answer that was received and rejected, and a bank that is not allowed, remove the recorded check, so no request is served on it any more, and store the time and the reason of the rejection. With nothing asked for another reason, nothing changes. |
| `Failure` | The desktop answers an error or does not answer, the connection is lost, or a store of this phone cannot be read or written. An answer that names no request counts as no answer. | Nothing changes, except that a rejection whose write failed still ends the earlier check while the app runs. |

A result is stored only for the enrollment it was made under. While the check is
written, the stored public area, the stored LAK certificate and the pairing
number are compared with those the desktop was asked under. A new ceremony
issues a new certificate, so it is noticed also when the desktop enrolls the
same key again. If the desktop was unpaired, paired again or
enrolled again in the meantime, nothing is stored and the outcome is
`NotVerified`.

### A check at an operation

The request gate in `protocol/Handler.kt` asks for a check when a setting covers
the request and the recorded check does not serve it: none is recorded for this
pairing, it is older than the accepted age, it is dated later than now, or a
fresh check is chosen. The check comes before the user is asked to approve the
request. Each operation makes at most one.

The check works the same over Bluetooth, TCP and USB. Its request goes out on
the connection the operation came on. `GattServer`, and `StreamPairingSession`
for TCP and USB, give each request they serve a function that makes the check on
their own session (`RequestHandler.servedConnection`); the gate looks up no
session. The operation waits for the outcome, up to the 30 seconds of any
request to the desktop:

| Outcome | The operation |
|---------|---------------|
| `Verified` | is served |
| `NotVerified` | is refused with `DEVICE_ATTESTATION_REQUIRED` |
| `Failure` | is refused with `DEVICE_ATTESTATION_REQUIRED` |

What is stored is what the table above says. If the desktop is unpaired or its
connection ends while the operation waits, the operation ends with no answer and
uses no key.

Operations of one desktop that need a check at the same time share one
(`protocol/RunningDesktopChecks.kt`). The first starts it, on its own
connection, and those that come while it runs wait for its outcome, whichever
connection they came on. "Re-attest Now" on the desktop's session shares it
too, and so does the check made when the desktop connects. One that stops
waiting does not end the check for the others; it ends when
nobody waits for it any more. A check whose connection ends has failed for all
who wait, and the next operation starts its own. With a fresh check chosen,
nothing is shared: every operation makes its own check, and so do
"Re-attest Now" and the check made when the desktop connects.

With a server configured, or for a desktop that did not enroll in this pairing,
nothing is asked and the operation is refused. A recorded check within the
accepted age serves a covered operation also with a server configured.

### A check when a desktop connects

When the session of a paired desktop becomes the active one, over Bluetooth, TCP
or USB, `ble/DesktopConnectionCheck.kt` checks it in the background if its
recorded check is not within the accepted age, or if none is recorded. Its first
operation then usually finds a recent check. The desktop asked is the peer
confirmed on that session's own connection. What `checkDesktop` requires holds
here too: with no completed ceremony in this pairing, or with a server
configured, the desktop is asked nothing. The two settings that require a check
play no part: the check is made with both off as well. A desktop whose PCR bank
is not allowed is asked nothing too, and that counts as a rejected quote.

The check does not hold up the connection, and no outcome ends it. An operation
that needs a check while this one runs waits for it, and the desktop gets one
request for both.

Each connection is checked at most once to an outcome, and a connection for
which no check was due is not looked at again. A desktop that stays connected is
asked again only by an operation or by "Re-attest Now". There is no retry. The
wait for the check is cancelled when the connection ends, when another transport
becomes the active one, and when the service stops. The check then ends too,
unless an operation waits for it as well. A check that was cancelled has no
outcome, so its connection is checked when it becomes the active one again.

What is stored is what the table under [The later check](#the-later-check) says,
and the screens show what is stored, whatever started the check (see
[Refusals](#refusals) for the labels):

| Outcome | What the screens show |
|---------|-----------------------|
| `Verified` | A check within the accepted age. An earlier rejection is no longer shown. |
| `NotVerified`, the quote was rejected or its PCR bank is not allowed | The detail screen says "NOT VERIFIED" in the certificate badge and "Not verified:" with the stored reason in the trust level row. Paired Devices no longer shows "Verified by this phone". The recorded check is gone, so both screens show the age of the check as never. An operation that needs a check asks for a new one and is refused unless that verifies. |
| `NotVerified`, nothing was asked for another reason | What they showed before. |
| `Failure` | What they showed before: the earlier check as expired, or that there is none, and an earlier rejection with its reason. The failure itself is only in the log. If the failure is that a rejection could not be written, the rejection is shown as in the row above while the app runs. |

## The desktop counterpart and interoperability

The desktop side of the ceremony is go-xkey release `v0.67.1-alpha`: its
handlers in `pkg/pairing/bridge_attestation.go` (in go-xkey) answer the four
`remote.*` requests from the desktop's TPM. The shapes of the four requests
and results, and the enrollment error codes, are those of that release.

They are kept as fixture files in this repository, under
`app/src/test/resources/tcg-enrollment/`: one file per message, named for its
method and direction (for example `remote.activateCredential.request.json`
and `remote.activateCredential.result.json`), two result variants for the
desktop's `omitempty` cases (`remote.getTCGCSRIDevID.result.without-ekCert.json`,
`remote.storeEnrollmentCerts.result.not-stored.json`), the desktop's error
reply for a TPM with no EK certificate
(`remote.getTCGCSRIDevID.error.attestation-unsupported.json`), and
`error-codes.json`. The `README.md` beside them names the desktop release they
are pinned to.

`remote.getTCGCSRIDevID.result.json` is a real message, which the desktop's code
at that release made with a software TPM; the `README.md` says how. It holds
public material only, and its EK certificate chains to no root.

Two suites use the files, one on each side:

- this repository's `protocol.TcgEnrollmentWireContractTest` (JVM, in CI): the
  phone parses every result file and the error file, builds every request file
  exactly, its `ErrorCodes` match `error-codes.json`, and the release the
  README names equals the release the test is pinned to. The real request is
  parsed and its self-signature verified. It pins the phone's
  messages to the files; it does not run the desktop.
- the desktop's software-TPM suite in go-xkey `v0.67.1-alpha`
  (`pkg/pairing`): it drives the desktop's enrollment handlers with its own
  copy of these files, and `TestBridge_TCGEnrollmentInterop_PairedOverTCP`
  drives the enrollment over a TCP pairing. The copy does not have the error
  file yet, so no desktop test checks that file, and until the desktop's next
  release its `remote.getTCGCSRIDevID.result.json` differs from the one here: it
  still has placeholder bytes.

Neither suite runs a hardware TPM. The row ships only with the desktop's suite
green against the release the README names. A desktop release that changes the
wire changes the README's release line, the test's constant and the fixtures
together.

## Refusals

A refusal ends the ceremony through `refuseEnrollment`. It writes the audit
event `logDeviceEnrollmentRefused` with the case name and detail, then records
an `EnrollmentRefusalRecord` with `recordRefusal`, which replaces any earlier
refusal for the same desktop. If the record cannot be stored, the failure is
logged and enrollment still ends with the refusal. The audit log then holds the
only copy of the reason. The detail never
carries certificate or reply bytes.

The device detail screen (`ui/DeviceDetailActivity.kt`) shows the record of a
paired desktop. A refused desktop that is no longer paired is listed in Paired
Devices (`ui/PairedDevicesActivity.kt`) below the paired ones, with its name,
the refusal case and a Dismiss button that clears the record. Tapping the
entry shows the case and the detail in a dialog, and the detail screen closes after it.

Both screens update while they are open. A desktop that is refused and
unpaired while its detail screen is open shows the refusal there, and the
screen closes when the dialog is dismissed. The Dismiss button clears only the
refusal it was shown with, never a newer one.

Neither screen takes a store that cannot be read for an empty one. If the
refusals cannot be read, the detail screen says so in the refusal row, or in a
dialog when the device is not paired. Paired Devices says so in a line and
keeps the refusals it last read. A Dismiss that fails keeps the entry and shows
the same line. If the paired record cannot be read, the detail screen says that
the device may still be paired and turns its settings off. If unpairing from
this screen fails, the screen stays open and shows the same message.

Both screens show "Verified by this phone" for a desktop only when this phone's
own ceremony has completed for it, the certificate the phone issued is in date
and no rejected check is stored for it (`ui/DesktopTrustLabel.kt`). The detail
screen shows it in the certificate badge and in the trust level row; once that certificate is out of date the badge
says "EXPIRED" and the row "Certificate expired". With a rejected check stored
the badge says "NOT VERIFIED" and the row gives the reason, also after the app
was closed and opened. A stored certificate with any
other trust level is "NOT VERIFIED", with the stored value in the trust level
row. The paired list shows the text in the desktop's row, and nothing in its
place when it does not apply.

This is separate from how recent the recorded check is, which the screens show
as never, expired or current, with the time as "Last Checked" on the detail
screen. Neither screen shows a boot state. After "Re-attest Now" the detail
screen shows the outcome of [the later check](#the-later-check): verified by this
phone, with the time; not verified, with the reason; or that the check could not
be made, with the reason.

The word "attested" is kept for a desktop that an xkms server has judged. The
phone does not show such a result yet, so neither screen calls a desktop
attested. The labels change nothing that is stored or enforced.

| Case (audit name) | Recorded when |
|-------------------|---------------|
| `MalformedPackage` (`malformed-package`) | Step 1 reply does not parse (for example a missing `csr`); the CSR does not parse, or it or its content has another structure version; a public area beside the CSR differs from the one inside it; the CSR self-signature fails; an EK certificate copy does not parse or the two copies disagree; the IAK's name algorithm has no PCR bank, and no activation was asked for. |
| `UntrustedEndorsement` (`untrusted-endorsement`) | No EK certificate; it is not currently valid; no `IDevIDVerifier` is configured; the verifier answers self-signed, untrusted, no certificate or error; it is trusted but has no TPM manufacturer of the form `id:` and eight hexadecimal digits, no authority key identifier or no positive serial number. |
| `ActivationUnsupported` (`activation-unsupported`) | The desktop answers an error, or gives no answer, at step 1, 3, 4 or 7; the step 3 or step 7 reply does not parse; the desktop answers `stored = false` at step 7; the IAK's PCR bank has passed the check in step 2, and the EK's key is outside the EK templates or the challenge cannot be built for another reason; with onboarding required, the ceremony fails any other way or cannot run (see Policy). |
| `ActivationMismatch` (`activation-mismatch`) | The desktop returns a different secret at step 3: it does not hold the endorsement key it presented. |
| `QuoteInvalid` (`quote-invalid`) | The step 4 reply does not parse; the quote echoes another nonce, carries no PCR values, omits a requested PCR, or fails verification; or the IAK's PCR bank is not allowed. In a refusal for the PCR bank, and only in that one, no quote was asked for, and no activation was asked for either unless the policy changed after the check in step 2. |
| `SigningKeyNotCertified` (`signing-key-not-certified`) | Step 5: the IDevID is not certified by the IAK. |

A desktop error answer or a missing reply reaches `ask` as a
`ProtocolException`. The detail then names the method, the desktop's code (for
example `ATTESTATION_UNSUPPORTED`, -32010, for a desktop with no usable TPM or
EK certificate) and at most 200 characters of the desktop's message. Code
-32010 is followed by "(attestation unsupported)", whatever the desktop's own
message is. A desktop
with no TPM therefore leaves a recorded `ActivationUnsupported` refusal with
the desktop's reason.

At step 7 the certificates have already been issued. An error answer or an
unparseable reply there (including a missing or non-boolean `stored`) is a
fault, not an answer: it is refused with `ActivationUnsupported`, and nothing
is enrolled. A well-formed reply carrying `stored = false` is refused the same
way: the desktop has not provisioned the certificates, so it is not enrolled
and its paired record gets no LDevID certificate.

### What escapes unrecorded

Unless the policy requires onboarding (then each is a refusal, see Policy),
these end the ceremony with no refusal record and no audit refusal event:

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
  (an RSA key of a size other than 2048, 3072 and 4096 bits, or a curve other
  than P-256, P-384 and P-521) is refused with `ActivationUnsupported` before
  any challenge is sent, but only when the check of the IAK's PCR bank in step 2
  has passed. That check comes first: when it fails, the desktop is refused for
  the bank, whatever its endorsement key is (see
  [The PCR bank of the quote](#the-pcr-bank-of-the-quote)).
- A TCG-CSR-IDEVID with another structure version than the two in step 2 is
  refused with `MalformedPackage` before any challenge is sent, and the detail
  names the version found. The version is checked before the fields behind it
  are read, because another version may lay them out differently.
- The five `local.*` TPM methods answer `NOT_APPLICABLE` (-32036): the phone
  does not implement them, because it has no TPM. This is the decided
  outcome, not a gap.
- The ceremony runs only for BLE pairings. With a requirement on, a desktop
  paired over TCP or USB stays paired, but it is served only the exempt
  methods (the liveness check, capabilities, device attestation and the
  `local.*` TPM family) until it has completed the ceremony.
- A desktop has to answer `remote.getAttestationQuote` while its own operation
  waits. If it does not, the operation is refused when the request times out.
- The phone follows one desktop session at a time, in the order Bluetooth, TCP,
  USB. A desktop that connects while a session on an earlier transport is active
  is checked only when its own session becomes the active one. A check made at a
  connection is given up when another transport takes over, unless an operation
  waits for it. The operations of such a desktop still ask for their own check.
- `trustNewDevices` = false means only desktops already paired may connect.
  There is no way to admit a new desktop with the setting off: the trust
  store holds CA certificates only, and a first-time desktop presents none.
- With `caSource` = `XKMS` and a requirement on (the `STRICT` preset), the
  phone cannot onboard any desktop: each is refused and unpaired after pairing.
- Event logs are not checked: `initialEventLog` is recorded as null.
- Enrollment against an xkms server (`CertificateAuthoritySource.XKMS`) is out
  of scope; the phone does not run the ceremony then.
- The phone side is proven against a software TPM fixture and the pinned wire
  fixtures; the desktop's handlers are run by the desktop's own suite in
  go-xkey `v0.67.1-alpha`, with its own software TPM. Neither the phone's
  tests nor that suite runs a hardware TPM: the check is not proven against a
  real TPM (#459).
- A desktop whose IAK is not a primary key of the endorsement hierarchy is
  refused: with `QuoteInvalid` in the ceremony, and as not verified in the later
  check.

## Tests

Unit tests (JVM, `app/src/test`), run in CI:

- `ble.TcgEnrollmentCeremonyTest`: the whole ceremony against `SoftwareTpm`,
  at least one refusal of every case (more of `UntrustedEndorsement` in
  `ble.GattServerEndorsementVerifierTest`), desktop error answers and missing
  replies, the step 7 cases, unpairing during the ceremony, an xkms server
  configured before issuing, before sending and before recording, settings that
  cannot be read, a failed ceremony with onboarding required, a failure after
  the desktop was unpaired or paired again, and an enrolled record, a refusal
  or an unpairing that cannot be written. It also covers the TPM's name in both
  certificates, an EK certificate that cannot give one refused before any
  challenge, and the allowed PCR banks: each bank with no policy; a bank the
  policy does not list, SHA-1 under every policy, a policy that cannot be read
  and an IAK with no PCR bank, each refused before the activation; a bank that is
  not allowed together with a trusted endorsement key that is too small, refused
  for the bank; and a policy that changes between the activation and the quote.
- `policy.PolicyPayloadTest` and `enterprise.EnterprisePolicyGateTest`: the field
  `allowed_pcr_banks`, each value it refuses, and the banks each policy allows.
- `ca.TcgDeviceIdentityNameTest`: the name from EK certificates of each form,
  and the forms it refuses.
- `ca.TcgIdentityPairTest`: a check of the two certificates written from the
  rules above, on certificates `AndroidCA` signed: the pair of one TPM, its
  policies exchanged, and a pair of two TPMs.
- `settings.TrustedComputingPolicyTest`: what each policy setting refuses and
  allows, and that trusted computing off ignores them.
- `ble.NewDevicePairingGateTest`: `trustNewDevices` before the pairing prompt.
- `ble.BleClientNewDeviceGateTest`: the gate on the phone's outgoing BLE
  pairing; a pinned desktop in the paired-device store is never put to it.
- `ble.BleClientNewDevicePairingTest`: `trustNewDevices` on the connection the
  phone opens.
- `ble.GattServerReconnectTest`: the BLE first-time pairing refusal and the
  refusal and unpairing of a desktop that cannot be onboarded.
- `ble.GattServerTrustedComputingTest`: the gate on a first-time BLE
  `pairing.confirm`, a desktop that cannot be onboarded under a
  requirement refused and unpaired, and nothing issued with an xkms server
  selected before the ceremony or configured while it runs, or to a desktop whose
  PCR bank the policy does not allow, which is asked for no activation.
- `transport.StreamPairingConfirmTest`: the gate in front of the TCP and USB
  pairing prompt; a desktop already paired is never put to it.
- `protocol.KeyUseHandlerTest`: the request gate for `requireTrustedIDevID`
  and `requireFullAttestation`: every method but the exempt ones refused
  before its handler, an unpaired or unauthenticated peer, an unreadable
  store and unreadable settings. Also the gate for the two settings per desktop:
  the accepted age, the check at an operation with each outcome, operations
  that share a check or make their own, and a connection that can make none.
- `protocol.RunningDesktopChecksTest`: who shares a running check, and when it
  ends.
- `ble.GattServerDesktopCheckTest`: the check at an operation over a BLE
  session with a simulated desktop: when the desktop is asked and when not, each
  outcome, a PCR bank the policy does not allow, and an unpairing while the check
  waits.
- `transport.StreamDesktopCheckTest`: the check at an operation over the kind of
  session TCP and USB both use: when the desktop is asked and when not, each
  outcome, no answer in time, two connections that share one check, and the end
  of the connection a check runs on.
- `ble.DesktopConnectionCheckTest`: the check when a desktop connects: when the
  desktop is asked and when not, once for each connection, what cancels it, an
  operation that waits for it, and that no failure ends the observer.
- `settings.PairedDeviceDataTest`: the accepted age, and how the choice of a
  fresh check is stored.
- `protocol.TcgEnrollmentWireContractTest`: the four requests and results and
  the enrollment error codes against the fixture files in
  `app/src/test/resources/tcg-enrollment/`, and the fixtures' pinned desktop
  release against the test's `DESKTOP_RELEASE`. Also the real request of a
  software TPM: its versions, keys, EK certificate and self-signature, and its
  refusal with a changed byte or another version.
- `crypto.SoftwareTpmTest`: the test TPM fixture itself.
- `crypto.TpmMakeCredentialTest`: the credential challenge, recovered by
  `SoftwareTpm.activateCredential`.
- `crypto.TpmAttestTest` and `crypto.TpmCertifyVerifierTest`: the two verifiers,
  with known answers for the Qualified Name, and the plain Name, other
  hierarchies and other keys refused.
- `protocol.AttestationHelperTest`: the later check: what is asked and stored for
  each outcome, the refusals from the phone's own records, stores that cannot be
  read or written, and a new pairing or enrollment during the check. Also the
  allowed PCR banks, as for the ceremony, and a policy changed between two
  checks.
- `ble.DesktopCheckServiceTest`: the later check of a connected desktop, with an
  answer that is not an object, "Re-attest Now" sharing a check with an
  operation, a PCR bank the policy does not allow, and the service running the
  check when a desktop connects.
- `ui.DesktopTrustLabelTest` and `ui.DesktopTrustScreensTest`: what the screens
  show for each outcome, also when they are opened again, and what the
  accepted-age list stores.
- `protocol.HandlerTpmOnlyRefusalTest`: the five `local.*` methods answer
  `NOT_APPLICABLE`.
- `ble.GattServerEndorsementVerifierTest`: how the ceremony's
  `verifyEndorsementKey` answers a trusted, an untrusted and a self-signed
  chain, a check that fails and a missing `IDevIDVerifier`.
- `ca.EnrolledDeviceRepositoryRefusalTest`: concurrent writes keep every
  record, dismissing an older refusal keeps a newer one, keys match in any
  case, the change flow moves only when a refusal is recorded or cleared, an
  enrollment and a removal store both lists in one write, nothing is written
  over refusals that cannot be read, and of two entries for one device the last
  counts.
- `ui.PairedDevicesRefusalUiTest`: the refused, unpaired desktops listed in
  Paired Devices, Dismiss, and refusals that cannot be read.
- `ui.DeviceDetailRefusalAfterUnpairUiTest`: the device detail screen of a
  refused desktop that is no longer paired, and of a device whose record or
  refusal cannot be read.

```
./gradlew :app:testDebugUnitTest --tests '*TcgEnrollmentCeremonyTest' \
  --tests '*TcgEnrollmentWireContractTest' --tests '*SoftwareTpmTest' \
  --tests '*TpmMakeCredentialTest' --tests '*HandlerTpmOnlyRefusalTest' \
  --tests '*GattServerEndorsementVerifierTest'
```

Instrumented tests (`app/src/androidTest`, `make integration-test` on a device
or emulator; no CI job runs them):

- `ble.GattServerTcgEnrollmentTest` and `ble.GattServerEnrollmentTest`: the
  settings gate and the first request.
- `ble.GattServerEnrollmentRefusalTest`: how a refusal is audited and recorded.
- `ca.TcgEnrollmentIssuerTest`: issuance over real Keystore keys.
