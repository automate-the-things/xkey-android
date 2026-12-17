# TCG enrollment wire fixtures

Pinned desktop release: `xkey/v0.66.0-alpha`

These files are the JSON of the four `remote.*` TCG enrollment messages the
phone exchanges with the desktop (go-xkms `xkey/pkg/pairing/bridge_attestation.go`
at the release above), and the enrollment error codes both sides share. Each
file is one message, named for its method and direction:

| File | Written by | Read by |
|------|------------|---------|
| `remote.getTCGCSRIDevID.request.json` | phone | desktop |
| `remote.getTCGCSRIDevID.result.json` | desktop | phone |
| `remote.getTCGCSRIDevID.error.attestation-unsupported.json` | desktop (a TPM with no EK certificate) | phone |
| `remote.getTCGCSRIDevID.result.without-ekCert.json` | none: a reply the phone refuses | phone |
| `remote.activateCredential.request.json` | phone | desktop |
| `remote.activateCredential.result.json` | desktop | phone |
| `remote.getAttestationQuote.request.json` | phone | desktop |
| `remote.getAttestationQuote.result.json` | desktop | phone |
| `remote.storeEnrollmentCerts.request.json` | phone | desktop |
| `remote.storeEnrollmentCerts.result.json` | desktop | phone |
| `remote.storeEnrollmentCerts.result.not-stored.json` | desktop (`stored = false`) | phone |
| `error-codes.json` | both | both |

Every byte field is standard base64 with padding, as Go's `encoding/json`
writes a `[]byte`; `pcrValues` is an object with decimal string keys, as Go
writes a `map[int][]byte`; an `omitempty` field the desktop leaves out is
absent. `error-codes.json` maps the phone's `ErrorCodes` names to their
JSON-RPC codes.

A TPM with no EK certificate cannot be challenged, so it cannot be enrolled.
For such a TPM the desktop answers `remote.getTCGCSRIDevID` with the JSON-RPC
error `-32010` (`ATTESTATION_UNSUPPORTED`), as
`remote.getTCGCSRIDevID.error.attestation-unsupported.json` shows (the whole
response, since an error has no `result`), and never with a success that
leaves `ekCert` out. That error reply is the contract from the desktop release
after the one pinned above. The phone stops enrollment at that reply, sends no
further request, and records the refusal with the desktop's code and message,
which the device screen shows. `remote.getTCGCSRIDevID.result.without-ekCert.json`
stays as the shape of a success without `ekCert`: the phone parses it and then
refuses the package, because it carries no EK certificate.

One suite reads these files today:

- this repository's `protocol.TcgEnrollmentWireContractTest` (JVM): the phone
  parses every result file and the error file (to `ATTESTATION_UNSUPPORTED`,
  described with the desktop's code), builds every request file exactly from the inputs
  the test names, and its `ErrorCodes` match `error-codes.json`. The test also
  checks that the release named above equals the release it is pinned to.
  It pins the phone's messages to these files; it does not run the desktop.

The proof of interoperability is planned, not built: the desktop's
integration suite is to pair over TCP with a software TPM and drive the
desktop's enrollment handlers with these requests and results. The desktop
repository has no reader for these files yet, and the row does not ship until
that suite runs green against the release named above. A change to the
desktop's wire format is a new release: change the line above, the constant
in the contract test and the files together.
