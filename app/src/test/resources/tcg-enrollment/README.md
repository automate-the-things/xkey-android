# TCG enrollment wire fixtures

Pinned desktop release: go-xkey `v0.67.1-alpha`

These files are the JSON of the four `remote.*` TCG enrollment messages the
phone exchanges with the desktop (go-xkey `pkg/pairing/bridge_attestation.go`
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
leaves `ekCert` out. The desktop release pinned above answers this way, with
that message, and its error reply echoes the request's `generation`. The phone stops enrollment at that reply, sends no
further request, and records the refusal with the desktop's code and message,
which the device screen shows. `remote.getTCGCSRIDevID.result.without-ekCert.json`
stays as the shape of a success without `ekCert`: the phone parses it and then
refuses the package, because it carries no EK certificate.

Two suites read these files, one on each side:

- this repository's `protocol.TcgEnrollmentWireContractTest` (JVM): the phone
  parses every result file and the error file (to `ATTESTATION_UNSUPPORTED`,
  described with the desktop's code), builds every request file exactly from the inputs
  the test names, and its `ErrorCodes` match `error-codes.json`. The test also
  checks that the release named above equals the release it is pinned to.
  It pins the phone's messages to these files; it does not run the desktop.
- the desktop's `pkg/pairing/bridge_enrollment_interop_simulator_test.go`
  (go-xkey, at the release named above): it drives the desktop's enrollment
  handlers with these files against a software TPM.

The desktop keeps its own copy under `pkg/pairing/testdata/tcg-enrollment/`,
with a `SHA256SUMS`. At the release named above its JSON files are
byte-identical to the ones here, except that it does not have
`remote.getTCGCSRIDevID.error.attestation-unsupported.json` yet: only the
phone's test reads that file, and no desktop test checks the desktop against
it. A change to the desktop's wire format is a new release: change the line
above, the constant in the contract test and the files together.
