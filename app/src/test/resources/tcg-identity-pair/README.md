# The two certificates of one TPM, checked by go-xkms

Certificates that `AndroidCA` issued for the two keys of one software TPM, and
what go-xkms's own check of a device identity certificate says about them.
`TcgIdentityPairVectorTest` reads them. It also compares them with what
`AndroidCA` issues now, so a change of the form fails until the files are made
again and put to go-xkms's check again.

All files are public certificates, one PEM block each. The private keys existed
only in the memory of the test run that made the files.

| File | What it is | SHA-256 of the file |
| --- | --- | --- |
| `root.pem` | root of the test authority | `503e0c53cd96a7984a11c9842c0222ac33701db1329c7883535e13b4f8b478cd` |
| `intermediate.pem` | its intermediate, which signed the four below | `bb2e0d7dcf6ae7b91649b1f489ffae043537221eb83b490d8d0dec1d1d5c68c9` |
| `ek.pem` | EK certificate of the TPM, which gives the name in the four below | `b0fdf1ce0b2dd4c4dc096c995ca01dd937c8d29ed8884689f344dfd74d7a954b` |
| `ldevid.pem` | LDevID certificate (`TcgIDevID`) | `43bc5d3b095b93f3c859dde423e8a30c61fb955d92c5b5cb74442d01a632c78a` |
| `lak.pem` | LAK certificate (`TcgIAK`) | `ae4eda236b2a28cec640372e8ead5ef7628972087d1b1c22f80c63e33b09a025` |
| `ldevid-exchanged.pem` | the LDevID key, certified with the LAK's profile | `e49eeef79e32f8d7b3b744e8c8a6342978316259c01a6f799e4b67b7dba75bb4` |
| `lak-exchanged.pem` | the LAK key, certified with the LDevID's profile | `50d70c1a3e674425cd487870aea338b60669353e64e4587223ad870880d93b28` |

## How they were made

On 2027-01-01, with the builders `TcgIdentityPairTest` uses: `SoftwareTpm()`
made the TPM and its EK certificate, and `InMemoryAuthority`, a real `AndroidCA`
with its keys in memory, issued the four certificates with
`issueForPublicKey`, the subject `CN=desk`, the profiles `TcgIDevID` and
`TcgIAK`, and the name `TcgDeviceIdentityName` takes from the EK certificate.
For the exchanged two, each key got the other key's profile. That changes the
policies and, because it belongs to the profile, the extended key usage.

## The instant to check them at

`2027-01-02T00:00:00Z`. The LDevID and LAK certificates end on 2028-01-01, so a
check at the current time refuses them after that.

## go-xkms's check

Run on these files at that instant, with `root.pem` as the only anchor and
`intermediate.pem` as the only intermediate:

- module `github.com/jeremyhahn/go-xkms`, version `v0.70.207-alpha`
  (`h1:Y5WPVBs5Y9OSdl+D4d9u374vw1aEDFp15IL+ZxwE9w0=`), package
  `pkg/attestation/peer`

| Call | Result |
| --- | --- |
| `VerifyIDevID(ldevid.pem)` | accepted |
| `VerifyIAK(lak.pem)` | accepted |
| `VerifySameDevice(ldevid.pem, lak.pem)` | accepted |
| `VerifyIDevID(ldevid-exchanged.pem)` | refused, `*peer.DevIDError`: `peer: IDevID certificate rejected: certificate does not assert tcg-cap-verifiedTPMFixed (2.23.133.11.1.2), required by TCG DevID v1 r12 §8.2` |
| `VerifyIAK(lak-exchanged.pem)` | refused, `*peer.DevIDError`: `peer: IAK certificate rejected: certificate does not assert tcg-cap-verifiedTPMRestricted (2.23.133.11.1.3), required by TCG DevID v1 r12 §8.2` |
| `VerifySameDevice(ldevid-exchanged.pem, lak-exchanged.pem)` | accepted |

`VerifySameDevice` accepts the exchanged two because it compares only the names
of the TPM, and both name the same one. The policies are checked by the other
two functions.
