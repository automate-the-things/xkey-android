# Implemented standards

> **Status: REFERENCE** · Scope: industry standards the app's code implements or encodes · Last verified: 2027-01-01

This page lists each industry standard that the app implements, encodes, or uses
through a library, and the code that does so. A standard that only a document
mentions is not listed. The build state of a feature is in [SPEC.md](../SPEC.md).
[Current editions](#current-editions) shows which of these standards their
publishers have withdrawn, superseded or updated.

- **Revision** is the edition the code names. An RFC number is its own revision.
  "Not pinned in the code" means the code names the standard without an edition,
  or relies on a library or the platform for it.
- **Implemented in** gives the package below `com.automatethethings.xkey` and the
  class. Where a library or the Android platform does the work, the entry names
  it and the class that calls it.
- A listed standard is implemented only for the use the row describes, not in full.

| Standard | Title | Revision | Used for | Implemented in |
|----------|-------|----------|----------|----------------|
| Noise | The Noise Protocol Framework | Not pinned in the code | `Noise_XX_25519_ChaChaPoly_SHA256` sessions with a desktop; `Noise_NK_25519_ChaChaPoly_SHA256` to fetch a CA bundle | `ble.NoiseSession`, `ble.BleClient` (XX); `bootstrap.BootstrapClient` (NK) |
| JSON-RPC | JSON-RPC 2.0 Specification | 2.0 | Request and response shape and the reserved error codes; messages carry no `jsonrpc` member | `protocol.Request`, `protocol.Response`, `protocol.ErrorCodes`, `protocol.RequestHandler` |
| Bluetooth Core | Bluetooth Core Specification | Not pinned in the code | GATT services and the Client Characteristic Configuration descriptor (0x2902) | Android Bluetooth stack, called by `ble.GattServer`, `ble.fido.FidoGattServer` and the GATT client `ble.BleClient` |
| CTAP | Client to Authenticator Protocol (CTAP) | 2.1 | CTAP2 commands, status codes and canonical CBOR, and the FIDO Bluetooth framing | `ble.fido.Ctap2Authenticator`, `ble.fido.Ctap2Requests`, `ble.fido.FidoBle`, `ble.fido.FidoBleSession`, `crypto.CborEncoder` |
| WebAuthn | Web Authentication: An API for accessing Public Key Credentials | Level 3 | Passkey creation and assertion, RP ID and origin checks, user verification, the PRF salt (no app code calls `password.WebAuthnPrf`); the `packed` attestation of a passkey's registration, checked to a given root (no app code calls `password.KeyUseEvidence`) | `credential.handler.CreateCredentialHandler`, `credential.handler.GetCredentialHandler`, `credential.RelyingPartyOrigin`, `credential.UserVerificationCompliance`, `password.WebAuthnPrf`, `password.WebAuthnKeyEvidence` |
| RFC 8949 | Concise Binary Object Representation (CBOR) | RFC 8949 | Encoding and decoding CTAP2 messages and COSE keys; decoding a passkey's attestation | `crypto.CborEncoder`, `crypto.CborDecoder`, which `password.WebAuthnKeyEvidence` calls |
| RFC 9052 | CBOR Object Signing and Encryption (COSE): Structures and Process | RFC 9052 | `COSE_Key` structure of a passkey public key | `crypto.CborEncoder` |
| RFC 9053 | CBOR Object Signing and Encryption (COSE): Initial Algorithms | RFC 9053 | The ES256 algorithm id and the P-256 EC2 key parameters; the ES256 id of an attestation signature | `crypto.CborEncoder`, `password.WebAuthnKeyEvidence` |
| RFC 4226 | HOTP: An HMAC-Based One-Time Password Algorithm | RFC 4226 | HOTP codes | `oath.OathEngine` |
| RFC 6238 | TOTP: Time-Based One-Time Password Algorithm | RFC 6238 | TOTP codes | `oath.OathEngine` |
| Key Uri Format | Key Uri Format (`otpauth://`) | Not pinned in the code | Import and export of OATH accounts | `oath.OathRepository` |
| RFC 3986 | Uniform Resource Identifier (URI): Generic Syntax | RFC 3986 | Percent-encoding in `otpauth://` URIs | `oath.OathRepository` (`otpauthUri`) |
| RFC 4648 | The Base16, Base32, and Base64 Data Encodings | RFC 4648 | Base32 OATH secrets; the base64 security officer key; base64url in organization policies and DPoP proofs | `crypto.Base32`, `oath.OathRepository`, `remote.RemoteOathClient`; platform `Base64`, called by `enterprise.SoKeyPin`, `policy.PolicyEnvelope`, `policy.PolicyPayload` and `protocol.DpopProofInput` |
| ISO/IEC 18004 | QR Code bar code symbology specification | Not pinned in the code | Drawing and scanning QR codes | ZXing, called by `qr.QrCodeGenerator`, `qr.QrFrameDecoder` and `ui.ContactManagementActivity` |
| SP 800-73 | Interfaces for Personal Identity Verification | SP 800-73-5 | PIV slots | `piv.PivSlot` |
| Yubico PIV attestation | PIV attestation (developers.yubico.com) | Not pinned in the code | The key and the PIN policy (extension 1.3.6.1.4.1.41482.3.8) in a PIV slot's attestation certificate; no app code calls `password.KeyUseEvidence` | `password.PivKeyEvidence` |
| SP 800-78 | Cryptographic Algorithms and Key Sizes for Personal Identity Verification | Not pinned in the code | PIV algorithm ids for RSA 2048, RSA 3072, P-256 and P-384 | `piv.PivAlgorithm` |
| FIPS 204 | Module-Lattice-Based Digital Signature Standard | FIPS 204 | ML-DSA-44, ML-DSA-65 and ML-DSA-87 signing keys | `crypto.MlDsaParameterSet`; Bouncy Castle, called by `crypto.PqcSoftwareKeyStore`; Android Keystore for hardware keys |
| FIPS 186 | Digital Signature Standard (DSS) | Not pinned in the code | ECDSA signatures | Android Keystore, called by `crypto.KeystoreManager`; platform `Signature`, called by `piv.PivKeyManager`, `ca.SSHCertificateAuthority`, `media.SignatureVerifier` and `policy.PolicySignature` |
| FIPS 180 | Secure Hash Standard (SHS) | Not pinned in the code | SHA-256 and SHA-512 digests; SHA-1 and SHA-384 as well in TPM structures | Platform `MessageDigest`, called by `media.MediaHasher`, `ble.NoiseSession`, `bootstrap.DaneVerifier` and `crypto.TpmMakeCredential` |
| FIPS 198 | The Keyed-Hash Message Authentication Code (HMAC) | Not pinned in the code | HMAC keys, OATH codes, the Noise key derivation, the seal of a password vault key factor and TPM credentials | Platform `Mac`, called by `crypto.KeystoreManager`, `crypto.SoftwareKeyOps`, `oath.OathEngine`, `ble.NoiseSession`, `ble.BleClient`, `bootstrap.BootstrapClient`, `password.VaultKeySeal` and `crypto.TpmMakeCredential` |
| FIPS 197 | Advanced Encryption Standard (AES) | Not pinned in the code | AES for symmetric keys, encrypted files, stored secrets, the stored organization policy, the wrapped vault key and TPM credentials | Platform `Cipher`, called by `crypto.KeystoreManager`, `crypto.SoftwareKeyOps`, `crypto.FileEncryptor`, `crypto.KeystoreAeadCipher`, `crypto.AppSealKeyring`, `enterprise.EnterprisePolicyStore`, `password.VaultKeyring` and `crypto.TpmMakeCredential` |
| SP 800-38A | Recommendation for Block Cipher Modes of Operation: Methods and Techniques | Not pinned in the code | AES-CFB for the encrypted part of a TPM credential | Platform `Cipher`, called by `crypto.TpmMakeCredential` |
| SP 800-38D | Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC | Not pinned in the code | AES-GCM for symmetric keys, encrypted files, secrets stored on the phone, the stored organization policy and the wrapped vault key | Platform `Cipher`, called by `crypto.KeystoreManager`, `crypto.SoftwareKeyOps`, `crypto.FileEncryptor`, `crypto.KeystoreAeadCipher`, `crypto.AppSealKeyring`, `enterprise.EnterprisePolicyStore` and `password.VaultKeyring` |
| SP 800-108 | Recommendation for Key Derivation Using Pseudorandom Functions | Not pinned in the code | `KDFa`, the counter-mode derivation in the TPM's encoding | `crypto.TpmMakeCredential` |
| SP 800-56A | Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography | Not pinned in the code | ECDH key agreement; `KDFe`, the concatenation derivation in the TPM's encoding | Platform `KeyAgreement`, called by `crypto.KeystoreManager`, `password.VaultKeySeal` and `crypto.TpmMakeCredential`; `crypto.TpmMakeCredential` (`KDFe`) |
| RFC 5869 | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) | RFC 5869 | File encryption keys; the secret of a password vault key factor and the keys that wrap the vault's data key | Bouncy Castle, called by `crypto.FileEncryptor`, `password.VaultKeySeal` and `password.VaultKeyring` |
| RFC 8439 | ChaCha20 and Poly1305 for IETF Protocols | RFC 8439 | The Noise transport cipher | Platform `Cipher`, called by `ble.NoiseSession`, `ble.BleClient` and `bootstrap.BootstrapClient` |
| RFC 9106 | Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications | RFC 9106, Argon2 version 1.3 | Argon2id PIN hashes, password vault verifiers and passphrase keys | Bouncy Castle, called by `pin.PinHasher`, which `password.PasswordVault` and `password.VaultKeyring` use. The C reference implementation (`app/src/main/cpp/argon2`) is built and in the APK, but nothing calls it yet |
| SP 800-132 | Recommendation for Password-Based Key Derivation, Part 1: Storage Applications | Not pinned in the code | PBKDF2 with HMAC-SHA-256 for a PIN hash or passphrase key whose record is version 2; no new record is | Platform `SecretKeyFactory`, called by `pin.ApprovedPbkdf2` |
| RFC 8018 | PKCS #5: Password-Based Cryptography Specification Version 2.1 | RFC 8018 | The same PBKDF2 | Platform `SecretKeyFactory`, called by `pin.ApprovedPbkdf2` |
| RFC 7748 | Elliptic Curves for Security | RFC 7748 | X25519 key agreement and refusal of an all-zero result | Android platform or Bouncy Castle, called by `ble.X25519`; Android platform, called by `piv.PivKeyManager` |
| RFC 8032 | Edwards-Curve Digital Signature Algorithm (EdDSA) | RFC 8032 | Ed25519 signing keys and PIV keys; the Ed25519 key encoding in SSH certificates | Android Keystore, called by `crypto.KeystoreManager` and `piv.PivKeyManager`; `crypto.SSHCertificateEncoder` |
| RFC 8410 | Algorithm Identifiers for Ed25519, Ed448, X25519, and X448 for Use in the Internet X.509 Public Key Infrastructure | RFC 8410 | DER headers of X25519 and Ed25519 keys | `ble.X25519`, `piv.PivPublicKeyEncoding` |
| RFC 8017 | PKCS #1: RSA Cryptography Specifications Version 2.2 | RFC 8017 | RSASSA-PKCS1-v1_5 signatures; RSA-PSS salt length of TPM signatures; RSA-OAEP decryption, key wrapping and encryption to an endorsement key | Android Keystore, called by `crypto.KeystoreManager` and `piv.PivKeyManager`; platform `Signature`, called by `media.SignatureVerifier`; `crypto.TpmSignature`; platform `Cipher`, called by `crypto.AppSealKeyring`, `password.VaultKeySeal` and `crypto.TpmMakeCredential` |
| RFC 5208 | Public-Key Cryptography Standards (PKCS) #8: Private-Key Information Syntax Specification Version 1.2 | RFC 5208 | The wrapping of X25519 private keys | `ble.X25519`, `ble.NoiseSession` |
| SEC 1 | Elliptic Curve Cryptography | Not pinned in the code | Uncompressed elliptic curve points in PIV and SSH public keys | `piv.PivPublicKeyEncoding`, `crypto.KeystoreManager`, `crypto.SSHCertificateEncoder` |
| SEC 2 | Recommended Elliptic Curve Domain Parameters | Not pinned in the code | The secp256r1 parameters a policy signing key must have | `policy.PolicySignature` |
| RFC 5280 | Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | RFC 5280 | Issuing certificates and CRLs, revocation reasons, chain validation | Bouncy Castle, called by `ca.AndroidCA`; platform `CertPathValidator`, called by `truststore.TrustStoreRepository`, `bootstrap.DaneVerifier` and `password.KeyUseEvidence` |
| RFC 3161 | Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP) | RFC 3161 | The critical `id-kp-timeStamping` extended key usage of a timestamping certificate; the app does not speak the protocol | `ca.CertificateProfile` (`Timestamping`) |
| RFC 2253 | Lightweight Directory Access Protocol (v3): UTF-8 String Representation of Distinguished Names | RFC 2253 | Certificate subject and issuer names as text | Platform `X500Principal`, called by `ca.AndroidCA`, `truststore.TrustStoreRepository` and `password.VaultKeyring` |
| RFC 2986 | PKCS #10: Certification Request Syntax Specification Version 1.7 | RFC 2986 | Certificate signing requests | Bouncy Castle, called by `ca.AndroidCA` and `ca.DeviceIdentity` |
| RFC 7468 | Textual Encodings of PKIX, PKCS, and CMS Structures | RFC 7468 | PEM certificates and public keys | `crypto.SyncCodec`, `crypto.KeystoreManager`, `ca.AndroidCA` |
| IEEE 802.1AR | IEEE Standard for Local and Metropolitan Area Networks: Secure Device Identity | Not pinned in the code | The phone's own device identity (LDevID); issuing and checking a desktop's device identity certificate (an LDevID when this phone issued it) | `ca.DeviceIdentity`, `ca.AndroidCA`, `truststore.IDevIDVerifier` |
| TPM 2.0 Library | Trusted Platform Module Library Specification, Family 2.0 | Not pinned in the code | Parsing public areas, quotes and signatures; making a credential in software | `crypto.TpmPublicArea`, `crypto.TpmAttest`, `crypto.TpmSignature`, `crypto.TpmQuoteVerifier`, `crypto.TpmCertifyVerifier`, `crypto.TpmMakeCredential` |
| TCG device identity | TPM 2.0 Keys for Device Identity and Attestation | Version 1.1 | The `TCG-CSR-IDEVID` package, the IAK and IDevID enrollment, and the name of the TPM in the certificates this phone issues for it | `crypto.TcgCsrIDevID`, `ble.TcgEnrollmentCeremony`, `ca.TcgDeviceIdentityName` |
| TCG EK profile | TCG EK Credential Profile for TPM Family 2.0 | Not pinned in the code | The name algorithm and AES size for an endorsement key | `crypto.TpmMakeCredential` (`ekProfile`) |
| RFC 4253 | The Secure Shell (SSH) Transport Layer Protocol | RFC 4253 | RSA public keys in OpenSSH format and in SSH certificates | `crypto.KeystoreManager` (`getPublicKeySSH`), `crypto.SSHCertificateEncoder` |
| RFC 5656 | Elliptic Curve Algorithm Integration in the Secure Shell Transport Layer | RFC 5656 | ECDSA public keys in OpenSSH format and in SSH certificates | `crypto.KeystoreManager` (`getPublicKeySSH`), `crypto.SSHCertificateEncoder` |
| RFC 8709 | Ed25519 and Ed448 Public Key Algorithms for the Secure Shell (SSH) Protocol | Not pinned in the code | The `ssh-ed25519` key type in SSH certificates | `crypto.SSHCertificateEncoder` |
| PROTOCOL.certkeys | OpenSSH certificate format (`PROTOCOL.certkeys`) | Not pinned in the code | SSH user and host certificates | `crypto.SSHCertificateEncoder`, `ca.SSHCertificateAuthority` |
| TLS | The Transport Layer Security (TLS) Protocol Version 1.3 | 1.3 | The app's own HTTPS and DNS over TLS connections, with no fallback to TLS 1.2 | Platform TLS and OkHttp, restricted by `bootstrap.TlsPolicy` for `bootstrap.BootstrapClient`, `truststore.CABundleFetcher` and `bootstrap.DnsTlsaResolver` |
| RFC 6698 | The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA | RFC 6698 | TLSA records and matching a server certificate to them | `bootstrap.TlsaRecord`, `bootstrap.DnsTlsaResolver`, `bootstrap.DaneVerifier` |
| RFC 7671 | The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance | RFC 7671 | Name checks for each certificate usage | `bootstrap.DaneVerifier` |
| RFC 9525 | Service Identity in TLS | RFC 9525 | Host name check against a certificate's DNS names | `bootstrap.DaneVerifier` |
| RFC 1034 | Domain names - concepts and facilities | RFC 1034 | Following CNAME chains to TLSA and address records | `bootstrap.DnsMessage`, for `bootstrap.DnsTlsaResolver`, `bootstrap.EncryptedDns` and `bootstrap.NameLookup` |
| RFC 1035 | Domain names - implementation and specification | RFC 1035 | DNS messages, A records, name compression and TCP framing | `bootstrap.DnsMessage`, `bootstrap.DnsTlsConnection`, `bootstrap.DnsTlsaResolver`, `bootstrap.EncryptedDns`, `bootstrap.NameLookup` |
| RFC 6891 | Extension Mechanisms for DNS (EDNS(0)) | RFC 6891 | The OPT record in TLSA and address queries | `bootstrap.DnsMessage`, for `bootstrap.DnsTlsaResolver`, `bootstrap.EncryptedDns` and `bootstrap.NameLookup` |
| RFC 7871 | Client Subnet in DNS Queries | RFC 7871 | Asking the DNS server to pass on no part of the client's address (source prefix length 0) | `bootstrap.DnsMessage`, for `bootstrap.EncryptedDns` and `bootstrap.NameLookup` |
| RFC 4035 | Protocol Modifications for the DNS Security Extensions | RFC 4035 | The DO bit in queries and the Authenticated Data flag in answers; the DNS server validates the signatures, and a bootstrap takes the flag only over the TLS connection to the authenticated DNS server | `bootstrap.DnsTlsaResolver` |
| RFC 7858 | Specification for DNS over Transport Layer Security (TLS) | RFC 7858 | TLSA and address queries on port 853 | `bootstrap.DnsTlsConnection`, for `bootstrap.DnsTlsaResolver` and `bootstrap.EncryptedDns` |
| RFC 8310 | Usage Profiles for DNS over TLS and DNS over DTLS | RFC 8310 | Checking the DNS server's name in its certificate, with no fallback to another lookup | `bootstrap.DnsTlsConnection`, for `bootstrap.DnsTlsaResolver` and `bootstrap.EncryptedDns` |
| RFC 6066 | Transport Layer Security (TLS) Extensions: Extension Definitions | RFC 6066 | No server name indication for a DNS server given by its address only | `bootstrap.DnsTlsConnection`, for `bootstrap.DnsTlsaResolver` and `bootstrap.EncryptedDns` |
| RFC 9449 | OAuth 2.0 Demonstrating Proof of Possession (DPoP) | RFC 9449 | Checking a DPoP proof's signing input before a DPoP key signs it | `protocol.DpopProofInput` |
| RFC 7515 | JSON Web Signature (JWS) | RFC 7515 | The compact signing input of a DPoP proof | `protocol.DpopProofInput` |
| RFC 7517 | JSON Web Key (JWK) | RFC 7517 | The `jwk` header member of a DPoP proof | `protocol.DpopProofInput` |
| RFC 7518 | JSON Web Algorithms (JWA) | RFC 7518 | The `ES256` algorithm and the P-256 key members of a DPoP proof | `protocol.DpopProofInput` |
| RFC 8259 | The JavaScript Object Notation (JSON) Data Interchange Format | RFC 8259 | Strict parsing of a DPoP proof's header and payload | `protocol.StrictJsonScan` (in `DpopProofInput.kt`) |
| RFC 8785 | JSON Canonicalization Scheme (JCS) | RFC 8785 | The signed bytes of an organization policy | `policy.CanonicalJson`, `policy.PolicyEnvelope` |
| RFC 3339 | Date and Time on the Internet: Timestamps | RFC 3339 | Times in sync, password entries and policies | `crypto.SyncCodec`, `usb.PasswordStoreMethods`, `policy.PolicyPayload` |
| ISO 8601 | Date and time: Representations for information interchange | Not pinned in the code | Timestamps of media signatures | Platform `Instant`, called by `media.CoSignPayload` and `media.MediaSigningService` |
| RFC 4180 | Common Format and MIME Type for Comma-Separated Values (CSV) Files | RFC 4180 | Audit log export | `audit.AuditCsv` |
| Exif | Exchangeable image file format for digital still cameras: Exif | Not pinned in the code | Storing a signature in an image's `UserComment` tag | AndroidX ExifInterface, called by `media.XmpMetadataHelper` |

## CTAP 2.3

Row `fido2-hybrid-transport` rests on sections 11.5, 11.5.1.1.1, 11.5.1.1.2 and 11.5.1.2 of the
[Proposed Standard of 26 February 2026](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html).
The text is read there. This repository keeps no copy: the document reserves all rights, and it
names no licence that allows one.

## Current editions

A standard that is not listed here is current as named, and an entry says what the
publisher has issued, not that the app follows it: the code follows the edition in
the Revision column until a change says otherwise.

| Standard | State | Current edition and updating documents | What it changes |
|----------|-------|----------------------------------------|-----------------|
| CTAP | superseded | 2.3 Proposed Standard, 26 February 2026 (2.2: 14 July 2025; 2.1 errata: 21 June 2022) | Adds hybrid (QR) transport, hmac-secret at creation, persistent PIN/UV token, PIN complexity policy, long-touch reset, third-party payment, and the version string `FIDO_2_3`. Row `fido2-hybrid-transport` rests on it; see [CTAP 2.3](#ctap-23) |
| RFC 8949 | updated | RFC 8949; 1 technical errata | EID 8589: NaN equivalence as map keys |
| RFC 9052 | updated | RFC 9052 + RFC 9338; 0 technical errata | RFC 9338 (December 2022): countersignature version 2 |
| RFC 9053 | updated | RFC 9053 + RFC 9864; 0 technical errata | RFC 9864 (October 2025): fully specified algorithms such as ESP256; polymorphic ES256 and EdDSA deprecated |
| RFC 4226 | updated | RFC 4226; 2 technical errata | EID 4994, 5130: text and sample-code corrections, no algorithm change |
| RFC 6238 | updated | RFC 6238; 2 technical errata | EID 2866: the SHA-256 and SHA-512 test secrets are 32 and 64 bytes, not the 20-byte one |
| RFC 3986 | updated | RFC 3986 + RFC 7320, 8820; 1 technical errata | RFC 8820 (URI ownership practice); EID 2525 is a reference fix |
| RFC 8439 | updated | RFC 8439; 4 technical errata | EID 5689, 7880: loop bounds in the pseudocode |
| RFC 7748 | updated | RFC 7748; 2 technical errata | EID 4730: curve448 base point V; EID 7625: notation |
| RFC 8032 | updated | RFC 8032; 4 technical errata | EID 5968: S range includes 0; others are notation and sample code |
| RFC 8410 | updated | RFC 8410 + RFC 9295; 2 technical errata | RFC 9295: key usage bits; EID 7384: missing Ed448 definitions |
| RFC 8017 | updated | RFC 8017; 2 technical errata | EID 5154: missing SHA-224 identifier; EID 5111: wording |
| RFC 5208 | superseded | RFC 5958, August 2010 | One key package format with version 2, which can carry the public key |
| RFC 5280 | updated | RFC 5280 + RFC 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925, 10007; 5 technical errata | RFC 10007 (June 2026): CRL validation must check cRLSign in the issuer keyUsage; RFC 9608: noRevAvail; RFC 9618: policy validation algorithm; RFC 9549, 9598: internationalized names; RFC 9925: unsigned certificates; EID 9259: a failed step 6.1.5(f) terminates with failure; EID 6414: digitalSignature and/or the others |
| RFC 3161 | updated | RFC 3161 + RFC 5816 | RFC 5816 (March 2010): a time-stamp token may identify its signing certificate with a hash other than SHA-1 |
| RFC 2253 | superseded | RFC 4514, June 2006 | Revised text form of distinguished names for the current LDAP specification |
| RFC 2986 | updated | RFC 2986 + RFC 5967; 0 technical errata | RFC 5967 adds only the media type |
| RFC 7468 | updated | RFC 7468; 1 technical errata | EID 4508: BEGIN and END are case-sensitive |
| RFC 4253 | updated | RFC 4253 + RFC 6668, 8268, 8308, 8332, 8709, 8758, 9142; 1 technical errata | RFC 8332: RSA with SHA-256/512 signatures; RFC 9142: key-exchange status; RFC 8758: RC4 deprecated; EID 4533: reserved field handling |
| RFC 5656 | updated | RFC 5656; 1 technical errata | EID 1960: method name text |
| RFC 6698 | updated | RFC 6698 + RFC 7218, 7671, 8749; 0 technical errata | RFC 7671 (names, usage and digest rules), RFC 7218 (acronyms), RFC 8749 (DLV historic) |
| RFC 1034 | updated | RFC 1034 + RFC 1101, 1183, 1348, 1876, 1982, 2065, 2181, 2308, 2535, 4033, 4034, 4035, 4343, 4592, 5936, 8020, 8482, 8767, 9471; 2 technical errata | EID 4740: the additional section belongs to the response; updates clarify NXDOMAIN (RFC 8020) and glue (RFC 9471) |
| RFC 1035 | updated | RFC 1035 + RFC 1101, 1183, 1348, 1876, 1982, 1995, 1996, 2065, 2136, 2137, 2181, 2308, 2535, 2673, 2845, 3425, 3658, 4033, 4034, 4035, 4343, 5936, 5966, 6604, 7766, 8482, 8490, 8767, 9619; 3 technical errata | EID 2130: TTL is an unsigned 32-bit value; RFC 9619: QDCOUNT is at most 1 for a query; RFC 7766: TCP is required |
| RFC 4035 | updated | RFC 4035 + RFC 4470, 6014, 6840, 8198, 9077, 9520, 9824; 2 technical errata | EID 5226: DS query handling across zone cuts; RFC 9824, 9520, 9077, 8198, 6840, 6014, 4470 update it |
| RFC 6066 | updated | RFC 6066 + RFC 8446, 8449, 9325, 9846; 1 technical errata | RFC 9846, 9325, 8449; EID 3283: one name per name type |
| RFC 7518 | updated | RFC 7518 + RFC 9864; 1 technical errata | RFC 9864 (October 2025): fully specified algorithm names, polymorphic `EdDSA` deprecated |
| RFC 8259 | updated | RFC 8259; 3 technical errata | EID 7600, 7603, 7383: wording and ABNF case |
| RFC 8785 | updated | RFC 8785; 1 technical errata | EID 7920: `-0` SHOULD be an error |
| RFC 3339 | updated | RFC 3339 + RFC 9557; 1 technical errata | RFC 9557: `Z` no longer means UTC is the preferred reference point; adds the bracketed suffix |
| RFC 4180 | updated | RFC 4180 + RFC 7111; 0 technical errata | RFC 7111 adds only fragment identifiers |
