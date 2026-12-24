# Implemented standards

> **Status: REFERENCE** · Scope: industry standards the app's code implements or encodes · Last verified: 2026-12-23

This page lists each industry standard that the app implements, encodes, or uses
through a library, and the code that does so. A standard that only a document
mentions is not listed. The build state of a feature is in [SPEC.md](../SPEC.md).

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
| Bluetooth Core | Bluetooth Core Specification | Not pinned in the code | GATT services and the Client Characteristic Configuration descriptor (0x2902) | Android Bluetooth stack, called by `ble.GattServer` and `ble.fido.FidoGattServer` |
| CTAP | Client to Authenticator Protocol (CTAP) | 2.1 | CTAP2 commands, status codes and canonical CBOR, and the FIDO Bluetooth framing | `ble.fido.Ctap2Authenticator`, `ble.fido.Ctap2Requests`, `ble.fido.FidoBle`, `ble.fido.FidoBleSession`, `crypto.CborEncoder` |
| WebAuthn | Web Authentication: An API for accessing Public Key Credentials | Level 3 | Passkey creation and assertion, RP ID and origin checks, user verification, the PRF salt | `credential.handler.CreateCredentialHandler`, `credential.handler.GetCredentialHandler`, `credential.RelyingPartyOrigin`, `credential.UserVerificationCompliance`, `password.WebAuthnPrf` |
| RFC 8949 | Concise Binary Object Representation (CBOR) | RFC 8949 | Encoding and decoding CTAP2 messages and COSE keys | `crypto.CborEncoder`, `crypto.CborDecoder` |
| RFC 9052 | CBOR Object Signing and Encryption (COSE): Structures and Process | RFC 9052 | `COSE_Key` structure of a passkey public key | `crypto.CborEncoder` |
| RFC 9053 | CBOR Object Signing and Encryption (COSE): Initial Algorithms | Not pinned in the code | The ES256 algorithm id and the P-256 EC2 key parameters | `crypto.CborEncoder` |
| RFC 4226 | HOTP: An HMAC-Based One-Time Password Algorithm | RFC 4226 | HOTP codes | `oath.OathEngine` |
| RFC 6238 | TOTP: Time-Based One-Time Password Algorithm | RFC 6238 | TOTP codes | `oath.OathEngine` |
| Key Uri Format | Key Uri Format (`otpauth://`) | Not pinned in the code | Import and export of OATH accounts | `oath.OathRepository` |
| RFC 3986 | Uniform Resource Identifier (URI): Generic Syntax | RFC 3986 | Percent-encoding in `otpauth://` URIs | `oath.OathRepository` (`otpauthUri`) |
| RFC 4648 | The Base16, Base32, and Base64 Data Encodings | RFC 4648 | Base32 OATH secrets; the base64 security officer key | `crypto.Base32`, `oath.OathRepository`; platform `Base64`, called by `enterprise.SoKeyPin` |
| ISO/IEC 18004 | QR Code bar code symbology specification | Not pinned in the code | Drawing and scanning QR codes | ZXing, called by `qr.QrCodeGenerator`; ML Kit, called by `qr.QrCodeScannerHelper` |
| SP 800-73 | Interfaces for Personal Identity Verification | SP 800-73-4 | PIV slots | `piv.PivSlot` |
| SP 800-78 | Cryptographic Algorithms and Key Sizes for Personal Identity Verification | Not pinned in the code | PIV algorithm ids for RSA 2048, RSA 3072, P-256 and P-384 | `piv.PivAlgorithm` |
| FIPS 204 | Module-Lattice-Based Digital Signature Standard | FIPS 204 | ML-DSA-44, ML-DSA-65 and ML-DSA-87 signing keys | `crypto.MlDsaParameterSet`; Bouncy Castle, called by `crypto.PqcSoftwareKeyStore`; Android Keystore for hardware keys |
| FIPS 186 | Digital Signature Standard (DSS) | Not pinned in the code | ECDSA signatures | Android Keystore, called by `crypto.KeystoreManager`; platform `Signature`, called by `policy.PolicySignature` |
| FIPS 180 | Secure Hash Standard (SHS) | Not pinned in the code | SHA-256 and SHA-512 digests | Platform `MessageDigest`, called by `media.MediaHasher`, `ble.NoiseSession` and `bootstrap.DaneVerifier` |
| FIPS 198 | The Keyed-Hash Message Authentication Code (HMAC) | Not pinned in the code | HMAC in the Noise key derivation and OATH codes | Platform `Mac`, called by `ble.NoiseSession` and `oath.OathEngine` |
| FIPS 197 | Advanced Encryption Standard (AES) | Not pinned in the code | AES for symmetric keys, encrypted files, stored secrets, the wrapped vault key and TPM credentials | Platform `Cipher`, called by `crypto.SoftwareKeyOps`, `crypto.FileEncryptor`, `crypto.KeystoreAeadCipher`, `password.VaultKeyring` and `crypto.TpmMakeCredential` |
| SP 800-38D | Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC | Not pinned in the code | AES-GCM for symmetric keys, encrypted files, secrets stored on the phone and the wrapped vault key | Platform `Cipher`, called by `crypto.SoftwareKeyOps`, `crypto.FileEncryptor`, `crypto.KeystoreAeadCipher` and `password.VaultKeyring` |
| SP 800-108 | Recommendation for Key Derivation Using Pseudorandom Functions | Not pinned in the code | `KDFa`, the counter-mode derivation in the TPM's encoding | `crypto.TpmMakeCredential` |
| SP 800-56A | Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography | Not pinned in the code | `KDFe`, the concatenation derivation in the TPM's encoding | `crypto.TpmMakeCredential` |
| RFC 5869 | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) | Not pinned in the code | File encryption keys; the secret of a password vault key factor and the keys that wrap the vault's data key (no app code calls the keyring yet) | Bouncy Castle, called by `crypto.FileEncryptor`, `password.VaultKeySeal` and `password.VaultKeyring` |
| RFC 8439 | ChaCha20 and Poly1305 for IETF Protocols | Not pinned in the code | The Noise transport cipher | Platform `Cipher`, called by `ble.NoiseSession`, `ble.BleClient` and `bootstrap.BootstrapClient` |
| RFC 9106 | Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications | RFC 9106, Argon2 version 1.3 | Argon2id PIN hashes, password vault verifiers and passphrase keys | Bouncy Castle, called by `pin.PinHasher`, which `password.PasswordVault` and `password.VaultKeyring` use |
| RFC 7748 | Elliptic Curves for Security | RFC 7748 | X25519 key agreement and refusal of an all-zero result | Android platform or Bouncy Castle, called by `ble.X25519`; Android platform, called by `piv.PivKeyManager` |
| RFC 8032 | Edwards-Curve Digital Signature Algorithm (EdDSA) | RFC 8032 | Ed25519 PIV keys; the Ed25519 key encoding in SSH certificates | Android Keystore, called by `piv.PivKeyManager`; `crypto.SSHCertificateEncoder` |
| RFC 8410 | Algorithm Identifiers for Ed25519, Ed448, X25519, and X448 for Use in the Internet X.509 Public Key Infrastructure | RFC 8410 | DER headers of X25519 and Ed25519 keys | `ble.X25519`, `piv.PivPublicKeyEncoding` |
| RFC 8017 | PKCS #1: RSA Cryptography Specifications Version 2.2 | RFC 8017 | RSA-PSS salt length of TPM signatures; RSA-OAEP to an endorsement key | `crypto.TpmSignature`; platform `Cipher`, called by `crypto.TpmMakeCredential` |
| RFC 5208 | Public-Key Cryptography Standards (PKCS) #8: Private-Key Information Syntax Specification Version 1.2 | Not pinned in the code | The wrapping of X25519 private keys | `ble.X25519`, `ble.NoiseSession` |
| SEC 2 | Recommended Elliptic Curve Domain Parameters | Not pinned in the code | The secp256r1 parameters a policy signing key must have | `policy.PolicySignature` |
| RFC 5280 | Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | RFC 5280 | Issuing certificates and CRLs, revocation reasons, chain validation | Bouncy Castle, called by `ca.AndroidCA`; platform `CertPathValidator`, called by `truststore.TrustStoreRepository` |
| RFC 2986 | PKCS #10: Certification Request Syntax Specification Version 1.7 | Not pinned in the code | Certificate signing requests | Bouncy Castle, called by `ca.AndroidCA` and `ca.DeviceIdentity` |
| RFC 7468 | Textual Encodings of PKIX, PKCS, and CMS Structures | Not pinned in the code | PEM certificates and public keys | `crypto.SyncCodec`, `crypto.KeystoreManager`, `ca.AndroidCA` |
| IEEE 802.1AR | IEEE Standard for Local and Metropolitan Area Networks: Secure Device Identity | Not pinned in the code | The phone's own device identity (LDevID) and the check of a desktop's IDevID certificate | `ca.DeviceIdentity`, `truststore.IDevIDVerifier` |
| TPM 2.0 Library | Trusted Platform Module Library Specification, Family 2.0 | Not pinned in the code | Parsing public areas, quotes and signatures; making a credential in software | `crypto.TpmPublicArea`, `crypto.TpmAttest`, `crypto.TpmSignature`, `crypto.TpmQuoteVerifier`, `crypto.TpmCertifyVerifier`, `crypto.TpmMakeCredential` |
| TCG device identity | TPM 2.0 Keys for Device Identity and Attestation | Not pinned in the code | The `TCG-CSR-IDEVID` package and the IAK and IDevID enrollment | `crypto.TcgCsrIDevID`, `ble.TcgEnrollmentCeremony` |
| TCG EK profile | TCG EK Credential Profile for TPM Family 2.0 | Not pinned in the code | The name algorithm and AES size for an endorsement key | `crypto.TpmMakeCredential` (`ekProfile`) |
| RFC 4253 | The Secure Shell (SSH) Transport Layer Protocol | RFC 4253 | RSA public keys in OpenSSH format | `crypto.KeystoreManager` (`getPublicKeySSH`) |
| RFC 5656 | Elliptic Curve Algorithm Integration in the Secure Shell Transport Layer | RFC 5656 | ECDSA public keys in OpenSSH format | `crypto.KeystoreManager` (`getPublicKeySSH`) |
| PROTOCOL.certkeys | OpenSSH certificate format (`PROTOCOL.certkeys`) | Not pinned in the code | SSH user and host certificates | `crypto.SSHCertificateEncoder`, `ca.SSHCertificateAuthority` |
| RFC 6698 | The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA | RFC 6698 | TLSA records and matching a server certificate to them | `bootstrap.TlsaRecord`, `bootstrap.DnsTlsaResolver`, `bootstrap.DaneVerifier` |
| RFC 7671 | The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance | RFC 7671 | Name checks for each certificate usage | `bootstrap.DaneVerifier` |
| RFC 6125 | Representation and Verification of Domain-Based Application Service Identity within Internet Public Key Infrastructure Using X.509 (PKIX) Certificates in the Context of Transport Layer Security (TLS) | RFC 6125 | Host name check against a certificate's DNS names | `bootstrap.DaneVerifier` |
| RFC 1034 | Domain names - concepts and facilities | RFC 1034 | Following CNAME chains | `bootstrap.DnsTlsaResolver` |
| RFC 1035 | Domain names - implementation and specification | RFC 1035 | DNS messages, name compression and TCP framing | `bootstrap.DnsTlsaResolver` |
| RFC 6891 | Extension Mechanisms for DNS (EDNS(0)) | Not pinned in the code | The OPT record in TLSA queries | `bootstrap.DnsTlsaResolver` |
| RFC 4035 | Protocol Modifications for the DNS Security Extensions | Not pinned in the code | The DO bit in queries and the Authenticated Data flag in answers; the DNS server validates the signatures | `bootstrap.DnsTlsaResolver` |
| RFC 7858 | Specification for DNS over Transport Layer Security (TLS) | Not pinned in the code | TLSA queries on port 853 | `bootstrap.DnsTlsaResolver` |
| RFC 8310 | Usage Profiles for DNS over TLS and DNS over DTLS | RFC 8310 | Checking the DNS server's name in its certificate | `bootstrap.DnsTlsaResolver` |
| RFC 6066 | Transport Layer Security (TLS) Extensions: Extension Definitions | RFC 6066 | No server name indication for a literal address | `bootstrap.DnsTlsaResolver` |
| RFC 9449 | OAuth 2.0 Demonstrating Proof of Possession (DPoP) | RFC 9449 | Checking a DPoP proof's signing input before a DPoP key signs it | `protocol.DpopProofInput` |
| RFC 7515 | JSON Web Signature (JWS) | Not pinned in the code | The compact signing input of a DPoP proof | `protocol.DpopProofInput` |
| RFC 7517 | JSON Web Key (JWK) | Not pinned in the code | The `jwk` header member of a DPoP proof | `protocol.DpopProofInput` |
| RFC 7518 | JSON Web Algorithms (JWA) | Not pinned in the code | The `ES256` algorithm and the P-256 key members of a DPoP proof | `protocol.DpopProofInput` |
| RFC 8259 | The JavaScript Object Notation (JSON) Data Interchange Format | RFC 8259 | Strict parsing of a DPoP proof's header and payload | `protocol.StrictJsonScan` (in `DpopProofInput.kt`) |
| RFC 8785 | JSON Canonicalization Scheme (JCS) | RFC 8785 | The signed bytes of an organization policy | `policy.CanonicalJson`, `policy.PolicyEnvelope` |
| RFC 3339 | Date and Time on the Internet: Timestamps | RFC 3339 | Times in sync, password entries and policies | `crypto.SyncCodec`, `usb.PasswordStoreMethods`, `policy.PolicyPayload` |
| RFC 4180 | Common Format and MIME Type for Comma-Separated Values (CSV) Files | RFC 4180 | Audit log export | `audit.AuditCsv` |
| Exif | Exchangeable image file format for digital still cameras: Exif | Not pinned in the code | Storing a signature in an image's `UserComment` tag | AndroidX ExifInterface, called by `media.XmpMetadataHelper` |
