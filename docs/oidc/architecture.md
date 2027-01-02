# OIDC architecture

> **Status: NORMATIVE** · Scope: the phone's roles in the xkey desktop's OIDC logins · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Summary

The phone does not store refresh tokens for the desktop, does not export them
to it, and does not run an OIDC client on the desktop's behalf. Its two roles
are the user's passkey when they sign in at the identity provider (O1,
planned), and the holder of a non-exportable StrongBox key that signs DPoP
proofs when the desktop refreshes (O3, in progress). A third is planned: the
holder of a key that the desktop's stored refresh token is sealed to (O4), for
identity providers without DPoP.

The app has no OIDC or OAuth client code, and nothing in it calls an
OIDC-protected API. Its only DPoP code is `DpopProofInput`, the proof check
described under [O3](#o2-and-o3-the-phone-as-a-dpop-key-holder); no request
handler calls it.

## Work items

Work items, each a [SPEC.md](../SPEC.md) row, which holds the status. A
desktop item, and the desktop side of an item for both, is work in the desktop
repository.

| Item | Feature | Side | Content |
|---|---|---|---|
| O1 | oidc-phone-passkey | docs | Sign in to the identity provider with the phone's passkey (hybrid over BLE) |
| O2 | oidc-dpop-signer | desktop | The desktop's DPoP code signs through a generic signer; a TPM-held DPoP key on the desktop, tracked in [go-xkey issue 124](https://github.com/automate-the-things/go-xkey/issues/124) |
| O3 | oidc-phone-dpop-key | both | A StrongBox DPoP key on the phone for refresh-time proofs |
| O4 | oidc-phone-gated-refresh | both | The desktop's refresh token sealed to a key on the phone, opened after the user approves |

## The desktop today

- **Logins.** The desktop CLI signs in with the authorization code flow with
  PKCE and a loopback callback, with the device flow, and with the AWS Console
  login that binds its refresh token to a DPoP key.
- **Keeping credentials fresh.** It refreshes on request or in the
  background, and hands access tokens to tools through a token command, an AWS
  credentials file, JSON output or an exec helper.
- **Storage.** Tokens are kept in its sealed store (a plain file only when no
  sealed store is set up), held in protected memory while in use; the AWS
  session, with its refresh token and DPoP key, is stored apart.
- **Server-held credentials.** The key server can hold an OIDC credential,
  refresh it under a per-credential lock, and hand consumers access tokens by
  reference, so a consumer never holds the refresh token. The paired phone does
  not serve that API.
- **DPoP key.** A software P-256 key, kept as PEM in the session store. The
  signing code also takes a generic signer, which no login uses yet (O2).

## Rejected: refresh-token export, and a phone-side client for the desktop

- A refresh token is a bearer secret. Copying it from the phone to the
  desktop puts it in two places, and the desktop copy is the weaker one.
- Identity providers rotate refresh tokens on use. Two holders of one rotating
  refresh token race each other, and the loser's redemption revokes the login
  for both.
- The desktop already keeps its credentials fresh, and the key server already
  solves "keep fresh, hand out access tokens" for shared use. An OIDC client on
  the phone serving the desktop would duplicate that with worse uptime: the
  phone is asleep, away or out of range.

## O1: the phone as the user's passkey at the identity provider

The phone is already a passkey provider
([passkey-provider](../passkey-provider/architecture.md)) and a FIDO2 backend
for the desktop ([fido2-phone-backend](../fido2-phone-backend/architecture.md)).
Signing in at the identity provider with the phone's passkey, over the hybrid
(BLE) flow from the desktop browser, gives phishing-resistant authentication
with no OIDC code on the phone. The identity provider's own session and refresh
rules then apply. O1 is planned and is documentation only: set-up steps per
provider, and what the user sees.

The passkey provider answers only a caller on its browser allowlist
([origin checks](../passkey-provider/architecture.md#origin-checks)). The list
holds browsers on the phone and has no entry for a hybrid (cross-device)
caller.

## O2 and O3: the phone as a DPoP key holder

DPoP (RFC 9449) binds a public client's refresh token to a key: redeeming it
needs a fresh proof signed by that key. If the key cannot leave hardware, a
stolen refresh token is useless.

- **O2 (desktop).** The DPoP code in go-xkms can sign through a generic signer:
  `NewDPoPKeyFromSigner` takes a signer with a P-256 key, hands it the whole
  signing input unhashed, and accepts a DER or a raw `r || s` signature. A key
  held by a signer cannot be exported. Using it with a key in the desktop's TPM
  or on the phone is
  [go-xkey issue 124](https://github.com/automate-the-things/go-xkey/issues/124).
  The phone side is built: `LocalSignJwsContractTest` pins
  what `local.getPublicKey` and `local.sign` answer.
- **O3 (both).** The intended design: the desktop keeps the refresh token; the
  DPoP key is a non-exportable StrongBox P-256 key on the phone. Each proof is
  one `local.sign` over the JWS signing input, with user verification as the
  enterprise policy sets it; the desktop converts the DER signature to the raw
  `r || s` form JWS needs.

What the phone does today:

- `DpopProofInput.parse` (`protocol/DpopProofInput.kt`) checks a proof's
  signing input of at most 4096 bytes. The header holds only `typ`
  (`dpop+jwt`), `alg` (`ES256`) and a public P-256 `jwk`. The payload holds
  only `jti`, `htm`, `htu`, `iat`, `nonce` and `ath`; the last two are
  optional. `htu` is an `https` URL with no user info, query or fragment, and
  `iat` is within 300 seconds of the phone's clock. A failed check is
  `INVALID_PARAMS`.
- `DpopProofInput.matchesPublicKey` compares the `jwk` with a key's public key.
- `local.sign` does not run these checks: it signs the bytes the desktop sends
  with the general key it names, never with a passkey. For an ES256 key it
  hashes the data itself and returns the signature as DER.
- `local.sign` takes `userVerificationRequired` (default true). When it is
  true, the phone's
  [user verification settings](../user-verification/architecture.md), with the
  enterprise policy applied, decide whether to prompt. A key that needs
  authentication for each use prompts whatever the request says.
- `KeyTypes` has no DPoP key type. `local.generateKey` prefers StrongBox for an
  ES256 key by default (`preferStrongBox`) and falls back to the TEE, unless
  the enterprise policy's `phone_require_strongbox` refuses a key outside
  StrongBox. A request with `exportable` true makes a software key instead,
  which can leave the phone.

O3 fits flows that need a proof only at the token endpoint. The AWS Console
login is one: its API calls use short-lived signed AWS credentials, so the
phone signs once per refresh. That rate suits a phone prompt or a biometric
session window. It does not fit a resource server that needs a proof on every
request; for those the DPoP key belongs in the desktop TPM (O2).

## O4: phone-gated refresh

Planned ([plan 454](../plans/454.md)). For an identity provider without DPoP
the desktop stores its refresh token only sealed to a key on the phone, and the
user approves each opening.

- **The seal** is HPKE (RFC 9180), made and opened by the desktop. Its suite is
  a name of the go-xkms agility contract, by default the hybrid
  `DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM`.
- **The key** has the type `refresh-wrap`: P-256 in Android Keystore, and
  ML-KEM-768 sealed under a Keystore key until the hardware can hold it.
- **An opening** is one `local.decapsulate`. The phone shows a prompt that names
  the login and the desktop, runs the two private-key operations and answers
  their shared secrets. The token never reaches the phone.
- **After a refresh** the desktop seals the rotated token with the public keys
  alone, without a prompt.

A copy of the desktop's disk then holds no usable token. A compromised running
desktop still sees the token while it is open.

## Not needed: an OIDC client for the phone's own use

Nothing in the app calls an OIDC-protected API, so the phone needs no OIDC
client of its own. If one is ever needed it is a separate row.

## Testing

- O3, present: `DpopProofInputTest` covers the proof's JWS header, payload and
  key match. `LocalSignJwsContractTest` covers `local.getPublicKey` and
  `local.sign` for an ES256 key: the signing input reaches the signer
  unhashed, and the DER signature converts to a raw one that verifies.
- O3, planned: a device test that a StrongBox key's DER signature converts to a
  proof the desktop verifies; live runs against a test identity provider and
  test account only.
- O4, planned: unit tests for the key, the prompt and `local.decapsulate`, held
  to go-xkms's shared vector, and a device test of both parts of the key.
