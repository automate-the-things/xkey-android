# OIDC design

> **Status: PLANNED** · Last verified: 2026-12-02
> The phone's roles in the xkey desktop's OIDC logins. No implementation starts until testing of the current code is complete.

## Summary

The phone does not store refresh tokens for the desktop, does not export them
to it, and does not run an OIDC client on the desktop's behalf. It helps in two
ways instead: it is the user's passkey when they sign in at the identity
provider (O1), and it can hold a non-exportable StrongBox key that signs DPoP
proofs when the desktop refreshes (O3, after the desktop change O2). Phone-gated
refresh (O4) is an option to build only on demand.

The app has no OIDC, OAuth or DPoP code today, and nothing in it calls an
OIDC-protected API.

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
- **DPoP key.** A software P-256 key, kept as PEM in the session store; the
  signing code is tied to that concrete key type.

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
rules then apply. O1 is documentation only: set-up steps per provider, and what
the user sees.

## O2 and O3: the phone as a DPoP key holder

DPoP (RFC 9449) binds a public client's refresh token to a key: redeeming it
needs a fresh proof signed by that key. If the key cannot leave hardware, a
stolen refresh token is useless.

- **O2 (desktop).** The desktop's DPoP code signs through a generic signer
  instead of a concrete software key, and gains a TPM-held DPoP key on the
  desktop. O3 depends on this change.
- **O3 (both).** The desktop keeps the refresh token; the DPoP key is a
  non-exportable StrongBox P-256 key on the phone. Each proof is one
  `local.sign` over the JWS signing input, with user verification as the
  enterprise policy sets it; the desktop converts the DER signature to the raw
  `r || s` form JWS needs.

This fits flows that need a proof only at the token endpoint. The AWS Console
login is one: its API calls use short-lived signed AWS credentials, so the
phone signs once per refresh. That rate suits a phone prompt or a biometric
session window. It does not fit a resource server that needs a proof on every
request; for those the DPoP key belongs in the desktop TPM (O2).

## O4 (optional): phone-gated refresh

For identity providers without DPoP, the desktop's stored refresh token could
be wrapped to a phone key, so each refresh needs the phone to unwrap it (ECDH
or decrypt) after the user approves. Theft of the desktop disk alone then gets
nothing, but a compromised running desktop still sees the token while it is
unwrapped. Medium value: build only on demand.

## Not needed: an OIDC client for the phone's own use

Nothing in the app calls an OIDC-protected API, so the phone needs no OIDC
client of its own. If one is ever needed it is a separate row.

## Testing

- O3: unit tests for the proof's JWS header and signing input, and a device
  test that a StrongBox key's DER signature converts to a proof the desktop
  verifies; live runs against a test identity provider and test account only.
- O4: unit tests for wrap and unwrap with an injected key.
