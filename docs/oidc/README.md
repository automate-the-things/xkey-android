# OIDC

> **Status: REFERENCE** · Scope: the phone's roles in the xkey desktop's OIDC logins · Last verified: 2026-12-23

The phone can help as the user's passkey at the identity provider and,
optionally, as a hardware-held DPoP proof key. The app has the check of a DPoP
proof's signing input (part of O3); no request uses it yet.

- [design.md](design.md): what the desktop does today, why the phone does not
  hold or export refresh tokens for the desktop, and the recommended roles.

Work items, each a [SPEC.md](../SPEC.md) row, which holds the status. A
desktop item, and the desktop side of an item for both, is work in the desktop
repository.

| Item | Feature | Side | Content |
|---|---|---|---|
| O1 | oidc-phone-passkey | docs | Sign in to the identity provider with the phone's passkey (hybrid over BLE) |
| O2 | oidc-dpop-signer | desktop | The desktop's DPoP code signs through a generic signer; a TPM-held DPoP key on the desktop |
| O3 | oidc-phone-dpop-key | both | A StrongBox DPoP key on the phone for refresh-time proofs; needs O2 |
| O4 | oidc-phone-gated-refresh | both | Optional, on demand: the desktop's refresh token wrapped to a phone key |
