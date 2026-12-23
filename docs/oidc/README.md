# OIDC

> **Status: PLANNED** · Last verified: 2026-12-23
> How the phone helps the xkey desktop's OIDC logins: as the user's passkey at the identity provider and, optionally, as a hardware-held DPoP proof key. Built so far: only the check of a DPoP proof's signing input (part of O3), which no request uses yet.

- [design.md](design.md): what the desktop does today, why the phone does not
  hold or export refresh tokens for the desktop, and the recommended roles.

Work items, each a [SPEC.md](../SPEC.md) row with status planned:

| Item | Feature | Side | Content |
|---|---|---|---|
| O1 | oidc-phone-passkey | docs | Sign in to the identity provider with the phone's passkey (hybrid over BLE) |
| O2 | oidc-dpop-signer | desktop | The desktop's DPoP code signs through a generic signer; a TPM-held DPoP key on the desktop |
| O3 | oidc-phone-dpop-key | both | A StrongBox DPoP key on the phone for refresh-time proofs; needs O2 |
| O4 | oidc-phone-gated-refresh | both | Optional, on demand: the desktop's refresh token wrapped to a phone key |
