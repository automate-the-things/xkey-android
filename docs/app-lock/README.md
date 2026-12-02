# App lock

> **Status: PLANNED** · Last verified: 2026-12-02
> App lock and seal for the phone: the app opens locked, locks again when idle, on screen-off and on demand, and can be sealed so that it serves nothing until the user unseals it. Design only: nothing here is built yet.

- [design.md](design.md): the lock and seal states, what each hides, wipes and
  refuses, how paired-desktop requests behave while locked, and the policy
  fields.

Work items, each a [SPEC.md](../SPEC.md) row with status planned:

| Item | Feature | Content |
|---|---|---|
| L1 | app-lock | App lock with an idle timeout, screen-off lock, a Lock action and a quick-settings tile |
| L2 | app-lock-memory-wipe | Wipe in-memory secrets on lock; `FLAG_SECURE` on every screen with secrets |
| L3 | app-seal | Seal state and unseal with the device credential |
| L4 | app-lock-policy | Policy fields: max idle timeout, seal timeout, lock on screen-off, allow requests while locked; needs E1 of [enterprise-policy](../enterprise-policy/design.md) |
