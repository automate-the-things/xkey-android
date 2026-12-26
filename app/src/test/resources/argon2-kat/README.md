# Argon2id known-answer vectors

`vectors.json` pins the exact bytes that xKey's Argon2id derivations produce,
so that a change of Argon2 implementation cannot silently change a stored PIN
hash or password-vault verifier. `Argon2KnownAnswerTest`,
`ExistingInstallUpgradeTest` and `PasswordVaultTest` read it.

All vectors are Argon2id, version 1.3 (0x13). The PIN and vault vectors use
the parameters `PinHasher` and `Argon2PassphraseHasher` use: 65536 KiB of
memory, 3 iterations, parallelism 4, a 32-byte output, a 16-byte salt, no
secret and no associated data, with the PIN or passphrase encoded as UTF-8.

| name | what it covers |
| --- | --- |
| `pin-6-ascii` | the shortest PIN (6 UTF-8 bytes), ASCII |
| `pin-63-utf8` | the longest PIN (63 UTF-8 bytes), with non-ASCII characters |
| `vault-passphrase` | a vault passphrase with a non-ASCII character |
| `rfc9106-5.3` | the Argon2id test vector of RFC 9106 section 5.3 (with secret and associated data) |

## Provenance

The vectors were made with the Argon2 reference implementation that Signal's
Argon2 Android library 13.1 (the JNI library xKey hashed with before it moved
to Bouncy Castle) compiled into its native code, not with the code under test,
and the PIN and vault tags were then checked against that JNI library's own
output.

- Signal's Argon2 Android library 13.1 is built from the
  `https://github.com/signalapp/Argon2` repository
  (`android/argon2/deploy.gradle`: `version = '13.1'`). Its
  `android/argon2/jni/Android.mk` compiles `phc-winner-argon2/src/blake2/blake2b.c`,
  `argon2.c`, `core.c`, `encoding.c`, `genkat.c`, `ref.c` and `thread.c` from
  the `phc-winner-argon2` git submodule, which the repository pins at
  commit `62358ba2123abd17fccf2a108a301d4b52c01a7c` of
  `P-H-C/phc-winner-argon2`. The shared libraries in the 13.1 AAR export that
  code's API (`argon2_ctx`, `argon2id_hash_raw`, `argon2_thread_create`, ...)
  next to the `Java_org_signal_argon2_Argon2Native_*` entry points.
- The same reference code, at that commit
  (`https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/62358ba2123abd17fccf2a108a301d4b52c01a7c`,
  sha256 `d177732879114c07a5ab7e6533e61d2c9dff204044335537c89ed16e7d3e4e2f`),
  was compiled with gcc 14.2.0 together with a small driver that fills an
  `argon2_context` (version `ARGON2_VERSION_13`, `lanes = threads = p`,
  default flags) and calls `argon2_ctx(&ctx, Argon2_id)`:

  ```
  gcc -O2 -std=c99 -pthread -I$P/include -I$P/src katgen.c \
      $P/src/blake2/blake2b.c $P/src/argon2.c $P/src/core.c \
      $P/src/encoding.c $P/src/ref.c $P/src/thread.c -o katgen
  katgen <password-hex> <salt-hex> <secret-hex|-> <ad-hex|-> <t> <m_kib> <p> <taglen>
  ```

  For example the `pin-6-ascii` vector is
  `katgen 323436383130 000102030405060708090a0b0c0d0e0f - - 3 65536 4 32`.
- The same build reproduces the RFC 9106 section 5.3 tag
  (`katgen` with password 32 x `01`, salt 16 x `02`, secret 8 x `03`,
  associated data 12 x `04`, t=3, m=32, p=4, 32 bytes), which is how the
  build was checked before the other vectors were made. The driver is
  `scripts/argon2-kat/katgen.c`.
- The PIN and vault tags were then reproduced by Signal's Argon2 Android
  library 13.1 itself, the code that wrote every stored PIN hash and vault
  verifier before the move. `scripts/argon2-kat/signal-jni-kat.sh` takes the
  13.1 AAR from Maven Central (`org.signal:argon2:13.1`, sha256
  `0f686ccff0d4842bfcc74d92e8dc780a5f159b9376e37a1189fabbcdac458bef`), loads
  its unmodified x86_64 `libargon2.so` (sha256
  `9942363b4d557e53087ec6199b8ce9ad74bdb71c52bf5b4495709494c8105149`) in a
  host JVM through a small stand-in for Android's `libc.so`
  (`bionic_libc_shim.c`, which only forwards the libc calls the library
  imports to glibc), and calls the AAR's own Java API with the builder the old
  `PinHasher` used (`SignalKat.java`). It prints `ok` for `pin-6-ascii`,
  `pin-63-utf8` and `vault-passphrase`:

  ```
  scripts/argon2-kat/signal-jni-kat.sh argon2-13.1.aar <work-dir>
  ```

The vectors are fixed: if an implementation disagrees with one of them, the
implementation is wrong, never the vector.
