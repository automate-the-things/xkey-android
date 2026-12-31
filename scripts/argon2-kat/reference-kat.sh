#!/usr/bin/env bash
# Compiles the Argon2 reference implementation in app/src/main/cpp for this
# host, with threads, and checks it (make argon2-reference-kat):
#
# - its files are those of SHA256SUMS;
# - it computes the tag of every pin and passphrase record in vectors.json,
#   the file the unit tests read (katgen.c);
# - so does the app's JNI function (argon2_jni.c), called by a host JVM, also
#   with two calls at once, and it refuses wrong arguments;
# - when memory or a thread cannot be had, that function answers the error,
#   leaves the caller's array as it was, and has overwritten and given back
#   what it held; after a thread failure the working memory is overwritten and
#   stays mapped.
#
# usage: reference-kat.sh [vectors.json]
# Needs: Linux with glibc, gcc (or CC), jq, a JDK with include/jni.h.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
cpp=$(cd "$here/../../app/src/main/cpp" && pwd)
source=$cpp/argon2
vectors=${1:-$here/../../app/src/test/resources/argon2-kat/vectors.json}
cc=${CC:-gcc}

fail() { echo "reference-kat: $*" >&2; exit 1; }

command -v "$cc" > /dev/null || fail "no C compiler: $cc is not on PATH (install gcc and libc6-dev, or set CC)"
command -v jq > /dev/null || fail "jq is not on PATH"
command -v javac > /dev/null || fail "javac is not on PATH (it ships with the JDK)"
jdk=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
[ -f "$jdk/include/jni.h" ] || fail "the JDK in $jdk has no include/jni.h"
[ -f "$vectors" ] || fail "no such file: $vectors"

# Both ways: each listed file has its hash, and there is no other file.
(cd "$source" && sha256sum -c --quiet SHA256SUMS) || fail "$source is not what its SHA256SUMS says"
listed=$(cut -c67- "$source/SHA256SUMS" | LC_ALL=C sort)
present=$(cd "$source" && find . -type f ! -path ./SHA256SUMS -printf '%P\n' | LC_ALL=C sort)
[ "$listed" = "$present" ] || fail "$source holds other files than its SHA256SUMS names"

records=$(jq -r '.vectors[]
    | select(.kind == "pin" or .kind == "passphrase")
    | [.name, .inputUtf8Hex, .salt, .tag, .iterations, .memoryKiB, .parallelism, .tagLength]
    | @tsv' "$vectors")
[ -n "$records" ] || fail "no pin or passphrase records in $vectors"

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
mkdir "$work/obj" "$work/java" "$work/classes"

# The files as they are, position independent for the library below.
(cd "$work/obj" && "$cc" -c -O3 -std=gnu11 -fPIC -pthread -I"$source/include" \
    "$source"/src/{argon2,core,encoding,ref,thread}.c "$source/src/blake2/blake2b.c")
"$cc" -O2 -std=c99 -pthread -I"$source/include" "$here/katgen.c" "$work"/obj/*.o -o "$work/katgen"

failed=0
while IFS=$'\t' read -r name input salt want iterations memory lanes length; do
    got=$("$work/katgen" "$input" "$salt" - - "$iterations" "$memory" "$lanes" "$length" < /dev/null) || got="no tag"
    if [ "$got" = "$want" ]; then
        echo "ok   $name"
    else
        echo "FAIL $name: reference $got, fixture $want"
        failed=1
    fi
done <<< "$records"

# The JNI function: the records again, and a salt of 32 bytes, the length
# PinHasher makes; the fixture has only 16.
input=$(printf '%s\n' "$records" | head -n 1 | cut -f2)
salt=$(printf '%064d' 7)
printf '%s\n' "$records" | cut -f1-4 > "$work/records.tsv"
printf 'salt-of-32-bytes\t%s\t%s\t%s\n' "$input" "$salt" \
    "$("$work/katgen" "$input" "$salt" - - 3 65536 4 32)" >> "$work/records.tsv"

glue=("$cc" -O2 -std=gnu11 -Wall -Wextra -Werror -fPIC -pthread
    -I"$source/include" -I"$jdk/include" -I"$jdk/include/linux")
"${glue[@]}" -shared "$cpp/argon2_jni.c" "$work"/obj/*.o -o "$work/libxkey_argon2.so"

cat > "$work/java/NativeArgon2.java" << 'EOF'
package com.automatethethings.xkey.pin;

final class NativeArgon2 {
    static { System.loadLibrary("xkey_argon2"); }
    static native int hash(byte[] input, byte[] salt, byte[] out);
}
EOF
cat > "$work/java/GlueCheck.java" << 'EOF'
package com.automatethethings.xkey.pin;

import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

public final class GlueCheck {
    private static boolean failed;

    private static void expect(String name, Object want, Object got) {
        boolean same = want.equals(got);
        failed |= !same;
        System.out.println(same ? "ok   jni " + name : "FAIL jni " + name + ": " + got + ", not " + want);
    }

    /** The answer of a call, and the tag it wrote. */
    private static String hash(byte[] input, byte[] salt) {
        byte[] out = new byte[32];
        int answer = NativeArgon2.hash(input, salt, out);
        return answer + " " + HexFormat.of().formatHex(out);
    }

    private static void refused(String name, int want, byte[] input, byte[] salt, byte[] out) {
        byte[] before = out == null ? null : out.clone();
        int answer = NativeArgon2.hash(input, salt, out);
        expect(name, want + " true", answer + " " + Arrays.equals(before, out));
    }

    public static void main(String[] args) throws Exception {
        List<String[]> records = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) records.add(line.split("\t"));
        HexFormat hex = HexFormat.of();
        for (String[] r : records) {
            expect(r[0], "0 " + r[3], hash(hex.parseHex(r[1]), hex.parseHex(r[2])));
        }

        byte[] input = {1};
        byte[] salt = new byte[16];
        byte[] out = new byte[32];
        Arrays.fill(out, (byte) 0x5a);
        refused("no input", -18, null, salt, out);
        refused("empty input", -4, new byte[0], salt, out);
        refused("no salt", -19, input, null, out);
        refused("salt of 15 bytes", -6, input, new byte[15], out);
        refused("no place for the hash", -1, input, salt, null);
        refused("31 bytes for the hash", -2, input, salt, new byte[31]);
        refused("33 bytes for the hash", -3, input, salt, new byte[33]);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CyclicBarrier together = new CyclicBarrier(2);
        List<Future<String>> answers = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            String[] r = records.get(i);
            answers.add(pool.submit(() -> {
                together.await();
                return hash(hex.parseHex(r[1]), hex.parseHex(r[2]));
            }));
        }
        for (int i = 0; i < 2; i++) {
            expect("two at once, " + records.get(i)[0], "0 " + records.get(i)[3], answers.get(i).get());
        }
        pool.shutdown();
        if (failed) System.exit(1);
    }
}
EOF
javac -d "$work/classes" "$work"/java/*.java
java -Djava.library.path="$work" -cp "$work/classes" \
    com.automatethethings.xkey.pin.GlueCheck "$work/records.tsv" < /dev/null || failed=1

# The ways out a JVM cannot bring about. The linker puts the functions below
# between the code and the C library, so each can be made to fail and each
# piece of memory is looked at when it is given back.
cat > "$work/faults.c" << 'EOF'
#include <errno.h>
#include <jni.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

struct array { jsize length; jbyte *bytes; };
static jbyte input_bytes[] = "an input to look for", salt_bytes[16], out_bytes[32];
static struct array input = {sizeof input_bytes, input_bytes};
static struct array salt = {sizeof salt_bytes, salt_bytes};
static struct array out = {sizeof out_bytes, out_bytes};

/* The call of each kind that fails, counted from 1; 0 for none. */
static struct faults { int map, thread, join, callocs, mallocs, read; } fail, calls;
static int mapped, dirty, exception;
static unsigned char *mapping;
static size_t mapping_length;
static size_t sizes[8];
static void *blocks[8];

void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_munmap(void *, size_t);
void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);
void __real_free(void *);
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __real_pthread_join(pthread_t, void **);

void *__wrap_mmap(void *at, size_t n, int prot, int flags, int fd, off_t offset) {
    if (++calls.map == fail.map) { errno = ENOMEM; return MAP_FAILED; }
    mapped++;
    mapping = __real_mmap(at, n, prot, flags, fd, offset);
    mapping_length = n;
    return mapping;
}
static void look_at(const unsigned char *memory, size_t n) {
    for (size_t i = 0; i < n; i++) dirty |= memory[i];
}
int __wrap_munmap(void *at, size_t n) {
    look_at(at, n);
    mapped--;
    return __real_munmap(at, n);
}
void *__wrap_malloc(size_t n) {
    if (++calls.mallocs == fail.mallocs) return NULL;
    void *block = __real_malloc(n);
    for (int i = 0; i < 8; i++)
        if (blocks[i] == NULL) { blocks[i] = block; sizes[i] = n; break; }
    return block;
}
void *__wrap_calloc(size_t n, size_t size) {
    return ++calls.callocs == fail.callocs ? NULL : __real_calloc(n, size);
}
void __wrap_free(void *block) {
    for (int i = 0; block != NULL && i < 8; i++)
        if (blocks[i] == block) {
            if (sizes[i] == sizeof input_bytes)
                for (size_t j = 0; j < sizes[i]; j++) dirty |= ((unsigned char *)block)[j];
            blocks[i] = NULL;
        }
    __real_free(block);
}
int __wrap_pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*f)(void *), void *x) {
    return ++calls.thread == fail.thread ? EAGAIN : __real_pthread_create(t, a, f, x);
}
/* The thread has ended all the same, so that nothing here depends on its speed. */
int __wrap_pthread_join(pthread_t t, void **value) {
    int answer = __real_pthread_join(t, value);
    return ++calls.join == fail.join ? ESRCH : answer;
}

static jsize JNICALL length_of(JNIEnv *env, jarray a) { (void)env; return ((struct array *)a)->length; }
static void JNICALL get(JNIEnv *env, jbyteArray a, jsize at, jsize n, jbyte *to) {
    (void)env;
    memcpy(to, ((struct array *)a)->bytes + at, (size_t)n);
    if (++calls.read == fail.read) exception = 1;
}
static void JNICALL set(JNIEnv *env, jbyteArray a, jsize at, jsize n, const jbyte *from) {
    (void)env;
    memcpy(((struct array *)a)->bytes + at, from, (size_t)n);
}
static jboolean JNICALL check(JNIEnv *env) { (void)env; return (jboolean)exception; }

JNIEXPORT jint JNICALL Java_com_automatethethings_xkey_pin_NativeArgon2_hash(
    JNIEnv *, jclass, jbyteArray, jbyteArray, jbyteArray);

static int run(const char *name, struct faults faults, int want) {
    struct JNINativeInterface_ functions;
    JNIEnv env = &functions;
    jbyte before[sizeof out_bytes];
    memset(&functions, 0, sizeof functions);
    functions.GetArrayLength = length_of;
    functions.GetByteArrayRegion = get;
    functions.SetByteArrayRegion = set;
    functions.ExceptionCheck = check;
    memset(out_bytes, 0x5a, sizeof out_bytes);
    memcpy(before, out_bytes, sizeof before);
    memset(&calls, 0, sizeof calls);
    fail = faults;
    mapped = dirty = exception = 0;
    int answer = Java_com_automatethethings_xkey_pin_NativeArgon2_hash(
        &env, NULL, (jbyteArray)&input, (jbyteArray)&salt, (jbyteArray)&out);
    int kept = 0;
    for (int i = 0; i < 8; i++) { kept += blocks[i] != NULL; blocks[i] = NULL; }
    int written = memcmp(before, out_bytes, sizeof before) != 0;
    /* After a thread failure the working memory is still there, overwritten. */
    int want_mapped = want == -33;
    int still_mapped = mapped;
    if (still_mapped) {
        look_at(mapping, mapping_length);
        __real_munmap(mapping, mapping_length);
    }
    int ok = answer == want && !dirty && still_mapped == want_mapped && !kept && written == (want == 0);
    printf("%s jni %s: answer %d", ok ? "ok  " : "FAIL", name, answer);
    if (!ok) printf(", not %d; memory not overwritten %d, still mapped %d, not %d, not given back %d, hash written %d",
                    want, dirty != 0, still_mapped, want_mapped, kept, written);
    printf("\n");
    return !ok;
}

int main(void) {
    int bad = 0;
    bad |= run("no fault", (struct faults){0}, 0);
    bad |= run("no working memory", (struct faults){.map = 1}, -22);
    bad |= run("no memory for the salt", (struct faults){.mallocs = 1}, -22);
    bad |= run("no memory for the input", (struct faults){.mallocs = 2}, -22);
    bad |= run("no memory for the thread list", (struct faults){.callocs = 1}, -22);
    bad |= run("no memory for the thread data", (struct faults){.callocs = 2}, -22);
    bad |= run("first thread not started", (struct faults){.thread = 1}, -33);
    bad |= run("fourth thread not started", (struct faults){.thread = 4}, -33);
    bad |= run("a thread of the last pass not started", (struct faults){.thread = 46}, -33);
    bad |= run("fourth thread not waited for", (struct faults){.join = 4}, -33);
    bad |= run("exception while the input is read", (struct faults){.read = 2}, -22);
    return bad;
}
EOF
"${glue[@]}" "$work/faults.c" "$cpp/argon2_jni.c" "$work"/obj/*.o -o "$work/faults" \
    -Wl,--wrap=mmap,--wrap=munmap,--wrap=malloc,--wrap=calloc,--wrap=free,--wrap=pthread_create,--wrap=pthread_join
"$work/faults" || failed=1

[ "$failed" -eq 0 ] || fail "the Argon2 source did not pass (see FAIL above)"
echo "reference-kat: every record and every check passed"
