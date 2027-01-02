// SPDX-License-Identifier: AGPL-3.0-only
/* A stand-in for Android's libc.so so that an unmodified NDK-built x86_64
 * shared library can be loaded by a glibc JVM. It exports, under the bionic
 * symbol version LIBC, exactly the libc symbols the Signal libargon2.so
 * imports, and forwards each to glibc (looked up with RTLD_NEXT). The
 * Argon2 code itself is not touched.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* bionic's stdio array; only debug printing to stderr uses it. */
char __sF[3 * 152];

static void *real(const char *name) {
    void *p = dlsym(RTLD_NEXT, name);
    if (p == NULL) {
        fputs("shim: missing glibc symbol\n", stderr);
        abort();
    }
    return p;
}

#define FWD(ret, name, params, args)                                  \
    ret name params {                                                 \
        static ret (*f) params;                                       \
        if (f == NULL) f = (ret (*) params) real(#name);              \
        return f args;                                                \
    }

FWD(int, __cxa_atexit, (void (*fn)(void *), void *arg, void *d), (fn, arg, d))
FWD(void *, calloc, (size_t n, size_t s), (n, s))
FWD(void *, malloc, (size_t n), (n))
FWD(void *, memcpy, (void *d, const void *s, size_t n), (d, s, n))
FWD(void *, memset, (void *d, int c, size_t n), (d, c, n))
FWD(int, pthread_create, (pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg), (t, a, fn, arg))
FWD(int, pthread_join, (pthread_t t, void **r), (t, r))
FWD(int, putchar, (int c), (c))
FWD(int, puts, (const char *s), (s))
FWD(int, strcmp, (const char *a, const char *b), (a, b))
FWD(size_t, strlen, (const char *s), (s))
FWD(int, strncmp, (const char *a, const char *b, size_t n), (a, b, n))

/* glibc headers rename strtoul under _GNU_SOURCE; export it by its own name. */
unsigned long shim_strtoul(const char *s, char **e, int b) __asm__("strtoul");
unsigned long shim_strtoul(const char *s, char **e, int b) {
    static unsigned long (*f)(const char *, char **, int);
    if (f == NULL) f = (unsigned long (*)(const char *, char **, int)) real("strtoul");
    return f(s, e, b);
}

void __cxa_finalize(void *d) {
    static void (*f)(void *);
    if (f == NULL) f = (void (*)(void *)) real("__cxa_finalize");
    f(d);
}

void free(void *p) {
    static void (*f)(void *);
    if (f == NULL) f = (void (*)(void *)) real("free");
    f(p);
}

void __stack_chk_fail(void) {
    void (*f)(void) = (void (*)(void)) real("__stack_chk_fail");
    f();
    abort();
}

void exit(int code) {
    void (*f)(int) = (void (*)(int)) real("exit");
    f(code);
    abort();
}

void pthread_exit(void *r) {
    void (*f)(void *) = (void (*)(void *)) real("pthread_exit");
    f(r);
    abort();
}

int printf(const char *fmt, ...) {
    int (*f)(const char *, va_list) = (int (*)(const char *, va_list)) real("vprintf");
    va_list ap;
    va_start(ap, fmt);
    int n = f(fmt, ap);
    va_end(ap);
    return n;
}

int sprintf(char *buf, const char *fmt, ...) {
    int (*f)(char *, const char *, va_list) = (int (*)(char *, const char *, va_list)) real("vsprintf");
    va_list ap;
    va_start(ap, fmt);
    int n = f(buf, fmt, ap);
    va_end(ap);
    return n;
}

/* The FILE* is a bionic __sF entry; all such output goes to glibc stderr. */
int fprintf(FILE *fp, const char *fmt, ...) {
    (void) fp;
    int (*f)(FILE *, const char *, va_list) = (int (*)(FILE *, const char *, va_list)) real("vfprintf");
    FILE **err = (FILE **) real("stderr");
    va_list ap;
    va_start(ap, fmt);
    int n = f(*err, fmt, ap);
    va_end(ap);
    return n;
}
