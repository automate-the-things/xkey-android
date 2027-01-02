// SPDX-License-Identifier: AGPL-3.0-only
/* Prints the raw Argon2id v1.3 tag in hex for hex-encoded inputs, through
 * argon2_ctx() of the PHC reference code (ref.c, the same files the Signal
 * Android build compiles).
 * usage: katgen <pwd-hex> <salt-hex> <secret-hex|-> <ad-hex|-> <t> <m_kib> <p> <taglen>
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "argon2.h"

/* Decodes the hex string s into a new buffer, or "-" into none. Refuses an
 * odd length or a non-hex digit, so a malformed argument stops the run
 * instead of deriving from partly parsed bytes. */
static size_t unhex(const char *s, uint8_t **out) {
    if (strcmp(s, "-") == 0) { *out = NULL; return 0; }
    size_t len = strlen(s);
    if (len % 2 != 0) {
        fprintf(stderr, "odd-length hex: %s\n", s);
        exit(2);
    }
    size_t n = len / 2;
    *out = malloc(n ? n : 1);
    if (*out == NULL) { perror("malloc"); exit(1); }
    for (size_t i = 0; i < n; i++) {
        const char *pair = s + 2 * i;
        if (!isxdigit((unsigned char)pair[0]) || !isxdigit((unsigned char)pair[1])
            || sscanf(pair, "%2hhx", &(*out)[i]) != 1) {
            fprintf(stderr, "bad hex at offset %zu: %s\n", 2 * i, s);
            exit(2);
        }
    }
    return n;
}

int main(int argc, char **argv) {
    if (argc != 9) { fprintf(stderr, "usage\n"); return 2; }
    uint8_t *pwd, *salt, *secret, *ad;
    size_t pwdlen = unhex(argv[1], &pwd), saltlen = unhex(argv[2], &salt);
    size_t secretlen = unhex(argv[3], &secret), adlen = unhex(argv[4], &ad);
    uint32_t t = atoi(argv[5]), m = atoi(argv[6]), p = atoi(argv[7]), taglen = atoi(argv[8]);
    uint8_t *out = malloc(taglen);
    argon2_context ctx = {0};
    ctx.out = out; ctx.outlen = taglen;
    ctx.pwd = pwd; ctx.pwdlen = pwdlen;
    ctx.salt = salt; ctx.saltlen = saltlen;
    ctx.secret = secret; ctx.secretlen = secretlen;
    ctx.ad = ad; ctx.adlen = adlen;
    ctx.t_cost = t; ctx.m_cost = m; ctx.lanes = p; ctx.threads = p;
    ctx.version = ARGON2_VERSION_13;
    ctx.flags = ARGON2_DEFAULT_FLAGS;
    int rc = argon2_ctx(&ctx, Argon2_id);
    if (rc != ARGON2_OK) { fprintf(stderr, "%s\n", argon2_error_message(rc)); return 1; }
    for (uint32_t i = 0; i < taglen; i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
