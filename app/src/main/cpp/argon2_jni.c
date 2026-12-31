/*
 * The JNI function over the unchanged Argon2 reference implementation in
 * argon2/. It computes the one hash this app uses, and takes no cost.
 *
 * What this file adds to argon2_ctx():
 * - every copy of the input and of the hash made here is overwritten before
 *   its memory is given back, on each way out;
 * - argon2_ctx() returns without overwriting or freeing the working memory
 *   when a step after its allocation fails. The callbacks below remember that
 *   memory, so that it is overwritten in each case, and given back unless a
 *   thread failed.
 */
#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "argon2.h"

/* The costs and the hash length of PinHasher
 * (app/src/main/kotlin/com/automatethethings/xkey/pin/PinHasher.kt). A stored
 * hash can only be checked with the values it was made with. */
#define XKEY_MEMORY_KIB 65536u
#define XKEY_PASSES 3u
#define XKEY_LANES 4u
#define XKEY_THREADS 4u
#define XKEY_HASH_LENGTH 32
/* PinHasher makes salts of 32 bytes; hashes with 16 bytes exist. */
#define XKEY_MIN_SALT_LENGTH 16

/* More than the calling thread's part of one hash puts on its stack. */
#define XKEY_STACK_WIPE_LENGTH 16384

/* The working memory of the hash this thread computes, or NULL, and whether
 * argon2_ctx() has overwritten it. argon2_ctx() calls both callbacks on the
 * thread that called it. */
static __thread uint8_t *working_memory;
static __thread size_t working_memory_length;
static __thread int working_memory_overwritten;

/* Overwrites length bytes. The empty assembler statement reads the memory as
 * far as the compiler knows, so it cannot drop the write before it. */
static void wipe(void *memory, size_t length) {
    memset(memory, 0, length);
    __asm__ __volatile__("" : : "r"(memory) : "memory");
}

/* Overwrites the stack below the caller, where argon2_ctx() has left parts of
 * what it hashed. */
static __attribute__((noinline)) void wipe_stack(void) {
    uint8_t used[XKEY_STACK_WIPE_LENGTH];
    wipe(used, sizeof used);
}

/* mmap() and not malloc(): munmap() gives the memory back to the system at
 * once. argon2_ctx() reads the answer from *memory, not from the result. */
static int allocate_working_memory(uint8_t **memory, size_t length) {
    void *mapped = mmap(NULL, length, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        *memory = NULL;
        return ARGON2_MEMORY_ALLOCATION_ERROR;
    }
    working_memory = mapped;
    working_memory_length = length;
    working_memory_overwritten = 0;
    *memory = mapped;
    return ARGON2_OK;
}

/* argon2_ctx() has overwritten the memory when it calls this. The memory is
 * given back in release_working_memory(), which knows the answer. */
static void free_working_memory(uint8_t *memory, size_t length) {
    (void)memory;
    (void)length;
    working_memory_overwritten = 1;
}

/* Overwrites the working memory, if argon2_ctx() has not, and gives it back.
 * ARGON2_THREAD_FAIL does not tell whether every thread that was started has
 * ended, and one that has not would write to memory that is no longer there.
 * So after this answer the memory stays mapped until the process ends. The app
 * makes no further call then (NativeArgon2.kt), so it happens at most once. */
static void release_working_memory(int result) {
    if (working_memory == NULL) {
        return;
    }
    if (!working_memory_overwritten) {
        wipe(working_memory, working_memory_length);
    }
    if (result != ARGON2_THREAD_FAIL) {
        munmap(working_memory, working_memory_length);
    }
    working_memory = NULL;
    working_memory_length = 0;
}

static int argon2id(uint8_t *input, uint32_t input_length, uint8_t *salt,
                    uint32_t salt_length, uint8_t *hash) {
    argon2_context context;
    int result;

    memset(&context, 0, sizeof context);
    context.out = hash;
    context.outlen = XKEY_HASH_LENGTH;
    context.pwd = input;
    context.pwdlen = input_length;
    context.salt = salt;
    context.saltlen = salt_length;
    context.t_cost = XKEY_PASSES;
    context.m_cost = XKEY_MEMORY_KIB;
    context.lanes = XKEY_LANES;
    context.threads = XKEY_THREADS;
    context.version = ARGON2_VERSION_13;
    context.allocate_cbk = allocate_working_memory;
    context.free_cbk = free_working_memory;
    context.flags = ARGON2_DEFAULT_FLAGS;

    result = argon2_ctx(&context, Argon2_id);
    release_working_memory(result);
    wipe_stack();
    return result;
}

/* Copies length bytes of a Java array to new memory. NULL when there is no
 * memory or when the copy raised a Java exception. */
static uint8_t *copy_array(JNIEnv *env, jbyteArray array, jsize length) {
    uint8_t *copy = malloc((size_t)length);
    if (copy == NULL) {
        return NULL;
    }
    (*env)->GetByteArrayRegion(env, array, 0, length, (jbyte *)copy);
    if ((*env)->ExceptionCheck(env)) {
        wipe(copy, (size_t)length);
        free(copy);
        return NULL;
    }
    return copy;
}

/*
 * static native int hash(byte[] input, byte[] salt, byte[] out)
 *
 * Writes the Argon2id hash of input to out and answers ARGON2_OK (0). Any
 * other answer is an error number of argon2.h, and out is as it was:
 *
 *   ARGON2_MEMORY_ALLOCATION_ERROR (-22)  the memory could not be had
 *   ARGON2_THREAD_FAIL (-33)              a thread could not be started or
 *                                         waited for; do not call this again
 *   ARGON2_PWD_PTR_MISMATCH (-18), ARGON2_PWD_TOO_SHORT (-4)
 *                                         no input, or an empty one
 *   ARGON2_SALT_PTR_MISMATCH (-19), ARGON2_SALT_TOO_SHORT (-6)
 *                                         no salt, or less than 16 bytes
 *   ARGON2_OUTPUT_PTR_NULL (-1), ARGON2_OUTPUT_TOO_SHORT (-2),
 *   ARGON2_OUTPUT_TOO_LONG (-3)           no out, or not exactly 32 bytes
 *
 * Input and salt have no upper bound here: that of argon2.h, 2^32 - 1 bytes,
 * is more than a Java array can hold.
 */
JNIEXPORT jint JNICALL
Java_com_automatethethings_xkey_pin_NativeArgon2_hash(JNIEnv *env, jclass type,
                                                      jbyteArray input,
                                                      jbyteArray salt,
                                                      jbyteArray out) {
    uint8_t hash[XKEY_HASH_LENGTH] = {0};
    uint8_t *input_copy;
    uint8_t *salt_copy;
    jsize input_length;
    jsize salt_length;
    jsize out_length;
    int result = ARGON2_MEMORY_ALLOCATION_ERROR;

    (void)type;
    if (input == NULL) {
        return ARGON2_PWD_PTR_MISMATCH;
    }
    if (salt == NULL) {
        return ARGON2_SALT_PTR_MISMATCH;
    }
    if (out == NULL) {
        return ARGON2_OUTPUT_PTR_NULL;
    }
    input_length = (*env)->GetArrayLength(env, input);
    salt_length = (*env)->GetArrayLength(env, salt);
    out_length = (*env)->GetArrayLength(env, out);
    if (input_length < 1) {
        return ARGON2_PWD_TOO_SHORT;
    }
    if (salt_length < XKEY_MIN_SALT_LENGTH) {
        return ARGON2_SALT_TOO_SHORT;
    }
    if (out_length != XKEY_HASH_LENGTH) {
        return out_length < XKEY_HASH_LENGTH ? ARGON2_OUTPUT_TOO_SHORT
                                             : ARGON2_OUTPUT_TOO_LONG;
    }

    salt_copy = copy_array(env, salt, salt_length);
    if (salt_copy == NULL) {
        return result;
    }
    input_copy = copy_array(env, input, input_length);
    if (input_copy != NULL) {
        result = argon2id(input_copy, (uint32_t)input_length, salt_copy,
                          (uint32_t)salt_length, hash);
        wipe(input_copy, (size_t)input_length);
        free(input_copy);
        if (result == ARGON2_OK) {
            /* An exception raised here reaches the caller with the return. */
            (*env)->SetByteArrayRegion(env, out, 0, XKEY_HASH_LENGTH,
                                       (const jbyte *)hash);
            if ((*env)->ExceptionCheck(env)) {
                result = ARGON2_INCORRECT_PARAMETER;
            }
        }
        wipe(hash, sizeof hash);
    }
    free(salt_copy);
    return result;
}
