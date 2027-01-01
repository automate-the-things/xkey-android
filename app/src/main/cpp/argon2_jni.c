/*
 * The JNI function over the unchanged Argon2 reference implementation in
 * argon2/. It computes the one hash this app uses, and takes no cost.
 *
 * What this file adds to argon2_ctx():
 * - every copy of the input and of the hash made here is overwritten before
 *   its memory is given back, on each way out;
 * - argon2_ctx() returns without overwriting or freeing the working memory
 *   when a step after its allocation fails. The callbacks below remember that
 *   memory, so that it is overwritten and given back in each case;
 * - argon2_ctx() returns at the first thread that cannot be joined, without
 *   waiting for the others, which still use that memory and its stack. The
 *   functions between it and its threads below let it return only when every
 *   thread has ended and is joined, or detached where it cannot be joined.
 */
#include <jni.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "argon2.h"
#include "argon2/src/thread.h"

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

/* The threads that argon2_ctx() has started and that still compute.
 * PinHasher.derive calls this library inside its lock, one hash at a time, so
 * one count for the process is enough. Were there two calls at once, one whose
 * join fails would wait for the threads of both. */
static pthread_mutex_t workers_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t workers_ended = PTHREAD_COND_INITIALIZER;
static unsigned workers;

/* What a thread runs: one function of core.c, the same for every thread. It is
 * kept here, so that a thread needs no argument but the library's own, which
 * lives until argon2_ctx() returns. */
static argon2_thread_func_t worker_function;

static void worker_has_ended(void *unused) {
    (void)unused;
    pthread_mutex_lock(&workers_lock);
    if (--workers == 0) {
        pthread_cond_broadcast(&workers_ended);
    }
    pthread_mutex_unlock(&workers_lock);
}

/* The function of core.c does not return: it ends the thread with
 * pthread_exit(), which runs the cleanup handler. */
static void *run_worker(void *args) {
    argon2_thread_func_t function;

    pthread_mutex_lock(&workers_lock);
    function = worker_function;
    pthread_mutex_unlock(&workers_lock);
    pthread_cleanup_push(worker_has_ended, NULL);
    function(args);
    pthread_cleanup_pop(1);
    return NULL;
}

/* The threads that the argon2_ctx() of this thread has started and not joined
 * yet: at most XKEY_THREADS at once. argon2_ctx() starts and joins on the
 * thread that called it, so each caller has its own list and never settles a
 * thread of another one. */
static __thread argon2_thread_handle_t unjoined[XKEY_THREADS];
static __thread unsigned unjoined_count;

/* Takes a handle out of the list. Answers 0 when it is not there. */
static int take_out(argon2_thread_handle_t handle) {
    unsigned i;

    for (i = 0; i < unjoined_count; i++) {
        if (pthread_equal(unjoined[i], handle)) {
            unjoined[i] = unjoined[--unjoined_count];
            return 1;
        }
    }
    return 0;
}

/* The linker (--wrap, CMakeLists.txt) leads the library's calls of
 * argon2_thread_create() and argon2_thread_join() to the __wrap_ functions, and
 * the __real_ names to the functions of thread.c. Without that option the
 * library does not link. */
int __real_argon2_thread_create(argon2_thread_handle_t *handle,
                                argon2_thread_func_t func, void *args);
int __real_argon2_thread_join(argon2_thread_handle_t handle);
int __wrap_argon2_thread_create(argon2_thread_handle_t *handle,
                                argon2_thread_func_t func, void *args);
int __wrap_argon2_thread_join(argon2_thread_handle_t handle);

int __wrap_argon2_thread_create(argon2_thread_handle_t *handle,
                                argon2_thread_func_t func, void *args) {
    int result;

    if (unjoined_count == XKEY_THREADS) {
        return -1;
    }
    pthread_mutex_lock(&workers_lock);
    worker_function = func;
    workers++;
    pthread_mutex_unlock(&workers_lock);
    result = __real_argon2_thread_create(handle, run_worker, args);
    if (result != 0) {
        worker_has_ended(NULL);
    } else {
        unjoined[unjoined_count++] = *handle;
    }
    return result;
}

/* After an error argon2_ctx() frees what its threads use and returns, so the
 * error is reported only when none of them computes any more. This wait has no
 * time limit: a thread only computes, so it ends, and to return before it has
 * is what must not happen.
 *
 * argon2_ctx() then forgets the threads it has not joined, and each would keep
 * its stack until the process ends. So they are joined here, with the one whose
 * join failed, and detached where that fails as well. No handle is used after a
 * join or a detach of it has succeeded: when a thread cannot be started,
 * argon2_ctx() joins all the earlier ones whatever the answers are, also those
 * settled here. A handle that is not in the list is one of them. */
int __wrap_argon2_thread_join(argon2_thread_handle_t handle) {
    int result;

    if (!take_out(handle)) {
        return 0;
    }
    result = __real_argon2_thread_join(handle);
    if (result != 0) {
        pthread_mutex_lock(&workers_lock);
        while (workers != 0) {
            pthread_cond_wait(&workers_ended, &workers_lock);
        }
        pthread_mutex_unlock(&workers_lock);

        for (;;) {
            if (__real_argon2_thread_join(handle) != 0) {
                pthread_detach(handle);
            }
            if (unjoined_count == 0) {
                break;
            }
            handle = unjoined[--unjoined_count];
        }
    }
    return result;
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
 * given back in release_working_memory(), on every way out. */
static void free_working_memory(uint8_t *memory, size_t length) {
    (void)memory;
    (void)length;
    working_memory_overwritten = 1;
}

/* Overwrites the working memory, if argon2_ctx() has not, and gives it back.
 * No thread uses it any more, whatever argon2_ctx() answered. */
static void release_working_memory(void) {
    if (working_memory == NULL) {
        return;
    }
    if (!working_memory_overwritten) {
        wipe(working_memory, working_memory_length);
    }
    munmap(working_memory, working_memory_length);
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
    release_working_memory();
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
