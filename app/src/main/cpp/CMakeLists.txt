# The Argon2 reference implementation (argon2/, unchanged; argon2/SHA256SUMS
# lists its files) and the one JNI function over it, for app/build.gradle.kts.
cmake_minimum_required(VERSION 4.4)
project(xkey_argon2 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(argon2 STATIC
    argon2/src/argon2.c
    argon2/src/core.c
    argon2/src/encoding.c
    argon2/src/ref.c
    argon2/src/thread.c
    argon2/src/blake2/blake2b.c)
target_include_directories(argon2 PUBLIC argon2/include)

add_library(xkey_argon2 SHARED argon2_jni.c)
target_link_libraries(xkey_argon2 PRIVATE argon2)

# Optimised in the debug build too, where one hash would take seconds without.
target_compile_options(argon2 PRIVATE -O3)
target_compile_options(xkey_argon2 PRIVATE -O2 -Wall -Wextra -Werror)

# argon2.h marks its functions visible, so hiding the symbols of our own files
# is not enough: nothing of the static library may be exported.
set_target_properties(argon2 xkey_argon2 PROPERTIES C_VISIBILITY_PRESET hidden)
target_link_options(xkey_argon2 PRIVATE
    -Wl,--exclude-libs,ALL
    -Wl,--no-undefined
    # argon2_jni.c stands between the library and its threads.
    -Wl,--wrap=argon2_thread_create
    -Wl,--wrap=argon2_thread_join
    # Phones with 16 KiB memory pages load only libraries aligned for them.
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384)
