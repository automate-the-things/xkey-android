# Rules of the build type `minified` only, on top of proguard-rules.pro: what
# PinHasherInstrumentedTest and its runner call in the app, which the app's own
# code may use in another shape or not at all. The release does not read this file.
#
# Nothing here is about the compiled Argon2 code: a rule that is missing in
# proguard-rules.pro has to fail in this build as it would in a release.

# The classes the test calls
-keep class com.automatethethings.xkey.pin.PinHasher { *; }
-keep class com.automatethethings.xkey.pin.PinManager { *; }
-keep class com.automatethethings.xkey.pin.LockoutClock { *; }
-keep class com.automatethethings.xkey.settings.PinSettingsRepository { *; }
-keep class com.automatethethings.xkey.password.Argon2PassphraseHasher { *; }

# The app lock, which the test runner holds open
-keep class com.automatethethings.xkey.lock.AppLock { *; }
-keep class com.automatethethings.xkey.lock.AppLockMachine { *; }

# Libraries the test APK shares with the app and does not bring itself
-keep class kotlin.** { *; }
-keep class kotlinx.coroutines.** { *; }
-keep class org.bouncycastle.crypto.generators.Argon2BytesGenerator { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters { *; }
-keep class org.bouncycastle.crypto.params.Argon2Parameters$Builder { *; }

# What the libraries in the test APK name and do not bring, because they use it
# on a JVM only: MockK's Byte Buddy and its JUnit 5 and SLF4J support, and the
# asynchronous half of androidx.test. R8 stops at a missing class. The release
# has no such line, so a class the app itself misses still stops that build.
-dontwarn androidx.concurrent.futures.SuspendToFutureAdapter
-dontwarn com.sun.jna.**
-dontwarn edu.umd.cs.findbugs.annotations.SuppressFBWarnings
-dontwarn java.lang.instrument.**
-dontwarn org.junit.jupiter.api.**
-dontwarn org.slf4j.**
