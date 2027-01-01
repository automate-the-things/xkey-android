# Rules of the build type `minified` only, on top of proguard-rules.pro: what
# PinHasherInstrumentedTest and its runner call in the app, which the app's own
# code may use in another shape or not at all. The release does not read this file.
#
# The timed code must be the release's: no rule here names PinHasher, PinManager,
# the PIN settings or the vault's hasher, or a whole package. The test reaches
# them through one class that only this build type has, and R8 shrinks, renames
# and inlines what is behind it under the rules of the release.
#
# Nothing here is about the compiled Argon2 code either: a rule that is missing in
# proguard-rules.pro has to fail in this build as it would in a release.

# The class the test calls
-keep class com.automatethethings.xkey.pin.Argon2TestEntry { public static <methods>; }

# Below, each class and member that the test, its runner and the libraries of the
# test APK name in the app, and no other. `allowoptimization` leaves R8 free to
# inline them into the app's code as in a release; they only have to be there
# under their names as well. (proguard-rules.pro already keeps androidx.) A new
# call of the test or the runner into Kotlin may need its member here too: without
# it the build passes and the test stops on the phone with a missing method.

# The app lock, which the test runner holds open
-keep,allowoptimization class com.automatethethings.xkey.lock.AppLock {
    public static final com.automatethethings.xkey.lock.AppLock INSTANCE;
    public final com.automatethethings.xkey.lock.AppLockMachine getMachine();
}
-keep,allowoptimization class com.automatethethings.xkey.lock.AppLockMachine { public final boolean unlocked(); }

# Bouncy Castle's generator, which the test compares with
-keep,allowoptimization class org.bouncycastle.crypto.generators.Argon2BytesGenerator {
    public <init>();
    public void init(org.bouncycastle.crypto.params.Argon2Parameters);
    public int generateBytes(byte[], byte[]);
}
-keep,allowoptimization class org.bouncycastle.crypto.params.Argon2Parameters
-keep,allowoptimization class org.bouncycastle.crypto.params.Argon2Parameters$Builder {
    public <init>(int);
    public *** withVersion(int);
    public *** withMemoryAsKB(int);
    public *** withIterations(int);
    public *** withParallelism(int);
    public *** withSalt(byte[]);
    public *** build();
}

# The Kotlin library, which the test APK does not bring itself
-keep,allowoptimization class kotlin.Lazy { java.lang.Object getValue(); }
-keep,allowoptimization class kotlin.LazyKt
-keep,allowoptimization class kotlin.LazyKt__LazyJVMKt { kotlin.Lazy lazy(kotlin.jvm.functions.Function0); }
-keep,allowoptimization class kotlin.Pair
-keep,allowoptimization class kotlin.Result {
    kotlin.Result$Companion Companion;
    java.lang.Object constructor-impl(java.lang.Object);
    java.lang.Throwable exceptionOrNull-impl(java.lang.Object);
}
-keep,allowoptimization class kotlin.Result$Companion
-keep,allowoptimization class kotlin.ResultKt { java.lang.Object createFailure(java.lang.Throwable); }
-keep,allowoptimization class kotlin.TuplesKt { kotlin.Pair to(java.lang.Object, java.lang.Object); }
-keep,allowoptimization class kotlin.Unit { kotlin.Unit INSTANCE; }
-keep,allowoptimization class kotlin.collections.ArraysKt
-keep,allowoptimization class kotlin.collections.ArraysKt___ArraysJvmKt { void sort(long[]); }
-keep,allowoptimization class kotlin.collections.ArraysKt___ArraysKt {
    java.lang.String joinToString$default(byte[], java.lang.CharSequence, java.lang.CharSequence, java.lang.CharSequence, int, java.lang.CharSequence, kotlin.jvm.functions.Function1, int, java.lang.Object);
}
-keep,allowoptimization class kotlin.collections.CollectionsKt
-keep,allowoptimization class kotlin.collections.CollectionsKt__CollectionsJVMKt { java.util.List listOf(java.lang.Object); }
-keep,allowoptimization class kotlin.collections.CollectionsKt__CollectionsKt { java.util.List listOf(java.lang.Object[]); }
-keep,allowoptimization class kotlin.collections.CollectionsKt___CollectionsKt { java.lang.Object last(java.util.List); }
-keep,allowoptimization class kotlin.collections.MapsKt
-keep,allowoptimization class kotlin.collections.MapsKt__MapsKt { java.util.LinkedHashMap linkedMapOf(kotlin.Pair[]); }
-keep,allowoptimization class kotlin.io.ByteStreamsKt { byte[] readBytes(java.io.InputStream); }
-keep,allowoptimization class kotlin.io.CloseableKt { void closeFinally(java.io.Closeable, java.lang.Throwable); }
-keep,allowoptimization class kotlin.jvm.functions.Function0 { java.lang.Object invoke(); }
-keep,allowoptimization class kotlin.jvm.functions.Function1 { java.lang.Object invoke(java.lang.Object); }
-keep,allowoptimization class kotlin.jvm.functions.Function2 { java.lang.Object invoke(java.lang.Object, java.lang.Object); }
-keep,allowoptimization class kotlin.jvm.internal.Intrinsics { boolean areEqual(java.lang.Object, java.lang.Object); }
-keep,allowoptimization class kotlin.jvm.internal.Lambda { <init>(int); }
-keep,allowoptimization class kotlin.jvm.internal.Ref$IntRef { <init>(); int element; }
-keep,allowoptimization class kotlin.jvm.internal.Ref$LongRef { <init>(); long element; }
-keep,allowoptimization class kotlin.jvm.internal.Ref$ObjectRef { <init>(); java.lang.Object element; }
-keep,allowoptimization class kotlin.text.CharsKt
-keep,allowoptimization class kotlin.text.CharsKt__CharJVMKt { int checkRadix(int); }
-keep,allowoptimization class kotlin.text.Charsets { java.nio.charset.Charset UTF_8; }
-keep,allowoptimization class kotlin.text.StringsKt
-keep,allowoptimization class kotlin.text.StringsKt__StringsJVMKt { java.lang.String repeat(java.lang.CharSequence, int); }
-keep,allowoptimization class kotlin.text.StringsKt__StringsKt {
    boolean contains$default(java.lang.CharSequence, java.lang.CharSequence, boolean, int, java.lang.Object);
    java.lang.CharSequence trim(java.lang.CharSequence);
}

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
