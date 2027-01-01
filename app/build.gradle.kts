import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.security.MessageDigest
import java.util.Properties
import org.cyclonedx.model.Component
import org.cyclonedx.model.ExternalReference
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// As in the root build file, for the CycloneDX plugin's own classpath.
buildscript {
    dependencies {
        constraints {
            // guava 33.7.1-jre (CVE-2026-102554), from maven-core 3.10.0
            classpath(libs.guava.jre)
        }
    }
}

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    kotlin("kapt")
    jacoco
    // Applied here and not in the root project, so its libraries stay off the
    // classpath the Android and Kotlin plugins run with.
    alias(libs.plugins.cyclonedx.bom)
}

/**
 * Release signing credentials, from `keystore.properties` at the repository root
 * if it exists, otherwise from the environment so CI can supply them as secrets.
 * Both sources are absent from version control (see .gitignore).
 *
 * Returns null when the credentials are not fully configured; the release build
 * then has no signing config and fails rather than producing an unsigned APK.
 */
val releaseSigningCredentials: Map<String, String>? = run {
    val fromFile = rootProject.file("keystore.properties")
        .takeIf { it.exists() }
        ?.let { file -> Properties().apply { file.inputStream().use(::load) } }

    fun credential(key: String, environmentVariable: String): String? =
        fromFile?.getProperty(key)?.takeIf { it.isNotBlank() }
            ?: System.getenv(environmentVariable)?.takeIf { it.isNotBlank() }

    val storeFile = credential("storeFile", "XKEY_KEYSTORE_FILE")
    val storePassword = credential("storePassword", "XKEY_KEYSTORE_PASSWORD")
    val keyAlias = credential("keyAlias", "XKEY_KEY_ALIAS")
    val keyPassword = credential("keyPassword", "XKEY_KEY_PASSWORD")

    if (storeFile == null || storePassword == null || keyAlias == null || keyPassword == null) {
        null
    } else {
        mapOf(
            "storeFile" to storeFile,
            "storePassword" to storePassword,
            "keyAlias" to keyAlias,
            "keyPassword" to keyPassword
        )
    }
}

/**
 * The release's versionName and versionCode, from the Gradle properties
 * xkey.versionName and xkey.versionCode. scripts/release-version.sh derives both
 * from the release tag (docs/play-store/versioning.md). Null when neither is set:
 * a development build keeps the defaults in defaultConfig, and the App Bundle
 * tasks refuse to run (see the guard at the end of this file). A property that is
 * set must be valid: one set without the other, a blank value or a versionCode
 * outside 1..2100000000 (Google Play's limit) fails the build.
 */
val releaseVersion: Pair<String, Int>? = run {
    val name = providers.gradleProperty("xkey.versionName").orNull
    val code = providers.gradleProperty("xkey.versionCode").orNull
    if (name == null && code == null) {
        null
    } else {
        if (name == null || code == null || name.isBlank() || code.isBlank()) {
            throw GradleException(
                "Set both xkey.versionName and xkey.versionCode, non-blank, or neither " +
                    "(versionName=${name ?: "unset"}, versionCode=${code ?: "unset"})"
            )
        }
        val parsed = code.toIntOrNull()?.takeIf { it in 1..2_100_000_000 }
            ?: throw GradleException(
                "xkey.versionCode=$code is not an integer from 1 to 2100000000 (Google Play's limit)"
            )
        name to parsed
    }
}

android {
    namespace = "com.automatethethings.xkey"
    compileSdk = 37
    ndkVersion = libs.versions.ndk.get()

    defaultConfig {
        applicationId = "com.automatethethings.xkey"
        minSdk = 28  // Android 9 - Keystore StrongBox support
        // Google Play's target API requirement for new apps: API 36 since 2026-08-31
        // (docs/play-store/versioning.md cites the source).
        targetSdk = 36
        // A release build takes both from the release tag (releaseVersion above).
        versionCode = releaseVersion?.second ?: 1
        versionName = releaseVersion?.first ?: "1.0.0"

        // Keeps a real phone awake and animation-free for the run and restores it after.
        testInstrumentationRunner = "com.automatethethings.xkey.XKeyTestRunner"

        externalNativeBuild {
            cmake {
                // C only, so no C++ runtime library in the APK.
                arguments += "-DANDROID_STL=none"
                abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
            }
        }
    }

    // The Argon2 reference implementation and its JNI function.
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = libs.versions.cmake.get()
            // The default, app/.cxx, is outside the ignored build folder.
            buildStagingDirectory = layout.buildDirectory.dir("cxx").get().asFile
        }
    }

    signingConfigs {
        releaseSigningCredentials?.let { credentials ->
            create("release") {
                storeFile = rootProject.file(credentials.getValue("storeFile"))
                storePassword = credentials.getValue("storePassword")
                keyAlias = credentials.getValue("keyAlias")
                keyPassword = credentials.getValue("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Null when no credentials are configured. An unsigned release APK
            // cannot be installed or distributed, so assembleRelease/bundleRelease
            // fail below rather than emitting one that looks like a build success.
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isDebuggable = true
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
            // Instrument the debug variant so both JVM unit tests and
            // on-device instrumented tests emit coverage data.
            enableUnitTestCoverage = true
            enableAndroidTestCoverage = true
        }
        // The release's code and resource shrinking, optimisation and rules, in a
        // build a phone can take beside an installed app: signed with the debug key
        // and with an application id of its own. `make argon2-timing` measures in it,
        // and nothing publishes it.
        create("minified") {
            initWith(getByName("release"))
            applicationIdSuffix = ".minified"
            versionNameSuffix = "-minified"
            signingConfig = signingConfigs.getByName("debug")
            matchingFallbacks += "release"
            // What the instrumented test and its runner call, kept in this build type only.
            proguardFile("proguard-minified-test.pro")
            testProguardFile("proguard-minified-test.pro")
        }
    }

    // The build type the instrumented tests run on: debug, unless
    // -Pxkey.testBuildType=minified asks for the shrunk one.
    testBuildType = providers.gradleProperty("xkey.testBuildType").getOrElse("debug")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "/META-INF/versions/9/OSGI-INF/MANIFEST.MF"
            excludes += "/META-INF/{LICENSE.md,LICENSE-notice.md}"
        }
    }

    // AGP instruments the debug variant with this JaCoCo (its own default is
    // 0.8.14); the report tasks below read the data with jacoco.toolVersion.
    testCoverage {
        jacocoVersion = libs.versions.jacoco.get()
    }

    // Helpers the unit tests and the instrumented tests share, so that a unit
    // test can check what the instrumented tests rely on.
    sourceSets {
        listOf("test", "androidTest").forEach { getByName(it).kotlin.directories.add("src/sharedTest/kotlin") }
        // What PinHasherInstrumentedTest calls. The build type `minified` has it in
        // the app, where R8 sees what it uses; for any other one the test brings it.
        if (testBuildType != "minified") {
            getByName("androidTest").kotlin.directories.add("src/minified/kotlin")
        }
    }

    // Robolectric tests start the real activities, which read the app's
    // layouts and strings.
    testOptions {
        // A second layer under XKeyTestRunner: AGP passes --no-window-animation to
        // am instrument.
        animationsDisabled = true
        unitTests {
            isIncludeAndroidResources = true
        }
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        checkDependencies = true
    }
}

// Kotlin 2.4 makes the android { kotlinOptions } DSL an error; compilerOptions
// is its replacement.
kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.addAll(
            "-opt-in=kotlin.RequiresOptIn",
            "-opt-in=kotlinx.coroutines.ExperimentalCoroutinesApi"
        )
    }
}

// Room schema export location for kapt
kapt {
    arguments {
        arg("room.schemaLocation", "$projectDir/schemas")
    }
}

dependencies {
    // AndroidX Core
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.fragment.ktx)

    // Lifecycle
    implementation(libs.bundles.lifecycle)

    // Security
    implementation(libs.androidx.security.crypto)
    implementation(libs.androidx.biometric)

    // DataStore
    implementation(libs.androidx.datastore.preferences)

    // Room Database
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    kapt(libs.androidx.room.compiler)
    kapt(libs.kotlin.metadata.jvm)

    // Credentials (Android 14+ CredentialProvider)
    implementation(libs.androidx.credentials)

    // Material Design 3
    implementation(libs.material)

    // Networking
    implementation(libs.okhttp)

    // BouncyCastle (X.509 certificate generation; Argon2id PIN and vault hashing)
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.bouncycastle.bcpkix)

    // ExifInterface
    implementation(libs.androidx.exifinterface)

    // QR Code (ZXing)
    implementation(libs.zxing.core)

    // CameraX
    implementation(libs.camerax.core)
    implementation(libs.camerax.camera2)
    implementation(libs.camerax.lifecycle)
    implementation(libs.camerax.view)

    // Media3 (ExoPlayer)
    implementation(libs.media3.exoplayer)
    implementation(libs.media3.ui)

    // Coroutines
    implementation(libs.bundles.coroutines)

    // Unit Testing
    testImplementation(libs.bundles.testing)

    // Android Instrumented Testing
    androidTestImplementation(libs.bundles.androidTesting)
    androidTestImplementation(libs.androidx.test.uiautomator)

    // Raise lint's bcprov/bcpkix/bcutil and guava, and the APK's guava, to the fixed releases.
    constraints {
        add("androidLintTool", libs.bouncycastle.bcprov)
        add("androidLintTool", libs.bouncycastle.bcpkix)
        add("androidLintTool", libs.bouncycastle.bcutil)
        add("androidLintTool", libs.guava.jre)
        implementation(libs.guava.android)
        kapt(libs.guava.jre)
    }
}

// Override KGP's strict kotlin-build-tools-impl pin with the catalog's Kotlin.
configurations.named("kotlinAbiValidationCompatClasspath") {
    resolutionStrategy.eachDependency {
        if (requested.group == "org.jetbrains.kotlin" && requested.name == "kotlin-build-tools-impl") {
            useVersion(libs.versions.kotlin.get())
            because("KGP pins the ABI-validation build tools to 2.4.0")
        }
    }
}

// Resolve Robolectric's android-all jars here so unit tests run offline.
val robolectricAndroidAll = configurations.create("robolectricAndroidAll") {
    isCanBeConsumed = false
    isTransitive = false
}

// The API 30 jar is another version of the same module: in one configuration the newer wins.
val robolectricAndroidAllApi30 = configurations.create("robolectricAndroidAllApi30") {
    isCanBeConsumed = false
    isTransitive = false
}

dependencies {
    robolectricAndroidAll(libs.robolectric.android.all)
    robolectricAndroidAllApi30(libs.robolectric.android.all.api30)
}

val robolectricDependencyDir = layout.buildDirectory.dir("robolectric-deps")

val syncRobolectricAndroidAll = tasks.register<Sync>("syncRobolectricAndroidAll") {
    from(robolectricAndroidAll, robolectricAndroidAllApi30)
    into(robolectricDependencyDir)
}

/** Test JVMs per test task; the shard assignment below plans for this many. */
val testForks = 4

tasks.withType<Test>().configureEach {
    dependsOn(syncRobolectricAndroidAll)
    systemProperty("robolectric.offline", "true")
    systemProperty("robolectric.dependency.dir", robolectricDependencyDir.get().asFile.absolutePath)
    maxParallelForks = testForks
    // A failed test's whole message and causes in the log, not its class and line alone.
    testLogging { exceptionFormat = TestExceptionFormat.FULL }
}

// Test sharding: -PtestShards=<n> -PtestShard=<i> (0 <= i < n) runs only the
// test classes assigned to shard i, so n CI jobs split testDebugUnitTest with
// every class in exactly one of them. Nested classes go with their top-level
// class. The classes scripts/testdata/unit-shard-weights.tsv weighs (seconds
// per top-level class, from a full run: `make unit-shard-weights`) are given,
// heaviest first (ties by name), to the shard whose predicted seconds with it
// are least (ties to the lowest shard): the seconds of its slowest test JVM,
// with its classes dealt to them in name order, as Gradle deals them. Any
// other class goes to the shard its top-level
// class name hashes to. scripts/unit-shard-weights.py and
// scripts/testdata/test-shard-union-tests.py model this assignment. Without the
// properties every class runs.
val testShards = providers.gradleProperty("testShards").orNull?.toInt() ?: 1
val testShard = providers.gradleProperty("testShard").orNull?.toInt() ?: 0
require(testShards >= 1 && testShard in 0 until testShards) {
    "testShard must be in 0 until testShards: testShard=$testShard testShards=$testShards"
}

/** Weighted top-level class path (pkg/with/slashes/Name) to its shard; empty when unsharded. */
val testShardAssignment: Map<String, Int> = if (testShards <= 1) emptyMap() else {
    val weightFile = rootProject.layout.projectDirectory.file("scripts/testdata/unit-shard-weights.tsv")
    val weights = providers.fileContents(weightFile).asText.orNull.orEmpty().lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .map { line ->
            val parts = line.split('\t')
            val seconds = parts.getOrNull(1)?.toDoubleOrNull()
            require(parts.size == 2 && seconds != null && seconds >= 0.0) {
                "unit-shard-weights.tsv: want <class name><TAB><seconds>: '$line'"
            }
            parts[0].replace('.', '/') to seconds
        }
        .toList()
    require(weights.map { it.first }.toSet().size == weights.size) { "unit-shard-weights.tsv names a class twice" }
    // A shard's predicted seconds are its slowest test JVM's: Gradle deals a
    // shard's test classes, in name order, to its testForks JVMs in turn.
    val members = List(testShards) { sortedMapOf<String, Double>() }
    fun predicted(shard: Map<String, Double>): Double {
        val loads = DoubleArray(testForks)
        shard.values.forEachIndexed { k, seconds -> loads[k % testForks] += seconds }
        return loads.max()
    }
    weights.sortedWith(compareByDescending<Pair<String, Double>> { it.second }.thenBy { it.first })
        .associate { (name, seconds) ->
            val withIt = members.map { it.toSortedMap().apply { put(name, seconds) } }
            val lightest = members.indices.minWith(compareBy<Int> { predicted(withIt[it]) }.thenBy { it })
            members[lightest][name] = seconds
            name to lightest
        }
}

// make's GO_TEST_PKGS narrows `make test`'s testDebugUnitTest with --tests
// '<pkg>.*' filters and passes -PgoTestPkgs=true with them. A package with no
// unit tests then holds no matching class: that run passes empty instead of
// failing "No tests found for given includes". Without -PgoTestPkgs=true a
// filter that matches nothing still fails.
val goTestPkgs = providers.gradleProperty("goTestPkgs").orNull == "true"

tasks.withType<Test>().matching { it.name == "testDebugUnitTest" }.configureEach {
    if (goTestPkgs) {
        filter.isFailOnNoMatchingTests = false
    }
    if (testShards > 1) {
        val shards = testShards
        val shard = testShard
        val assigned = testShardAssignment
        exclude { element ->
            val path = element.relativePath.pathString
            val owner = path.substringBefore('$').removeSuffix(".class")
            !element.isDirectory && path.endsWith(".class") &&
                (assigned[owner] ?: Math.floorMod(owner.hashCode(), shards)) != shard
        }
    }
}

// Coverage: coverageReport (unit) and coverageReportWithDevice (unit plus instrumented).

// AGP resets jacoco.toolVersion in afterEvaluate, so set it in a later afterEvaluate.
afterEvaluate {
    jacoco {
        toolVersion = libs.versions.jacoco.get()
    }
}

/** Generated, framework, and DI classes carry no logic worth measuring. */
val coverageExclusions = listOf(
    "**/R.class", "**/R$*.class", "**/BuildConfig.*", "**/Manifest*.*",
    "**/*Test*.*", "android/**/*.*",
    "**/databinding/**", "**/*_Impl*.*",           // Room-generated DAOs
    "**/*\$\$serializer.*", "**/*\$Companion*.*",
    "**/*Kt\$*.*", "**/*\$WhenMappings*.*"
)

// Each coverage input names its producer's exact output, as Gradle 9 requires.

/** Where AGP writes the JVM unit-test execution data (UNIT_TEST_CODE_COVERAGE). */
val unitTestExecutionData = layout.buildDirectory.file(
    "outputs/unit_test_code_coverage/debugUnitTest/testDebugUnitTest.exec"
)

/** Where CI puts the test shards' execution data, one .exec per shard, for coverageReportFromExisting. */
val shardExecutionData = layout.buildDirectory.dir("outputs/unit_test_code_coverage/shards")

/** Where AGP writes the connected-test execution data (CODE_COVERAGE), one .ec per device. */
val instrumentedExecutionData = layout.buildDirectory.dir("outputs/code_coverage/debugAndroidTest")

fun JacocoReportBase.configureCoverageSources() {
    // The class trees are the compile tasks' outputs; order the report after
    // them. The test-running reports already depend on them through their tests.
    mustRunAfter("compileDebugKotlin", "compileDebugJavaWithJavac")
    val kotlinClasses = fileTree(layout.buildDirectory.dir("tmp/kotlin-classes/debug")) {
        exclude(coverageExclusions)
    }
    val javaClasses = fileTree(layout.buildDirectory.dir("intermediates/javac/debug")) {
        exclude(coverageExclusions)
    }
    classDirectories.setFrom(files(kotlinClasses, javaClasses))
    sourceDirectories.setFrom(files("$projectDir/src/main/kotlin", "$projectDir/src/main/java"))
}

tasks.register<JacocoReport>("coverageReport") {
    group = "verification"
    description = "JaCoCo coverage from JVM unit tests."
    dependsOn("testDebugUnitTest")

    configureCoverageSources()
    executionData.setFrom(unitTestExecutionData)
    reports {
        html.required.set(true)
        xml.required.set(true)
    }
}

/**
 * Builds a report from whatever coverage data is already on disk, without
 * running anything. Useful when a test failed but its coverage is still worth
 * reading, since a failing suite still exercised most of the code.
 */
tasks.register<JacocoReport>("coverageReportFromExisting") {
    group = "verification"
    description = "JaCoCo report from existing execution data (runs no tests)."

    configureCoverageSources()
    executionData.setFrom(
        unitTestExecutionData,
        fileTree(shardExecutionData) { include("**/*.exec") },
        fileTree(instrumentedExecutionData) { include("**/*.ec") }
    )
    reports {
        html.required.set(true)
        xml.required.set(true)
    }
}

tasks.register<JacocoReport>("coverageReportWithDevice") {
    group = "verification"
    description = "JaCoCo coverage from JVM unit tests plus on-device instrumented tests."
    dependsOn("testDebugUnitTest", "connectedDebugAndroidTest")

    configureCoverageSources()
    // Instrumented coverage lands under outputs/code_coverage as .ec files;
    // unit coverage is a .exec. Both feed the same report.
    executionData.setFrom(
        unitTestExecutionData,
        fileTree(instrumentedExecutionData) { include("**/*.ec") }
    )
    reports {
        html.required.set(true)
        xml.required.set(true)
    }
}

/**
 * Compares the Argon2 reference implementation with its SHA256SUMS, both ways: a
 * file that differs, one that is missing and one the list does not name each fail
 * the build. The files are the publisher's, byte for byte (docs/development.md).
 */
abstract class CheckArgon2Source : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceDirectory: DirectoryProperty

    @TaskAction
    fun compare() {
        val folder = sourceDirectory.get().asFile
        val listed = folder.resolve("SHA256SUMS").readLines().associate { line ->
            val match = Regex("([0-9a-f]{64})  (.+)").matchEntire(line)
                ?: throw GradleException("$folder/SHA256SUMS has a line that is not from sha256sum: $line")
            match.groupValues[2] to match.groupValues[1]
        }
        val present = folder.walkTopDown().filter { !it.isDirectory }
            .map { it.relativeTo(folder).invariantSeparatorsPath }
            .filter { it != "SHA256SUMS" }
            .toSet()
        val problems = (listed.keys - present).map { "$it is missing" } +
            (present - listed.keys).map { "$it is not in SHA256SUMS" } +
            (present intersect listed.keys).filter { name ->
                val digest = MessageDigest.getInstance("SHA-256").digest(folder.resolve(name).readBytes())
                digest.joinToString("") { "%02x".format(it) } != listed[name]
            }.map { "$it differs from its SHA-256 in SHA256SUMS" }
        if (listed.isEmpty() || problems.isNotEmpty()) {
            throw GradleException(
                "The Argon2 source in $folder is not the published one:\n" +
                    problems.sorted().ifEmpty { listOf("SHA256SUMS names no file") }
                        .joinToString("\n") { "  $it" }
            )
        }
    }
}

// It has no output, so it runs in every build, before anything is compiled.
val checkArgon2Source = tasks.register<CheckArgon2Source>("checkArgon2Source") {
    group = "verification"
    description = "Compares the Argon2 reference source with its SHA256SUMS."
    sourceDirectory = layout.projectDirectory.dir("src/main/cpp/argon2")
}
tasks.matching {
    it.name == "preBuild" || it.name.startsWith("configureCMake") || it.name.startsWith("buildCMake")
}.configureEach { dependsOn(checkArgon2Source) }

// `make sbom`: the CycloneDX JSON SBOM of what the release APK ships, read from
// the resolved releaseRuntimeClasspath; no test, kapt, lint or plugin dependency.
tasks.cyclonedxDirectBom {
    includeConfigs = listOf("releaseRuntimeClasspath")
    // Without this a dependency that does not resolve is left out of the SBOM.
    failOnUnresolvedDependencies = true
    projectType = Component.Type.APPLICATION
    componentGroup = "com.automatethethings"
    componentName = "xkey-android"
    componentVersion = provider { android.defaultConfig.versionName }
    // Named here because the plugin otherwise records the clone's own Git remote.
    externalReferences = listOf(
        ExternalReference().apply {
            type = ExternalReference.Type.VCS
            url = "https://github.com/automate-the-things/xkey-android"
        }
    )
    jsonOutput = layout.buildDirectory.file("reports/sbom/xkey-release.cdx.json")
    xmlOutput.convention(null as RegularFile?)

    // The plugin sees Gradle dependencies only. The Argon2 reference implementation
    // is compiled from src/main/cpp/argon2, so its entry is added here; the digest
    // is that of SHA256SUMS, which covers every file.
    val sums = layout.projectDirectory.file("src/main/cpp/argon2/SHA256SUMS").asFile
    val sbom = jsonOutput
    inputs.file(sums).withPropertyName("argon2Sums").withPathSensitivity(PathSensitivity.NONE)
    doLast {
        val purl = "pkg:github/P-H-C/phc-winner-argon2@20190702"
        val digest = MessageDigest.getInstance("SHA-256").digest(sums.readBytes())
            .joinToString("") { "%02x".format(it) }
        val file = sbom.get().asFile
        val bom = LinkedHashMap<Any?, Any?>(JsonSlurper().parse(file) as Map<*, *>)
        val component = linkedMapOf(
            "type" to "library",
            "bom-ref" to purl,
            "group" to "P-H-C",
            "name" to "phc-winner-argon2",
            "version" to "20190702",
            "hashes" to listOf(mapOf("alg" to "SHA-256", "content" to digest)),
            "licenses" to listOf(mapOf("license" to mapOf("id" to "Apache-2.0"))),
            "purl" to purl,
            "properties" to listOf(
                mapOf("name" to "xkey:source:commit", "value" to "62358ba2123abd17fccf2a108a301d4b52c01a7c"),
                mapOf("name" to "xkey:source:digest-of", "value" to "app/src/main/cpp/argon2/SHA256SUMS")
            )
        )
        bom["components"] = (bom["components"] as List<*>) + component

        val app = ((bom["metadata"] as Map<*, *>)["component"] as Map<*, *>)["bom-ref"]
        val (ofApp, others) = (bom["dependencies"] as List<*>).map { it as Map<*, *> }.partition { it["ref"] == app }
        val direct = ofApp.single()["dependsOn"] as List<*>
        bom["dependencies"] = listOf(linkedMapOf("ref" to app, "dependsOn" to direct + purl)) + others +
            linkedMapOf("ref" to purl, "dependsOn" to emptyList<String>())
        file.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(bom)) + "\n")
    }
}

// Refuse to produce an unsigned release artifact. Without this the release tasks
// succeed and emit an -unsigned.apk, which cannot be installed and is easy to
// mistake for a shippable build. The packaging tasks carry the check as well as
// the lifecycle tasks: they run before anything is signed (packageRelease signs
// the APK it writes, signReleaseBundle the bundle packageReleaseBundle wrote), so
// a build without the credentials stops before any release artifact exists.
val releaseSigningTasks = setOf(
    "assembleRelease", "bundleRelease", "packageRelease", "packageReleaseBundle", "signReleaseBundle"
)
// The App Bundle is what goes to Google Play, which refuses a reused versionCode,
// so it is only built with the release's version (releaseVersion above).
val releaseBundleTasks = setOf("bundleRelease", "packageReleaseBundle", "signReleaseBundle")
tasks.matching { it.name in releaseSigningTasks }.configureEach {
    // Resolved here, at configuration time, so the execution-time closure captures
    // plain values. Referencing the script properties directly from doFirst makes
    // the task unserializable for the configuration cache.
    val signingConfigured = releaseSigningCredentials != null
    val versionRequired = name in releaseBundleTasks
    val versionSet = releaseVersion != null
    doFirst {
        check(signingConfigured) {
            "Release signing is not configured. Create keystore.properties at the repository " +
                "root with storeFile/storePassword/keyAlias/keyPassword, or set XKEY_KEYSTORE_FILE, " +
                "XKEY_KEYSTORE_PASSWORD, XKEY_KEY_ALIAS and XKEY_KEY_PASSWORD in the environment. " +
                "Both are excluded from version control."
        }
        check(!versionRequired || versionSet) {
            "Release version is not set. The App Bundle needs -Pxkey.versionName and " +
                "-Pxkey.versionCode, from scripts/release-version.sh <tag> " +
                "(docs/play-store/versioning.md)."
        }
    }
}
