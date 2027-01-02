// SPDX-License-Identifier: AGPL-3.0-only
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

// A test app that is installed beside the app (tlsproof/README.md). It is never
// released: it has no release variant, and :app does not depend on it.
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.automatethethings.xkey.tlsproof"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.automatethethings.xkey.tlsproof"
        minSdk = 31  // SSLEngines.exportKeyingMaterial
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
    }
}

// No release variant, so a root assembleRelease or bundleRelease has no task here.
androidComponents {
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    testImplementation(libs.junit)

    // Raise lint's bcprov/bcpkix/bcutil and guava to the fixed releases, as :app does.
    constraints {
        add("androidLintTool", libs.bouncycastle.bcprov)
        add("androidLintTool", libs.bouncycastle.bcpkix)
        add("androidLintTool", libs.bouncycastle.bcutil)
        add("androidLintTool", libs.guava.jre)
    }
}

// Override KGP's strict kotlin-build-tools-impl pin with the catalog's Kotlin, as :app does.
configurations.named("kotlinAbiValidationCompatClasspath") {
    resolutionStrategy.eachDependency {
        if (requested.group == "org.jetbrains.kotlin" && requested.name == "kotlin-build-tools-impl") {
            useVersion(libs.versions.kotlin.get())
            because("KGP pins the ABI-validation build tools to 2.4.0")
        }
    }
}

// The properties app/build.gradle.kts reads: a run narrowed with GO_TEST_PKGS may
// match no class here, and of the test shards only shard 0 runs these tests.
val goTestPkgs = providers.gradleProperty("goTestPkgs").orNull == "true"
val testShard = providers.gradleProperty("testShard").orNull?.toInt() ?: 0

tasks.withType<Test>().configureEach {
    testLogging { exceptionFormat = TestExceptionFormat.FULL }
    if (goTestPkgs) {
        filter.isFailOnNoMatchingTests = false
    }
    enabled = testShard == 0
}
