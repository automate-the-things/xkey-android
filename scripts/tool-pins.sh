# shellcheck shell=sh disable=SC2034  # sourced: every name is read by its caller
# Every tool version and download SHA-256, as plain KEY=value lines read by the Dockerfile, the Makefile and install-trivy.sh.

# Debian stable slim, by index digest (docker.io/library/debian:trixie-slim).
# Debian, not alpine: aapt2 and the rest of the Android
# build-tools are glibc-only.
BASE_IMAGE=debian:trixie-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f

# JetBrains Runtime 21, the vendor and version gradle/gradle-daemon-jvm.properties
# asks for (https://github.com/JetBrains/JetBrainsRuntime/releases).
JBR_VERSION=21.0.11-b1163.116
JBR_SHA256_X64=097bf328b5bf5a236c095b8c8e5204c0eda91e5baa06b37383a7754b10671d8b
JBR_SHA256_AARCH64=21ff925581865d97da97df5c8bdb2ab320dbf6aa609a6556efe3c9a7a7c62db2

# Android command-line tools 23.0 (sdkmanager; build-only stage, never shipped).
# https://dl.google.com/android/repository/repository2-3.xml, cmdline-tools;latest
CMDLINE_TOOLS_BUILD=16111833
CMDLINE_TOOLS_SHA256=0877a1d048fe4a24efe2eff536ca4223f7adeb58648bb81909d33c446918cfa8

# SDK packages: compileSdk 37 (app/build.gradle.kts; androidx.core 1.19 sets
# minCompileSdk 37) and AGP 9.4's default build-tools (still 36.0.0). sdkmanager
# installs them; the build-only stage checks the result against these archives.
ANDROID_PLATFORM=android-37.0
ANDROID_PLATFORM_ARCHIVE=platform-37.0_r02.zip
ANDROID_PLATFORM_SHA256=840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d
ANDROID_BUILD_TOOLS=36.0.0
ANDROID_BUILD_TOOLS_ARCHIVE=build-tools_r36_linux.zip
ANDROID_BUILD_TOOLS_SHA256=5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b

# Gradle, as gradle-wrapper.properties names it; AGP 9.4 needs 9.6.0 or newer.
GRADLE_VERSION=9.8.1
GRADLE_SHA256=dce76f55f8e251a3a1f130eb120f30b3d271de2b76c9b0729d316b5a1b6dc01f

# trivy (https://github.com/aquasecurity/trivy/releases, trivy_<v>_checksums.txt).
TRIVY_VERSION=0.77.0
TRIVY_SHA256_X64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

# gradle-versions-plugin, `make deps-check` only, applied by an init script
# (https://plugins.gradle.org/m2/com/github/ben-manes/gradle-versions-plugin/).
DEPS_CHECK_PLUGIN_VERSION=0.54.0
DEPS_CHECK_PLUGIN_SHA256=1b02b5e7fab2dc052ae2f94753ee6db1ecda42813f7571b2729a9445b44ea5d5

# actionlint (https://github.com/rhysd/actionlint/releases): built from source
# with GO_VERSION, so the binary carries a current Go standard library (the
# release binaries are built with an older Go); module sums are verified by
# the Go checksum database.
ACTIONLINT_VERSION=1.7.12
# Go, only to build actionlint (https://go.dev/dl/, sha256 per archive).
GO_VERSION=1.27.4
GO_SHA256_AMD64=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
GO_SHA256_ARM64=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92

# lz4-java, the fixed release of the copy lint's intellij-core 32.5.1 shades
# (1.11.0, CVE-2026-106451); the Dockerfile's warm stage swaps its classes in.
# https://repo1.maven.org/maven2/at/yawk/lz4/lz4-java/ (lz4-java-<v>.jar.sha256)
LZ4_JAVA_VERSION=1.11.4
LZ4_JAVA_SHA256=58c8e0b813960d2a248e050c353baea73139b48a2ffc55382d42c69707e17325
