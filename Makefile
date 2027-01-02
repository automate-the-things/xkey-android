# SPDX-License-Identifier: AGPL-3.0-only
# xKey Android Makefile

.PHONY: help build clean test test-shard unit-shard-weights coverage-merge integration-test protocol-test webauthn-test install \
	lint lint-gates android-lint actionlint closing-links-test security trivy-fs ci ci-fast install-tools \
	tools-check tools-check-trivy tools-check-actionlint tools-check-gradle tools-check-native \
	deps-check deps-check-test sbom sbom-check-test licence-check licence-check-test licence-identifier-test notices-fetch-test notices docker-build docker-build-toolchain docker-build-it \
	docker-run toolchain-image it-image toolchain-image-id it-image-id image-history-check device-check coverage it-jvm-test it-jvm-test-shard \
	reaper-test revert-red-main-test code-review-test runner-select-test ci-tier-test build-image-test image-build-args-test image-tag-test ci-android-sdk-test codeql-sources-test fetch-test e2eprobe-args-test goxkey-layout e2e-setup e2e-setup-usb e2e-device e2e-device-usb apt-retry-test in-toolchain-image-test gradle-retry-test ci-verify-signatures-test release-check release-version-test release-bundle-verify-test argon2-reference-kat store-graphics test-pkgs-test tlsproof

.DEFAULT_GOAL := help

# The one pin file, shared with the image.
include scripts/tool-pins.sh

# make expands an exported command-line variable, a $(shell ...) in it included,
# for every command it starts. These two (see sbom) must stay literal, so they
# are unexported before the first $(shell ...) below.
unexport SBOM_VERSION_NAME SBOM_VERSION_CODE

DEBUG_APK := app/build/outputs/apk/debug/app-debug.apk
TLSPROOF_APK := tlsproof/build/outputs/apk/debug/tlsproof-debug.apk
# adb, first found: ADB=, $ANDROID_HOME, $ANDROID_SDK_ROOT, local.properties
# sdk.dir (escapes such as C\:\\sdk undone), adb on PATH, then the old default.
ADB_DEFAULT := $(HOME)/Android/Sdk/platform-tools/adb
ifeq ($(origin ADB),undefined)
SDK_DIR := $(shell sed -n 's/^[[:space:]]*sdk\.dir[[:space:]]*[=:][[:space:]]*//p' local.properties 2> /dev/null \
	| sed 's/\\\(.\)/\1/g' | tail -n 1)
ADB := $(firstword $(wildcard $(addsuffix /platform-tools/adb,$(ANDROID_HOME) $(ANDROID_SDK_ROOT) $(SDK_DIR))) \
	$(shell command -v adb 2> /dev/null) $(ADB_DEFAULT))
ADB_MISSING := adb not found; looked at $$ANDROID_HOME/platform-tools/adb ($(or $(ANDROID_HOME),unset)), \
	$$ANDROID_SDK_ROOT/platform-tools/adb ($(or $(ANDROID_SDK_ROOT),unset)), \
	local.properties sdk.dir/platform-tools/adb ($(or $(SDK_DIR),unset)), adb on PATH (none), $(ADB_DEFAULT)
else
ADB_MISSING := adb not found at ADB=$(ADB)
endif

# CI calls these same targets (the Makefile is the contract), so a red CI job reproduces locally with the same command.
GRADLEW ?= ./gradlew
# The devcontainer sets GRADLE_OFFLINE=true: every dependency comes from the
# image's read-only cache, nothing downloads at run time.
GRADLE := $(GRADLEW)$(if $(filter true,$(GRADLE_OFFLINE)), --offline)
# The go-xkey desktop checkout the developer scripts build the conformance probe from.
# The default is the checkout next to this repository: make runs in the
# Makefile's own directory (the include above fails anywhere else), and CURDIR
# is that directory whatever the caller's is (make -C).
GOXKEY_DIR ?= $(CURDIR)/../go-xkey
# A command-line GOXKEY_DIR=... is a recursively expanded variable: make would
# expand any $(...) or $$ in the path before exporting it. Keep it literal.
ifeq ($(origin GOXKEY_DIR),command line)
override GOXKEY_DIR := $(value GOXKEY_DIR)
endif
# The same for the go-xkms checkout of webauthn-test. Without one on the
# command line, scripts/webauthn-backend.sh reads the environment's or takes its
# own default.
ifeq ($(origin GOXKMS_DIR),command line)
override GOXKMS_DIR := $(value GOXKMS_DIR)
export GOXKMS_DIR
endif
# Recipes read the checkout path as $$GOXKEY_DIR, a quoted shell variable, never as
# $(GOXKEY_DIR) pasted into recipe text: see goxkey-layout.
export GOXKEY_DIR
TRIVY ?= trivy
TOOLS_BIN ?= $(HOME)/.local/bin

DEVCONTAINER := build/docker/devcontainer
IMAGE_TAG := $(DEVCONTAINER)/image-tag.sh
# The images' names (image-tag.sh): trusted, the default
# for a developer's own make and CI's push or dispatch on main, tags
# <hash>; pr, which ci.yml passes for every other run, tags pr-<hash>, and may
# take the trusted image of the same content (`docker tag`). The namespace is
# a name only and protects nothing: a pull request's run
# executes its own Makefile against the daemon main's runs use, so it can
# write any tag, a trusted one included. IMAGE_FRESH is the guard.
IMAGE_NAMESPACE ?= trusted
# Fresh trusted builds, until trusted runs get a daemon or registry pull requests cannot
# write. IMAGE_FRESH=true, which ci.yml sets on a trusted run, never reuses a
# tag: it builds every image from this checkout's fingerprinted inputs, with
# no build cache (--no-cache: a pull request's builds write the same cache)
# and its base images pulled (--pull) by the digests they are pinned to
# (BASE_IMAGE in scripts/tool-pins.sh, the Dockerfile's syntax line), and the
# build writes the image's ID to IMAGE_ID_DIR/<kind>.iid. `make -s
# toolchain-image-id` and `it-image-id` print the ID a run's stages use, so a
# tag written during the run cannot swap the image under them. A developer's
# make leaves IMAGE_FRESH false and reuses tags as before.
IMAGE_FRESH ?= false
IMAGE_ID_DIR ?= build/image-ids
# The toolchain image a job has pulled and checked (scripts/ci-image-cache.sh
# pull), by its local tag; empty by default. The integration build then takes
# the Android SDK, Gradle, the JDK and the warmed dependency cache from it, in
# place of the Dockerfile's `fetch` and `warm` stages, and downloads none of
# them. IMAGE_FRESH=true ignores it. Never set it from an unchecked name.
SDK_IMAGE ?=
# The run's trust class, read as scripts/ci-image-cache.sh reads it:
# CI_CACHE_CLASS, else main for a push or schedule, mq for a merge queue run,
# pr for the rest (a developer's make included). A main or mq run never keeps
# a tag the daemon already holds (a pull request's job may have written it);
# it builds, and its build points the tag at its own image. Nothing here
# removes a tag: another job on the same daemon may be about to run it.
IMAGE_TRUST_CLASS = $(or $(CI_CACHE_CLASS),$(if $(filter push schedule,$(GITHUB_EVENT_NAME)),main,$(if $(filter merge_group,$(GITHUB_EVENT_NAME)),mq,pr)))
# Compose interpolates the whole file, so every call sets both image tags,
# whichever service it runs.
COMPOSE := TOOLCHAIN_IMAGE=$$($(IMAGE_TAG) toolchain $(IMAGE_NAMESPACE)) IT_IMAGE=$${IT_IMAGE:-$$($(IMAGE_TAG) it $(IMAGE_NAMESPACE))} \
	docker compose -f $(DEVCONTAINER)/compose.yaml
# The caller's cache addresses, DEVCACHE_APT_PROXY, DEVCACHE_GOPROXY and
# DEVCACHE_NPM_REGISTRY from the environment (unset or empty for none), reach
# the build as the apt_proxy, goproxy and npm_registry BuildKit secrets, read
# by docker from those variables (env=), never as build arguments: a build
# argument is recorded in the image history, and the addresses stay off the
# command line. An unset variable gives an empty secret, which the Dockerfile
# skips.
DOCKER_BUILD := DOCKER_BUILDKIT=1 docker build -f $(DEVCONTAINER)/Dockerfile \
	--build-arg BASE_IMAGE=$(BASE_IMAGE) --build-arg GOLANG_IMAGE=$(GOLANG_IMAGE) \
	--secret id=apt_proxy,env=DEVCACHE_APT_PROXY \
	--secret id=goproxy,env=DEVCACHE_GOPROXY \
	--secret id=npm_registry,env=DEVCACHE_NPM_REGISTRY

help: ## Show this help
	@echo "xKey Android Build Targets"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(firstword $(MAKEFILE_LIST)) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "Output:"
	@echo "  Debug APK: $(DEBUG_APK)"

build: ## Build debug APK
	$(GRADLE) assembleDebug
	@echo ""
	@echo "APK: $(DEBUG_APK)"

tlsproof: ## Build the TLS proof test app (tlsproof/README.md), never part of a release, and print its APK's path
	$(GRADLE) :tlsproof:assembleDebug
	@echo ""
	@echo "APK: $(TLSPROOF_APK)"

# A throwaway keystore in build/release-check/ (deleted on exit, never
# committed) signs the release APK and App Bundle, the bundle with the version
# of RELEASE_CHECK_TAG (default v0.1.1-alpha, scripts/release-version.sh); the
# check fails unless apksigner (APK) and jarsigner/keytool (bundle) report that
# one certificate, bundletool validate passes on the bundle (BUNDLETOOL, or the
# pinned jar fetched into build/release-check-tools/) and the bundle carries
# the tag's versionCode. RELEASE_CHECK_OMIT=XKEY_KEY_ALIAS (any of the four)
# builds without that variable, RELEASE_CHECK_OMIT=VERSION without the version,
# so the target fails: the script exits 1 when the release guard refuses the
# build with its own message and left no release artifact it should have
# refused (make reports Error 1), 2 with GUARD BROKEN when it does not (Error 2).
# Then scripts/native-lib-check.sh looks at the native library in the APK.
release-check: ## Build a release APK and App Bundle signed with a throwaway key; verify the signer (apksigner, jarsigner), bundletool validate, the bundle's versionCode and the native library
	GRADLE="$(GRADLE)" ./scripts/release-check.sh
	scripts/native-lib-check.sh app/build/outputs/apk/release/app-release.apk

# build/docker/ is tracked source (the devcontainer image), so the root build/
# is emptied around it, never removed. Gradle's clean is app:clean and
# tlsproof:clean (the root project applies no plugin, so has no clean task) and
# only touches app/build and tlsproof/build.
clean: ## Clean all build artifacts and .class files
	$(GRADLE) clean
	find . -name "*.class" -type f -delete
	rm -rf app/build tlsproof/build .gradle/build-cache
	[ ! -d build ] || find build -mindepth 1 -maxdepth 1 ! -name docker -exec rm -rf {} +

# GO_TEST_PKGS (the CI template's name for the packages a change touched):
# space-separated Kotlin/Java package names such as
# com.automatethethings.xkey.protocol. Set, it narrows test (and through it
# it-jvm-test) to the unit tests in those packages and their subpackages, one
# Gradle --tests '<pkg>.*' filter per package on the unit-test task; unset or
# empty, every target runs as before. coverage, test-shard and
# it-jvm-test-shard ignore it: their JaCoCo data makes the coverage report over
# the whole unit suite, so they always run the whole suite. The names are
# checked here, in make, when a recipe that uses them is expanded: a bad name
# stops make before any line of that recipe reaches a shell or Gradle, under -n
# too. it-jvm-test expands its recipe only after its prerequisite
# docker-build-it has run (unless IT_IMAGE names a sha256 digest), so for it
# the image build runs first and the check then stops make before the
# integration service starts.
GO_TEST_PKGS_CHARS := a b c d e f g h i j k l m n o p q r s t u v w x y z \
	A B C D E F G H I J K L M N O P Q R S T U V W X Y Z 0 1 2 3 4 5 6 7 8 9 _ .
# $1 with every character in the list $2 removed.
go_test_pkgs_strip = $(if $2,$(call go_test_pkgs_strip,$(subst $(firstword $2),,$1),$(wordlist 2,$(words $2),$2)),$1)
# Non-empty when $1 is not a dotted sequence of Java identifiers.
go_test_pkg_bad = $(or $(call go_test_pkgs_strip,$1,$(GO_TEST_PKGS_CHARS)),$(filter .% %.,$1),$(findstring ..,$1),$(filter 0% 1% 2% 3% 4% 5% 6% 7% 8% 9%,$(subst ., ,$1)))
GO_TEST_PKGS_BAD = $(strip $(foreach p,$(GO_TEST_PKGS),$(if $(call go_test_pkg_bad,$p),$p)))
GO_TEST_PKGS_OK = $(if $(GO_TEST_PKGS_BAD),$(error usage: GO_TEST_PKGS="<package> ..." takes dotted Java package names such as com.automatethethings.xkey.protocol; not a package name: $(GO_TEST_PKGS_BAD)),$(strip $(GO_TEST_PKGS)))
# The filters, with a leading space, appended to the unit-test task, and
# -PgoTestPkgs=true with them: a package with no matching test class then
# passes empty instead of failing "No tests found for given includes"
# (app/build.gradle.kts). Unset or empty, neither is added.
GO_TEST_FILTERS = $(if $(GO_TEST_PKGS_OK), $(patsubst %,--tests '%.*',$(GO_TEST_PKGS_OK)) -PgoTestPkgs=true)
# The same packages handed to the make that runs inside the integration image.
GO_TEST_MAKE_ARG = $(if $(GO_TEST_PKGS_OK), GO_TEST_PKGS="$(GO_TEST_PKGS_OK)")

test: ## Run unit tests (JVM, no device); GO_TEST_PKGS="<pkg> ..." runs only those packages' tests (and subpackages')
	$(GRADLE) testDebugUnitTest$(GO_TEST_FILTERS)
	@echo ""
	@echo "Reports: app/build/reports/tests/testDebugUnitTest/"

# The name CI's coverage stage calls. No coverage threshold is
# ratified for this app, so none is enforced, and a value is refused rather
# than silently ignored.
coverage: ## Unit tests plus the JaCoCo report (no threshold is enforced); always the whole suite, GO_TEST_PKGS is ignored
	@[ -z "$(COVERAGE_THRESHOLD)" ] || { echo "COVERAGE_THRESHOLD=$(COVERAGE_THRESHOLD): no coverage threshold is ratified for this app, so none is enforced; leave it empty"; exit 1; }
	$(GRADLE) coverageReport
	@echo ""
	@echo "Report: app/build/reports/jacoco/coverageReport/html/index.html"

# One CI shard of the unit suite: the classes app/build.gradle.kts assigns to
# TEST_SHARD (0-based) of TEST_SHARDS (by measured weight, see
# unit-shard-weights, else by name hash), with their JaCoCo data copied to
# app/build/outputs/unit_test_code_coverage/shards/shard-<TEST_SHARD>.exec.
TEST_SHARDS ?= 6
test-shard: ## Run one shard of the unit tests, TEST_SHARD=<i> of TEST_SHARDS (default 6), and keep its coverage data; GO_TEST_PKGS is ignored
	@[ -n "$(TEST_SHARD)" ] || { echo "usage: make test-shard TEST_SHARD=<0..$$(($(TEST_SHARDS) - 1))> [TEST_SHARDS=$(TEST_SHARDS)]"; exit 2; }
	$(GRADLE) testDebugUnitTest -PtestShard=$(TEST_SHARD) -PtestShards=$(TEST_SHARDS)
	mkdir -p app/build/outputs/unit_test_code_coverage/shards
	cp app/build/outputs/unit_test_code_coverage/debugUnitTest/testDebugUnitTest.exec \
		app/build/outputs/unit_test_code_coverage/shards/shard-$(TEST_SHARD).exec

# test-shard's per-class weights: scripts/testdata/unit-shard-weights.tsv, the
# seconds each top-level test class took, from the JUnit XML of a full,
# unsharded run (Gradle skips it when the last run was one); then each shard's
# predicted seconds. Commit the file when the shards drift apart. It always
# runs the whole suite: a GO_TEST_PKGS-narrowed run would drop every other class.
unit-shard-weights: ## Rewrite the unit test shards' per-class weights from a full unit run and print each shard's predicted seconds; GO_TEST_PKGS is ignored
	$(GRADLE) testDebugUnitTest
	python3 -I scripts/unit-shard-weights.py --results app/build/test-results/testDebugUnitTest

# The JaCoCo report over every shard's .exec in
# app/build/outputs/unit_test_code_coverage/shards, against the class trees
# already in app/build; it runs no tests. No threshold, as in coverage.
coverage-merge: ## JaCoCo report from the unit-test shards' coverage data (runs no tests)
	@[ -z "$(COVERAGE_THRESHOLD)" ] || { echo "COVERAGE_THRESHOLD=$(COVERAGE_THRESHOLD): no coverage threshold is ratified for this app, so none is enforced; leave it empty"; exit 1; }
	@ls app/build/outputs/unit_test_code_coverage/shards/*.exec > /dev/null 2>&1 || { echo "no shard .exec in app/build/outputs/unit_test_code_coverage/shards"; exit 1; }
	$(GRADLE) coverageReportFromExisting
	@echo ""
	@echo "Report: app/build/reports/jacoco/coverageReportFromExisting/html/index.html"

# Android lint cannot be narrowed by package: GO_TEST_PKGS leaves it on the whole variant.
lint: android-lint ## Android lint on the debug variant (the repository's own gates run as lint-gates)

# The repository's own gates (scripts, workflows, their tests) are not part
# of lint: CI's lint-gates job runs `make lint-gates` in parallel with the
# image job's `make lint`, so nothing runs twice there. It runs without -k,
# so the first failing gate ends the run.
lint-gates: actionlint closing-links-test revert-red-main-test runner-select-test ci-tier-test reaper-test build-image-test image-build-args-test image-tag-test ci-android-sdk-test codeql-sources-test fetch-test apt-retry-test in-toolchain-image-test gradle-retry-test deps-check-test sbom-check-test licence-check-test licence-identifier-test notices-fetch-test code-review-test ci-verify-signatures-test e2eprobe-args-test test-pkgs-test release-version-test release-bundle-verify-test argon2-reference-kat ## actionlint over .github/workflows + GO_TEST_PKGS's narrowing of test and it-jvm-test + the signature check's fixtures + the revert workflow's closing-link and resume fixtures + the review workflow's fixtures + the reaper's fixtures + the concurrent image build fixtures + the image build-argument guard + the image tag's index sums + the CodeQL job's Android SDK + the CodeQL database's C files and ABIs + deps-check's fixtures (offline) + the SBOM check's and the licence check's fixtures + the licence identifier of every product file + the fetch of the notices' files + the image download helper's fixtures + the image builds' apt retries + the toolchain image's Gradle download retry + the toolchain launcher's cgroup parent and CPU cap + the desktop probe's arguments in the developer scripts + the release tag's versionCode mapping + the App Bundle verifier's refusals + the Argon2 source against its known answers

# The Argon2 reference implementation of app/src/main/cpp, compiled for this
# host with gcc: SHA256SUMS, the pin and passphrase records of
# app/src/test/resources/argon2-kat/vectors.json, and the JNI function, called
# by a host JVM and with memory and threads that cannot be had.
argon2-reference-kat: ## Compile the app's Argon2 C source for this host and check it against the known answers (needs gcc, jq and a JDK)
	scripts/argon2-kat/reference-kat.sh

android-lint: ## Android lint on the debug variant (abortOnError, see app/build.gradle.kts)
	$(GRADLE) lintDebug
	@echo ""
	@echo "Report: app/build/reports/lint-results-debug.html"

# actionlint delegates every SC* rule to shellcheck and, when shellcheck is not
# on PATH, silently disables those rules and still exits 0. Refuse to run in
# that state rather than report a gate that checked nothing.
actionlint: ## Lint the workflow files (requires actionlint + shellcheck on PATH)
	@command -v actionlint > /dev/null || { echo "actionlint not found on PATH"; exit 1; }
	@command -v shellcheck > /dev/null || { echo "shellcheck not found on PATH: actionlint would skip every SC rule"; exit 1; }
	actionlint

closing-links-test: ## Test revert-red-main.yml's closing-link parse against fixtures (bash + jq)
	./scripts/closing-links-test.sh

revert-red-main-test: ## Test that revert-red-main.yml resumes a partial run, against a stubbed forge API and a local remote (bash + git + jq)
	./scripts/revert-red-main-test.sh

code-review-test: ## Test code-review.yml's twin filter, owner-resume freshness and reconcile, verdict marker, paginated history reads and the review lock's budget-based waits, read out of the workflow and run against stubbed forge reads, clock and flock (bash + jq, offline)
	./scripts/code-review-test.sh

# CI runs this in the preflight job: the toolchain image has no python3.
.PHONY: release-workflow-test
release-workflow-test: ## Test release.yml's tag-only signed publishing, release-on-push.yml's tag and dispatch, and the GHCR owner namespace (offline)
	python3 -I scripts/tests/release-workflow-test.py

runner-select-test: ## Test ci.yml's runner selection step against a stubbed Actions API, and that preflight and the review scope job reach self-hosted runners only on the events they accept (bash + jq, offline)
	./scripts/runner-select-test.sh

ci-tier-test: ## Test that integration runs on every PR but a docs-only one, and that CI Gate, read from ci.yml, passes a skipped integration only on a docs-only PR (bash, offline)
	./scripts/ci-tier-test.sh

ci-verify-signatures-test: ## Test scripts/ci-verify-signatures.sh (signatures.yml's check) against offline git fixtures: fork head, head moved after the event, missing base or head object, registry only on the head; no file from the head ever runs (bash + git + ssh-keygen, offline)
	./scripts/tests/ci-verify-signatures-test.sh

reaper-test: ## Test reap-stale-ci-stacks.sh's image and lease rules against a stubbed docker (bash)
	./scripts/reap-stale-ci-stacks-test.sh

test-pkgs-test: ## Test GO_TEST_PKGS: test and it-jvm-test narrowed (one --tests filter per package, a bad name refused); coverage, test-shard and it-jvm-test-shard unchanged by it; unset or empty as today (make -n, offline)
	./scripts/test-pkgs-test.sh

build-image-test: ## Test two concurrent cold builds of one image tag (make docker-build-toolchain, docker-build-it), and that DEVCACHE_APT_PROXY reaches them only as the apt_proxy BuildKit secret, against a stubbed docker (bash)
	./scripts/build-image-test.sh

image-build-args-test: ## Test that no Dockerfile ARG/ENV, Makefile or script build argument, or workflow build-args entry carries a proxy, cache, mirror or registry address name (such values go in as BuildKit secrets), with its own fixtures (bash)
	./scripts/image-build-args-test.sh

image-tag-test: ## Test that the package index sums move the integration image tag and never the toolchain's, and scripts/apt-index-sum.sh against a stubbed docker (bash)
	./scripts/image-tag-test.sh

ci-android-sdk-test: ## Test that a CI job takes the Android SDK out of the published toolchain image, or from archives checked against scripts/tool-pins.sh, against a stubbed docker (bash)
	./scripts/ci-android-sdk-test.sh

codeql-sources-test: ## Test that scripts/codeql-sources.sh refuses a CodeQL database without one of the app's C files and a native build without one of its ABIs, against made-up ones, and that codeql.yml runs it (bash, git, jq and the JDK's jar; offline)
	./scripts/codeql-sources-test.sh

fetch-test: ## Test build/docker/devcontainer/fetch.sh, the image download helper, against a stubbed curl: the primary path, the GitHub API asset fallback among several assets, bad release JSON, API failures, checksum rejection, and redirects to a GitHub release (bash, offline)
	./scripts/fetch-test.sh

e2eprobe-args-test: ## Test scripts/e2eprobe-args.sh, the desktop probe's arguments, against old and new probe sources, scripts/goxkey-layout.sh against fake go-xkey and go-xkms trees, and that dev-interactive.sh and e2e-setup use both, running each against the go-xkey checkout next to the repository and a GOXKEY_DIR override, the setup targets against a stubbed Gradle and adb under -j, with a GOXKEY_DIR holding shell syntax, and without a checkout, webauthn-backend.sh's go-xkms checkout, also through webauthn-test, and that make help lists every described target (bash, offline)
	./scripts/e2eprobe-args-test.sh

apt-retry-test: ## Test that every Dockerfile stage running apt-get has build/docker/devcontainer/apt-retries.conf, and that apt-get update with it recovers from HTTP 500s of a loopback stub mirror and still fails on one that always fails (bash, apt-get, java; offline, unprivileged)
	./scripts/apt-retry-test.sh

in-toolchain-image-test: ## Test that scripts/in-toolchain-image.sh starts its containers under CI_CGROUP_PARENT (default ci.slice, empty for none, a bad name refused) with at most IN_IMAGE_MAX_CPUS (default 8) CPUs, against a fake docker (bash, offline)
	./scripts/in-toolchain-image-test.sh

gradle-retry-test: ## Test that the toolchain image's warm stage runs its Gradle dependency download through gradle-retry, and that the script, extracted from the Dockerfile, retries a resolution failure a bounded number of times against a stubbed gradle and still fails closed (bash, offline)
	./scripts/gradle-retry-test.sh

release-version-test: ## Test scripts/release-version.sh, the release tag to versionName/versionCode mapping: the codes of known tags, a code that rises in semver order, and the refusal of tags outside the mapping (bash, offline)
	./scripts/release-version-test.sh

release-bundle-verify-test: ## Test scripts/release-bundle-verify.sh with stubbed bundletool, jarsigner and keytool: it passes a validated, verified bundle with one signer and refuses a failed validate, a missing versionCode, an unsigned or partly signed jar and zero or two signers (bash, offline)
	./scripts/release-bundle-verify-test.sh

store-graphics: ## Redraw the Play store graphics drafts in docs/play-store/graphics (icon, feature graphic, OATH screenshots with example data) from the app via Robolectric
	XKEY_STORE_GRAPHICS_DIR=$(CURDIR)/docs/play-store/graphics $(GRADLE) :app:testDebugUnitTest --tests '*StoreGraphicsTest' --rerun

security: tools-check-trivy trivy-fs ## Security suite: trivy fs (vuln + secret, CRITICAL/HIGH blocking)

# Version and SHA-256 pinned in scripts/tool-pins.sh; install with `make install-tools`.
# Build output and the Gradle cache are skipped: they are generated, not source.
# build/ is generated except the tracked build/docker/ (the devcontainer image),
# and --skip-dirs cannot skip a directory but one child, so that is a second scan.
TRIVY_FS := $(TRIVY) fs --scanners vuln,secret --severity CRITICAL,HIGH --exit-code 1 \
	--format table --no-progress --ignorefile .trivyignore
trivy-fs: ## Trivy filesystem scan for dependency CVEs and leaked secrets
	$(TRIVY_FS) --skip-dirs build --skip-dirs app/build --skip-dirs tlsproof/build --skip-dirs .gradle --skip-dirs .kotlin .
	$(TRIVY_FS) build/docker

install-tools: ## Install the pinned, checksum-verified trivy into $(TOOLS_BIN)
	./scripts/install-trivy.sh $(TOOLS_BIN)

# The tool check fails closed when a tool is missing or off its pin.
tools-check: tools-check-trivy tools-check-actionlint tools-check-gradle tools-check-native ## Fail when a pinned tool is missing or off its pin

tools-check-trivy:
	@$(TRIVY) --version 2>/dev/null | grep -qx "Version: $(TRIVY_VERSION)" \
		|| { echo "trivy $(TRIVY_VERSION) not found (scripts/tool-pins.sh); run make install-tools"; exit 1; }

tools-check-actionlint:
	@actionlint -version 2>/dev/null | grep -qx "$(ACTIONLINT_VERSION)" \
		|| { echo "actionlint $(ACTIONLINT_VERSION) not found (scripts/tool-pins.sh)"; exit 1; }

# The wrapper and the image must name the same Gradle, and the Gradle the gates
# run ($(GRADLE): the wrapper on a host, the image's gradle inside it) must be it.
tools-check-gradle:
	@grep -q "gradle-$(GRADLE_VERSION)-bin.zip" gradle/wrapper/gradle-wrapper.properties \
		|| { echo "gradle-wrapper.properties is not on GRADLE_VERSION=$(GRADLE_VERSION) (scripts/tool-pins.sh)"; exit 1; }
	@v=$$($(GRADLE) --version 2>/dev/null | awk '$$1 == "Gradle" { print $$2; exit }'); \
		[ -n "$$v" ] || { echo "$(GRADLE) --version failed: no Gradle to run the gates"; exit 1; }; \
		[ "$$v" = "$(GRADLE_VERSION)" ] || { echo "$(GRADLE) is Gradle $$v, not GRADLE_VERSION=$(GRADLE_VERSION) (scripts/tool-pins.sh)"; exit 1; }

# Gradle takes the NDK and CMake versions from the version catalog, the image
# installs those of scripts/tool-pins.sh: both must name the same ones.
tools-check-native:
	@grep -qxF 'ndk = "$(ANDROID_NDK)"' gradle/libs.versions.toml \
		|| { echo "gradle/libs.versions.toml is not on ANDROID_NDK=$(ANDROID_NDK) (scripts/tool-pins.sh)"; exit 1; }
	@grep -qxF 'cmake = "$(ANDROID_CMAKE)"' gradle/libs.versions.toml \
		|| { echo "gradle/libs.versions.toml is not on ANDROID_CMAKE=$(ANDROID_CMAKE) (scripts/tool-pins.sh)"; exit 1; }

# Fail on a library behind a release older than 7 days, report a younger one. The one stage that needs the network: it runs
# Gradle without --offline. Exemptions: scripts/deps-check-exempt.txt.
deps-check: ## Latest-version check: fail on a release older than 7 days (needs the network)
	GRADLEW="$(GRADLEW)" ./scripts/deps-check.sh

deps-check-test: ## Test deps-check's release-age rule against fixtures (offline)
	./scripts/deps-check-test.sh

# Generated by the CycloneDX Gradle plugin from the build itself
# (cyclonedxDirectBom in app/build.gradle.kts). The licences come from each
# dependency's POM, which an --offline Gradle has only if it fetched it before.
# A release gives both SBOM_VERSION_NAME and SBOM_VERSION_CODE, its versionName
# and versionCode; the recipe reads them as shell variables, never as code.
SBOM := app/build/reports/sbom/xkey-release.cdx.json
sbom: export sbom_version_name := $(value SBOM_VERSION_NAME)
sbom: export sbom_version_code := $(value SBOM_VERSION_CODE)
sbom: ## Write the release APK's CycloneDX JSON SBOM, every dependency on releaseRuntimeClasspath with its version and licence, and check its shape (needs jq); CI runs it on a change to the release build
	$(GRADLE) :app:cyclonedxDirectBom \
	  $${sbom_version_name:+"-Pxkey.versionName=$$sbom_version_name"} \
	  $${sbom_version_code:+"-Pxkey.versionCode=$$sbom_version_code"}
	./scripts/sbom-check.sh $(SBOM)

sbom-check-test: ## Test sbom-check.sh, the SBOM's shape check, against a small SBOM and broken copies of it (bash + jq, offline)
	./scripts/sbom-check-test.sh

# The one file of notices: the app's Licences screen reads it and a release
# publishes it.
NOTICES := app/src/main/res/raw/third_party_notices.md
NOTICES_FILES := app/build/reports/sbom/notices-files.tsv
notices: sbom ## Write the third-party notices from the release SBOM and the files of its parts (needs jq, a JDK and the network); commit the result
	NOTICES_SBOM=$(CURDIR)/$(SBOM) NOTICES_OUT=$(CURDIR)/$(NOTICES_FILES) \
	  $(GRADLE) --no-configuration-cache --init-script scripts/notices.init.gradle :app:noticesParts
	./scripts/notices.sh $(SBOM) $(NOTICES_FILES) $(NOTICES)

licence-check: sbom ## Generate the release SBOM and fail on a dependency whose licence docs/licence-allowlist does not cover or that has no entry in the notices, or one whose licence text is another licence's, cut short or not closed, or a product file without its licence identifier (needs jq)
	./scripts/licence-identifier.sh --check
	./scripts/licence-check.sh $(SBOM) docs/licence-allowlist $(NOTICES)

licence-check-test: ## Test licence-check.sh, the dependency licence check, and notices.sh, which writes the notices it reads, against small SBOMs and allowlists (bash + jq + jar, offline)
	./scripts/licence-check-test.sh

licence-identifier-test: ## Test licence-identifier.sh on a small repository, and check this one: every product file states AGPL-3.0-only (bash + git, offline)
	./scripts/licence-identifier-test.sh

notices-fetch-test: ## Test that scripts/notices.init.gradle tells an archive that was never published from one that could not be fetched, with the real Gradle and a small repository on the loopback address (bash + jq + a JDK + Gradle, offline)
	GRADLEW="$(GRADLEW)" ./scripts/notices-fetch-test.sh

docker-build: docker-build-toolchain docker-build-it ## Build the toolchain and integration images (skips a tag the daemon holds)

# reuse_or_build <image-tag.sh kind>,<Dockerfile target>: with IMAGE_FRESH=true,
# build $$tag fresh (above). Else keep $$tag when the daemon holds it, in a
# pr-class run only (IMAGE_TRUST_CLASS); in the pr namespace, else take the
# trusted image of the same content under $$tag; else build it. Each path
# writes the ID it took to IMAGE_ID_DIR/<kind>.iid and $$tag to <kind>.tag, so
# image_id hands that ID to the run without looking the tag up again: on a
# daemon other jobs share, another job may point the tag elsewhere at any
# moment (its own build of the same content does). Taking an image
# re-tags it, which moves its .Metadata.LastTagTime: the last-used mark
# scripts/reap-stale-ci-stacks.sh ages an image by. Also the fresh build, and
# the ci.image.repository label on every build, by which the reaper finds this
# repo's images a later build has untagged. Every build goes through scripts/build-image.sh, which builds under a
# name of its own and only then points $$tag at the ID the build wrote, so
# concurrent cold builds of one tag all succeed; with IMAGE_FRESH=true it
# keeps that name, which the stages' ID needs.
# The integration build alone takes APK_INDEX_SUM, the Alpine package index
# checksum its tag hashes (image-tag.sh). The base is Debian, so CI's sum is
# `none` and the Dockerfile declares no ARG for it. Its Debian counterpart,
# APT_INDEX_SUM (scripts/apt-index-sum.sh), goes to
# the integration build alone too, whose stage declares it and runs
# `apt-get upgrade`, so a new sum rebuilds with the fixed packages.
# With SDK_IMAGE set (above) the integration build takes its `fetch` and `warm`
# stages from that image; a toolchain build never does, nor a fresh one.
DOCKER_BUILD_IMAGE = env $(DOCKER_BUILD) --label "ci.image.repository=$${tag%%:*}" --target $(2) \
	$(if $(filter integration,$(2)),--build-arg "APK_INDEX_SUM=$${APK_INDEX_SUM:-}" --build-arg "APT_INDEX_SUM=$${APT_INDEX_SUM:-}" $(SDK_CONTEXTS))
SDK_CONTEXTS = $(if $(filter true,$(IMAGE_FRESH)),,$(if $(SDK_IMAGE),--build-context "fetch=docker-image://$(SDK_IMAGE)" --build-context "warm=docker-image://$(SDK_IMAGE)"))
reuse_or_build = iid="$(IMAGE_ID_DIR)/$(1).iid" id=; mkdir -p "$(IMAGE_ID_DIR)" && rm -f "$$iid" "$(IMAGE_ID_DIR)/$(1).tag" || exit; \
	if [ "$(IMAGE_FRESH)" = true ]; then \
		case "$(BASE_IMAGE)" in *@sha256:*) ;; *) echo "BASE_IMAGE=$(BASE_IMAGE) is not pinned by digest (scripts/tool-pins.sh)"; exit 1 ;; esac; \
		case "$(GOLANG_IMAGE)" in *@sha256:*) ;; *) echo "GOLANG_IMAGE=$(GOLANG_IMAGE) is not pinned by digest (scripts/tool-pins.sh)"; exit 1 ;; esac; \
		./scripts/build-image.sh --keep-name "$$tag" "$$iid" $(DOCKER_BUILD_IMAGE) --pull --no-cache; \
	else \
		{ [ "$(IMAGE_TRUST_CLASS)" = pr ] && id=$$(docker image inspect -f '{{.Id}}' "$$tag" 2> /dev/null) \
			&& docker tag "$$id" "$$tag"; } \
		|| { [ "$(IMAGE_NAMESPACE)" = pr ] && trusted=$$($(IMAGE_TAG) $(1)) \
			&& id=$$(docker image inspect -f '{{.Id}}' "$$trusted" 2> /dev/null) && docker tag "$$id" "$$tag"; } \
		|| { id=; ./scripts/build-image.sh "$$tag" "$$iid" $(DOCKER_BUILD_IMAGE); }; \
	fi && { [ -z "$$id" ] || printf '%s' "$$id" > "$$iid"; } && printf '%s\n' "$$tag" > "$(IMAGE_ID_DIR)/$(1).tag"

# image_id <image-tag.sh kind>,<tag>: the ID the run's stages use. With
# IMAGE_FRESH=true, the one the fresh build wrote, never a tag lookup. Else,
# when IMAGE_ID_DIR/<kind>.tag names <tag>, the ID docker-build-<kind> (or
# scripts/ci-image-cache.sh) took for it, IMAGE_ID_DIR/<kind>.iid, again with
# no tag lookup: on a daemon other jobs share, another job can move or remove
# the tag between the build and this read. Else the image the tag names now.
image_id = f="$(IMAGE_ID_DIR)/$(1)"; if [ "$(IMAGE_FRESH)" = true ]; then id=$$(cat "$$f.iid"); \
		elif [ -s "$$f.iid" ] && [ "$$(cat "$$f.tag" 2> /dev/null)" = "$(2)" ]; then id=$$(cat "$$f.iid"); \
		else id=$$(docker image inspect -f '{{.Id}}' "$(2)"); fi || exit; \
	printf '%s\n' "$$id" | grep -Eqx 'sha256:[0-9a-f]{64}' || { echo "$(1) image: '$$id' is not an image ID" >&2; exit 1; }; \
	echo "$$id"

docker-build-toolchain:
	@tag=$$($(IMAGE_TAG) toolchain $(IMAGE_NAMESPACE)) || exit; \
		$(call reuse_or_build,toolchain,toolchain)

docker-build-it:
	@tag=$${IT_IMAGE:-$$($(IMAGE_TAG) it $(IMAGE_NAMESPACE))} || exit; \
		$(call reuse_or_build,it,integration)

docker-run: docker-build-toolchain ## Run CMD in the toolchain image, e.g. make docker-run CMD="make build test"
	@test -n "$(CMD)" || { echo 'usage: make docker-run CMD="make build"'; exit 2; }
	DOCKER_UID=$$(id -u) DOCKER_GID=$$(id -g) \
		$(COMPOSE) run --rm toolchain sh -c '$(CMD)'

toolchain-image: ## Print the toolchain image tag, hashed from its content
	@$(IMAGE_TAG) toolchain $(IMAGE_NAMESPACE)

it-image: ## Print the integration image tag, hashed from its content
	@$(IMAGE_TAG) it $(IMAGE_NAMESPACE)

# The image IDs CI runs its stages on, after `make docker-build`.
toolchain-image-id: ## Print the toolchain image's ID (IMAGE_FRESH=true: the one its build wrote)
	@tag=$$($(IMAGE_TAG) toolchain $(IMAGE_NAMESPACE)) || exit; \
		$(call image_id,toolchain,$$tag)

it-image-id: ## Print the integration image's ID (IMAGE_FRESH=true: the one its build wrote)
	@tag=$${IT_IMAGE:-$$($(IMAGE_TAG) it $(IMAGE_NAMESPACE))} || exit; \
		$(call image_id,it,$$tag)

# IMAGES: the images to check, by tag or ID; empty checks the toolchain and
# integration tags. The DEVCACHE_* values to look for come from the environment.
IMAGES ?=
image-history-check: ## Fail when an image's history or config holds a cache address or proxy setting (IMAGES, default the toolchain and integration tags)
	@if [ -n "$(IMAGES)" ]; then set -- $(IMAGES); \
		else set -- "$$($(IMAGE_TAG) toolchain $(IMAGE_NAMESPACE))" "$${IT_IMAGE:-$$($(IMAGE_TAG) it $(IMAGE_NAMESPACE))}" || exit; fi; \
		./scripts/image-history-check.sh "$$@"

# CI's integration and soak jobs: the instrumented suites need a device, which
# the runners lack, so CI proves the hardened integration image with the JVM
# suite, offline. IT_PROJECT names the compose project CI tears down.
IT_PROJECT ?= xkey-android-it
# An IT_IMAGE that is an image ID (`make -s
# it-image-id`, as CI passes) is run as it is, with no build and no tag lookup.
# The suite runs on a copy of the image's /src in the
# /tmp tmpfs. The service's root is read-only, and Gradle 9 refuses a project
# directory it cannot write ("Configuring project ':app' without an existing
# directory is not allowed"); kapt also writes Room's schemas into app/schemas.
# The copy is exactly the image's source, and nothing the image holds is written.
it-jvm-test: $(if $(filter sha256:%,$(IT_IMAGE)),,docker-build-it) ## Run the JVM unit suite in the hardened integration image (no device)
	$(COMPOSE) -p $(IT_PROJECT) run --rm integration \
		sh -c 'cp -R /src /tmp/src && cd /tmp/src && exec make test$(GO_TEST_MAKE_ARG)'

# One CI shard of it-jvm-test: the JVM unit suite's shard IT_SHARD (0-based) of
# IT_SHARDS, through `make test-shard`, in the same hardened integration
# service. CI runs the IT_SHARDS shards as parallel jobs, each under its own
# IT_PROJECT, so their compose stacks never collide on one host.
IT_SHARDS ?= 6
it-jvm-test-shard: $(if $(filter sha256:%,$(IT_IMAGE)),,docker-build-it) ## Run shard IT_SHARD=<i> of IT_SHARDS (default 6) of the JVM unit suite in the hardened integration image (no device); GO_TEST_PKGS is ignored
	@case "$(IT_SHARD)" in ''|*[!0-9]*) echo "usage: make it-jvm-test-shard IT_SHARD=<0..$$(($(IT_SHARDS) - 1))> [IT_SHARDS=$(IT_SHARDS)]"; exit 2;; esac
	$(COMPOSE) -p $(IT_PROJECT) run --rm integration \
		sh -c 'cp -R /src /tmp/src && cd /tmp/src && exec make test-shard TEST_SHARD=$(IT_SHARD) TEST_SHARDS=$(IT_SHARDS)'

ci-fast: lint lint-gates build test ## Everything CI runs except the security scan

ci: ci-fast security ## Everything a PR must pass

install: device-check build ## Build and install debug APK via ADB
	$(ADB) install -r $(DEBUG_APK)

# The connected suites need a device or emulator over adb; without one they
# stop here rather than deep inside Gradle.
device-check:
	@command -v $(ADB) > /dev/null 2>&1 \
		|| { echo '$(ADB_MISSING): the instrumented suites need adb and a device or emulator'; exit 1; }
	@[ -n "$$($(ADB) devices 2> /dev/null | awk 'NR > 1 && $$2 == "device"')" ] \
		|| { echo "no device or emulator reachable ($(ADB) devices lists none ready): connect one first"; exit 1; }

integration-test: device-check ## Run instrumented (on-device) tests
	$(GRADLE) connectedDebugAndroidTest
	@echo ""
	@echo "Reports: app/build/reports/androidTests/connected/"

protocol-test: device-check ## Run the wire-protocol integration suite only (in-process pairing server)
	$(GRADLE) connectedDebugAndroidTest \
		-Pandroid.testInstrumentationRunnerArguments.class=com.automatethethings.xkey.e2e.ProtocolIntegrationTest
	@echo ""
	@echo "Reports: app/build/reports/androidTests/connected/"

webauthn-test: device-check ## Run the WebAuthn E2E against the go-xkms relying party
	./scripts/webauthn-backend.sh start
	./scripts/webauthn-backend.sh provider
	$(GRADLE) connectedDebugAndroidTest \
		-Pandroid.testInstrumentationRunnerArguments.class=com.automatethethings.xkey.e2e.WebAuthnE2ETest
	@echo ""
	@echo "Stop the backend with: ./scripts/webauthn-backend.sh stop"

# goxkey-layout reads the checkout path from the environment ($$GOXKEY_DIR, exported
# above) as one quoted shell argument: make never pastes it into recipe text,
# so a quote, $$(...) or backquote in a directory name stays part of the path.
goxkey-layout:
	@./scripts/goxkey-layout.sh "$$GOXKEY_DIR"

# e2e-device and e2e-device-usb set up the phone only: they need Gradle and adb,
# not a desktop checkout, so a probe run from go-xkms/xkey uses them directly.
# e2e-device prints one line "link public key: <base64>", the key a paired
# desktop stores for the phone. am instrument prints a status only with -r and
# exits 0 when the test failed, and adb shell may end lines with a carriage
# return, so the recipe reads the status line itself; a second key brings a
# newline into the value, which the character check refuses.
# Both pass "settings app" to the step that sets a setting: by default a test run
# has settings of its own, which end with it.
e2e-device: install ## Configure a connected device/emulator for a conformance probe built elsewhere (TCP pairing on, adb forward :8444, prints the phone's link public key; no desktop checkout)
	$(GRADLE) assembleDebugAndroidTest
	$(ADB) install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
	$(ADB) shell am instrument -w \
		-e settings app \
		-e class com.automatethethings.xkey.e2e.TcpHsmSettingEnabler \
		com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner
	@out=$$($(ADB) shell am instrument -w -r \
		-e class com.automatethethings.xkey.e2e.LinkKeyReporter \
		com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner 2>&1); rc=$$?; \
	key=$$(printf '%s\n' "$$out" | tr -d '\r' | sed -n 's/^INSTRUMENTATION_STATUS: linkPublicKey=//p'); \
	[ "$$rc" -eq 0 ] || key=; \
	case $$key in \
	'' | *[!A-Za-z0-9+/=]*) \
		printf '%s\n' "$$out" >&2; \
		echo "e2e-device: the device did not report exactly one link public key (LinkKeyReporter, adb exit $$rc); its output is above" >&2; \
		exit 1 ;; \
	esac; \
	printf 'link public key: %s\n' "$$key"
	$(ADB) forward tcp:8444 tcp:8444

e2e-device-usb: install ## Configure a connected test device for a conformance probe built elsewhere, over USB (native USB on, no adb forward; no desktop checkout)
	$(GRADLE) assembleDebugAndroidTest
	$(ADB) install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
	$(ADB) shell am instrument -w \
		-e settings app \
		-e class com.automatethethings.xkey.e2e.NativeUsbSettingEnabler \
		com.automatethethings.xkey.debug.test/com.automatethethings.xkey.XKeyTestRunner

# e2e-setup and e2e-setup-usb are for the probe that builds from $$GOXKEY_DIR: the
# layout check is their only prerequisite and the device setup runs in a
# sub-make from the recipe, so even under make -j (or -j in MAKEFLAGS) Gradle
# and adb start only after the check has passed. The printed probe command
# anchors a relative $$GOXKEY_DIR to make's working directory, where the check and
# the argument helper resolved it, so the pasted cd neither reads a leading '-'
# as an option nor follows CDPATH to another checkout. The anchor is make's
# physical directory, kept whole (a trailing newline in its name survives),
# and the cd is -P: a 'link/..' in $$GOXKEY_DIR resolves through the filesystem,
# as the check and the helper resolved it, not by dropping 'link'.
e2e-setup: goxkey-layout ## Configure a connected device/emulator for the go-xkey conformance probe
	@$(MAKE) --no-print-directory e2e-device
	@echo ""
	@echo "Now launch the app and switch BLE on, then run:"
	@printf '  cd -P %s && go run ./cmd/e2eprobe %s\n' "$$(bash -c 'case $$1 in /*) ;; *) d=$$(pwd -P && printf x) && set -- "$${d%?x}/$$1" ;; esac; printf %q "$$1"' goxkey "$$GOXKEY_DIR")" "$$(./scripts/e2eprobe-args.sh "$$GOXKEY_DIR" localhost:8444)"
	@echo "Approve the pairing dialog on the device when it appears."

e2e-setup-usb: goxkey-layout ## Configure a connected test device for the conformance probe over USB (accessory mode; native USB on, no adb forward)
	@$(MAKE) --no-print-directory e2e-device-usb
	@echo ""
	@echo "Now launch the app and connect the phone to the desktop by USB."
	@echo "Accept the USB accessory prompt on the phone when it appears."
