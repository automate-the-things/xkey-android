# SPDX-License-Identifier: AGPL-3.0-only
"""Offline regression tests for the release, release-on-push and toolchain publish workflows."""

import base64
import calendar
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
SECRETS = ("XKEY_KEYSTORE_BASE64", "XKEY_KEYSTORE_PASSWORD", "XKEY_KEY_ALIAS", "XKEY_KEY_PASSWORD")
VERSION_SCRIPT = ROOT / "scripts/release-version.sh"
BUNDLETOOL_FIXTURE = b"bundletool fixture"
SBOM_STEP = "Make the SBOM of the tagged commit"
# Git in the fixtures must not read the agent's config (signing, hooks).
GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.com",
               GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.com")


def step_script(workflow, name):
    step = workflow.split(f"      - name: {name}\n", 1)[1]
    step = step.split("\n      - ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


def on_block(workflow):
    return workflow.split("\non:\n", 1)[1].split("\n\n", 1)[0]


def run_bash(script, **kwargs):
    return subprocess.run(["bash", "-euo", "pipefail", "-c", script],
                          capture_output=True, text=True, timeout=30, **kwargs)


def stub(path, body):
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(0o755)


class PinnedActionsTest(unittest.TestCase):
    def test_actions_pinned_by_full_sha(self):
        for name in ("release.yml", "release-on-push.yml"):
            workflow = (WORKFLOWS / name).read_text()
            uses = re.findall(r"^\s*(?:- )?uses: (\S+)", workflow, re.M)
            self.assertTrue(uses, name)
            for action in uses:
                with self.subTest(workflow=name, action=action):
                    self.assertRegex(action, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")


class ReleaseWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.workflow = (WORKFLOWS / "release.yml").read_text()

    def test_release_triggers(self):
        on = on_block(self.workflow)
        self.assertIn("tags: ['v*-alpha*']", on)
        self.assertIn("workflow_dispatch:", on)
        self.assertNotIn("branches:", on)
        self.assertNotIn("pull_request", on)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", self.workflow)
        self.assertNotIn("GITHUB_RUN_NUMBER", self.workflow)
        self.assertIn("needs: build", self.workflow)
        self.assertIn("contents: write", self.workflow)
        self.assertIn("--prerelease", self.workflow)
        self.assertIn("sha256sum -c SHA256SUMS", self.workflow)
        self.assertIn("apksigner\" verify", self.workflow)
        for secret in SECRETS:
            self.assertIn(f"{secret}: ${{{{ secrets.{secret} }}}}", self.workflow)

    SHA = "e" * 40
    PROOF = f"{SHA} success push main"

    def version_env(self, tmp, **overrides):
        stub(Path(tmp) / "git", 'if [[ "$1" == rev-parse ]]; then echo "$HEAD_FIXTURE"; exit 0; fi\n'
                                'exit "${GIT_STATUS:-0}"\n')
        stub(Path(tmp) / "gh", 'printf "%s\\n" "$*" >> "$GH_LOG"\n'
                               'printf "%s\\n" "$CI_RUNS"\nexit "${GH_STATUS:-0}"\n')
        env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", GITHUB_OUTPUT=f"{tmp}/output",
                   GH_LOG=f"{tmp}/gh.log", GITHUB_RUN_NUMBER="42", GITHUB_REPOSITORY="org/xkey-android",
                   HEAD_FIXTURE=self.SHA, CI_RUNS=self.PROOF, GIT_STATUS="0", GH_STATUS="0",
                   GITHUB_REF="refs/tags/v0.1.1-alpha", GITHUB_REF_NAME="v0.1.1-alpha")
        env.update(overrides)
        return env

    def run_version(self, tmp, **overrides):
        script = step_script(self.workflow, "Select alpha version")
        output = Path(tmp) / "output"
        output.write_text("")
        (Path(tmp) / "gh.log").write_text("")
        result = run_bash(script, env=self.version_env(tmp, **overrides))
        return result, output.read_text()

    def test_alpha_version_from_tag_only(self):
        cases = [
            ("refs/tags/v0.2.0-alpha.3", "v0.2.0-alpha.3", "0", "v0.2.0-alpha.3"),
            ("refs/tags/v0.1.1-alpha", "v0.1.1-alpha", "0", "v0.1.1-alpha"),
            ("refs/tags/v0.2.0-alpha.3", "v0.2.0-alpha.3", "1", None),
            ("refs/tags/v1.0.0", "v1.0.0", "0", None),
            ("refs/tags/v0.2.0-alpha-malformed", "v0.2.0-alpha-malformed", "0", None),
            ("refs/heads/main", "main", "0", None),
            ("refs/heads/topic", "topic", "0", None),
        ]
        for ref, name, git_status, expected in cases:
            with self.subTest(ref=ref, git_status=git_status), tempfile.TemporaryDirectory() as tmp:
                result, output = self.run_version(tmp, GITHUB_REF=ref, GITHUB_REF_NAME=name,
                                                  GIT_STATUS=git_status)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(output, "")
                    self.assertEqual((Path(tmp) / "gh.log").read_text(), "")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output, f"tag={expected}\n")

    def test_ci_proof_for_the_exact_tagged_commit(self):
        sha, other = self.SHA, "f" * 40
        cases = [
            (f"{sha} success push main", "0", True),
            (f"{sha} success workflow_dispatch main", "0", True),
            (f"{other} success push main\n{sha} success push main", "0", True),
            ("", "0", False),                                    # no CI run at all
            (f"{sha} failure push main", "0", False),            # unsuccessful
            (f"{sha} cancelled push main", "0", False),
            (f"{sha} null push main", "0", False),               # still running
            (f"{sha} success pull_request main", "0", False),    # not a main run
            (f"{sha} success merge_group main", "0", False),
            (f"{sha} success push topic", "0", False),
            (f"{other} success push main", "0", False),          # another commit
            (f"{sha} success push main", "1", False),            # the API call failed
        ]
        for runs, gh_status, succeeds in cases:
            with self.subTest(runs=runs, gh_status=gh_status), tempfile.TemporaryDirectory() as tmp:
                result, output = self.run_version(tmp, CI_RUNS=runs, GH_STATUS=gh_status)
                calls = (Path(tmp) / "gh.log").read_text()
                self.assertIn(f"api repos/org/xkey-android/actions/workflows/ci.yml/runs?head_sha={sha}"
                              "&branch=main&status=success&per_page=100", calls)
                if succeeds:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output, "tag=v0.1.1-alpha\n")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(output, "")
                    self.assertIn("release v0.1.1-alpha refused", result.stderr)

    def test_ci_proof_before_signing(self):
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n  publish:\n", 1)[0]
        self.assertRegex(build, r"\n    permissions:\n      contents: read\n      actions: read")
        self.assertLess(build.index("- name: Select alpha version"),
                        build.index("- name: Build and verify signed release APK"))
        self.assertNotIn("secrets.XKEY", build.split("- name: Build and verify signed release APK", 1)[0])

    def build_env(self, tmp, **overrides):
        env = dict(os.environ, PATH=f"{tmp}/bin:{os.environ['PATH']}", RUNNER_TEMP=f"{tmp}/runner",
                   GITHUB_WORKSPACE=f"{tmp}/src", TAG="v0.1.1-alpha",
                   XKEY_KEYSTORE_BASE64=base64.b64encode(b"keystore fixture").decode(),
                   XKEY_KEYSTORE_PASSWORD="fixture", XKEY_KEY_ALIAS="fixture",
                   XKEY_KEY_PASSWORD="fixture")
        env.update(overrides)
        return env

    def build_fixture(self, tmp):
        for sub in ("bin", "runner", "src", "src/scripts"):
            (Path(tmp) / sub).mkdir()
        scripts = Path(tmp) / "src/scripts"
        version = scripts / "release-version.sh"
        version.write_text((ROOT / "scripts/release-version.sh").read_text())
        version.chmod(0o755)
        # The pin is the fixture jar's digest; BUNDLETOOL_TEXT changes what curl fetches.
        pin = hashlib.sha256(BUNDLETOOL_FIXTURE).hexdigest()
        (scripts / "tool-pins.sh").write_text(f"BUNDLETOOL_VERSION=1.18.3\nBUNDLETOOL_SHA256={pin}\n")
        stub(Path(tmp) / "bin/curl",
             'while (( $# )); do if [[ "$1" == -o ]]; then out=$2; fi; shift; done\n'
             f'printf "%s" "${{BUNDLETOOL_TEXT-{BUNDLETOOL_FIXTURE.decode()}}}" > "$out"\n')
        stub(Path(tmp) / "bin/make", 'touch "$RUNNER_TEMP/make-called"\necho image-fixture\n')
        # The container builds both packages and verifies the bundle; the stub
        # records its arguments and the versionCode it was given.
        stub(Path(tmp) / "bin/docker",
             'printf "%s\\n" "$*" > "$RUNNER_TEMP/docker-args"\n'
             'printf "%s" "$XKEY_VERSION_NAME $XKEY_VERSION_CODE" > "$RUNNER_TEMP/docker-version"\n'
             'out=app/build/outputs/apk/release\nmkdir -p "$out"\n'
             'printf "signed APK fixture" > "$out/app-release.apk"\n'
             'printf "%s\\n" "$CERTS_TEXT" > "$out/apksigner-certs.txt"\n'
             'bundle=app/build/outputs/bundle/release\nmkdir -p "$bundle"\n'
             'printf "signed AAB fixture" > "$bundle/app-release.aab"\n'
             'if [[ "${BUNDLE_VERIFIED:-1}" == 1 ]]; then\n'
             '  printf "versionCode=%s\\nsigner=%s\\n" "${BUNDLE_CODE-$XKEY_VERSION_CODE}" "$BUNDLE_SIGNER"'
             ' > "$bundle/bundle-verify.txt"\n'
             'fi\n')

    def test_signing_refuses_missing_or_invalid_keystore(self):
        script = step_script(self.workflow, "Build and verify signed release APK")
        with tempfile.TemporaryDirectory() as tmp:
            self.build_fixture(tmp)
            runner = Path(tmp) / "runner"
            cases = [(secret, "") for secret in SECRETS] + [("XKEY_KEYSTORE_BASE64", "invalid!base64")]
            for secret, value in cases:
                with self.subTest(secret=secret, value=value):
                    result = run_bash(script, cwd=f"{tmp}/src", env=self.build_env(tmp, **{secret: value}))
                    self.assertNotEqual(result.returncode, 0)
                    if value:
                        self.assertIn("could not decode xkey_keystore_base64", result.stderr.lower())
                    else:
                        self.assertIn(f"Missing repository secret {secret}", result.stderr)
                        for other in SECRETS:
                            if other != secret:
                                self.assertNotIn(f"secret {other}:", result.stderr)
                    self.assertFalse((runner / "make-called").exists())
                    self.assertEqual(list(runner.glob("xkey-release.*")), [])
                    self.assertFalse((runner / "release").exists())

    def test_signer_certificate_digest_is_published(self):
        script = step_script(self.workflow, "Build and verify signed release APK")
        digest = "0123456789abcdef" * 4
        for certs, succeeds in [
            (f"Signer #1 certificate DN: CN=fixture\nSigner #1 certificate SHA-256 digest: {digest}", True),
            ("Signer #1 certificate DN: CN=fixture", False),
            ("Signer #1 certificate SHA-256 digest: ", False),
            ("Signer #1 certificate SHA-256 digest: nothex", False),
        ]:
            with self.subTest(certs=certs), tempfile.TemporaryDirectory() as tmp:
                self.build_fixture(tmp)
                runner = Path(tmp) / "runner"
                result = run_bash(script, cwd=f"{tmp}/src",
                                  env=self.build_env(tmp, CERTS_TEXT=certs, BUNDLE_SIGNER=digest))
                self.assertEqual(list(runner.glob("xkey-release.*")), [])
                if succeeds:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    release = runner / "release"
                    self.assertEqual((release / "signer-cert-sha256.txt").read_text(), digest + "\n")
                    self.assertEqual((release / "xkey-android-v0.1.1-alpha.apk").read_bytes(), b"signed APK fixture")
                    self.assertEqual((release / "xkey-android-v0.1.1-alpha.aab").read_bytes(), b"signed AAB fixture")
                    check = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=release,
                                           capture_output=True, text=True, timeout=10)
                    self.assertEqual(check.returncode, 0, check.stdout)
                    self.assertIn("signer-cert-sha256.txt: OK", check.stdout)
                    self.assertIn("xkey-android-v0.1.1-alpha.apk: OK", check.stdout)
                    self.assertIn("xkey-android-v0.1.1-alpha.aab: OK", check.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("no signer certificate sha-256 digest", result.stderr.lower())
                    self.assertFalse((runner / "release").exists())

    def test_bundle_is_built_from_the_tag_and_verified(self):
        script = step_script(self.workflow, "Build and verify signed release APK")
        self.assertIn("assembleRelease bundleRelease", script)
        self.assertIn('-Pxkey.versionName="$XKEY_VERSION_NAME" -Pxkey.versionCode="$XKEY_VERSION_CODE"', script)
        self.assertIn("scripts/release-bundle-verify.sh app/build/outputs/bundle/release/app-release.aab"
                      " /run/bundletool.jar", script)
        digest = "0123456789abcdef" * 4
        certs = f"Signer #1 certificate SHA-256 digest: {digest}"
        # (overrides, error or None): v0.1.1-alpha is versionCode 1001000.
        cases = [
            ({}, None),
            ({"BUNDLE_CODE": "1001001"}, "App Bundle versionCode '1001001' is not 1001000"),
            ({"BUNDLE_CODE": ""}, "App Bundle versionCode '' is not 1001000"),
            ({"BUNDLE_SIGNER": "f" * 64}, "is not the APK signer"),
            ({"BUNDLE_VERIFIED": "0"}, "App Bundle was not verified"),
            ({"BUNDLETOOL_TEXT": "tampered"}, "does not match its pinned SHA-256"),
            ({"TAG": "v0.1.1-alpha.900"}, "Cannot derive versionName/versionCode from release tag v0.1.1-alpha.900"),
        ]
        for overrides, error in cases:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as tmp:
                self.build_fixture(tmp)
                runner = Path(tmp) / "runner"
                env = self.build_env(tmp, CERTS_TEXT=certs, BUNDLE_SIGNER=digest)
                env.update(overrides)
                result = run_bash(script, cwd=f"{tmp}/src", env=env)
                self.assertEqual(list(runner.glob("xkey-release.*")), [])
                if error is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual((runner / "docker-version").read_text(), "0.1.1-alpha 1001000")
                    args = (runner / "docker-args").read_text()
                    self.assertIn("--env XKEY_VERSION_NAME --env XKEY_VERSION_CODE", args)
                    self.assertRegex(args, r"type=bind,src=\S+/bundletool-all-1\.18\.3\.jar,"
                                           r"dst=/run/bundletool\.jar,readonly")
                    self.assertTrue((runner / "release/xkey-android-v0.1.1-alpha.aab").exists())
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertIn("nothing is published", result.stderr)
                    self.assertFalse((runner / "release").exists())
                    if overrides.keys() & {"BUNDLETOOL_TEXT", "TAG"}:
                        # Refused before the toolchain build and the keystore.
                        self.assertFalse((runner / "make-called").exists())

    IMAGE = "sha256:" + "d" * 64
    SBOM_PATH = "app/build/reports/sbom/xkey-release.cdx.json"
    NOTICES_PATH = "app/src/main/res/raw/third_party_notices.md"

    def sbom_step(self):
        """The whole SBOM step, its env: included."""
        return self.workflow.split(f"      - name: {SBOM_STEP}\n", 1)[1].split("\n      - ", 1)[0]

    def test_sbom_step_has_no_signing_secret(self):
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n  publish:\n", 1)[0]
        signing = build.index("- name: Build and verify signed release APK")
        sbom = build.index(f"- name: {SBOM_STEP}")
        # The keystore file is gone before the container with the network
        # starts, and the files are handed over only after the SBOM step.
        self.assertLess(signing, sbom)
        self.assertLess(sbom, build.index("actions/upload-artifact@"))
        self.assertNotIn("${{ secrets", build[sbom:])
        # Nor does the job, or the workflow, hand a secret to every step.
        self.assertNotIn("${{ secrets", self.workflow.split("\n  build:\n", 1)[0])
        self.assertNotIn("${{ secrets", build.split("    steps:\n", 1)[0])
        step = self.sbom_step()
        for name in SECRETS:
            self.assertNotIn(name, step)
        self.assertNotIn("keystore", step.lower())
        self.assertNotIn("continue-on-error", step)
        self.assertNotRegex(step, r"(?m)^        if:")
        env = textwrap.dedent(step.split("        env:\n", 1)[1].split("        run: |\n", 1)[0])
        settings = dict(line.split(": ", 1) for line in env.splitlines() if not line.startswith("#"))
        self.assertEqual(settings, {
            "IMAGE_ID_DIR": "${{ runner.temp }}/release-image-ids",
            "TAG": "${{ steps.version.outputs.tag }}",
            "CI_CACHE": '"off"',
            "IN_IMAGE_NETWORK": "bridge",
            "IN_IMAGE_COPY_OUT": self.SBOM_PATH,
        })

    def run_sbom(self, tmp, **overrides):
        """Run the SBOM step after a signing step, with the real launcher and a stubbed docker.

        SBOM_TEXT replaces the SBOM the container writes, SBOM_FILE=none|link writes none or a
        symlink, NOTICES_FILE=none|link does the same for the notices of the tagged commit,
        MAKE_STATUS is the exit status of make in the container."""
        work = Path(tmp)
        src, runner, bin_dir = work / "src", work / "runner", work / "bin"
        release = runner / "release"
        for path in (src / "scripts", bin_dir, release):
            path.mkdir(parents=True)
        for name in ("release-version.sh", "in-toolchain-image.sh", "sbom-check.sh"):
            (src / "scripts" / name).write_text((ROOT / "scripts" / name).read_text())
            (src / "scripts" / name).chmod(0o755)
        notices = src / self.NOTICES_PATH
        notices.parent.mkdir(parents=True)
        if overrides.get("NOTICES_FILE") == "link":
            notices.symlink_to("other.md")
        elif overrides.get("NOTICES_FILE") != "none":
            notices.write_text("the notices of the tagged commit\n")
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "tagged"]):
            subprocess.run(["git", *args], cwd=src, env=GIT_ENV, check=True, capture_output=True, timeout=10)
        # What the signing step leaves in the checkout.
        (src / "app/build").mkdir(parents=True, exist_ok=True)
        (src / "app/build/signing-leftover").write_text("leftover\n")
        if notices.is_file():
            notices.write_text("changed in the checkout\n")
        (release / "app.apk").write_text("signed APK fixture")
        (release / "SHA256SUMS").write_text(hashlib.sha256(b"signed APK fixture").hexdigest() + "  app.apk\n")
        stub(bin_dir / "make", f'[[ "$*" == "-s toolchain-image-id" ]] && echo {self.IMAGE}\n')
        stub(bin_dir / "docker",
             'box=$RUNNER_TEMP/container\n'
             'case "$1 $2" in\n'
             '  "create "*) printf "%s\\n" "$@" > "$RUNNER_TEMP/create"; mkdir "$box" ;;\n'
             '  "cp -a") tar -C "$box" -xf -; (cd "$box" && find . -type f | sort) > "$RUNNER_TEMP/copied" ;;\n'
             '  "cp "*) path=$box/${2#*:/src/}; tar -C "$(dirname "$path")" -cf - "$(basename "$path")" ;;\n'
             '  "start "*)\n'
             '    command=$(tail -n 1 "$RUNNER_TEMP/create")\n'
             '    version=${command#*SBOM_VERSION_NAME=}\n'
             '    version=${version%% *}\n'
             f'    out=$box/{self.SBOM_PATH}\n'
             '    mkdir -p "$(dirname "$out")"\n'
             '    text="{\\"bomFormat\\":\\"CycloneDX\\",\\"metadata\\":{\\"component\\":{\\"version\\":\\"$version\\"}},'
             '\\"components\\":[{\\"name\\":\\"lib\\",\\"version\\":\\"1\\",'
             '\\"licenses\\":[{\\"license\\":{\\"id\\":\\"MIT\\"}}]}]}"\n'
             '    case ${SBOM_FILE:-file} in\n'
             '      file) printf "%s\\n" "${SBOM_TEXT-$text}" > "$out" ;;\n'
             '      link) printf "%s\\n" "$text" > "$RUNNER_TEMP/target"; ln -s "$RUNNER_TEMP/target" "$out" ;;\n'
             '    esac\n'
             '    exit "${MAKE_STATUS:-0}" ;;\n'
             'esac\n')
        env = dict(GIT_ENV, PATH=f"{bin_dir}:{os.environ['PATH']}", RUNNER_TEMP=str(runner),
                   GITHUB_WORKSPACE=str(src), TAG="v0.1.1-alpha.2", IMAGE_FRESH="true", CI_CACHE="off",
                   IN_IMAGE_NETWORK="bridge", IN_IMAGE_COPY_OUT=self.SBOM_PATH)
        env.update(overrides)
        before = (release / "SHA256SUMS").read_text()
        result = run_bash(step_script(self.workflow, SBOM_STEP), cwd=src, env=env)
        return result, runner, before

    def test_sbom_of_the_tagged_commit_is_published(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, runner, before = self.run_sbom(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            create = (runner / "create").read_text().splitlines()
            # v0.1.1-alpha.2 is versionCode 1001002.
            self.assertEqual(create[-4:], [
                self.IMAGE, "sh", "-c",
                "make licence-check GRADLE_OFFLINE= SBOM_VERSION_NAME=0.1.1-alpha.2 SBOM_VERSION_CODE=1001002"])
            self.assertEqual(create[create.index("--network") + 1], "bridge")
            self.assertFalse({"-v", "--mount"} & set(create), "no directory of the runner is mounted")
            # The container gets the commit's own files, not what signing left beside them.
            copied = (runner / "copied").read_text()
            self.assertIn("./scripts/sbom-check.sh\n", copied)
            self.assertNotIn("signing-leftover", copied)
            release = runner / "release"
            name = "xkey-android-v0.1.1-alpha.2.cdx.json"
            digest = hashlib.sha256((release / name).read_bytes()).hexdigest()
            notices = release / "third-party-notices-v0.1.1-alpha.2.md"
            self.assertEqual(notices.read_text(), "the notices of the tagged commit\n")
            notices_digest = hashlib.sha256(notices.read_bytes()).hexdigest()
            self.assertEqual((release / "SHA256SUMS").read_text(),
                             before + f"{digest}  {name}\n{notices_digest}  {notices.name}\n")
            self.assertEqual((release / "app.apk").read_text(), "signed APK fixture")

    def test_no_release_without_a_good_sbom(self):
        good = ('{"bomFormat":"CycloneDX","metadata":{"component":{"version":%s}},"components":'
                '[{"name":"lib","version":"1","licenses":[{"license":{"id":"MIT"}}]}]}')
        cases = [
            ("make fails", {"MAKE_STATUS": "2"}, "Could not make the SBOM"),
            ("no file", {"SBOM_FILE": "none"}, "Could not make the SBOM"),
            ("a symlink", {"SBOM_FILE": "link"}, "is not a regular file"),
            ("another version", {"SBOM_TEXT": good % '"0.1.1-alpha"'}, 'names version "0.1.1-alpha", not 0.1.1-alpha.2'),
            ("no version", {"SBOM_TEXT": good % "null"}, "names version null, not 0.1.1-alpha.2"),
            ("no notices", {"NOTICES_FILE": "none"}, "notices of v0.1.1-alpha.2 are not a regular file"),
            ("notices that are a symlink", {"NOTICES_FILE": "link"}, "notices of v0.1.1-alpha.2 are not a regular file"),
            ("no components", {"SBOM_TEXT": '{"bomFormat":"CycloneDX","metadata":{"component":{"version":'
                                            '"0.1.1-alpha.2"}},"components":[]}'}, "failed its check"),
            ("not JSON", {"SBOM_TEXT": "<html>"}, "failed its check"),
            ("a tag with no version", {"TAG": "v0.1.1-alpha.900"}, "Cannot derive versionName/versionCode"),
        ]
        for name, overrides, error in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                result, runner, before = self.run_sbom(tmp, **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertIn("nothing is published", result.stderr)
                self.assertEqual(sorted(p.name for p in (runner / "release").iterdir()), ["SHA256SUMS", "app.apk"])
                self.assertEqual((runner / "release/SHA256SUMS").read_text(), before)

    def make_sbom(self, tmp, *args, **env):
        """Run `make sbom` with a stubbed Gradle; returns Gradle's arguments."""
        work = Path(tmp)
        stub(work / "gradle", f'printf "%s\\n" "$@" > "{tmp}/args"\n')
        sbom = work / "sbom.json"
        sbom.write_text('{"bomFormat":"CycloneDX","components":'
                        '[{"name":"lib","version":"1","licenses":[{"license":{"id":"MIT"}}]}]}')
        base = {k: v for k, v in os.environ.items() if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
        result = subprocess.run(["make", "-C", str(ROOT), "sbom", f"GRADLEW={work}/gradle", f"SBOM={sbom}",
                                 "GRADLE_OFFLINE=", *args],
                                env=dict(base, **env), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return (work / "args").read_text().splitlines()

    def test_make_sbom_takes_the_release_version(self):
        task = ":app:cyclonedxDirectBom"
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.make_sbom(tmp), [task])
            self.assertEqual(self.make_sbom(tmp, "SBOM_VERSION_NAME=", "SBOM_VERSION_CODE="), [task])
            self.assertEqual(self.make_sbom(tmp, "SBOM_VERSION_NAME=0.1.1-alpha", "SBOM_VERSION_CODE=1001000"),
                             [task, "-Pxkey.versionName=0.1.1-alpha", "-Pxkey.versionCode=1001000"])
            # One alone reaches Gradle, which refuses it.
            self.assertEqual(self.make_sbom(tmp, "SBOM_VERSION_CODE=7"), [task, "-Pxkey.versionCode=7"])

    def test_make_sbom_runs_no_version_as_a_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            ran = Path(tmp) / "ran"
            for value in (f"$(shell touch {ran})", f"$(touch {ran})", f"`touch {ran}`", f'"; touch {ran}; "',
                          f"'; touch {ran}; '", f"1 $HOME & touch {ran}"):
                for variable, prop in (("SBOM_VERSION_NAME", "versionName"), ("SBOM_VERSION_CODE", "versionCode")):
                    with self.subTest(value=value, variable=variable):
                        ran.unlink(missing_ok=True)
                        expected = [":app:cyclonedxDirectBom", f"-Pxkey.{prop}={value}"]
                        self.assertEqual(self.make_sbom(tmp, **{variable: value}), expected)
                        self.assertFalse(ran.exists(), "run from the environment")
                        self.assertEqual(self.make_sbom(tmp, f"{variable}={value}"), expected)
                        self.assertFalse(ran.exists(), "run from the command line")

    def test_publish_checks_assets_and_tag(self):
        script = step_script(self.workflow, "Publish APK and checksums")
        tag = "v0.1.0-alpha.42"
        sha = "a" * 40
        digest = "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            apk = work / f"xkey-android-{tag}.apk"
            aab = work / f"xkey-android-{tag}.aab"
            sbom = work / f"xkey-android-{tag}.cdx.json"
            notices = work / f"third-party-notices-{tag}.md"
            signer = work / "signer-cert-sha256.txt"
            log = work / "gh.log"
            stub(work / "gh", 'printf "%s\\n" "$*" >> "$GH_LOG"\n'
                              'if [[ "$1" == api ]]; then printf "%s\\n" "$TAG_SHA"; fi\n')
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       GH_LOG=str(log), TAG=tag, GITHUB_SHA=sha,
                       GITHUB_REPOSITORY="org/xkey-android")
            cases = [
                (f"refs/tags/{tag}", sha, True, digest, True),
                (f"refs/tags/{tag}", "", True, digest, False),
                (f"refs/tags/{tag}", "b" * 40, True, digest, False),
                ("refs/heads/main", sha, True, digest, False),
                ("refs/tags/v9.9.9-alpha", sha, True, digest, False),
                (f"refs/tags/{tag}", sha, False, digest, False),
                (f"refs/tags/{tag}", sha, True, "", False),
                (f"refs/tags/{tag}", sha, "aab", digest, False),
                (f"refs/tags/{tag}", sha, "sbom", digest, False),
                (f"refs/tags/{tag}", sha, "notices", digest, False),
            ]
            for ref, target, intact, signer_text, succeeds in cases:
                with self.subTest(ref=ref, target=target, intact=intact, signer=signer_text):
                    apk.write_bytes(b"signed APK fixture")
                    aab.write_bytes(b"signed AAB fixture")
                    sbom.write_text("SBOM fixture")
                    notices.write_text("notices fixture")
                    signer.write_text(signer_text + "\n")
                    with (work / "SHA256SUMS").open("w") as checksums:
                        subprocess.run(["sha256sum", apk.name, aab.name, signer.name, sbom.name, notices.name],
                                       cwd=work, check=True, timeout=10, stdout=checksums)
                    if intact == "aab":
                        aab.write_bytes(b"corrupted")
                    elif intact == "sbom":
                        sbom.write_text("corrupted")
                    elif intact == "notices":
                        notices.write_text("corrupted")
                    elif not intact:
                        apk.write_bytes(b"corrupted")
                    log.write_text("")
                    result = run_bash(script, cwd=work, env=dict(env, GITHUB_REF=ref, TAG_SHA=target))
                    calls = log.read_text()
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    self.assertEqual("release create" in calls, succeeds)
                    self.assertNotIn("--method", calls)
                    if succeeds:
                        self.assertIn(f"release create {tag} {apk.name} {aab.name} {sbom.name} {notices.name}"
                                      " SHA256SUMS signer-cert-sha256.txt", calls)
                        self.assertIn("--verify-tag --prerelease", calls)
                        self.assertIn(f"Signer certificate SHA-256: {digest}", calls)
                        apk_sha = subprocess.run(["sha256sum", apk.name], cwd=work, capture_output=True,
                                                 text=True, check=True, timeout=10).stdout.split()[0]
                        self.assertIn(f"APK SHA-256: {apk_sha}", calls)
                        aab_sha = hashlib.sha256(aab.read_bytes()).hexdigest()
                        self.assertIn(f"AAB SHA-256: {aab_sha}", calls)
                        sbom_sha = hashlib.sha256(sbom.read_bytes()).hexdigest()
                        self.assertIn(f"SBOM SHA-256: {sbom_sha}", calls)
                        notices_sha = hashlib.sha256(notices.read_bytes()).hexdigest()
                        self.assertIn(f"Third-party notices SHA-256: {notices_sha}", calls)
                    if intact is not True or ref != f"refs/tags/{tag}":
                        self.assertEqual(calls, "")


class ReleasePublishExistingTest(unittest.TestCase):
    TAG = "v0.1.0-alpha.42"
    SHA = "a" * 40
    SBOM = f"xkey-android-{TAG}.cdx.json"
    NOTICES = f"third-party-notices-{TAG}.md"
    ASSETS = (f"xkey-android-{TAG}.apk", f"xkey-android-{TAG}.aab", "signer-cert-sha256.txt", SBOM, NOTICES,
              "SHA256SUMS")

    def publish(self, releases, assets=(), uploaded=(), extra=(), **overrides):
        """Run the publish step against a stubbed gh; returns (result, gh release calls).

        assets lists the release's assets (`state name`) before an upload, uploaded after it;
        extra names further files listed in SHA256SUMS."""
        script = step_script((WORKFLOWS / "release.yml").read_text(), "Publish APK and checksums")
        with tempfile.TemporaryDirectory() as tmp:
            work, fix = Path(tmp) / "release", Path(tmp) / "fix"
            work.mkdir()
            fix.mkdir()
            names = [*self.ASSETS[:-1], *extra]
            for name in names:
                (work / name).write_text("c" * 64 + "\n")
            with (work / "SHA256SUMS").open("w") as checksums:
                subprocess.run(["sha256sum", *names], cwd=work, check=True, timeout=10, stdout=checksums)
            for name, lines in [("releases", releases), ("assets", assets), ("uploaded", uploaded)]:
                (fix / name).write_text("".join(f"{line}\n" for line in lines))
            log = fix / "gh.log"
            log.write_text("")
            stub(fix / "gh", 'printf "%s\\n" "$*" >> "$GH_LOG"\n'
                             'case "$*" in\n'
                             '  *"/commits/tags/"*) echo "$GITHUB_SHA" ;;\n'
                             '  "api --paginate "*"/releases?per_page=100 "*) cat "$FIX/releases"; exit "${LIST_STATUS:-0}" ;;\n'
                             '  *"/releases/7/assets?per_page=100 "*) cat "$FIX/assets"; exit "${ASSETS_STATUS:-0}" ;;\n'
                             '  "release upload "*) cp "$FIX/uploaded" "$FIX/assets" ;;\n'
                             '  "release edit "*|"release create "*) ;;\n'
                             '  *) echo "unexpected gh call: $*" >&2; exit 9 ;;\n'
                             'esac\n')
            env = dict(os.environ, PATH=f"{fix}:{os.environ['PATH']}", GH_LOG=str(log), FIX=str(fix),
                       TAG=self.TAG, GITHUB_REF=f"refs/tags/{self.TAG}", GITHUB_SHA=self.SHA,
                       GITHUB_REPOSITORY="org/xkey-android")
            env.update(overrides)
            result = run_bash(script, cwd=work, env=env)
            calls = log.read_text().splitlines()
            self.listings = sum("/releases?per_page=100 " in c for c in calls)
            return result, [c for c in calls if c.startswith("release ")]

    @staticmethod
    def held(*names, state="uploaded"):
        return [f"{state} {name}" for name in names]

    def assert_completed(self, result, calls, assets):
        """All assets are uploaded from this build, then the release is published; nothing is created."""
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([c.split()[1] for c in calls], ["upload", "edit"])
        upload, edit = calls
        words = upload.split()
        self.assertEqual(words[2], self.TAG)
        self.assertEqual(sorted(words[3:words.index("--clobber")]), sorted(assets))
        self.assertIn("--repo org/xkey-android", upload)
        self.assertIn(f"release edit {self.TAG} --repo org/xkey-android --draft=false --prerelease --verify-tag "
                      f"--title {self.TAG} --notes Signed alpha APK and Android App Bundle for commit {self.SHA}.", edit)

    def test_no_release_is_created(self):
        for releases in ([], ["v0.1.0-alpha 7 false", "v0.1.0-alpha.4 8 true"]):
            with self.subTest(releases=releases):
                result, calls = self.publish(releases)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([c.split()[1] for c in calls], ["create"])
                self.assertEqual(sorted(calls[0].split(" --", 1)[0].split()[3:]), sorted(self.ASSETS))
                self.assertEqual(self.listings, 1)

    def test_complete_published_release_is_left_alone(self):
        result, calls = self.publish([f"{self.TAG} 7 false"], self.held(*self.ASSETS))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])
        self.assertIn("already published", result.stdout)

    def test_incomplete_release_is_completed(self):
        cases = [
            ("draft with all assets", "true", self.held(*self.ASSETS)),
            ("empty draft", "true", []),
            ("published without SHA256SUMS", "false", self.held(*self.ASSETS[:-1])),
            ("published without the App Bundle", "false", self.held(self.ASSETS[0], *self.ASSETS[2:])),
            ("published without the SBOM", "false", self.held(*(a for a in self.ASSETS if a != self.SBOM))),
            ("published without the notices", "false", self.held(*(a for a in self.ASSETS if a != self.NOTICES))),
            ("published, APK not uploaded", "false",
             self.held(self.ASSETS[0], state="starter") + self.held(*self.ASSETS[1:])),
        ]
        for name, draft, assets in cases:
            with self.subTest(name):
                result, calls = self.publish([f"{self.TAG} 7 {draft}"], assets, self.held(*self.ASSETS))
                self.assert_completed(result, calls, self.ASSETS)

    def test_every_file_in_the_checksums_is_required(self):
        further = f"xkey-android-{self.TAG}.extra"
        assets = (*self.ASSETS, further)
        result, calls = self.publish([f"{self.TAG} 7 false"], self.held(*self.ASSETS), self.held(*assets),
                                     extra=[further])
        self.assert_completed(result, calls, assets)

    def test_upload_that_leaves_an_asset_missing_is_not_published(self):
        result, calls = self.publish([f"{self.TAG} 7 true"], [], self.held(*self.ASSETS[1:]))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([c.split()[1] for c in calls], ["upload"])
        self.assertIn(f"still lacks {self.ASSETS[0]}", result.stderr)

    def test_ambiguous_or_unreadable_releases_fail_without_a_write(self):
        one, two = f"{self.TAG} 7 false", f"{self.TAG} 8 true"
        cases = [
            ("two releases", [one, two], {}, "ids 7 8"),
            ("failed release listing", [one], {"LIST_STATUS": "1"}, ""),
            ("failed asset listing", [one], {"ASSETS_STATUS": "1"}, ""),
        ]
        for name, releases, env, message in cases:
            with self.subTest(name):
                result, calls = self.publish(releases, **env)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, [])
                self.assertIn(message, result.stderr)


class ReleaseOnPushTest(unittest.TestCase):
    def setUp(self):
        self.workflow = (WORKFLOWS / "release-on-push.yml").read_text()

    def test_trigger_and_condition(self):
        on = on_block(self.workflow)
        self.assertEqual(on.split("\n"), [
            "  workflow_run:",
            "    workflows: [CI]",
            "    types: [completed]",
            "    branches: [main]",
        ])
        condition = self.workflow.split("    if: >-\n", 1)[1].split("\n    #", 1)[0]
        self.assertEqual([line.strip() for line in condition.split("\n")], [
            "github.server_url == 'https://github.com' &&",
            "github.event.workflow_run.conclusion == 'success' &&",
            "github.event.workflow_run.event == 'push' &&",
            "github.event.workflow_run.head_branch == 'main'",
        ])
        self.assertRegex(self.workflow, r"\n          ref: main( +#[^\n]*)?\n          fetch-depth: 0\n")
        self.assertIn("HEAD_SHA: ${{ github.event.workflow_run.head_sha }}", self.workflow)

    def test_concurrency_is_on_the_job(self):
        # On the workflow, a failed or skipped CI completion would replace the
        # pending reconcile.
        top, job = self.workflow.split("\njobs:\n", 1)
        self.assertNotRegex(top, r"(?m)^concurrency:")
        self.assertNotRegex(job, r"(?m)^concurrency:")
        self.assertRegex(job, r"\A  tag:\n")
        self.assertIn("\n    concurrency:\n      group: release-on-push\n      cancel-in-progress: false\n", job)
        self.assertEqual(self.workflow.count("concurrency:"), 1)

    def test_permissions(self):
        top, job = self.workflow.split("\njobs:\n", 1)
        self.assertIn("permissions:\n  contents: read\n", top)
        self.assertNotIn("write", top)
        self.assertRegex(job, r"\n    permissions:\n      contents: write[^\n]*\n      actions: write")

    REPO = "org/xkey-android"

    def git_repo(self, tmp, commits, ages=None, release_yml=None, files=None):
        """commits: one list of tags per commit, oldest first; origin/main is the last.

        ages: how many days ago each commit was made (default: now).
        release_yml: the release.yml text to commit, by commit index (default: empty commits).
        files: the paths each commit changes, one list per commit (default: empty commits)."""
        repo = Path(tmp) / "repo"
        repo.mkdir()

        def git(*args, **env):
            return subprocess.run(["git", *args], cwd=repo, env=dict(GIT_ENV, **env), check=True,
                                  capture_output=True, text=True, timeout=10).stdout.strip()

        git("init", "-q")
        shas = []
        for i, tags in enumerate(commits):
            when = int(time.time() - (ages[i] if ages else 0) * 86400)
            if release_yml and i in release_yml:
                path = repo / ".github/workflows/release.yml"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(release_yml[i])
                git("add", ".github/workflows/release.yml")
            for name in files[i] if files else ():
                path = repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"c{i}\n")
                git("add", name)
            git("commit", "-q", "--allow-empty", "-m", f"c{i}", GIT_COMMITTER_DATE=f"@{when} +0000")
            shas.append(git("rev-parse", "HEAD"))
            for tag in tags:
                git("tag", tag)
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        return repo, shas, git

    def reconcile(self, tmp, repo, head, ci_runs=(), releases=(), release_runs=None, ci_proof=(), push_runs=(),
                  **overrides):
        """Run the reconcile step against a stubbed gh; returns (result, gh calls).

        ci_runs answers the listing of green pushes, ci_proof the query for one head_sha.
        push_runs: `sha event branch` lines; the query for a commit's push runs gets those of its sha."""
        fix = Path(tmp) / "fix"
        fix.mkdir(exist_ok=True)
        # The job runs in a checkout of main, which holds the versionCode script.
        (repo / "scripts").mkdir(exist_ok=True)
        (repo / "scripts/release-version.sh").write_text(VERSION_SCRIPT.read_text())
        (fix / "ci-runs").write_text("".join(f"{line}\n" for line in ci_runs))
        (fix / "releases").write_text("".join(f"{line}\n" for line in releases))
        (fix / "ci-proof").write_text("".join(f"{line}\n" for line in ci_proof))
        (fix / "push-runs").write_text("".join(f"{line}\n" for line in push_runs))
        (fix / "release-runs").write_text("".join(
            f"{tag} {status}\n" for tag, statuses in (release_runs or {}).items() for status in statuses))
        log = Path(tmp) / "gh.log"
        log.write_text("")
        stub(fix / "gh", 'printf "%s\\n" "$*" >> "$GH_LOG"\n'
                         'case "$*" in\n'
                         '  "api --method POST "*) exit "${POST_STATUS:-0}" ;;\n'
                         '  "workflow run "*) exit "${DISPATCH_STATUS:-0}" ;;\n'
                         '  *"/releases?"*) cat "$FIX/releases" ;;\n'
                         '  *"/ci.yml/runs?head_sha="*"&event=push"*)\n'
                         '    query="$*" sha=${query#*head_sha=}\n'
                         '    grep "^${sha%%&*} " "$FIX/push-runs"; exit "${PUSH_RUNS_STATUS:-0}" ;;\n'
                         '  *"/ci.yml/runs?head_sha="*) cat "$FIX/ci-proof"; exit "${PROOF_STATUS:-0}" ;;\n'
                         '  *"/ci.yml/runs?"*) cat "$FIX/ci-runs" ;;\n'
                         '  *"/release.yml/runs?created="*) cat "$FIX/release-runs" ;;\n'
                         '  *) echo "unexpected gh call: $*" >&2; exit 9 ;;\n'
                         'esac\n')
        env = dict(GIT_ENV, PATH=f"{fix}:{os.environ['PATH']}", GH_LOG=str(log), FIX=str(fix),
                   HEAD_SHA=head, RELEASE_BASE="v0.1.0", RESUME_LIMIT="3", LOOKBACK_DAYS="14",
                   GITHUB_REPOSITORY=self.REPO)
        env.update(overrides)
        result = run_bash(step_script(self.workflow, "Reconcile alpha tags and releases"), cwd=repo, env=env)
        return result, log.read_text().splitlines()

    def posts(self, calls):
        return [c.split(" -f ", 1)[1] for c in calls if c.startswith("api --method POST")]

    def dispatches(self, calls):
        return [c.rsplit(" --ref ", 1)[1] for c in calls if c.startswith("workflow run")]

    def post(self, tag, sha):
        return f"ref=refs/tags/{tag} -f sha={sha}"

    @staticmethod
    def published(*tags, draft="false", state="uploaded", bundle=False, sbom=False, notices=False):
        """The release listing: one line per asset, `tag draft asset-state asset-name`.

        bundle, sbom, notices: list the App Bundle, the SBOM, the notices too, last."""
        return [f"{t} {draft} {state} {name}" for t in tags
                for name in (f"xkey-android-{t}.apk", "SHA256SUMS", "signer-cert-sha256.txt",
                             *([f"xkey-android-{t}.aab"] if bundle else []),
                             *([f"xkey-android-{t}.cdx.json"] if sbom else []),
                             *([f"third-party-notices-{t}.md"] if notices else []))]

    def test_version_bump(self):
        cases = [
            ([], [], "v0.1.0-alpha"),
            (["v0.1.0-alpha"], [], "v0.1.1-alpha"),
            (["v0.1.0-alpha", "v0.1.1-alpha", "v0.2.0"], [], "v0.2.1-alpha"),
            (["v0.2.0-alpha", "v0.2.0-alpha.3"], [], "v0.2.1-alpha"),
            (["v0.9.0", "v0.10.0-alpha"], [], "v0.10.1-alpha"),
            (["v1.0.0-alpha", "v1.0.0"], [], "v1.0.1-alpha"),
            (["not-a-version"], [], "v0.1.0-alpha"),
            (["v0.1.0-alpha"], ["v0.1.1-alpha"], ""),
            ([], ["v2.0.0"], ""),
            (["v1.2"], [], None),
        ]
        for old_tags, head_tags, expected in cases:
            with self.subTest(old=old_tags, head=head_tags), tempfile.TemporaryDirectory() as tmp:
                repo, (_, head), _ = self.git_repo(tmp, [old_tags, head_tags])
                result, calls = self.reconcile(tmp, repo, head, ci_runs=[f"{head} success push main"],
                                               releases=self.published(*old_tags, *head_tags))
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(self.posts(calls), [])
                elif not expected:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.posts(calls) + self.dispatches(calls), [])
                    self.assertIn("No green push to main awaits a tag", result.stdout)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.posts(calls), [self.post(expected, head)])
                    self.assertEqual(self.dispatches(calls), [expected])
                    self.assertIn(f"workflow run release.yml --repo {self.REPO} --ref {expected}", calls)

    def version_code(self, tag):
        result = subprocess.run(["bash", str(VERSION_SCRIPT), tag], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return int(re.search(r"(?m)^versionCode=(\d+)$", result.stdout)[1])

    def test_version_rolls_over_at_the_version_code_limits(self):
        cases = [
            ("v0.1.998-alpha", "v0.1.999-alpha"),
            ("v0.1.999-alpha", "v0.2.0-alpha"),
            ("v0.1.999", "v0.2.0-alpha"),
            ("v0.99.998-alpha", "v0.99.999-alpha"),
            ("v0.99.999-alpha", "v1.0.0-alpha"),
            ("v20.99.999-alpha", None),
        ]
        for old, expected in cases:
            with self.subTest(old=old), tempfile.TemporaryDirectory() as tmp:
                repo, (_, head), git = self.git_repo(tmp, [[old], []])
                result, calls = self.reconcile(tmp, repo, head, ci_runs=[f"{head} success push main"],
                                               releases=self.published(old))
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(self.posts(calls) + self.dispatches(calls), [])
                    self.assertEqual(git("tag", "--list"), old)
                    self.assertIn(f"No release tag can follow {old}", result.stderr)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post(expected, head)])
                self.assertEqual(self.dispatches(calls), [expected])
                self.assertGreater(self.version_code(expected), self.version_code(old))

    def test_version_refuses_bad_head_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, _ = self.git_repo(tmp, [[]])
            result, calls = self.reconcile(tmp, repo, "main")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(calls, [])

    def test_first_release_tags_only_the_event_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, _ = self.git_repo(tmp, [[], [], []])
            result, calls = self.reconcile(tmp, repo, shas[1],
                                           ci_runs=[f"{s} success push main" for s in shas])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.0-alpha", shas[1])])
            self.assertFalse(any("/ci.yml/runs?" in c for c in calls))

    def test_reconcile_tags_every_green_push_after_the_newest_tag(self):
        # c0 is released; the runs for c1 and c3 were dropped from the
        # concurrency group, c2's CI failed, and c4's green run starts this run.
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, git = self.git_repo(tmp, [["v0.1.0-alpha"], [], [], [], []])
            c0, c1, c2, c3, c4 = shas
            stray = "9" * 40
            ci_runs = [
                f"{c4} success push main", f"{c3} success push main", f"{c2} failure push main",
                f"{c2} success pull_request main", f"{c2} success workflow_dispatch main",
                f"{c1} success push main", f"{c0} success push main", f"{stray} success push main",
            ]
            result, calls = self.reconcile(tmp, repo, c4, ci_runs=ci_runs,
                                           releases=self.published("v0.1.0-alpha"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", c1), self.post("v0.1.2-alpha", c3),
                                                 self.post("v0.1.3-alpha", c4)])
            self.assertEqual(self.dispatches(calls), ["v0.1.1-alpha", "v0.1.2-alpha", "v0.1.3-alpha"])
            ci_call = next(c for c in calls if "/ci.yml/runs?" in c)
            self.assertIn(f"api --paginate repos/{self.REPO}/actions/workflows/ci.yml/runs?branch=main"
                          "&event=push&status=success&created=%3E%3D", ci_call)
            # A dropped run's own event commit is already tagged when it is re-run.
            result, calls = self.reconcile(tmp, repo, c3, ci_runs=ci_runs,
                                           releases=self.published("v0.1.0-alpha", "v0.1.1-alpha",
                                                                   "v0.1.2-alpha", "v0.1.3-alpha"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls) + self.dispatches(calls), [])
            self.assertIn("No green push to main awaits a tag", result.stdout)
            self.assertEqual(git("tag", "--points-at", c2), "")

    def test_late_green_commit_is_tagged_below_the_newest_tag(self):
        # c3 is tagged v0.1.1-alpha before the CI of c1 and c2 ends. The tags
        # are the same whichever of the two turns green first.
        for order in ([(1, 2)], [(1,), (2,)], [(2,), (1,)]):
            with self.subTest(order=order), tempfile.TemporaryDirectory() as tmp:
                repo, shas, git = self.git_repo(tmp, [["v0.1.0-alpha"], [], [], ["v0.1.1-alpha"]])
                green, tagged = [0, 3], []
                for turn in order:
                    green += turn
                    result, calls = self.reconcile(
                        tmp, repo, shas[turn[-1]], ci_runs=[f"{shas[i]} success push main" for i in green],
                        releases=self.published("v0.1.0-alpha", "v0.1.1-alpha", *tagged))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    new = [f"v0.1.0-alpha.{i}" for i in turn]
                    self.assertEqual(self.posts(calls), [self.post(t, shas[i]) for t, i in zip(new, turn)])
                    self.assertEqual(self.dispatches(calls), new)
                    tagged += new
                self.assertEqual([git("tag", "--points-at", s) for s in shas],
                                 ["v0.1.0-alpha", "v0.1.0-alpha.1", "v0.1.0-alpha.2", "v0.1.1-alpha"])

    def test_late_commit_without_a_free_number_is_left_covered(self):
        cases = [
            ("nearest tag is final", [["v0.1.0"], [], ["v0.1.1-alpha"]], None),
            ("final beside the alpha", [["v0.1.0-alpha", "v0.1.0"], [], ["v0.1.1-alpha"]], None),
            ("tag exists", [["v0.1.0-alpha"], [], ["v0.1.1-alpha", "v0.1.0-alpha.1"]], None),
            ("no plain alpha tag", [["v0.1.0-alpha.1"], [], ["v0.1.1-alpha"]], None),
            ("plain alpha tag is not an ancestor", [["v0.1.0-alpha.1"], [], ["v0.1.1-alpha", "v0.1.0-alpha"]], None),
            ("number not above the nearest", [["v0.1.0-alpha", "v0.1.0-alpha.5"], [], ["v0.1.1-alpha"]], None),
            ("number just above the nearest", [["v0.1.0-alpha"], ["v0.1.0-alpha.1"], [], ["v0.1.1-alpha"]],
             "v0.1.0-alpha.2"),
        ]
        for name, commits, expected in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo, shas, _ = self.git_repo(tmp, commits)
                late = shas[-2]
                result, calls = self.reconcile(tmp, repo, late, ci_runs=[f"{s} success push main" for s in shas],
                                               releases=self.published(*(t for tags in commits for t in tags)))
                self.assertEqual(result.returncode, 0, result.stderr)
                warning = f"::warning::Commit {late} is green but gets no tag: covered by the newer tag"
                if expected:
                    self.assertEqual(self.posts(calls), [self.post(expected, late)])
                    self.assertNotIn("::warning::", result.stdout)
                else:
                    self.assertEqual(self.posts(calls) + self.dispatches(calls), [])
                    self.assertIn(warning, result.stdout)

    def test_late_commit_number_stays_in_the_version_code_range(self):
        for distance, expected in [(899, "v0.1.0-alpha.899"), (900, None)]:
            with self.subTest(distance=distance), tempfile.TemporaryDirectory() as tmp:
                repo, shas, git = self.git_repo(tmp, [["v0.1.0-alpha"]])
                tree, sha = git("rev-parse", "HEAD^{tree}"), shas[0]
                stream = "".join(f"commit refs/heads/long\ncommitter f <f@example.com> {int(time.time())} +0000\n"
                                 f"data 0\n{f'from {sha}' if i == 0 else ''}\n" for i in range(distance + 1))
                subprocess.run(["git", "fast-import", "--quiet"], cwd=repo, env=GIT_ENV, input=stream, text=True,
                               check=True, capture_output=True, timeout=30)
                self.assertEqual(git("rev-parse", "long^{tree}"), tree)
                git("update-ref", "refs/remotes/origin/main", "long")
                git("tag", "v0.1.1-alpha", "long")
                late = git("rev-parse", "long~1")
                result, calls = self.reconcile(tmp, repo, late,
                                               releases=self.published("v0.1.0-alpha", "v0.1.1-alpha"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post(expected, late)] if expected else [])

    def test_commit_without_a_listed_ci_run_is_not_tagged(self):
        day = 86400
        for age, lower_bound in [(30, 14), (3, 4)]:
            with self.subTest(age=age), tempfile.TemporaryDirectory() as tmp:
                repo, shas, _ = self.git_repo(tmp, [["v0.1.0-alpha"], [], []], ages=[age, age, 0])
                before = time.time()
                result, calls = self.reconcile(tmp, repo, shas[2], ci_runs=[f"{shas[2]} success push main"],
                                               releases=self.published("v0.1.0-alpha"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[2])])
                listings = [c for c in calls if "/ci.yml/runs?" in c]
                self.assertEqual(len(listings), 1)
                created = re.search(r"&created=%3E%3D([0-9TZ:-]+)&", listings[0]).group(1)
                created = calendar.timegm(time.strptime(created, "%Y-%m-%dT%H:%M:%SZ"))
                self.assertAlmostEqual(created, before - lower_bound * day, delta=60)

    def test_reconcile_skips_commits_before_the_oldest_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, _ = self.git_repo(tmp, [[], ["v0.1.0-alpha"], []])
            result, calls = self.reconcile(tmp, repo, shas[0], ci_runs=[f"{s} success push main" for s in shas],
                                           releases=self.published("v0.1.0-alpha"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[2])])

    CODE, DOCS = ["app/a.kt"], ["docs/a.svg", "README.md"]
    NOT_TAGGED = "Commit {} changes documentation only; it gets no tag"

    def reconcile_history(self, tmp, history, **kwargs):
        """history: (tags, files, state) per commit, oldest first; the CI run of the last one starts the run.

        state: of the commit's CI push run: green, red, running, or none when it has no run."""
        repo, shas, git = self.git_repo(tmp, [tags for tags, _, _ in history], files=[f for _, f, _ in history])
        states = list(zip(shas, (state for _, _, state in history)))
        kwargs.setdefault("push_runs", [f"{s} push main" for s, state in states if state != "none"])
        result, calls = self.reconcile(
            tmp, repo, shas[-1], ci_runs=[f"{s} success push main" for s, state in states if state == "green"],
            releases=self.published(*(t for tags, _, _ in history for t in tags)), **kwargs)
        return result, calls, shas, git

    def test_documentation_commit_is_tagged_only_for_code_its_run_tested(self):
        tag, code, docs = (["v0.1.0-alpha"], self.CODE, "green"), self.CODE, self.DOCS
        cases = [  # the commits after the tag; which get a tag; which are reported as documentation
            ("green code, then documentation", [(code, "green"), (docs, "green")], {1: "v0.1.1-alpha"}, [2]),
            ("documentation after the tag", [(docs, "green"), (docs, "green")], {}, [1, 2]),
            ("failed code", [(code, "red"), (docs, "green"), (docs, "green")], {}, [2, 3]),
            ("code still running", [(code, "running"), (docs, "green")], {}, [2]),
            ("code without a run", [(code, "none"), (docs, "green"), (docs, "green")], {2: "v0.1.1-alpha"}, [3]),
            ("code and documentation without a run", [(code, "none"), (docs, "none"), (docs, "green")],
             {3: "v0.1.1-alpha"}, []),
            ("first run after the code failed", [(code, "none"), (docs, "red"), (docs, "green")], {}, [3]),
            ("first run after the code still running", [(code, "none"), (docs, "running"), (docs, "green")], {}, [3]),
            ("failed code below code without a run", [(code, "red"), (code, "none"), (docs, "green")],
             {3: "v0.1.1-alpha"}, []),
            ("code and documentation in one commit", [(code, "red"), (docs + code, "green")], {2: "v0.1.1-alpha"}, []),
            ("empty diff", [(code, "red"), ([], "green")], {2: "v0.1.1-alpha"}, []),
            ("the notices the app packs", [(code, "red"), ([ReleaseWorkflowTest.NOTICES_PATH], "green")], {2: "v0.1.1-alpha"}, []),
            ("the notices and documentation", [(code, "red"), ([ReleaseWorkflowTest.NOTICES_PATH, *docs], "green")],
             {2: "v0.1.1-alpha"}, []),
            ("the licence allowlist", [(code, "red"), (["docs/licence-allowlist"], "green")], {2: "v0.1.1-alpha"}, []),
        ]
        for name, commits, tagged, reported in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                result, calls, shas, _ = self.reconcile_history(tmp, [tag] + [([], f, s) for f, s in commits])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post(t, shas[i]) for i, t in tagged.items()])
                self.assertEqual(self.dispatches(calls), list(tagged.values()))
                self.assertEqual([line for line in result.stdout.splitlines() if "documentation only" in line],
                                 [self.NOT_TAGGED.format(shas[i]) for i in reported])

    def test_documentation_after_tagged_code_without_a_run_is_not_tagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, shas, _ = self.reconcile_history(tmp, [
                (["v0.1.0-alpha"], self.CODE, "none"), ([], self.DOCS, "green")])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls) + self.dispatches(calls), [])
            self.assertIn(self.NOT_TAGGED.format(shas[1]), result.stdout)

    def test_late_documentation_commit_is_tagged_below_the_newest_tag(self):
        for state, expected in [("none", "v0.1.0-alpha.2"), ("red", None)]:
            with self.subTest(state), tempfile.TemporaryDirectory() as tmp:
                result, calls, shas, _ = self.reconcile_history(tmp, [
                    (["v0.1.0-alpha"], self.CODE, "green"), ([], self.CODE, state), ([], self.DOCS, "green"),
                    (["v0.1.1-alpha"], self.CODE, "green")])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post(expected, shas[2])] if expected else [])

    def test_first_release_follows_the_documentation_rule(self):
        cases = [
            ("failed code", [(self.CODE, "red"), (self.DOCS, "green")], False),
            ("code without a run", [(self.CODE, "none"), (self.DOCS, "green")], True),
            ("no parent", [(self.DOCS, "green")], True),
        ]
        for name, commits, tagged in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                result, calls, shas, _ = self.reconcile_history(tmp, [([], f, s) for f, s in commits])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post("v0.1.0-alpha", shas[-1])] if tagged else [])

    def test_code_moved_into_the_documentation_counts_as_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, git = self.git_repo(tmp, [["v0.1.0-alpha"]], files=[["a.kt"]])
            (repo / "docs").mkdir()
            git("mv", "a.kt", "docs/a.kt")
            git("commit", "-q", "-m", "move")
            git("update-ref", "refs/remotes/origin/main", "HEAD")
            head = git("rev-parse", "HEAD")
            result, calls = self.reconcile(tmp, repo, head, releases=self.published("v0.1.0-alpha"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", head)])

    def test_unreadable_diff_counts_as_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            fix = Path(tmp) / "fix"
            fix.mkdir()
            real = subprocess.run(["bash", "-c", "command -v git"], capture_output=True, text=True, check=True,
                                  timeout=10).stdout.strip()
            # It prints a documentation path before it fails: the status decides.
            stub(fix / "git", f'if [ "$1" = diff ]; then echo README.md; exit 128; fi\nexec {real} "$@"\n')
            result, calls, shas, _ = self.reconcile_history(tmp, [
                (["v0.1.0-alpha"], self.CODE, "green"), ([], self.DOCS, "green")])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[1])])

    def test_push_run_query(self):
        history = [(["v0.1.0-alpha"], self.CODE, "green"), ([], self.CODE, "none"), ([], self.DOCS, "green")]
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, shas, _ = self.reconcile_history(tmp, history)
            self.assertEqual(result.returncode, 0, result.stderr)
            # Only the commits of the walk are asked about, and not those known to be green.
            queries = [c for c in calls if "head_sha=" in c]
            self.assertEqual(len(queries), 1)
            self.assertIn(f"api repos/{self.REPO}/actions/workflows/ci.yml/runs?head_sha={shas[1]}"
                          "&branch=main&event=push&per_page=100", queries[0])
            self.assertNotIn("status=", queries[0])

        # A run of the same commit for another event or branch is not its push run.
        for line in ("{} merge_group main", "{} push other"):
            with self.subTest(line), tempfile.TemporaryDirectory() as tmp:
                repo, shas, _ = self.git_repo(tmp, [t for t, _, _ in history], files=[f for _, f, _ in history])
                result, calls = self.reconcile(tmp, repo, shas[2], releases=self.published("v0.1.0-alpha"),
                                               push_runs=[line.format(shas[1])])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[2])])

        # A failed query is an error, never "no run".
        with tempfile.TemporaryDirectory() as tmp:
            result, calls, shas, git = self.reconcile_history(tmp, history, PUSH_RUNS_STATUS="1")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"Could not list the CI push runs of {shas[1]}", result.stderr)
            self.assertEqual(self.posts(calls) + self.dispatches(calls), [])
            self.assertEqual(git("tag", "--list"), "v0.1.0-alpha")

    def test_documentation_pattern_is_the_one_of_ci(self):
        ci = re.findall(r"(?m)^  DOCS_ONLY_PATTERN: ('[^'\n]+')$", (WORKFLOWS / "ci.yml").read_text())
        own = re.findall(r"(?m)^ +DOCS_ONLY_PATTERN=('[^'\n]+')", self.workflow)
        self.assertEqual(len(ci), 1)
        self.assertEqual(own, ci)
        ci = re.findall(r"(?m)^ +APP_INPUT_PATTERN=('[^'\n]+')", (WORKFLOWS / "ci.yml").read_text())
        own = re.findall(r"(?m)^ +APP_INPUT_PATTERN=('[^'\n]+')", self.workflow)
        self.assertEqual(len(ci), 1)
        self.assertEqual(own, ci)

    def test_resume_tag_awaiting_publication(self):
        # c1 was tagged v0.1.1-alpha, but its release never published.
        complete = self.published("v0.1.1-alpha")
        cases = [
            ("no release, no run", [], None, True),
            ("release without the APK", complete[1:], None, True),
            ("release without SHA256SUMS", complete[:1] + complete[2:], None, True),
            ("release without the signer digest", complete[:2], None, True),
            ("draft with all assets", self.published("v0.1.1-alpha", draft="true"), None, True),
            ("an asset not uploaded", ["v0.1.1-alpha false starter xkey-android-v0.1.1-alpha.apk"] + complete[1:],
             None, True),
            ("another tag's APK", ["v0.1.1-alpha false uploaded xkey-android-v0.1.0-alpha.apk"] + complete[1:],
             None, True),
            ("one failed run", [], ["completed"], True),
            ("two failed runs", [], ["completed", "completed"], True),
            ("published", complete, None, False),
            ("queued", [], ["queued"], False),
            ("running", [], ["completed", "in_progress"], False),
            ("resume limit", [], ["completed"] * 3, False),
        ]
        for name, releases, runs, resumes in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo, shas, git = self.git_repo(tmp, [["v0.1.0-alpha"], ["v0.1.1-alpha"], []])
                result, calls = self.reconcile(
                    tmp, repo, shas[2], ci_runs=[f"{s} success push main" for s in shas],
                    releases=self.published("v0.1.0-alpha") + releases,
                    release_runs={"v0.1.1-alpha": runs} if runs is not None else None)
                self.assertEqual(result.returncode, 0, result.stderr)
                # The awaiting tag is never re-created or moved.
                self.assertEqual(self.posts(calls), [self.post("v0.1.2-alpha", shas[2])])
                self.assertEqual(git("rev-parse", "v0.1.1-alpha"), shas[1])
                expected = ["v0.1.1-alpha", "v0.1.2-alpha"] if resumes else ["v0.1.2-alpha"]
                self.assertEqual(self.dispatches(calls), expected)
                # Release runs are listed only when a tag awaits publication.
                self.assertEqual(sum("/release.yml/runs?" in c for c in calls), 0 if name == "published" else 1)
                # The listing of green pushes already proves the tagged commit.
                self.assertFalse(any("head_sha=" in c for c in calls))
                if name == "resume limit":
                    self.assertIn("::warning::Tag v0.1.1-alpha is unpublished after 3", result.stdout)

    def test_resume_requires_bundle_sbom_and_notices_only_of_a_tag_that_builds_them(self):
        tag = "v0.1.1-alpha"
        # The real file, so that renaming the bundle, the SBOM or the notices there fails this test.
        real = (WORKFLOWS / "release.yml").read_text()
        no_notices = real.replace("notices-$TAG.md", "notices-$TAG.other")
        no_sbom = no_notices.replace("$TAG.cdx.json", "$TAG.other")
        neither = no_sbom.replace(".aab", ".other")
        three, bundle = self.published(tag), self.published(tag, bundle=True)
        both = self.published(tag, bundle=True, sbom=True)
        full = self.published(tag, bundle=True, sbom=True, notices=True)
        cases = [
            ("bundle missing", real, self.published(tag, sbom=True, notices=True), True),
            ("bundle not uploaded", real, self.published(tag, sbom=True, notices=True)
             + self.published(tag, state="starter", bundle=True)[3:], True),
            ("SBOM missing", real, self.published(tag, bundle=True, notices=True), True),
            ("SBOM not uploaded", real, self.published(tag, bundle=True, notices=True)
             + self.published(tag, state="starter", sbom=True)[3:], True),
            ("notices missing", real, both, True),
            ("notices not uploaded", real, both + self.published(tag, state="starter", notices=True)[3:], True),
            ("all six published", real, full, False),
            ("release.yml without notices", no_notices, both, False),
            ("no release.yml at the tag", None, three, False),
            ("release.yml without an SBOM", no_sbom, bundle, False),
            ("release.yml without an SBOM, bundle missing", no_sbom, three, True),
            ("release.yml without either", neither, three, False),
        ]
        for name, release_yml, releases, resumes in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                # The newest commit builds them all: only the tag's own file counts.
                files = {2: real} if release_yml is None else {1: release_yml, 2: real + "\n"}
                repo, shas, _ = self.git_repo(tmp, [["v0.1.0-alpha"], [tag], ["v0.1.2-alpha"]], release_yml=files)
                result, calls = self.reconcile(
                    tmp, repo, shas[2], ci_runs=[f"{s} success push main" for s in shas],
                    releases=self.published("v0.1.0-alpha") + releases
                    + self.published("v0.1.2-alpha", bundle=True, sbom=True, notices=True))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.posts(calls), [])
                self.assertEqual(self.dispatches(calls), [tag] if resumes else [])

    def test_resume_needs_ci_proof_for_the_tagged_commit(self):
        cases = [
            ("no run", "", "0", False),
            ("pull request run", "{sha} success pull_request main", "0", False),
            ("another commit", "{other} success push main", "0", False),
            ("another branch", "{sha} success push fork", "0", False),
            ("failed run", "{sha} failure push main", "0", False),
            ("dispatched run", "{sha} success workflow_dispatch main", "0", True),
            ("push run", "{sha} success push main", "0", True),
            ("API error", "{sha} success push main", "1", None),
        ]
        for name, line, status, resumes in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                repo, shas, _ = self.git_repo(tmp, [["v0.1.0-alpha"], ["v0.1.1-alpha"], ["v0.1.2-alpha"]])
                result, calls = self.reconcile(
                    tmp, repo, shas[2], releases=self.published("v0.1.0-alpha", "v0.1.2-alpha"),
                    ci_proof=[line.format(sha=shas[1], other=shas[0])], PROOF_STATUS=status)
                self.assertIn(f"api repos/{self.REPO}/actions/workflows/ci.yml/runs?head_sha={shas[1]}"
                              "&branch=main&status=success&per_page=100", "\n".join(calls))
                self.assertEqual(self.dispatches(calls), ["v0.1.1-alpha"] if resumes else [])
                if resumes is None:
                    self.assertNotEqual(result.returncode, 0)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("::warning::Tag v0.1.1-alpha is unpublished and its commit" in result.stdout,
                                 not resumes)

    def test_resume_is_bounded(self):
        # Without signing secrets every release run fails: RESUME_LIMIT runs, then no more.
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, _ = self.git_repo(tmp, [["v0.1.0-alpha"]])
            runs = []
            for expected in (1, 2, 3, 3, 3, 3):
                result, calls = self.reconcile(tmp, repo, shas[0], release_runs={"v0.1.0-alpha": runs})
                self.assertEqual(result.returncode, 0, result.stderr)
                runs += ["completed"] * len(self.dispatches(calls))
                self.assertEqual(len(runs), expected)
            self.assertIn("::warning::Tag v0.1.0-alpha is unpublished after 3", result.stdout)

        # Tags outside the window are left alone; the rest share one listing.
        with tempfile.TemporaryDirectory() as tmp:
            tags = [f"v0.1.{i}-alpha" for i in range(8)]
            repo, shas, _ = self.git_repo(tmp, [[t] for t in tags], ages=[30, 15] + [13] * 6)
            result, calls = self.reconcile(tmp, repo, shas[-1], ci_runs=[f"{s} success push main" for s in shas])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.dispatches(calls), tags[2:])
            self.assertNotIn("::warning::", result.stdout)
            for tag in tags[:2]:
                self.assertIn(f"Tag {tag} is unpublished and its commit is over 14 days old", result.stdout)
            listings = [c for c in calls if "/release.yml/runs?" in c]
            self.assertEqual(len(listings), 1)
            self.assertIn(f"api --paginate repos/{self.REPO}/actions/workflows/release.yml/runs?created=%3E%3D",
                          listings[0])

        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, _ = self.git_repo(tmp, [["v0.1.0-alpha"]], ages=[30])
            result, calls = self.reconcile(tmp, repo, shas[0])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(any("/release.yml/runs?" in c or "head_sha=" in c for c in calls))

    def test_dispatch_failure_then_rerun_resumes_the_tag(self):
        # The tag is created, the dispatch fails: the run fails, and the re-run
        # dispatches the existing tag instead of skipping it as released.
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, git = self.git_repo(tmp, [["v0.1.0-alpha"], []])
            ci_runs = [f"{s} success push main" for s in shas]
            releases = self.published("v0.1.0-alpha")
            result, calls = self.reconcile(tmp, repo, shas[1], ci_runs=ci_runs, releases=releases,
                                           DISPATCH_STATUS="1")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Could not dispatch release.yml for v0.1.1-alpha; the tag awaits publication",
                          result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[1])])
            self.assertEqual(self.dispatches(calls), ["v0.1.1-alpha"])
            self.assertEqual(git("rev-parse", "v0.1.1-alpha"), shas[1])

            result, calls = self.reconcile(tmp, repo, shas[1], ci_runs=ci_runs, releases=releases)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [])
            self.assertEqual(self.dispatches(calls), ["v0.1.1-alpha"])
            self.assertIn("Tag v0.1.1-alpha awaits publication", result.stdout)

            # Once published, a further re-run does nothing.
            result, calls = self.reconcile(tmp, repo, shas[1], ci_runs=ci_runs,
                                           releases=self.published("v0.1.0-alpha", "v0.1.1-alpha"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls) + self.dispatches(calls), [])

    def test_tag_post_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, _ = self.git_repo(tmp, [["v0.1.0-alpha"], []])
            result, calls = self.reconcile(tmp, repo, shas[1], ci_runs=[f"{shas[1]} success push main"],
                                           releases=self.published("v0.1.0-alpha"), POST_STATUS="1")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("never moved", result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[1])])
            self.assertEqual(self.dispatches(calls), [])

class CiReleaseSelectionTest(unittest.TestCase):
    """A change to a release workflow alone selects the build job, which holds make release-check."""

    def setUp(self):
        self.workflow = (WORKFLOWS / "ci.yml").read_text()

    def pattern(self, name):
        return re.search(rf"^ +{name}: '([^']*)'", self.workflow, re.M).group(1)

    def select(self, *paths):
        """Run the diff step for a pull request under the merge queue that changes paths; returns its outputs."""
        with tempfile.TemporaryDirectory() as tmp:
            repo, output = Path(tmp) / "repo", Path(tmp) / "output"
            repo.mkdir()

            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, env=GIT_ENV, check=True,
                                      capture_output=True, text=True, timeout=10).stdout.strip()

            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            base = git("rev-parse", "HEAD")
            for path in paths:
                (repo / path).parent.mkdir(parents=True, exist_ok=True)
                (repo / path).write_text("changed\n")
            git("add", "-A")
            git("commit", "-q", "-m", "change")
            env = dict(GIT_ENV, BASE=base, HEAD=git("rev-parse", "HEAD"), EVENT="pull_request", MERGE_QUEUE="true",
                       CI_FULL_LABEL="false", CI_COMPONENTS="", CI_AFFECTED_ALL_PATTERN="", GITHUB_OUTPUT=str(output))
            for name in ("CODE_PATTERN", "DOCS_ONLY_PATTERN", "INTEGRATION_PATTERN", "RELEASE_PATTERN"):
                env[name] = self.pattern(name)
            result = run_bash(step_script(self.workflow, "Is every changed file docs or markdown?"), cwd=repo, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def build_selected(self, outputs):
        """The paths term of the build job's if:, evaluated for the diff step's outputs."""
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n    steps:\n", 1)[0]
        condition = re.search(r"^    if: \$\{\{ (.*) \}\}$", build, re.M).group(1)
        term, = (t for t in condition.split(" && ") if "code_paths" in t)
        term = re.sub(r"needs\.preflight\.outputs\.(\w+)", lambda m: repr(outputs[m.group(1)]), term)
        return eval(term.replace("||", "or"), {"__builtins__": {}})

    def test_release_workflow_change_selects_the_build_job(self):
        for path, release_paths in [
            (".github/workflows/release.yml", "true"),
            (".github/workflows/release-on-push.yml", "true"),
            (".github/workflows/other.yml", "false"),
        ]:
            with self.subTest(path=path):
                outputs = self.select(path)
                self.assertEqual(outputs["docs_only"], "false")
                self.assertEqual(outputs["code_paths"], "false")
                self.assertEqual(outputs["release_paths"], release_paths)
                self.assertEqual(self.build_selected(outputs), release_paths == "true")

    def test_notices_alone_are_app_input(self):
        for paths, docs_only in [
            (["app/src/main/res/raw/third_party_notices.md"], "false"),
            (["README.md", "app/src/main/res/raw/third_party_notices.md"], "false"),
            (["docs/licence-allowlist"], "false"),
            (["README.md", "app/src/test/resources/argon2-kat/README.md", "docs/a.png"], "true"),
        ]:
            with self.subTest(paths=paths):
                outputs = self.select(*paths)
                self.assertEqual(outputs["docs_only"], docs_only)
                self.assertEqual(outputs["release_paths"], "false" if docs_only == "true" else "true")
                if docs_only == "false":
                    self.assertTrue(self.build_selected(outputs))

    def test_build_job_runs_for_code_or_release_paths(self):
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n    steps:\n", 1)[0]
        condition = re.search(r"^    if: (.*)$", build, re.M).group(1)
        self.assertIn("&& (needs.preflight.outputs.code_paths != 'false' || "
                      "needs.preflight.outputs.release_paths == 'true') &&", condition)


class CiReleaseCheckTest(unittest.TestCase):
    def setUp(self):
        self.workflow = (WORKFLOWS / "ci.yml").read_text()

    def test_release_pattern(self):
        pattern = re.search(r"^          RELEASE_PATTERN: '([^']+)'$", self.workflow, re.M).group(1)
        for path, matches in [
            (".github/workflows/release.yml", True),
            (".github/workflows/release-on-push.yml", True),
            ("Makefile", True),
            ("scripts/release-check.sh", True),
            ("scripts/release-version.sh", True),
            ("scripts/release-bundle-verify.sh", True),
            ("scripts/tool-pins.sh", True),
            ("scripts/release-version-test.sh", False),
            ("scripts/release-bundle-verify-test.sh", False),
            ("app/build.gradle.kts", True),
            ("build.gradle.kts", True),
            ("settings.gradle.kts", True),
            ("gradle.properties", True),
            ("gradle/libs.versions.toml", True),
            ("gradle/wrapper/gradle-wrapper.properties", True),
            ("build/docker/devcontainer/Dockerfile", True),
            ("app/src/main/res/raw/third_party_notices.md", True),
            ("docs/licence-allowlist", True),
            ("scripts/licence-check.sh", True),
            ("scripts/licence-check-test.sh", False),
            ("scripts/licences.jq", True),
            ("scripts/notices.sh", True),
            ("scripts/notices.init.gradle", True),
            ("scripts/licence-texts/known.tsv", True),
            (".github/workflows/ci.yml", False),
            ("app/src/main/kotlin/Main.kt", False),
            ("docs/SPEC.md", False),
            ("scripts/release-check.sh.bak", False),
            ("tools/Makefile", False),
        ]:
            with self.subTest(path=path):
                self.assertEqual(bool(re.search(pattern, path)), matches)

    def test_release_check_step(self):
        self.assertIn("release_paths: ${{ steps.diff.outputs.release_paths }}", self.workflow)
        self.assertIn('echo "release_paths=$release_paths"', self.workflow)
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n  unit-tests:\n", 1)[0]
        step = build.split("      - name: make release-check\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("github.event_name == 'pull_request'", step)
        self.assertIn("needs.preflight.outputs.release_paths == 'true'", step)
        self.assertIn('run: scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE" "make release-check"', step)
        self.assertNotIn("secrets.", step)
        self.assertNotIn("XKEY_", step)

    def test_bundletool_is_fetched_before_release_check(self):
        build = self.workflow.split("\n  build:\n", 1)[1].split("\n  unit-tests:\n", 1)[0]
        before, check = build.split("      - name: make release-check\n", 1)
        self.assertIn("      - name: Fetch the pinned bundletool\n", before)
        fetch = before.split("      - name: Fetch the pinned bundletool\n", 1)[1].split("\n\n", 1)[0]
        condition = re.compile(r"^        if: .+$", re.M)
        self.assertEqual(condition.search(fetch).group(0), condition.search(check).group(0))
        self.assertNotIn("secrets.", fetch)
        self.assertNotIn("XKEY_", fetch)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "scripts").mkdir()
            (repo / "scripts/tool-pins.sh").write_text("BUNDLETOOL_VERSION=9.8.7\nBUNDLETOOL_SHA256=pinned\n")
            (repo / "build/docker/devcontainer").mkdir(parents=True)
            stub(repo / "build/docker/devcontainer/fetch.sh", 'printf "%s\\n" "$@" > fetched\necho jar > "$2"\n')
            result = run_bash(step_script(build, "Fetch the pinned bundletool"), cwd=repo)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((repo / "fetched").read_text().splitlines(), [
                "https://github.com/google/bundletool/releases/download/9.8.7/bundletool-all-9.8.7.jar",
                "build/release-check-tools/bundletool-all-9.8.7.jar",
                "pinned",
            ])


class ReleaseCheckApksignerTest(unittest.TestCase):
    """scripts/release-check.sh against stub SDK trees: the apksigner lookup order, its failures and the bundle's refusals."""

    KEYTOOL = textwrap.dedent("""\
        mode=$1; shift
        while [ $# -gt 0 ]; do
        \tcase $1 in -keystore) ks=$2; shift ;; -file) file=$2; shift ;; esac
        \tshift
        done
        case $mode in -genkeypair) echo store > "$ks" ;; -exportcert) echo cert > "$file" ;; esac
        """)
    GRADLE = textwrap.dedent("""\
        mkdir -p app/build/outputs/apk/release app/build/outputs/bundle/release
        echo apk > app/build/outputs/apk/release/app-release.apk
        echo aab > app/build/outputs/bundle/release/app-release.aab
        """)
    # The code of the script's default tag, v0.1.1-alpha. The real verifier is
    # covered by scripts/release-bundle-verify-test.sh.
    BUNDLE_VERIFY = textwrap.dedent("""\
        echo versionCode=1001000
        echo "signer=$(sha256sum build/release-check/throwaway.der | cut -d' ' -f1)"
        """)
    APKSIGNER = textwrap.dedent("""\
        if [ "$1" = --version ]; then echo 0.9; exit 0; fi
        echo "Signer #1 certificate SHA-256 digest: $(sha256sum build/release-check/throwaway.der | cut -d' ' -f1)"
        """)

    def setUp(self):
        pins = (ROOT / "scripts/tool-pins.sh").read_text()
        self.pinned = re.search(r"^ANDROID_BUILD_TOOLS=(\S+)$", pins, re.M).group(1)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.tmp)], check=False)
        scripts = self.tmp / "repo/scripts"
        scripts.mkdir(parents=True)
        for name in ("release-check.sh", "release-version.sh", "tool-pins.sh"):
            (scripts / name).write_text((ROOT / "scripts" / name).read_text())
        for name in ("release-check.sh", "release-version.sh"):
            (scripts / name).chmod(0o755)
        self.bundle_verify = scripts / "release-bundle-verify.sh"
        stub(self.bundle_verify, self.BUNDLE_VERIFY)
        self.bundletool = self.tmp / "bundletool.jar"
        self.bundletool.write_bytes(BUNDLETOOL_FIXTURE)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        stub(self.bin / "keytool", self.KEYTOOL)
        stub(self.bin / "jarsigner", "exit 0\n")
        stub(self.tmp / "gradle", self.GRADLE)
        self.sdk = self.tmp / "sdk"

    def apksigner(self, path, body=None, mode=0o755):
        path.parent.mkdir(parents=True, exist_ok=True)
        stub(path, body or self.APKSIGNER)
        path.chmod(mode)
        return path

    def build_tools(self, version, **kwargs):
        return self.apksigner(self.sdk / "build-tools" / version / "apksigner", **kwargs)

    def run_check(self, **env):
        base = {k: v for k, v in os.environ.items()
                if k not in ("ANDROID_HOME", "ANDROID_SDK_ROOT", "APKSIGNER", "BUNDLETOOL",
                             "RELEASE_CHECK_OMIT", "RELEASE_CHECK_TAG")
                and not k.startswith("XKEY_")}
        base.update(PATH=f"{self.bin}:/usr/bin:/bin", GRADLE=str(self.tmp / "gradle"),
                    ANDROID_HOME=str(self.sdk), BUNDLETOOL=str(self.bundletool))
        base.update(env)
        return subprocess.run([str(self.tmp / "repo/scripts/release-check.sh")], env=base,
                              capture_output=True, text=True, timeout=30)

    def assert_uses(self, result, path, source):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"release-check: apksigner {path} ({source}), version 0.9\n", result.stdout)
        self.assertIn("signed by the throwaway certificate", result.stdout)

    def assert_fails(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertIn("release-check: uid ", result.stderr)
        self.assertIn("release-check: java: ", result.stderr)
        self.assertIn("release-check: bash: ", result.stderr)
        self.assertNotIn("signed by the throwaway certificate", result.stdout)

    def test_apksigner_variable_first(self):
        self.build_tools(self.pinned)
        chosen = self.apksigner(self.tmp / "elsewhere/apksigner")
        self.assert_uses(self.run_check(APKSIGNER=str(chosen)), chosen, "APKSIGNER")

    def test_apksigner_variable_not_executable(self):
        self.build_tools(self.pinned)
        chosen = self.apksigner(self.tmp / "elsewhere/apksigner", mode=0o644)
        self.assert_fails(self.run_check(APKSIGNER=str(chosen)), "is not an executable file")

    def test_pinned_build_tools_before_others(self):
        pinned = self.build_tools(self.pinned)
        self.build_tools("1.0.0")
        self.apksigner(self.bin / "apksigner")
        self.assert_uses(self.run_check(), pinned, f"build-tools {self.pinned}")

    def test_android_sdk_root_when_android_home_unset(self):
        pinned = self.build_tools(self.pinned)
        env = {"ANDROID_SDK_ROOT": str(self.sdk), "ANDROID_HOME": ""}
        self.assert_uses(self.run_check(**env), pinned, f"build-tools {self.pinned}")

    def test_pinned_not_executable_is_reported(self):
        pinned = self.build_tools(self.pinned, mode=0o644)
        self.build_tools("1.0.0")
        result = self.run_check()
        self.assert_fails(result, f"{pinned} exists but is not executable")
        self.assertIn(f"{pinned} exists but is not executable for uid", result.stderr)
        self.assertIn(str(self.sdk / "build-tools" / self.pinned), result.stderr)

    def test_only_other_build_tools(self):
        other = self.build_tools("1.0.0")
        (self.sdk / "build-tools/2.0.0").mkdir(parents=True)
        self.apksigner(self.bin / "apksigner")
        self.assert_uses(self.run_check(), other,
                         f"the only build-tools with apksigner, not the pinned {self.pinned}")

    def test_several_other_build_tools_fail(self):
        self.build_tools("1.0.0")
        self.build_tools("2.0.0")
        self.apksigner(self.bin / "apksigner")
        result = self.run_check()
        self.assert_fails(result, "several other build-tools do")
        self.assertIn(str(self.sdk / "build-tools/1.0.0/apksigner"), result.stderr)
        self.assertIn(str(self.sdk / "build-tools/2.0.0/apksigner"), result.stderr)

    def test_path_last(self):
        (self.sdk / "build-tools").mkdir(parents=True)
        on_path = self.apksigner(self.bin / "apksigner")
        self.assert_uses(self.run_check(), on_path, "PATH")

    def test_none_fails_with_diagnostics(self):
        if any(Path(d, "apksigner").exists() for d in ("/usr/bin", "/bin")):
            self.skipTest("this host has apksigner on /usr/bin or /bin")
        (self.sdk / "build-tools/1.0.0").mkdir(parents=True)
        result = self.run_check()
        self.assert_fails(result, "apksigner not found")
        self.assertIn(str(self.sdk / "build-tools/1.0.0"), result.stderr)

    def test_version_failure_prints_stderr(self):
        self.build_tools(self.pinned, body="echo 'no java on PATH' >&2\nexit 3\n")
        result = self.run_check()
        self.assert_fails(result, "--version failed")
        self.assertIn("no java on PATH", result.stderr)

    def assert_bundle_refused(self, body, message):
        self.build_tools(self.pinned)
        stub(self.bundle_verify, body)
        result = self.run_check()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("signed by the throwaway certificate", result.stdout)

    def test_bundle_signer_must_be_the_apk_signer(self):
        other = "0" * 64
        self.assert_bundle_refused(f"echo versionCode=1001000\necho signer={other}\n",
                                   f"app-release.aab is signed by certificate '{other}', not the throwaway")

    def test_bundle_version_code_must_be_the_tags(self):
        self.assert_bundle_refused(self.BUNDLE_VERIFY.replace("1001000", "1001001"),
                                   "app-release.aab has versionCode '1001001', not 1001000 from v0.1.1-alpha")


class KeystoreIgnoreTest(unittest.TestCase):
    """No keystore reaches a commit or a Docker build context."""

    EXTENSIONS = ("jks", "keystore", "p12", "pfx")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=ROOT, env=GIT_ENV,
                              capture_output=True, text=True, timeout=30)

    def test_git_ignores_keystores(self):
        for extension in self.EXTENSIONS:
            for path in (f"release.{extension}", f"app/keys/release.{extension}"):
                with self.subTest(path=path):
                    result = self.git("check-ignore", "--no-index", path)
                    self.assertEqual((result.returncode, result.stdout), (0, path + "\n"), result.stderr)
        result = self.git("check-ignore", "--no-index", "app/debug.keystore")
        self.assertEqual((result.returncode, result.stdout), (1, ""), result.stderr)

    def test_docker_context_has_no_keystores(self):
        lines = (ROOT / ".dockerignore").read_text().splitlines()
        entries = [f"**/*.{extension}" for extension in self.EXTENSIONS]
        for entry in entries:
            self.assertIn(entry, lines)
        # The last matching line wins, so no exception may follow the entries.
        after = lines[min(lines.index(entry) for entry in entries):]
        self.assertEqual([line for line in after if line.strip().startswith("!")], [])

    def test_no_keystore_is_tracked(self):
        result = self.git("ls-files", "-z", "--", *(f":(icase)*.{extension}" for extension in self.EXTENSIONS))
        self.assertEqual(result.returncode, 0, result.stderr)
        tracked = [path for path in result.stdout.split("\0") if path]
        self.assertEqual([path for path in tracked if Path(path).name != "debug.keystore"], [])


class ToolchainImageTest(unittest.TestCase):
    def test_toolchain_uses_repository_owner(self):
        workflow = (WORKFLOWS / "toolchain-image.yml").read_text()
        self.assertIn("branches: [main]", workflow)
        self.assertIn("${{ github.repository_owner }}/${{ github.event.repository.name }}", workflow)
        script = step_script(workflow, "Publish the toolchain image when ghcr.io lacks its hash")
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / "scripts"
            scripts.mkdir()
            publish = scripts / "ci-image-cache.sh"
            publish.write_text('#!/bin/bash\necho "$*"\n')
            publish.chmod(0o755)
            for repo, expected, succeeds in [
                ("org/xkey-android", "org/xkey-android", True),
                ("personal/xkey-android", "org/xkey-android", False),
                ("", "", False),
            ]:
                with self.subTest(repo=repo, expected=expected):
                    result = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", script], cwd=tmp,
                        env=dict(os.environ, GITHUB_REPOSITORY=repo, EXPECTED_REPOSITORY=expected),
                        capture_output=True, text=True, timeout=10,
                    )
                    if succeeds:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout, "publish\n")
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, "")
        self.assertIn("scripts/ci-image-cache.sh publish", workflow)
        cache = (ROOT / "scripts/ci-image-cache.sh").read_text()
        self.assertIn('repo=${GITHUB_REPOSITORY:-}', cache)
        self.assertIn('path="$(printf \'%s\' "$repo" | tr \'[:upper:]\' \'[:lower:]\')/toolchain"', cache)


if __name__ == "__main__":
    unittest.main()
