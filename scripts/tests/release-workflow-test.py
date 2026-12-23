"""Offline regression tests for the release, release-on-push and toolchain publish workflows."""

import base64
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
SECRETS = ("XKEY_KEYSTORE_BASE64", "XKEY_KEYSTORE_PASSWORD", "XKEY_KEY_ALIAS", "XKEY_KEY_PASSWORD")
BUNDLETOOL_FIXTURE = b"bundletool fixture"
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

    def test_alpha_version_from_tag_only(self):
        script = step_script(self.workflow, "Select alpha version")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            stub(Path(tmp) / "git", 'exit "${GIT_STATUS:-0}"\n')
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       GITHUB_OUTPUT=str(output), GITHUB_RUN_NUMBER="42")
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
                with self.subTest(ref=ref, git_status=git_status):
                    output.write_text("")
                    result = run_bash(script, env=dict(env, GITHUB_REF=ref, GITHUB_REF_NAME=name,
                                                       GIT_STATUS=git_status))
                    if expected is None:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(output.read_text(), "")
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(output.read_text(), f"tag={expected}\n")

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

    def test_publish_checks_assets_and_tag(self):
        script = step_script(self.workflow, "Publish APK and checksums")
        tag = "v0.1.0-alpha.42"
        sha = "a" * 40
        digest = "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            apk = work / f"xkey-android-{tag}.apk"
            aab = work / f"xkey-android-{tag}.aab"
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
            ]
            for ref, target, intact, signer_text, succeeds in cases:
                with self.subTest(ref=ref, target=target, intact=intact, signer=signer_text):
                    apk.write_bytes(b"signed APK fixture")
                    aab.write_bytes(b"signed AAB fixture")
                    signer.write_text(signer_text + "\n")
                    with (work / "SHA256SUMS").open("w") as checksums:
                        subprocess.run(["sha256sum", apk.name, aab.name, signer.name], cwd=work, check=True,
                                       timeout=10, stdout=checksums)
                    if intact == "aab":
                        aab.write_bytes(b"corrupted")
                    elif not intact:
                        apk.write_bytes(b"corrupted")
                    log.write_text("")
                    result = run_bash(script, cwd=work, env=dict(env, GITHUB_REF=ref, TAG_SHA=target))
                    calls = log.read_text()
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    self.assertEqual("release create" in calls, succeeds)
                    self.assertNotIn("--method", calls)
                    if succeeds:
                        self.assertIn(f"release create {tag} {apk.name} {aab.name} SHA256SUMS signer-cert-sha256.txt",
                                      calls)
                        self.assertIn("--verify-tag --prerelease", calls)
                        self.assertIn(f"Signer certificate SHA-256: {digest}", calls)
                        apk_sha = subprocess.run(["sha256sum", apk.name], cwd=work, capture_output=True,
                                                 text=True, check=True, timeout=10).stdout.split()[0]
                        self.assertIn(f"APK SHA-256: {apk_sha}", calls)
                        aab_sha = hashlib.sha256(aab.read_bytes()).hexdigest()
                        self.assertIn(f"AAB SHA-256: {aab_sha}", calls)
                    if intact is not True or ref != f"refs/tags/{tag}":
                        self.assertEqual(calls, "")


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
        self.assertIn("github.event.workflow_run.conclusion == 'success'", self.workflow)
        self.assertIn("github.event.workflow_run.event == 'push'", self.workflow)
        self.assertIn("ref: ${{ github.event.workflow_run.head_sha }}", self.workflow)
        self.assertIn("fetch-depth: 0", self.workflow)

    def test_concurrency_and_permissions(self):
        self.assertIn("concurrency:\n  group: release-on-push\n  cancel-in-progress: false\n", self.workflow)
        top, job = self.workflow.split("\njobs:\n", 1)
        self.assertIn("permissions:\n  contents: read\n", top)
        self.assertNotIn("write", top)
        self.assertRegex(job, r"\n    permissions:\n      contents: write[^\n]*\n      actions: write")

    def git_repo(self, tmp, old_tags, head_tags):
        repo = Path(tmp) / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.run(["git", *args], cwd=repo, env=GIT_ENV, check=True,
                                  capture_output=True, text=True, timeout=10).stdout.strip()

        git("init", "-q")
        git("commit", "-q", "--allow-empty", "-m", "old")
        for tag in old_tags:
            git("tag", tag)
        git("commit", "-q", "--allow-empty", "-m", "head")
        for tag in head_tags:
            git("tag", tag)
        return repo, git("rev-parse", "HEAD")

    def test_version_bump(self):
        script = step_script(self.workflow, "Select next alpha tag")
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
                repo, head = self.git_repo(tmp, old_tags, head_tags)
                output = Path(tmp) / "output"
                output.write_text("")
                result = run_bash(script, cwd=repo, env=dict(GIT_ENV, GITHUB_OUTPUT=str(output),
                                                              HEAD_SHA=head, RELEASE_BASE="v0.1.0"))
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(output.read_text(), "")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output.read_text(), f"tag={expected}\n")
                    if not expected:
                        self.assertIn("already carries", result.stdout)

    def test_version_refuses_bad_head_sha(self):
        script = step_script(self.workflow, "Select next alpha tag")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            output.write_text("")
            result = run_bash(script, cwd=tmp, env=dict(GIT_ENV, GITHUB_OUTPUT=str(output),
                                                         HEAD_SHA="main", RELEASE_BASE="v0.1.0"))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_text(), "")

    def test_tag_then_dispatch(self):
        self.assertIn("if: ${{ steps.version.outputs.tag != '' }}", self.workflow)
        script = step_script(self.workflow, "Tag the commit and dispatch the release")
        tag, sha = "v0.1.1-alpha", "d" * 40
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "gh.log"
            stub(Path(tmp) / "gh", 'printf "%s\\n" "$*" >> "$GH_LOG"\n'
                                   'if [[ "$1 $2" == "api --method" ]]; then exit "$POST_STATUS"; fi\n')
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", GH_LOG=str(log), TAG=tag,
                       HEAD_SHA=sha, GITHUB_REPOSITORY="org/xkey-android")
            for post_status, succeeds in [("0", True), ("1", False)]:
                with self.subTest(post_status=post_status):
                    log.write_text("")
                    result = run_bash(script, cwd=tmp, env=dict(env, POST_STATUS=post_status))
                    calls = log.read_text().splitlines()
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    self.assertEqual(calls[0], "api --method POST repos/org/xkey-android/git/refs "
                                               f"-f ref=refs/tags/{tag} -f sha={sha}")
                    if succeeds:
                        self.assertEqual(calls[1:], [f"workflow run release.yml --repo org/xkey-android --ref {tag}"])
                    else:
                        self.assertEqual(calls[1:], [])
                        self.assertIn("never moved", result.stderr)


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
