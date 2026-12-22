"""Offline regression tests for the release and toolchain publish workflows."""

import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


def step_script(workflow, name):
    step = workflow.split(f"      - name: {name}\n", 1)[1]
    step = step.split("\n      - ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


class ReleaseWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.workflow = (WORKFLOWS / "release.yml").read_text()

    def test_release_triggers(self):
        self.assertIn("branches: [main]", self.workflow)
        self.assertIn("tags: ['v*-alpha*']", self.workflow)
        self.assertIn("needs: build", self.workflow)
        self.assertIn("contents: write", self.workflow)
        self.assertIn("--prerelease", self.workflow)
        self.assertIn("sha256sum -c SHA256SUMS", self.workflow)
        self.assertIn("apksigner\" verify", self.workflow)
        self.assertIn("XKEY_KEYSTORE_PASSWORD: ${{ secrets.XKEY_KEYSTORE_PASSWORD }}", self.workflow)

    def test_alpha_version_on_main_and_tag(self):
        script = step_script(self.workflow, "Select alpha version")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            git = Path(tmp) / "git"
            git.write_text("#!/bin/bash\nexit \"${GIT_STATUS:-0}\"\n")
            git.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       GITHUB_OUTPUT=str(output), GITHUB_RUN_NUMBER="42")
            cases = [
                ("refs/heads/main", "main", "0", "v0.1.0-alpha.42"),
                ("refs/tags/v0.2.0-alpha.3", "v0.2.0-alpha.3", "0", "v0.2.0-alpha.3"),
                ("refs/tags/v0.2.0-alpha.3", "v0.2.0-alpha.3", "1", None),
                ("refs/tags/v1.0.0", "v1.0.0", "0", None),
                ("refs/tags/v0.2.0-alpha-malformed", "v0.2.0-alpha-malformed", "0", None),
                ("refs/heads/topic", "topic", "0", None),
            ]
            for ref, name, git_status, expected in cases:
                with self.subTest(ref=ref, git_status=git_status):
                    output.write_text("")
                    result = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", script],
                        env=dict(env, GITHUB_REF=ref, GITHUB_REF_NAME=name, GIT_STATUS=git_status),
                        capture_output=True, text=True, timeout=10,
                    )
                    if expected is None:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(output.read_text(), "")
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(output.read_text(), f"tag={expected}\n")

    def test_signing_refuses_missing_or_invalid_keystore(self):
        script = step_script(self.workflow, "Build and verify signed release APK")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            make = work / "make"
            make.write_text('#!/bin/bash\ntouch "$RUNNER_TEMP/make-called"\nexit 1\n')
            make.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       RUNNER_TEMP=tmp, XKEY_KEYSTORE_PASSWORD="fixture",
                       XKEY_KEY_ALIAS="fixture", XKEY_KEY_PASSWORD="fixture")
            for keystore in ("", "invalid!base64"):
                with self.subTest(keystore=keystore):
                    result = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", script],
                        env=dict(env, XKEY_KEYSTORE_BASE64=keystore),
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    expected_error = "could not decode xkey_keystore_base64" if keystore else "missing release keystore secret"
                    self.assertIn(expected_error, result.stderr.lower())
                    self.assertFalse((work / "make-called").exists())
                    self.assertEqual(list(work.glob("xkey-release.*")), [])

    def test_publish_checks_assets_and_tag(self):
        script = step_script(self.workflow, "Publish APK and checksums")
        tag = "v0.1.0-alpha.42"
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            apk = work / f"xkey-android-{tag}.apk"
            apk.write_bytes(b"signed APK fixture")
            with (work / "SHA256SUMS").open("w") as checksums:
                subprocess.run(["sha256sum", apk.name], cwd=work, check=True,
                               timeout=10, stdout=checksums)
            gh = work / "gh"
            log = work / "gh.log"
            gh.write_text(
                '#!/bin/bash\nprintf "%s\\n" "$*" >> "$GH_LOG"\n'
                'if [[ "$1 $2" == "api --method" ]]; then exit "$POST_STATUS"; fi\n'
                'if [[ "$1" == api ]]; then printf "%s\\n" "$TAG_SHA"; fi\n'
            )
            gh.chmod(0o755)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       GH_LOG=str(log), TAG=tag, GITHUB_SHA=sha,
                       GITHUB_REPOSITORY="org/xkey-android")
            cases = [
                ("refs/heads/main", sha, "0", True, True),
                ("refs/heads/main", sha, "1", True, True),
                ("refs/heads/main", "b" * 40, "1", True, False),
                (f"refs/tags/{tag}", sha, "0", True, True),
                (f"refs/tags/{tag}", "", "0", True, False),
                ("refs/heads/main", sha, "0", False, False),
            ]
            for ref, target, post_status, intact, succeeds in cases:
                with self.subTest(ref=ref, target=target, intact=intact, post_status=post_status):
                    apk.write_bytes(b"signed APK fixture" if intact else b"corrupted")
                    log.write_text("")
                    result = subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", script], cwd=work,
                        env=dict(env, GITHUB_REF=ref, TAG_SHA=target, POST_STATUS=post_status),
                        capture_output=True, text=True, timeout=10,
                    )
                    calls = log.read_text()
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                    self.assertEqual("release create" in calls, succeeds)
                    if succeeds:
                        self.assertIn(f"release create {tag} {apk.name} SHA256SUMS", calls)
                        self.assertIn("--verify-tag --prerelease", calls)
                    if not intact:
                        self.assertEqual(calls, "")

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
