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

    REPO = "org/xkey-android"

    def git_repo(self, tmp, commits):
        """commits: one list of tags per commit, oldest first; origin/main is the last."""
        repo = Path(tmp) / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.run(["git", *args], cwd=repo, env=GIT_ENV, check=True,
                                  capture_output=True, text=True, timeout=10).stdout.strip()

        git("init", "-q")
        shas = []
        for i, tags in enumerate(commits):
            git("commit", "-q", "--allow-empty", "-m", f"c{i}")
            shas.append(git("rev-parse", "HEAD"))
            for tag in tags:
                git("tag", tag)
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        return repo, shas, git

    def reconcile(self, tmp, repo, head, ci_runs=(), releases=(), release_runs=None, **overrides):
        """Run the reconcile step against a stubbed gh; returns (result, gh calls)."""
        fix = Path(tmp) / "fix"
        fix.mkdir(exist_ok=True)
        (fix / "ci-runs").write_text("".join(f"{line}\n" for line in ci_runs))
        (fix / "releases").write_text("".join(f"{line}\n" for line in releases))
        for tag, statuses in (release_runs or {}).items():
            (fix / f"release-runs-{tag}").write_text("".join(f"{s}\n" for s in statuses))
        log = Path(tmp) / "gh.log"
        log.write_text("")
        stub(fix / "gh", 'printf "%s\\n" "$*" >> "$GH_LOG"\n'
                         'case "$*" in\n'
                         '  "api --method POST "*) exit "${POST_STATUS:-0}" ;;\n'
                         '  "workflow run "*) exit "${DISPATCH_STATUS:-0}" ;;\n'
                         '  *"/releases?"*) cat "$FIX/releases" ;;\n'
                         '  *"/ci.yml/runs?"*) cat "$FIX/ci-runs" ;;\n'
                         '  *"/release.yml/runs?branch="*) t="$*"; t=${t#*branch=}; t=${t%%&*}\n'
                         '    if [[ -f "$FIX/release-runs-$t" ]]; then cat "$FIX/release-runs-$t"; fi ;;\n'
                         '  *) echo "unexpected gh call: $*" >&2; exit 9 ;;\n'
                         'esac\n')
        env = dict(GIT_ENV, PATH=f"{fix}:{os.environ['PATH']}", GH_LOG=str(log), FIX=str(fix),
                   HEAD_SHA=head, RELEASE_BASE="v0.1.0", RESUME_LIMIT="3", GITHUB_REPOSITORY=self.REPO)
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
    def published(*tags):
        return [f"{t} SHA256SUMS" for t in tags] + [f"{t} xkey-android-{t}.apk" for t in tags]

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

    def test_reconcile_skips_commits_before_the_newest_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, shas, _ = self.git_repo(tmp, [[], ["v0.1.0-alpha"], []])
            result, calls = self.reconcile(tmp, repo, shas[0], ci_runs=[f"{s} success push main" for s in shas],
                                           releases=self.published("v0.1.0-alpha"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.posts(calls), [self.post("v0.1.1-alpha", shas[2])])

    def test_resume_tag_awaiting_publication(self):
        # c1 was tagged v0.1.1-alpha, but its release never published.
        cases = [
            ("no release, no run", [], None, True),
            ("release without the APK", ["v0.1.1-alpha SHA256SUMS"], None, True),
            ("another tag's APK", ["v0.1.1-alpha xkey-android-v0.1.0-alpha.apk"], None, True),
            ("one failed run", [], ["completed"], True),
            ("two failed runs", [], ["completed", "completed"], True),
            ("published", self.published("v0.1.1-alpha"), None, False),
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
                # A published tag needs no look at its release runs.
                self.assertFalse(any("branch=v0.1.0-alpha" in c for c in calls))
                if name == "resume limit":
                    self.assertIn("::warning::Tag v0.1.1-alpha is unpublished after 3", result.stdout)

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
