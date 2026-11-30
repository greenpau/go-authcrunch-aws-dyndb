"""Exercise release commands and packaging against disposable Git remotes."""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
PROJECT = (SOURCE / "go.mod").read_text().splitlines()[0].split("/")[-1]


class ReleasePublicationTests(unittest.TestCase):
    def test_publication_state(self):
        tag = "v1.1.0"
        assets = [
            {"name": f"{PROJECT}_1.1.0_{suffix}", "state": "uploaded", "size": 100}
            for suffix in ("source.tar.gz", "SHA256SUMS")
        ]
        published = dict(tag_name=tag, name=tag, prerelease=False, draft=False, assets=assets)
        cases = [
            ("no release", [], "false"),
            ("complete release", [[published | {"immutable": True}]], "true"),
            ("draft recovery", [[published | {"draft": True, "assets": assets[:1]}]], "false"),
            ("incomplete published release", [[published | {"assets": assets[:1]}]], None),
            ("zero-byte upload", [[published | {"assets": [assets[0], assets[1] | {"size": 0}]}]], None),
            ("unexpected draft title", [[published | {"draft": True, "name": "custom"}]], None),
            ("prerelease", [[published | {"prerelease": True}]], None),
            ("unrelated published title", [[published | {"tag_name": "v1.2.0"}]], "false"),
            ("conflicting draft across pages", [[published], [published | {"tag_name": "v1.2.0", "draft": True}]], None),
        ]
        for name, pages, expected in cases:
            with self.subTest(name=name):
                result = subprocess.run(
                    [sys.executable, SOURCE / "scripts/release_publication.py", PROJECT, tag],
                    input=json.dumps(pages), text=True, capture_output=True, timeout=10,
                )
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), expected)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="dynamodb-release-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.repo = self.directory / "repo"
        self.remote = self.directory / "origin.git"
        self.repo.mkdir()
        self.env = dict(os.environ, GOWORK="off", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        for name in (
            "GITHUB_REF_TYPE", "GITHUB_REF_NAME", "GITHUB_SHA", "MAKEFLAGS",
            "MFLAGS", "MAKELEVEL", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_NO_REPLACE_OBJECTS",
        ):
            self.env.pop(name, None)

        self.run_process("git", "init", "--bare", "--initial-branch=main", self.remote)
        self.git("init", "--initial-branch=main")
        self.git("config", "user.name", "Release Fixture")
        self.git("config", "user.email", "release@example.test")
        self.git("config", "push.followTags", "true")
        self.git("remote", "add", "origin", self.remote)

        (self.repo / "scripts").mkdir()
        shutil.copyfile(SOURCE / "scripts/release.sh", self.repo / "scripts/release.sh")
        shutil.copyfile(SOURCE / "go.sum", self.repo / "go.sum")
        pin = re.search(r"(?m)^\s*github\.com/greenpau/versioned (v\S+)", (SOURCE / "go.mod").read_text())[1]
        self.put("go.mod", f"""module example.test/release-fixture

go 1.26.0

require github.com/greenpau/versioned {pin}

tool github.com/greenpau/versioned/cmd/versioned
""")
        makefile = (SOURCE / "Makefile").read_text()
        makefile, count = re.subn(
            r"(?m)^ci-check: version-check\n(?:\t[^\n]*\n)+",
            lambda _: 'ci-check: version-check\n'
                      '\t@mkdir -p tmp\n'
                      '\t@cat VERSION >> tmp/validated\n'
                      '\t@go env GOWORK GOFLAGS > tmp/validated-go-environment\n'
                      '\t@test "$$FAIL_RELEASE_GATE" != yes\n'
                      '\t@if test "$$EDIT_DURING_GATE" = yes; then touch unexpected; fi\n',
            makefile,
        )
        self.assertEqual(count, 1)
        self.put("Makefile", makefile)
        self.put(".gitignore", "/tmp/\n")
        self.put("VERSION", "0.1.0\n")
        self.commit("Fixture implementation")
        self.baseline = self.git("rev-parse", "HEAD")
        self.git("push", "--no-follow-tags", "origin", "main")

    def run_process(self, *args, expect=True, environment=None):
        result = subprocess.run(
            args,
            cwd=self.repo,
            env=self.env | (environment or {}),
            capture_output=True,
            text=True,
            timeout=90,
        )
        self.assertEqual(
            result.returncode == 0, expect,
            f"{args}: exit {result.returncode}\n{result.stdout}\n{result.stderr}",
        )
        return (result.stdout + result.stderr).strip()

    def git(self, *args):
        return self.run_process("git", *args)

    def remote_git(self, *args):
        return self.git("--git-dir", self.remote, *args)

    def make(self, target, expect=True, **environment):
        return self.run_process("make", "--no-print-directory", target, expect=expect, environment=environment)

    def put(self, name, data):
        (self.repo / name).write_text(data)

    def commit(self, message):
        self.git("add", "--all")
        self.git("commit", "-m", message)

    def validate(self, tag, commit=None, expect=True):
        return self.make(
            "release-verify", expect,
            GITHUB_REF_TYPE="tag", GITHUB_REF_NAME=tag,
            GITHUB_SHA=commit or self.git("rev-parse", "HEAD"),
        )

    def assert_release(self, tag):
        commit = self.git("rev-parse", "HEAD")
        self.assertEqual(self.remote_git("cat-file", "-t", "refs/tags/" + tag), "tag")
        self.assertEqual(self.remote_git("rev-parse", "refs/tags/" + tag + "^{}"), commit)
        self.assertEqual(self.remote_git("rev-parse", "refs/heads/main"), commit)
        self.validate(tag, commit)

    def validated_versions(self):
        return (self.repo / "tmp/validated").read_text().splitlines()

    def test_initial_release_uses_project_declared_version(self):
        version = (SOURCE / "VERSION").read_text()
        self.put("VERSION", version)
        if self.git("status", "--porcelain"):
            self.commit("Declare the project release version")

        tag = f"v{version.strip()}"
        self.assertIn(f"Pushed {tag}", self.make("initial-release"))
        self.assert_release(tag)

    def test_release_verification_restores_only_the_event_annotation(self):
        self.make("initial-release")
        tag_ref = "refs/tags/v0.1.0"
        annotation = self.git("rev-parse", tag_ref)
        self.git("tag", "alternate")
        self.git("update-ref", tag_ref, self.baseline)
        self.assertEqual(self.git("cat-file", "-t", tag_ref), "commit")
        self.validate("v0.1.0")
        self.assertEqual(self.git("rev-parse", tag_ref), annotation)
        self.assertEqual(self.git("rev-parse", "refs/tags/alternate"), self.baseline)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.baseline)

    def test_goreleaser_packages_exact_tag_source(self):
        if shutil.which("goreleaser", path=self.env.get("PATH")) is None:
            self.skipTest("GoReleaser is installed by the pinned CI action")
        shutil.copyfile(SOURCE / ".goreleaser.yaml", self.repo / ".goreleaser.yaml")
        self.put(".gitignore", "/tmp/\n/dist/\n")
        self.put("source.txt", "Exact tagged source\n")
        self.commit("Add source package fixture")
        self.make("initial-release")
        self.git("tag", "-a", "v9.9.9", "-m", "Keep this competing tag local")

        self.run_process(
            "goreleaser", "release", "--clean", "--skip=publish", "--timeout", "1m",
            environment={"GORELEASER_CURRENT_TAG": "v0.1.0", "GITHUB_TOKEN": "", "GH_TOKEN": ""},
        )
        dist = self.repo / "dist"
        archive = dist / f"{PROJECT}_0.1.0_source.tar.gz"
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (checksum,) = (dist / f"{PROJECT}_0.1.0_SHA256SUMS").read_text().splitlines()
        self.assertEqual(checksum.split(), [digest, archive.name])
        with tarfile.open(archive) as package:
            with package.extractfile(f"{PROJECT}-0.1.0/source.txt") as source:
                self.assertEqual(source.read(), b"Exact tagged source\n")
            with package.extractfile(f"{PROJECT}-0.1.0/VERSION") as version:
                self.assertEqual(version.read(), b"0.1.0\n")
        self.assertEqual(self.remote_git("tag", "--list"), "v0.1.0")
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_initial_patch_minor_and_exact_refs(self):
        self.assertIn("0.1.0", self.make("release-git-check"))
        self.assertNotEqual(self.git("tag", "--list", "v0.1.0"), "v0.1.0")
        self.assertIn("Pushed v0.1.0", self.make("initial-release"))
        self.assertEqual(self.git("rev-parse", "HEAD"), self.baseline)
        self.assert_release("v0.1.0")

        self.git("tag", "-a", "unrelated", "-m", "Leave this annotation local")
        self.assertIn("Pushed v0.1.1", self.make("release"))
        self.assert_release("v0.1.1")
        self.assertEqual(self.git("log", "-1", "--format=%s"), "ops: released v0.1.1")
        self.assertIn("Tests: make ci-check passed.", self.git("log", "-1", "--format=%B"))
        self.assertEqual(self.git("diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"), "VERSION")
        self.assertEqual(self.remote_git("tag", "--list", "unrelated"), "")
        self.assertIn("Pushed v0.2.0", self.make("minor-release"))
        self.assert_release("v0.2.0")
        self.assertEqual(self.validated_versions(), ["0.1.0", "0.1.1", "0.2.0"])
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertIn("already has a version tag", self.make("initial-release", False))

    def test_unrelated_edits_and_branch_failures_precede_validation(self):
        self.put("untracked", "existing operator work\n")
        self.assertIn("working tree and index must be clean", self.make("initial-release", False))
        self.git("add", "untracked")
        self.assertIn("working tree and index must be clean", self.make("initial-release", False))
        self.commit("Fixture data")
        self.git("switch", "-c", "feature")
        self.assertIn("releases require main", self.make("initial-release", False))
        self.git("switch", "main")
        self.git("switch", "--detach", "HEAD")
        self.assertIn("detached HEAD", self.make("initial-release", False))
        self.assertFalse((self.repo / "tmp/validated").exists())
        self.assertEqual(self.remote_git("tag", "--list"), "")

    def test_stale_main_and_initial_version_requirements(self):
        self.assertIn("latest version on origin", self.make("release", False))
        self.put("source", "another main commit\n")
        self.commit("Something new on main")
        self.git("push", "origin", "main")
        self.git("reset", "--hard", self.baseline)
        self.assertIn("behind or diverged", self.make("initial-release", False))
        self.assertFalse((self.repo / "tmp/validated").exists())
        self.assertEqual(self.remote_git("tag", "--list"), "")

    def test_preflight_reads_an_unfetched_origin_commit_without_updating_refs(self):
        peer = self.directory / "peer"
        self.git("clone", self.remote, peer)
        self.git("-C", peer, "config", "user.name", "Other Release Fixture")
        self.git("-C", peer, "config", "user.email", "peer@example.test")
        (peer / "source").write_text("new commit from a different checkout\n")
        self.git("-C", peer, "add", "source")
        self.git("-C", peer, "commit", "-m", "Move origin main")
        self.git("-C", peer, "push", "origin", "main")

        self.assertIn("behind or diverged", self.make("release-git-check", False))
        self.assertEqual(self.git("rev-parse", "refs/remotes/origin/main"), self.baseline)
        self.assertFalse((self.repo / ".git/FETCH_HEAD").exists())
        self.assertEqual(self.remote_git("tag", "--list"), "")

    def test_candidate_failure_restores_version_without_creating_refs(self):
        self.make("initial-release")
        self.assertIn("ci-check failed", self.make("release", False, FAIL_RELEASE_GATE="yes"))
        self.assertEqual((self.repo / "VERSION").read_text(), "0.1.0\n")
        self.assertEqual(self.git("rev-parse", "HEAD"), self.baseline)
        self.assertEqual(self.git("tag", "--list"), "v0.1.0")
        self.assertEqual(self.remote_git("tag", "--list"), "v0.1.0")
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.validated_versions(), ["0.1.0", "0.1.1"])
        self.assertIn("Pushed v0.1.1", self.make("release"))

    def test_parallel_release_cannot_change_version_or_refs(self):
        lock = self.repo / ".git/dynamodb-release.lock"
        lock.mkdir()
        self.assertIn("another release holds", self.make("initial-release", False))
        self.assertFalse((self.repo / "tmp/validated").exists())
        self.assertEqual(self.remote_git("tag", "--list"), "")
        lock.rmdir()
        self.assertIn("Pushed v0.1.0", self.make("initial-release"))
        self.assertFalse(lock.exists())

    def test_gate_cannot_smuggle_untracked_files(self):
        self.make("initial-release")
        self.assertIn("validation left untracked files", self.make("release", False, EDIT_DURING_GATE="yes"))
        self.assertTrue((self.repo / "unexpected").is_file())
        self.assertEqual(self.git("rev-parse", "HEAD"), self.baseline)
        self.assertEqual(self.remote_git("tag", "--list"), "v0.1.0")

    def test_failed_push_and_checked_retry(self):
        self.make("initial-release")
        hook = self.remote / "hooks/pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        self.assertIn("push did not acknowledge v0.1.1", self.make("release", False))
        self.assertEqual(self.remote_git("tag", "--list"), "v0.1.0")
        self.assertEqual(self.remote_git("rev-parse", "refs/heads/main"), self.baseline)
        self.assertEqual(self.git("cat-file", "-t", "refs/tags/v0.1.1"), "tag")
        hook.unlink()
        self.assertIn("Pushed v0.1.1", self.make("release-push"))
        self.assert_release("v0.1.1")
        self.assertIn("already published", self.make("release-push"))
        self.assertEqual(self.validated_versions(), ["0.1.0", "0.1.1", "0.1.1"])

    def test_push_reconciles_a_prepared_tag_published_without_main(self):
        self.put("source", "release candidate\n")
        self.commit("Prepare release")
        self.git("tag", "-a", "v0.1.0", "-m", "v0.1.0")
        self.git("push", "origin", "refs/tags/v0.1.0")
        self.assertEqual(self.remote_git("rev-parse", "refs/heads/main"), self.baseline)

        self.assertIn("origin/main now contains v0.1.0", self.make("release-push"))
        self.assert_release("v0.1.0")
        self.assertEqual(self.validated_versions(), ["0.1.0"])

    def test_release_qualifies_its_single_push_destination(self):
        destination = self.directory / "publisher.git"
        self.git("clone", "--bare", self.remote, destination)
        self.git("remote", "set-url", "--push", "origin", destination)

        self.assertIn("Pushed v0.1.0", self.make("initial-release"))
        self.assertEqual(self.remote_git("tag", "--list"), "")
        self.assertEqual(self.git("--git-dir", destination, "rev-parse", "v0.1.0^{}"), self.baseline)
        self.assertIn("already published", self.make("release-push"))
        self.assertEqual(self.validated_versions(), ["0.1.0"])

    def test_release_rejects_multiple_push_destinations(self):
        destination = self.directory / "second.git"
        self.git("clone", "--bare", self.remote, destination)
        self.git("remote", "set-url", "--add", "--push", "origin", self.remote)
        self.git("remote", "set-url", "--add", "--push", "origin", destination)

        self.assertIn("requires exactly one origin push destination", self.make("initial-release", False))
        self.assertFalse((self.repo / "tmp/validated").exists())
        self.assertEqual(self.remote_git("tag", "--list"), "")
        self.assertEqual(self.git("--git-dir", destination, "tag", "--list"), "")

    def test_release_ignores_go_settings_that_select_other_source(self):
        missing_overlay = self.directory / "overlay.json"
        goenv = self.directory / "goenv"
        goenv.write_text(f"GOFLAGS=-overlay={missing_overlay}\n")
        self.assertIn("preflight passed", self.make("release-git-check", GOENV=str(goenv), GOFLAGS=""))

        self.assertIn("Pushed v0.1.0", self.run_process(
            "make", "--no-print-directory", f"GOFLAGS=-overlay={missing_overlay}",
            f"GOWORK={self.directory / 'unexpected.work'}", "initial-release",
        ))
        self.assertEqual((self.repo / "tmp/validated-go-environment").read_text(), "off\n-mod=readonly\n")
        self.assert_release("v0.1.0")

    def test_push_reconciles_published_tag_after_main_advances(self):
        self.make("initial-release")
        peer = self.directory / "peer"
        self.git("clone", self.remote, peer)
        self.git("-C", peer, "config", "user.name", "Other Release Fixture")
        self.git("-C", peer, "config", "user.email", "peer@example.test")
        self.git("-C", peer, "commit", "--allow-empty", "-m", "Advance main after release")
        self.git("-C", peer, "push", "origin", "main")

        self.assertIn("already published", self.make("release-push"))
        self.assertNotEqual(self.remote_git("rev-parse", "refs/heads/main"), self.baseline)
        self.assertEqual(self.validated_versions(), ["0.1.0"])

    def test_push_rejects_different_tag_object_for_same_commit(self):
        self.make("initial-release")
        remote_tag = self.remote_git("rev-parse", "refs/tags/v0.1.0")
        self.git("tag", "-fa", "v0.1.0", "-m", "Different annotation")
        self.assertNotEqual(self.git("rev-parse", "refs/tags/v0.1.0"), remote_tag)

        self.assertIn("differs from the prepared annotated tag object", self.make("release-push", False))
        self.assertEqual(self.remote_git("rev-parse", "refs/tags/v0.1.0"), remote_tag)

    def test_push_uses_validated_objects_after_local_refs_move(self):
        git = shlex.quote(shutil.which("git"))
        wrapper = self.directory / "git"
        wrapper.write_text(f"""#!/bin/sh
set -eu
if [ "$1" = push ]; then
    head=$({git} rev-parse HEAD)
    next=$({git} commit-tree "$head^{{tree}}" -p "$head" -m 'Concurrent commit')
    {git} update-ref refs/heads/main "$next" "$head"
    {git} tag -fa v0.1.0 -m 'Concurrent retag' "$next"
fi
exec {git} "$@"
""")
        wrapper.chmod(0o755)

        self.assertIn("Pushed v0.1.0", self.make("initial-release", PATH=f"{self.directory}{os.pathsep}{self.env['PATH']}"))
        self.assertNotEqual(self.git("rev-parse", "HEAD"), self.baseline)
        self.assertEqual(self.remote_git("rev-parse", "refs/heads/main"), self.baseline)
        self.assertEqual(self.remote_git("rev-parse", "refs/tags/v0.1.0^{}"), self.baseline)

    def test_version_symlink_is_rejected_before_writing(self):
        target = self.directory / "shared-version"
        target.write_text("0.1.0\n")
        version = self.repo / "VERSION"
        version.unlink()
        version.symlink_to(target)
        self.commit("Use an external version file")
        self.assertIn("VERSION is invalid", self.make("initial-release", False))
        self.assertEqual(target.read_text(), "0.1.0\n")
        self.assertEqual(self.remote_git("tag", "--list"), "")

    def test_verification_uses_origin_tag_object_and_main_ancestry(self):
        self.git("tag", "v0.1.0")
        self.git("push", "origin", "refs/tags/v0.1.0")
        self.assertIn("lightweight", self.validate("v0.1.0", expect=False))
        self.remote_git("update-ref", "-d", "refs/tags/v0.1.0")
        self.git("tag", "-d", "v0.1.0")
        self.git("switch", "-c", "off-main")
        self.put("source", "not approved on main\n")
        self.commit("Unmerged candidate")
        self.git("tag", "-a", "v0.1.0", "-m", "Unmerged tag target")
        self.git("push", "origin", "refs/tags/v0.1.0")
        self.assertIn("outside origin/main", self.validate("v0.1.0", expect=False))
        self.assertIn("differs from the workflow commit", self.validate("v0.1.0", self.baseline, expect=False))
        self.assertIn("event must select", self.validate("v0.1.1", expect=False))

    def test_verification_rejects_a_dirty_checkout(self):
        self.make("initial-release")
        self.put("go.mod", (self.repo / "go.mod").read_text() + "\n// uncommitted\n")
        self.assertIn("working tree and index must be clean", self.validate("v0.1.0", expect=False))

    def test_release_rejects_index_flags_hiding_tracked_edits(self):
        self.put("source", "checked-in source\n")
        self.commit("Add source to the fixture")
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", f"--{flag}", "source")
                try:
                    self.put("source", "edited source\n")
                    self.assertEqual(self.git("status", "--porcelain"), "")
                    self.assertIn("release requires a full checkout", self.make("initial-release", False))
                    self.assertFalse((self.repo / "tmp/validated").exists())
                    self.assertEqual(self.remote_git("tag", "--list"), "")
                finally:
                    self.git("update-index", f"--no-{flag}", "source")
                    self.git("restore", "--", "source")

    def test_release_qualifies_original_objects(self):
        self.put("source", "alternate local tree\n")
        self.git("add", "source")
        alternate = self.git("commit-tree", self.git("write-tree"), "-m", "Create an alternate source tree")
        self.git("replace", self.baseline, alternate)
        self.git("reset", "--hard", "HEAD")
        self.assertEqual(self.git("status", "--porcelain"), "")

        self.assertIn("working tree and index must be clean", self.make("initial-release", False))
        self.assertFalse((self.repo / "tmp/validated").exists())
        self.assertEqual(self.remote_git("tag", "--list"), "")
        self.git("replace", "-d", self.baseline)
        self.git("reset", "--hard", self.baseline)
        self.assertIn("Pushed v0.1.0", self.make("initial-release"))
        self.assert_release("v0.1.0")

    def test_verification_checks_index_before_running_the_makefile(self):
        self.make("initial-release")
        self.git("update-index", "--assume-unchanged", "Makefile")
        source = (self.repo / "Makefile").read_text()
        self.put("Makefile", "observed := $(shell touch tmp/hidden-makefile-ran)\n" + source)

        self.assertEqual(self.git("status", "--porcelain"), "")
        result = self.run_process("bash", "scripts/release.sh", "verify", expect=False, environment={
            "GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v0.1.0", "GITHUB_SHA": self.baseline,
        })
        self.assertIn("release requires a full checkout", result)
        self.assertFalse((self.repo / "tmp/hidden-makefile-ran").exists())

    def test_release_rejects_local_module_replacements(self):
        vendor = self.repo / "local"
        vendor.mkdir()
        self.put("local/go.mod", "module example.test/local\n\ngo 1.26.0\n")
        mod = self.repo / "go.mod"
        mod.write_text(mod.read_text() + "\nrequire example.test/local v0.0.0\nreplace example.test/local => ./local\n")
        self.commit("Add a local-only dependency")
        self.assertIn("module replacements are not permitted", self.make("initial-release", False))
        self.assertEqual(self.remote_git("tag", "--list"), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
