#!/usr/bin/env python3
"""Offline tests for deterministic check markers in scripts/check.sh."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECK_SH = REPO_ROOT / "scripts" / "check.sh"


def clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    if extra:
        env.update(extra)
    return env


def git(cwd: pathlib.Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        env=clean_git_env(),
        check=True,
    )
    return proc.stdout.strip()


def init_repo(path: pathlib.Path, *, gitignore: str = ".claude/worktrees/\n.judge-dev/\n") -> None:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "user.name", "Test User")
    git(path, "config", "user.email", "test@example.com")
    git(path, "config", "commit.gpgsign", "false")
    git(path, "config", "core.hooksPath", "/dev/null")
    if gitignore:
        (path / ".gitignore").write_text(gitignore, encoding="utf-8")
    (path / "README.md").write_text("seed\n", encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "initial")


class CheckShMarkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="check-marker-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.stub_bin = self.tmp / "bin"
        self.stub_bin.mkdir()
        for tool in ("shellcheck", "shfmt", "bats", "actionlint", "zizmor", "gitleaks"):
            p = self.stub_bin / tool
            p.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)

    def _make_check_repo(
        self,
        name: str,
        *,
        test_body: str = "#!/usr/bin/env bash\nexit 0\n",
        gitignore: str = ".claude/worktrees/\n.judge-dev/\n",
    ) -> pathlib.Path:
        repo = self.tmp / name
        init_repo(repo, gitignore=gitignore)
        (repo / "scripts").mkdir(exist_ok=True)
        (repo / "actions").mkdir(exist_ok=True)
        (repo / "tests").mkdir(exist_ok=True)
        shutil.copy2(CHECK_SH, repo / "scripts" / "check.sh")
        (repo / "scripts" / "check.sh").chmod(0o755)
        test_sh = repo / "tests" / "sample.sh"
        test_sh.write_text(test_body, encoding="utf-8")
        test_sh.chmod(0o755)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "add check and sample test")
        return repo

    def _check_env(self) -> dict[str, str]:
        return clean_git_env({"PATH": f"{self.stub_bin}:{os.environ.get('PATH', '')}"})

    def _run_check(self, repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), *args],
            cwd=str(repo),
            capture_output=True,
            text=True,
            env=self._check_env(),
            timeout=15,
            check=False,
        )

    def test_clean_full_check_pass_stamps_running_then_pass(self) -> None:
        probe_out = self.tmp / "midrun-probe.json"
        test_body = f"#!/usr/bin/env bash\ncp .judge-dev/check-latest.json '{probe_out}'\nexit 0\n"
        repo = self._make_check_repo("pass-repo", test_body=test_body)
        head = git(repo, "rev-parse", "HEAD")
        tree = git(repo, "rev-parse", "HEAD^{tree}")

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("check: PASS", res.stdout)

        running = json.loads(probe_out.read_text(encoding="utf-8"))
        self.assertEqual(running["schema"], "bouncer-judge.check.v1")
        self.assertEqual(running["status"], "RUNNING")
        self.assertIsNone(running["exit_code"])
        self.assertIs(running["dirty"], False)
        self.assertIs(running["run_tests"], True)
        self.assertEqual(running["tree"], tree)
        self.assertEqual(running["head"], head)
        self.assertIsInstance(running["pid"], int)
        self.assertGreater(running["pid"], 0)
        self.assertEqual(running["hostname"], socket.gethostname())
        self.assertTrue(running["timestamp"].endswith("Z"))

        for path in (
            repo / ".judge-dev" / "check-latest.json",
            repo / ".judge-dev" / "review" / tree / "check.json",
        ):
            self.assertTrue(path.is_file())
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "bouncer-judge.check.v1")
            self.assertEqual(data["tree"], tree)
            self.assertEqual(data["head"], head)
            self.assertIs(data["dirty"], False)
            self.assertIs(data["run_tests"], True)
            self.assertEqual(data["status"], "PASS")
            self.assertEqual(data["exit_code"], 0)
            self.assertEqual(data["hostname"], socket.gethostname())
            self.assertTrue(data["timestamp"].endswith("Z"))

    def test_check_fail_stamps_fail_and_nonzero_exit_code(self) -> None:
        repo = self._make_check_repo("fail-repo", test_body="#!/usr/bin/env bash\nexit 7\n")
        tree = git(repo, "rev-parse", "HEAD^{tree}")

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 7)

        for path in (
            repo / ".judge-dev" / "check-latest.json",
            repo / ".judge-dev" / "review" / tree / "check.json",
        ):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "FAIL")
            self.assertEqual(data["exit_code"], 7)
            self.assertIs(data["dirty"], False)
            self.assertIs(data["run_tests"], True)

    def test_sigterm_mid_test_abort_stamps_fail_never_pass(self) -> None:
        ready_flag = self.tmp / "sigterm-ready"
        test_body = (
            "#!/usr/bin/env bash\n"
            f"touch '{ready_flag}'\n"
            "sleep 30\n"
            "exit 0\n"
        )
        repo = self._make_check_repo("sigterm-repo", test_body=test_body)
        tree = git(repo, "rev-parse", "HEAD^{tree}")

        proc = subprocess.Popen(
            ["bash", str(repo / "scripts" / "check.sh")],
            cwd=str(repo),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._check_env(),
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 10.0
            while not ready_flag.exists() and time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            self.assertTrue(ready_flag.exists(), "check.sh did not reach test script before timeout")
            os.killpg(proc.pid, signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)

        self.assertNotEqual(proc.returncode, 0, stdout + stderr)
        self.assertNotIn("check: PASS", stdout)
        for path in (
            repo / ".judge-dev" / "check-latest.json",
            repo / ".judge-dev" / "review" / tree / "check.json",
        ):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "FAIL", data)
            self.assertNotEqual(data["exit_code"], 0, data)

    def test_sigterm_after_zero_exit_child_stamps_fail_never_pass(self) -> None:
        # Worst-case race: child signals check.sh with SIGTERM and exits 0.
        test_body = '#!/usr/bin/env bash\nkill -TERM "$PPID"\nexit 0\n'
        repo = self._make_check_repo("sigterm-race-repo", test_body=test_body)
        tree = git(repo, "rev-parse", "HEAD^{tree}")

        res = self._run_check(repo)
        self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("check: PASS", res.stdout)
        for path in (
            repo / ".judge-dev" / "check-latest.json",
            repo / ".judge-dev" / "review" / tree / "check.json",
        ):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "FAIL", data)
            self.assertEqual(data["exit_code"], 143, data)

    def test_no_tests_skips_review_tree_marker(self) -> None:
        repo = self._make_check_repo("notests-repo")
        tree = git(repo, "rev-parse", "HEAD^{tree}")

        res = self._run_check(repo, "--no-tests")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

        latest = json.loads((repo / ".judge-dev" / "check-latest.json").read_text(encoding="utf-8"))
        self.assertEqual(latest["status"], "PASS")
        self.assertIs(latest["run_tests"], False)
        self.assertFalse((repo / ".judge-dev" / "review" / tree / "check.json").exists())

    def test_dirty_tree_skips_review_tree_marker(self) -> None:
        repo = self._make_check_repo("dirty-repo")
        tree = git(repo, "rev-parse", "HEAD^{tree}")
        (repo / "README.md").write_text("dirty edit\n", encoding="utf-8")

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

        latest = json.loads((repo / ".judge-dev" / "check-latest.json").read_text(encoding="utf-8"))
        self.assertEqual(latest["status"], "PASS")
        self.assertIs(latest["dirty"], True)
        self.assertFalse((repo / ".judge-dev" / "review" / tree / "check.json").exists())

    def test_mid_run_mutation_marks_stale_fail_closed(self) -> None:
        test_body = "#!/usr/bin/env bash\necho mutated >> README.md\nexit 0\n"
        repo = self._make_check_repo("stale-repo", test_body=test_body)
        tree = git(repo, "rev-parse", "HEAD^{tree}")

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

        for path in (
            repo / ".judge-dev" / "check-latest.json",
            repo / ".judge-dev" / "review" / tree / "check.json",
        ):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "STALE")
            self.assertIs(data["dirty"], True)

    def test_mid_run_commit_mutation_marks_stale_fail_closed(self) -> None:
        test_body = (
            "#!/usr/bin/env bash\n"
            "echo mutated >> README.md\n"
            "git add README.md\n"
            "git commit -q -m midrun\n"
            "exit 0\n"
        )
        repo = self._make_check_repo("stale-commit-repo", test_body=test_body)
        tree_before = git(repo, "rev-parse", "HEAD^{tree}")

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(git(repo, "status", "--porcelain"), "")
        self.assertNotEqual(git(repo, "rev-parse", "HEAD^{tree}"), tree_before)

        for path in (
            repo / ".judge-dev" / "check-latest.json",
            repo / ".judge-dev" / "review" / tree_before / "check.json",
        ):
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "STALE")
            self.assertIs(data["dirty"], True)

    def test_symlink_judge_dev_safely_skipped(self) -> None:
        repo = self._make_check_repo("symlink-repo")
        outside = self.tmp / "outside-target"
        outside.mkdir()
        (repo / ".judge-dev").symlink_to(outside)

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(list(outside.iterdir()), [])

    def test_symlink_review_and_target_files_safely_skipped(self) -> None:
        repo = self._make_check_repo("symlink-sub-repo")
        tree = git(repo, "rev-parse", "HEAD^{tree}")
        outside_dir = self.tmp / "outside-review"
        outside_dir.mkdir()
        (repo / ".judge-dev").mkdir()
        (repo / ".judge-dev" / "review").symlink_to(outside_dir)

        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(list(outside_dir.iterdir()), [])

        (repo / ".judge-dev" / "review").unlink()
        (repo / ".judge-dev" / "review").mkdir()
        outside_file = self.tmp / "outside-latest.json"
        outside_file.write_text("UNTOUCHED\n", encoding="utf-8")
        (repo / ".judge-dev" / "check-latest.json").symlink_to(outside_file)
        (repo / ".judge-dev" / "review" / tree).symlink_to(outside_dir)

        res2 = self._run_check(repo)
        self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "UNTOUCHED\n")
        self.assertEqual(list(outside_dir.iterdir()), [])

    def test_unignored_judge_dev_safely_skipped(self) -> None:
        repo = self._make_check_repo("unignored-repo", gitignore="")
        res = self._run_check(repo)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertFalse((repo / ".judge-dev").exists())

    def test_python_syntax_checks_scripts_dir(self) -> None:
        repo = self._make_check_repo("bad-py-repo")
        (repo / "scripts" / "broken.py").write_text("def broken(:\n", encoding="utf-8")
        git(repo, "add", "scripts/broken.py")
        git(repo, "commit", "-q", "-m", "add broken script")
        res = self._run_check(repo, "--no-tests")
        self.assertNotEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
