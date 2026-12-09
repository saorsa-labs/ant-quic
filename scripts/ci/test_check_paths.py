#!/usr/bin/env python3
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_paths import ZERO_SHA, changed_files, matching_paths


class GlobMatchingTests(unittest.TestCase):
    def test_double_star_prefix_matches_root_and_nested(self) -> None:
        patterns = ["**/Cargo.toml", "**/Cargo.lock"]
        self.assertEqual(
            matching_paths(["Cargo.toml", "sub/Cargo.toml", "a/b/Cargo.lock", "README.md", "fooCargo.toml"], patterns),
            ["Cargo.toml", "sub/Cargo.toml", "a/b/Cargo.lock"],
        )

    def test_double_star_middle_and_suffix(self) -> None:
        patterns = ["src/**/*.rs", "docs/adr/**", "Cargo.toml"]
        self.assertEqual(
            matching_paths(
                [
                    "src/lib.rs",
                    "src/nat_traversal/mod.rs",
                    "src/a/b/c.rs",
                    "src_extra/lib.rs",
                    "src/README.md",
                    "tests/lib.rs",
                    "docs/adr/ADR-001.md",
                    "docs/adr/sub/file.txt",
                    "docs/adr-other.md",
                    "Cargo.toml",
                    "nested/Cargo.toml",
                ],
                patterns,
            ),
            [
                "src/lib.rs",
                "src/nat_traversal/mod.rs",
                "src/a/b/c.rs",
                "docs/adr/ADR-001.md",
                "docs/adr/sub/file.txt",
                "Cargo.toml",
            ],
        )


class GitDiffTests(unittest.TestCase):
    def _git(self, cwd: Path, *args: str) -> str:
        res = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True, check=True)
        return res.stdout.strip()

    def test_pr_and_push_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init")
            self._git(repo, "config", "user.email", "ci@example.com")
            self._git(repo, "config", "user.name", "CI")

            (repo / "README.md").write_text("base\n", encoding="utf-8")
            self._git(repo, "add", "README.md")
            self._git(repo, "commit", "-m", "base")
            base_sha = self._git(repo, "rev-parse", "HEAD")

            self._git(repo, "checkout", "-b", "feature")
            (repo / "src").mkdir()
            (repo / "src" / "lib.rs").write_text("fn a() {}\n", encoding="utf-8")
            self._git(repo, "add", "src/lib.rs")
            self._git(repo, "commit", "-m", "feat")
            head_sha = self._git(repo, "rev-parse", "HEAD")

            pr_files = changed_files("pull_request", base_sha, head_sha, "", head_sha, cwd=str(repo))
            self.assertEqual(pr_files, ["src/lib.rs"])

            push_files = changed_files("push", "", "", base_sha, head_sha, cwd=str(repo))
            self.assertEqual(push_files, ["src/lib.rs"])

            self.assertIsNone(changed_files("push", "", "", ZERO_SHA, head_sha, cwd=str(repo)))
            self.assertIsNone(changed_files("workflow_dispatch", "", "", "", head_sha, cwd=str(repo)))
            self.assertIsNone(changed_files("schedule", "", "", "", head_sha, cwd=str(repo)))


if __name__ == "__main__":
    unittest.main()
