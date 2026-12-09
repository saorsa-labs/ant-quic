#!/usr/bin/env python3
from __future__ import annotations

import os
import re
import subprocess
import sys

ZERO_SHA = "0" * 40


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("/**/", i):
            out.append("(?:/|/.*/)")
            i += 4
        elif pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("/**", i):
            out.append("/.*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def matching_paths(paths: list[str], patterns: list[str]) -> list[str]:
    regexes = [glob_to_regex(p) for p in patterns]
    return [p for p in paths if any(r.match(p) for r in regexes)]


def _git(args: list[str], cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def _ensure_commit(sha: str, cwd: str | None = None) -> bool:
    if _git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=cwd).returncode == 0:
        return True
    _git(["fetch", "--no-tags", "origin", sha], cwd=cwd)
    return _git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=cwd).returncode == 0


def changed_files(
    event_name: str,
    base_sha: str,
    head_sha: str,
    before_sha: str,
    sha: str,
    cwd: str | None = None,
) -> list[str] | None:
    if event_name not in ("pull_request", "push"):
        return None

    if event_name == "pull_request":
        head = head_sha or sha
        if not base_sha or base_sha == ZERO_SHA or not head:
            return None
        if not (_ensure_commit(base_sha, cwd=cwd) and _ensure_commit(head, cwd=cwd)):
            return None
        diff = _git(["diff", "--name-only", f"{base_sha}...{head}"], cwd=cwd)
        if diff.returncode != 0:
            diff = _git(["diff", "--name-only", f"{base_sha}..{head}"], cwd=cwd)
        if diff.returncode != 0:
            return None
        return [line for line in diff.stdout.splitlines() if line]

    if not before_sha or before_sha == ZERO_SHA or not sha:
        return None
    if not (_ensure_commit(before_sha, cwd=cwd) and _ensure_commit(sha, cwd=cwd)):
        return None
    diff = _git(["diff", "--name-only", f"{before_sha}..{sha}"], cwd=cwd)
    if diff.returncode != 0:
        return None
    return [line for line in diff.stdout.splitlines() if line]


def write_output(changed: bool, output_path: str | None) -> None:
    value = "true" if changed else "false"
    if output_path:
        with open(output_path, "a", encoding="utf-8") as fh:
            fh.write(f"changed={value}\n")
    print(f"changed={value}")


def main(argv: list[str]) -> int:
    patterns = argv[1:]
    if not patterns:
        print("usage: check_paths.py <pattern> [<pattern> ...]", file=sys.stderr)
        return 2

    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    base_sha = os.environ.get("GITHUB_BASE_SHA", "")
    head_sha = os.environ.get("GITHUB_HEAD_SHA", "")
    before_sha = os.environ.get("GITHUB_BEFORE_SHA", "")
    sha = os.environ.get("GITHUB_SHA", "")
    output_path = os.environ.get("GITHUB_OUTPUT")

    files = changed_files(event_name, base_sha, head_sha, before_sha, sha)
    if files is None:
        print(f"event={event_name or 'unknown'}: running unconditionally")
        write_output(True, output_path)
        return 0

    matched = matching_paths(files, patterns)
    if matched:
        print("matched paths:")
        for path in matched:
            print(f"  {path}")
        write_output(True, output_path)
    else:
        print(f"no changed paths matched ({len(files)} file(s) inspected)")
        write_output(False, output_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
