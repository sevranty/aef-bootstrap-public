#!/usr/bin/env python3
"""Repository-local mandatory changed-content check.

No provider calls, no credential values in diagnostics, no working-tree writes.
"""
import os
import re
import subprocess
import sys

SHA = re.compile(r"[0-9a-f]{40}")
PATTERNS = tuple(re.compile(p) for p in (
    rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b",
    rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    rb"\bxox[baprs]-[A-Za-z0-9-]{20,}\b",
    rb"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{24,}\b",
))


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def has_added_credential(diff):
    in_hunk = False
    for line in diff.split(b"\n"):
        if line.startswith(b"diff --git "):
            in_hunk = False
        elif line.startswith(b"@@ "):
            in_hunk = True
        elif in_hunk and line.startswith(b"+"):
            if any(p.search(line[1:]) for p in PATTERNS):
                return True
    return False


def self_test():
    prefix = b"diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n"
    dummy = b"gh" + b"p_" + b"A" * 36
    private = b"-----BEGIN " + b"PRIVATE KEY-----"
    cases = (
        (prefix + b"+" + dummy, True),
        (prefix + b"+" + private, True),
        (prefix + b"-" + dummy + b"\n+plain", False),
        (prefix + b" context " + dummy + b"\n+plain", False),
        (prefix + b"+plain\n", False),
        (prefix + b"+ordinary\n" + b"diff --git a/b b/b\n+++ b/" + dummy, False),
        (prefix + b"+++ " + dummy, True),
    )
    for value, expected in cases:
        require(has_added_credential(value) == expected, "scanner self-test failed")
    print("SCANNER_SELF_TEST=PASS cases=7")


def main():
    self_test()
    if sys.argv[1:] == ["--self-test"]:
        return
    require(not sys.argv[1:], "unexpected arguments")
    head = git("rev-parse", "HEAD").strip().decode("ascii")
    require(SHA.fullmatch(head), "invalid checkout SHA")
    require(os.environ.get("CI_COMMIT_SHA") == head, "exact HEAD mismatch or missing")
    event = os.environ.get("CI_PIPELINE_EVENT")
    if event == "pull_request":
        target = os.environ.get("CI_COMMIT_TARGET_BRANCH", "")
        require(target and not target.startswith("-"), "missing PR target")
        ref = "refs/remotes/origin/" + target
        git("check-ref-format", ref)
        git("rev-parse", "--verify", ref + "^{commit}")
        bases = git("merge-base", "--all", ref, head).decode("ascii").split()
        require(len(bases) == 1, "missing or ambiguous PR base")
        base = bases[0]
    elif event == "push":
        base = os.environ.get("CI_PREV_COMMIT_SHA", "")
        require(SHA.fullmatch(base) and base != "0" * 40, "missing previous push SHA")
        git("rev-parse", "--verify", base + "^{commit}")
        git("merge-base", "--is-ancestor", base, head)
        parents = git("rev-list", "--parents", "-n", "1", head).decode("ascii").split()[1:]
        if base in parents[1:]:
            require(len(parents) == 2, "ambiguous merge parents")
            base = parents[0]
            print("BASE_SOURCE=MERGE_FIRST_PARENT")
    else:
        raise ValueError("unsupported event")
    require(SHA.fullmatch(base), "invalid base SHA")
    require(base != head, "base equals HEAD")
    require(bool(git("diff", "--name-only", "-z", base, head, "--")), "empty committed change set")
    print(f"EVENT_BASE={base} HEAD={head}")
    diff = git("diff", "--no-ext-diff", "--no-textconv", "--no-color",
               "--no-renames", "--text", "--unified=0", base, head, "--")
    require(not has_added_credential(diff), "high-confidence credential detected")
    print("CHANGED_CONTENT_SECURITY=PASS")
    git("diff", "--check", base, head, "--")
    print("EXACT_COMMITTED_DIFF=PASS")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError, UnicodeError):
        print("MANDATORY_CHANGED_CONTENT=FAIL (base/head, scan, or diff check)", file=sys.stderr)
        sys.exit(1)
