"""Read immutable Git snapshots and verify a single Rust assertion failure."""

import os
import re
import shlex
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import require, run


class Repository:
    """Read Git objects without inheriting a caller's index or worktree."""

    def __init__(self, repo):
        self.repo = repo
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

    def git(self, *args):
        return run(["git", *args], self.repo, env=self.env)

    def commit(self, revision):
        require(
            re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", revision), "expected full commit SHA"
        )
        require(
            self.git("rev-parse", "--verify", revision + "^{commit}").strip() == revision,
            "expected full commit SHA",
        )

    def tree(self, revision):
        self.commit(revision)
        result = {}
        for entry in self.git("ls-tree", "-rz", revision).split("\0"):
            if not entry:
                continue
            info, path = entry.split("\t", 1)
            mode, kind, oid = info.split()
            require(mode in {"100644", "100755"} and kind == "blob", "non-file in proof")
            result[path] = (mode, oid)
        return result

    def materialize(self, snapshot, folder):
        for name, (_, oid) in snapshot.items():
            path = folder / name
            require(path.resolve().is_relative_to(folder), "bad proof path")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(
                subprocess.check_output(
                    ["git", "cat-file", "blob", oid], cwd=self.repo, env=self.env
                )
            )


def check_failure(outcome, case, test, assertion):
    code, diagnostic, source = outcome
    # A label printed to stdout or a panic in setup is not an assertion failure.
    pattern = rf"^thread '{re.escape(case)}'(?: \(\d+\))? panicked at {re.escape(test)}:(\d+):(\d+):\n([^\n]*)"
    failures = re.findall(pattern, diagnostic, re.MULTILINE)
    matched = False
    if len(failures) == 1:
        line, column, message = failures[0]
        line_no = int(line) - 1
        if 0 <= line_no < len(source.splitlines()):
            statement = source.splitlines()[line_no][int(column) - 1 :]
            matched = bool(re.match(r"assert(?:_eq|_ne)?!", statement)) and (
                message == assertion
                or re.fullmatch(r"assertion .+ failed: " + re.escape(assertion), message)
                is not None
            )
    require(
        code == 101
        and f"test {case} ... FAILED" in diagnostic
        and "1 failed" in diagnostic
        and assertion
        and matched,
        f"expected assertion {assertion!r}, got {diagnostic}",
    )


def replay(repo, *, base, head, red, candidate, skeleton, test, case, assertion, refactor=False):
    history = Repository(repo)
    git, tree, env = history.git, history.tree, history.env
    first = tree(base)
    baseline, pr, merge = tree(red or base), tree(head), tree(candidate)
    if red:
        require(not refactor and len({base, red, head}) == 3, "BASE, RED, HEAD must be distinct")
        for before, after in [(base, red), (red, head)]:
            require(
                git("merge-base", before, after).strip() == before, "expected ancestor relationship"
            )
        require(
            skeleton and all(p.startswith("src/") and p.endswith(".rs") for p in skeleton),
            "invalid skeleton scope",
        )
        require(not skeleton.intersection(first), "existing product logic in skeleton")
        changed = {p for p in first.keys() | baseline.keys() if first.get(p) != baseline.get(p)}
        require(
            skeleton <= changed and all(p in skeleton or p.startswith("tests/") for p in changed),
            "unexpected RED scope",
        )

        require(
            all(
                baseline.get(path) == entry
                for path, entry in first.items()
                if path.startswith("tests/")
            ),
            "existing test or input modified in RED",
        )
    else:
        require(not skeleton, "a skeleton requires a RED commit")

    # A current BASE may have moved past HEAD's fork. Both must contribute to the candidate.
    for parent in (base, head):
        require(
            git("merge-base", parent, candidate).strip() == parent, "candidate ancestor mismatch"
        )

    def inputs(mapping):
        return {p: v for p, v in mapping.items() if p.startswith("tests/")}

    frozen = inputs(pr)
    require(test in frozen and inputs(merge) == frozen, "candidate test inputs changed")
    if red or refactor:
        require(inputs(baseline) == frozen, "RED test inputs changed")
    else:
        # Existing behavior must be reproduced with only the proposed tests over BASE.
        baseline = {p: v for p, v in first.items() if not p.startswith("tests/")} | frozen

    def execute(snapshot):
        with TemporaryDirectory() as d:
            folder = Path(d)
            history.materialize(snapshot, folder)
            run(
                [
                    "rustc",
                    "--edition",
                    "2024",
                    "--test",
                    test,
                    "--emit=link=probe,dep-info=probe.d",
                ],
                folder,
                env=env,
            )
            if red:
                # Let rustc resolve #[path], include! and conditional compilation.
                dependencies = (folder / "probe.d").read_text().splitlines()[0].partition(": ")[2]
                compiled = {(folder / name).resolve() for name in shlex.split(dependencies)}
                require(
                    all(folder / path in compiled for path in skeleton),
                    "skeleton not compiled in selected test",
                )

            result = subprocess.run(
                [folder / "probe", "--exact", case, "--test-threads=1"],
                cwd=folder,
                env=env,
                timeout=20,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            require(
                "running 1 test" in result.stdout, "test discovery did not select exactly one case"
            )
            return result.returncode, result.stdout, (folder / test).read_text()

    failure = execute(baseline)
    code, diagnostic, _ = failure
    if refactor:
        require(code == 0 and "1 passed" in diagnostic, "refactor changed prior behavior")
    else:
        check_failure(failure, case, test, assertion)
    code, green, _ = execute(merge)
    require(code == 0 and "1 passed" in green, f"candidate failed: {green}")
    if red:
        # A new module must account for the assertion even if other code changed in the PR.
        restored = {**merge, **{name: baseline[name] for name in skeleton}}
        if restored != baseline:
            check_failure(execute(restored), case, test, assertion)
    return diagnostic
