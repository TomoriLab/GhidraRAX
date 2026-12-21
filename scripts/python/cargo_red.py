"""Replay the declared Cargo assertions from Git objects in fresh build roots."""

import re
import shlex
import subprocess
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import ROOT, require
from .red import Repository, check_failure

MANIFEST = "crates/rax-core/Cargo.toml"
BUILD = {"Cargo.toml", "Cargo.lock", MANIFEST}
FIXED = {".cargo/config.toml", "docs/engine-port-matrix.csv"}
POLICY = "ci/red.toml"
SRC = "crates/rax-core/src/"
TESTS = "crates/rax-core/tests/"


def inputs(tree):
    return {
        name: entry
        for name, entry in tree.items()
        if name in BUILD | FIXED or name.startswith(TESTS)
    }


def sources(tree):
    return {
        name: entry for name, entry in tree.items() if name.startswith(SRC) and name.endswith(".rs")
    }


def describe(history, base, head, candidate):
    first, pr, merge = (history.tree(rev) for rev in (base, head, candidate))
    for parent in (base, head):
        require(
            history.git("merge-base", parent, candidate).strip() == parent,
            "candidate ancestor mismatch",
        )
    require(POLICY in pr and pr[POLICY] == merge.get(POLICY), "red-proof: configuration changed")
    spec = tomllib.loads(history.git("show", head + ":" + POLICY))
    tests = spec["assertions"]
    require(tests and isinstance(tests, dict), "missing RED assertions")
    frozen = inputs(pr)
    require(
        BUILD | FIXED <= frozen.keys() and inputs(merge) == frozen, "candidate test inputs changed"
    )
    for name, message in tests.items():
        require(
            re.fullmatch(r"[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*", name)
            and TESTS + name.split(".")[0] + ".rs" in frozen
            and isinstance(message, str)
            and message.strip(),
            f"invalid RED assertion {name}",
        )
    red = None
    if spec["mode"] == "new":
        require(spec["introduced"] == MANIFEST and MANIFEST not in first, "expected a new library")
        revisions = history.git(
            "log", "--format=%H", "--diff-filter=A", base + ".." + head, "--", MANIFEST
        ).splitlines()
        require(len(revisions) == 1, "expected exactly one RED introducing the library")
        red = revisions[0]
        require(len({base, red, head}) == 3, "BASE, RED, HEAD must be distinct")
        for parent, child in ((base, red), (red, head)):
            require(
                history.git("merge-base", parent, child).strip() == parent, "RED ancestor mismatch"
            )
        before = history.tree(red)
        changed = {p for p in first.keys() | before.keys() if first.get(p) != before.get(p)}
        allowed = (
            BUILD
            | set(sources(before))
            | {p for p in before if p.startswith(TESTS) and p.endswith(".rs")}
        )
        require(
            changed == allowed and not first.keys() & allowed and sources(before),
            "unexpected RED scope",
        )
        require(inputs(before) == frozen, "RED test or build inputs changed")
    else:
        require(spec["mode"] == "existing" and MANIFEST in first, "expected existing product logic")
        require(
            all(frozen[key] == first.get(key) for key in BUILD | {".cargo/config.toml"}),
            "BASE build inputs changed",
        )
        before = first
    # The only difference in the two builds is the library source. Git object
    # IDs cover the tests, helper code, compiler entry point and the fixed matrix.
    evidence = {
        "base": base,
        "red": red,
        "head": head,
        "candidate": candidate,
        "inputs": {k: v[1] for k, v in frozen.items()},
        "assertions": tests,
    }
    return evidence, frozen | sources(before), frozen | sources(merge)


def check_proof(proof, base, head, candidate, repo=ROOT):
    if mode(repo, head) == "series":
        from . import series

        return series.check_proof(proof, base, head, candidate, repo)
    expected, _, _ = describe(Repository(repo), base, head, candidate)
    require(proof == expected, "red-proof: history, test inputs or assertion mismatch")


def replay(history, tree, tests, phase, reports):
    with TemporaryDirectory(prefix="ghidrarax-cargo-") as folder:
        root = Path(folder)
        history.materialize(tree, root)
        target = root / "target"
        env = dict(
            history.env,
            CARGO_TARGET_DIR=str(target),
            CARGO_NET_OFFLINE="true",
            CARGO_TERM_COLOR="never",
        )
        for name, assertion in tests.items():
            group, case = name.split(".")
            test = TESTS + group + ".rs"
            command = [
                "cargo",
                "rax-test",
                "--offline",
                "--test",
                group,
                case,
                "--",
                "--exact",
                "--test-threads=1",
            ]
            result = subprocess.run(
                command,
                cwd=root,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                timeout=120,
            )
            output = result.stdout
            (reports / f"{phase}-{name}.log").write_text(shlex.join(command) + "\n" + output)
            require(
                output.splitlines().count("running 1 test") == 1,
                f"{name}: test discovery failed\n{output}",
            )
            if phase == "red":
                check_failure(
                    (result.returncode, output, (root / test).read_text()), case, test, assertion
                )
            else:
                require(
                    result.returncode == 0
                    and f"test {case} ... ok" in output
                    and "1 passed" in output,
                    f"{name}: candidate failed\n{output}",
                )
            print(f"{phase} {name}: {assertion}")
        compiled = set()
        for path in target.rglob("rax_core-*.d"):
            deps = path.read_text().splitlines()[0].partition(": ")[2]
            compiled.update((root / name).resolve() for name in shlex.split(deps))
        require(
            all(root / name in compiled for name in sources(tree)),
            "declared Cargo source not compiled",
        )


def mode(repo, head):
    history = Repository(repo)
    history.commit(head)
    return tomllib.loads(history.git("show", head + ":" + POLICY))["mode"]


def verify(repo, base, head, candidate, reports):
    if mode(repo, head) == "series":
        from . import series

        return series.verify(repo, base, head, candidate, reports)
    history = Repository(repo)
    proof, baseline, green = describe(history, base, head, candidate)
    reports.mkdir(parents=True, exist_ok=True)
    replay(history, baseline, proof["assertions"], "red", reports)
    replay(history, green, proof["assertions"], "green", reports)
    return proof
