"""Replay independent, additive module introductions in a single product PR."""

import re
import shlex
import subprocess
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import JDK, ROOT, TOOLS, require
from .red import Repository, check_failure

INPUTS = {
    "docs/engine-port-matrix.csv",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    "Cargo.toml",
    "Cargo.lock",
}
POLICY = "ci/red.toml"


def cases(config, spec):
    result = {}
    for name, assertion in spec["assertions"].items():
        group, case = name.rsplit(".", 1)
        require(
            isinstance(assertion, str) and assertion and re.fullmatch(r"[A-Za-z_]\w*", case),
            "invalid red-proof assertion",
        )
        if group in config["java"]["tests"]:
            module = "extension"
            path = f"extension/src/test/java/{group.replace('.', '/')}.java"
            require(case in config["java"]["tests"][group], "unregistered Java proof")
        else:
            module = config["rust"]["owners"][group]
            path = f"crates/{module}/tests/{group}.rs"
            require(case in config["rust"]["tests"][group], "unregistered Rust proof")
        result[name] = (module, path, assertion)
    return result


def groups(config, spec):
    """Bind a new marker to a disjoint set of named acceptance tests, even in an existing crate."""
    selected = cases(config, spec)
    stages = ["1a", "1b", *map(str, range(2, 9))]
    expected = stages[: stages.index(config["ci_gate_stage"]) + 1]
    found = []
    markers = set()
    assigned = set()
    scheduled = []
    for group in spec["steps"]:
        stage = group["stage"]
        if not found or found[-1] != stage:
            found.append(stage)
        modules = set(group["modules"])
        suites = set(group["suites"])
        marker = group["marker"]
        required = {k: v for k, v in selected.items() if k.rsplit(".", 1)[0] in suites}
        require(type(group.get("baseline", False)) is bool, "red-proof: invalid baseline flag")
        require("extension" not in modules or len(modules) == 1, "red-proof: mixed language group")
        allowed = {v[1] for v in required.values()}
        allowed.update(
            "extension/build.gradle" if m == "extension" else f"crates/{m}/Cargo.toml"
            for m in modules
        )
        require(
            marker in allowed
            and marker not in markers
            and len(suites) == len(group["suites"])
            and len(modules) == len(group["modules"])
            and {k.rsplit(".", 1)[0] for k in required} == suites
            and {v[0] for v in required.values()} == modules
            and required
            and not assigned.intersection(required),
            "red-proof: marker, suite or owner mismatch",
        )
        markers.add(marker)
        assigned.update(required)
        scheduled.append((group, required))
    require(
        found == expected and assigned == selected.keys(), "red-proof: incomplete stage sequence"
    )
    return scheduled


def pending(config, spec, original):
    """Run only new introductions, plus tests explicitly replayed against unchanged base code."""
    return [
        (group, required)
        for group, required in groups(config, spec)
        if group["marker"] not in original or group.get("baseline") is True
    ]


def overlay(original, pr, tests):
    require(
        tests and all(path in pr and pr[path] != original.get(path) for path in tests),
        "red-proof: missing or unchanged baseline tests",
    )
    return {**original, **{name: pr[name] for name in tests}}


def plan(history, base, head, candidate):
    original, pr, merge = (history.tree(rev) for rev in (base, head, candidate))
    for parent in (base, head):
        require(
            history.git("merge-base", parent, candidate).strip() == parent,
            "red-proof: candidate ancestor mismatch",
        )
    for path in (POLICY, "ci/stage.toml"):
        require(path in pr and pr[path] == merge.get(path), f"red-proof: changed {path}")
    spec = tomllib.loads(history.git("show", head + ":" + POLICY))
    config = tomllib.loads(history.git("show", head + ":ci/stage.toml"))
    scheduled = []
    covered = set()
    previous = base
    for group, required in pending(config, spec, original):
        marker = group["marker"]
        modules = group["modules"]
        if group.get("baseline") is True:
            red = base
            tree = overlay(original, pr, {value[1] for value in required.values()})
        else:
            revisions = history.git(
                "log", "--format=%H", "--diff-filter=A", base + ".." + head, "--", marker
            ).splitlines()
            require(len(revisions) == 1, "red-proof: missing or ambiguous marker " + marker)
            red = revisions[0]
            require(len({base, red, head}) == 3, "red-proof: distinct BASE, RED and HEAD required")
            for before, after in ((previous, red), (red, head)):
                require(
                    history.git("merge-base", before, after).strip() == before,
                    "red-proof: wrong ancestry",
                )
            previous = red
            parents = history.git("show", "-s", "--format=%P", red).split()
            require(len(parents) == 1, "red-proof: skeleton must be an ordinary commit")
            first, tree = history.tree(parents[0]), history.tree(red)
            require(
                modules and marker not in first and marker in tree,
                "red-proof: expected additive registration",
            )
            changed = {p for p in tree.keys() | first.keys() if first.get(p) != tree.get(p)}
            roots = tuple(
                "extension/" if m == "extension" else "crates/" + m + "/" for m in modules
            )
            for path in changed:
                if (
                    path in {"Cargo.toml", "Cargo.lock", ".cargo/config.toml"}
                    and "extension" not in modules
                ):
                    continue
                require(
                    path in tree and path not in first and path.startswith(roots),
                    f"red-proof: unexpected scope {path}",
                )
        require(
            {v[0] for v in required.values()} == set(modules)
            and not covered.intersection(required),
            "red-proof: untested or repeated module",
        )
        covered.update(required)
        frozen = {v[1] for v in required.values()}
        if "extension" in modules:
            frozen.update(path for path in tree if path.startswith("extension/gradle/"))
            frozen.update(
                {"extension/gradlew", "extension/build.gradle", "extension/settings.gradle"}
            )
        else:
            frozen.update(f"crates/{name}/Cargo.toml" for name in modules)
            frozen.update({"docs/engine-port-matrix.csv", "rust-toolchain.toml"})
            config_path = ".cargo/config.toml"
            aliases = [
                tomllib.loads(history.git("show", rev + ":" + config_path))["alias"]["rax-test"]
                for rev in (red, head, candidate)
            ]
            require(aliases[0] == aliases[1] == aliases[2], "red-proof: test command changed")
        require(
            all(p in tree and tree[p] == pr.get(p) == merge.get(p) for p in frozen),
            "red-proof: test or input changed",
        )
        scheduled.append((red, tree, required, {p: tree[p][1] for p in sorted(frozen)}))
    require(scheduled, "red-proof: existing behavior needs a baseline test")
    evidence = {
        "base": base,
        "head": head,
        "candidate": candidate,
        "assertions": {k: spec["assertions"][k] for k in sorted(covered)},
        "introductions": [{"red": red, "inputs": ids} for red, _, _, ids in scheduled],
    }
    return evidence, scheduled, merge


def execute(history, snapshot, dest, cases_to_run, phase, reports):
    data = {
        path: entry
        for path, entry in snapshot.items()
        if path in INPUTS
        or path.startswith(("crates/", "extension/", "tests/fixtures/"))
        or path in {"assets/ghidrarax.png", "assets/ghidrarax-mark.svg"}
    }
    history.materialize(data, dest)
    env = dict(
        history.env,
        CARGO_TARGET_DIR=str(dest / "target"),
        CARGO_NET_OFFLINE="true",
        CARGO_TERM_COLOR="never",
        JAVA_HOME=str(JDK.parent),
        GRADLE_USER_HOME=str(TOOLS / "gradle-cache"),
        GHIDRA_INSTALL_DIR=str(TOOLS / "ghidra_12.2_PUBLIC"),
    )
    java = dest / "extension"
    if java.is_dir():
        (dest / ".ci-tools").symlink_to(TOOLS, target_is_directory=True)
        (java / "gradlew").chmod(0o755)
    for name, (module, test, assertion) in cases_to_run.items():
        group, case = name.rsplit(".", 1)
        jvm = module == "extension"
        args = (
            ["./gradlew", "--offline", "--no-daemon", "test", "--tests", name]
            if jvm
            else [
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
        )
        result = subprocess.run(
            args,
            cwd=java if jvm else dest,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=2500,
            check=False,
        )
        log = result.stdout
        (reports / f"{phase}-{name}.log").write_text(shlex.join(args) + "\n" + log)
        if jvm:
            report = java / "build/test-results/test" / f"TEST-{group}.xml"
            require(report.is_file(), f"{name}: missing JUnit report\n{log[-1200:]}")
            root = ET.parse(report).getroot()
            tests = root.findall("testcase")
            require(
                len(tests) == 1
                and tests[0].get("name") == case + "()"
                and root.get("skipped") == "0"
                and root.get("errors") == "0",
                f"{name}: expected one JUnit case",
            )
            failure = tests[0].find("failure")
            if phase == "red":
                require(
                    result.returncode == 1
                    and failure is not None
                    and failure.get("type") == "org.opentest4j.AssertionFailedError"
                    and assertion + " ==> expected:" in failure.get("message", "")
                    and group + "." + case + "(" in failure.text,
                    f"{name}: expected JUnit assertion {assertion!r}",
                )
            else:
                require(
                    result.returncode == 0 and failure is None, f"{name}: candidate JUnit failed"
                )
            (reports / f"{phase}-{name}.xml").write_bytes(report.read_bytes())
        else:
            require(
                log.splitlines().count("running 1 test") == 1,
                f"{name}: test discovery or build failed\n{log[-1200:]}",
            )
            if phase == "red":
                check_failure(
                    (result.returncode, log, (dest / test).read_text()), case, test, assertion
                )
            else:
                require(
                    result.returncode == 0 and f"test {case} ... ok" in log and "1 passed" in log,
                    f"{name}: green assertion failed\n{log[-1200:]}",
                )
        print(phase, name, assertion, flush=True)


def verify(repo, base, head, candidate, reports):
    history = Repository(repo)
    proof, groups, merge = plan(history, base, head, candidate)
    reports.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="rax-red-") as folder:
        root = Path(folder)
        green = {}
        for i, (_, tree, selected, _) in enumerate(groups):
            execute(history, tree, root / f"red-{i}", selected, "red", reports)
            green.update(selected)
        execute(history, merge, root / "green", green, "green", reports)
    return proof


def check_proof(proof, base, head, candidate, repo=ROOT):
    planned, _, _ = plan(Repository(repo), base, head, candidate)
    require(proof == planned, "red-proof: history or inputs do not match")
