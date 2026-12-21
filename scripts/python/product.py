"""The library-only 1a gate. Cargo and LLVM must report actual product inputs."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from . import coverage, version
from .bootstrap import RUST, checked
from .common import REPORTS, ROOT, CheckError, require, run, sha256, toml, write_json

MODULE = "rax-core"
CRATE = Path("crates") / MODULE
METRICS = ("lines", "functions", "regions", "branches")
NIGHTLY = RUST["versions"]["nightly"]
SEMANTIC_SUITES = ("values", "bitwise", "ports")


def inventory(config, paths):
    sources = set(config["rust"]["sources"])
    tests = config["rust"]["tests"]
    require(
        sources and len(sources) == len(config["rust"]["sources"]),
        "empty or duplicate Rust inventory",
    )
    require(
        all(Path(p).parent.is_relative_to(CRATE / "src") and p.endswith(".rs") for p in sources),
        "invalid Rust source path",
    )
    require(set(SEMANTIC_SUITES) <= tests.keys(), "missing Rust semantic suite")
    for name, methods in tests.items():
        require(
            re.fullmatch(r"[a-z][a-z0-9_]*", name)
            and methods
            and len(set(methods)) == len(methods),
            "invalid Rust test inventory",
        )
    expected = (
        sources
        | {str(CRATE / "tests" / (name + ".rs")) for name in tests}
        | {"Cargo.toml", "Cargo.lock", str(CRATE / "Cargo.toml")}
    )
    actual = {
        str(p)
        for p in paths
        if p.parts[:2] != ("tests", "fixtures")
        and (p.suffix == ".rs" or p.name in {"Cargo.toml", "Cargo.lock"})
    }
    require(expected == actual, f"Rust inventory mismatch: {sorted(actual ^ expected)}")
    require(
        expected <= set(config["required_tests"] + config["required_files"]),
        "unregistered required Rust file",
    )


def identity(config, root=ROOT):
    """Bind local evidence to the actual source bytes even on a dirty checkout."""
    info = version.declaration(root)
    require(
        info["protocol_version"] == 1 and info["schema_version"] == 1,
        "unexpected initial protocol or schema",
    )
    package = toml(root / CRATE / "Cargo.toml")["package"]
    require(package["version"] == {"workspace": True}, "rax-core must inherit version")
    require(package.get("publish") is False, "publication must remain disabled")
    require(
        toml(root / "Cargo.lock")["package"]
        == [{"name": MODULE, "version": info["product_version"]}],
        "unexpected 1a package inventory or lock version",
    )
    paths = {
        "Cargo.toml",
        "Cargo.lock",
        str(CRATE / "Cargo.toml"),
        "rust-toolchain.toml",
        ".cargo/config.toml",
        ".cargo/ci.toml",
        "docs/engine-port-matrix.csv",
        *config["rust"]["sources"],
    }
    paths.update(str(CRATE / "tests" / (test + ".rs")) for test in config["rust"]["tests"])
    hashes = {name: sha256(root / name) for name in paths}
    digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    return {**info, "source_sha256": digest}


def workspace():
    data = json.loads(run(["cargo", "rax-metadata", "--offline"]))
    info = version.workspace(ROOT, metadata=data)
    members = [p for p in data["packages"] if p["id"] in data["workspace_members"]]
    require([p["name"] for p in members] == [MODULE], "unexpected product members")
    package = members[0]
    require(
        package["publish"] == [] and package["license"] == "MIT" and package["edition"] == "2024",
        "unexpected 1a Cargo publication, license or edition",
    )
    require(
        Path(package["manifest_path"]) == ROOT / CRATE / "Cargo.toml", "unexpected product path"
    )
    require(not package["dependencies"], "1a has no approved dependencies")
    cfg = toml(ROOT / "ci/stage.toml")["rust"]
    targets = {tuple(t["kind"] + [t["name"]]) for t in package["targets"]}
    expected = {("lib", "rax_core")} | {("test", name) for name in cfg["tests"]}
    require(targets == expected, f"unexpected Cargo targets: {targets ^ expected}")
    print(
        f"{MODULE} {info['product_version']}, protocol {info['protocol_version']}, schema {info['schema_version']}"
    )
    return info


def test_counts(output, expected):
    found = re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE)
    summaries = re.findall(
        r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;",
        output,
        re.MULTILINE,
    )
    require(
        summaries == [str(len(expected))]
        and expected
        and set(found) == expected
        and len(found) == len(expected),
        f"Rust test inventory mismatch: {set(found) ^ expected}, summaries={summaries}",
    )
    return len(found)


def suite_counts(output, spec):
    """Check each test binary instead of accepting an aggregate pass count."""
    counts = {}
    for block in re.split(r"(?m)^[ \t]*(?:Running |Doc-tests )", output)[1:]:
        target = re.match(r"tests/(\w+)\.rs ", block)
        if not target:
            # The library's unit-test and rustdoc harnesses currently own no cases.
            require(
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
                in block,
                "unexpected test binary in Cargo inventory",
            )
            continue
        name = target[1]
        require(
            name in spec and name not in counts, f"unexpected or repeated {name} in Cargo inventory"
        )
        counts[name] = test_counts(block, set(spec[name]))
    require(
        counts and counts.keys() == spec.keys(),
        f"Cargo inventory mismatch: {counts.keys() ^ spec.keys()}",
    )
    return {f"{MODULE}.{name}": count for name, count in counts.items()}


def cargo_tests(*, semantic=False):
    spec = toml(ROOT / "ci/stage.toml")["rust"]["tests"]
    command = ["cargo", "rax-test", "--offline"]
    if semantic:
        spec = {name: spec[name] for name in SEMANTIC_SUITES}
        for name in spec:
            command.extend(["--test", name])
    log = REPORTS / ("semantic-rust.log" if semantic else "rust-tests.log")
    log.parent.mkdir(parents=True, exist_ok=True)
    try:
        output = run([*command, "--", "--test-threads=1", "--show-output"])
    except CheckError as error:
        log.write_text(str(error))
        raise
    log.write_text(output)
    counts = suite_counts(output, spec)
    for name, count in counts.items():
        print(f"{name}: {count} passed")
    return counts


def check_measurement(data, revision):
    require(
        isinstance(data, dict)
        and data.get("module") == MODULE
        and data.get("toolchain") == NIGHTLY
        and data.get("revision") == revision,
        "coverage identity or revision mismatch",
    )
    digest = data.get("report_sha256")
    require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest), "missing LLVM digest")
    metrics = data.get("metrics")
    require(isinstance(metrics, dict) and set(metrics) == set(METRICS), "missing coverage metrics")
    for name, values in metrics.items():
        require(
            isinstance(values, dict)
            and type(values.get("count")) is int
            and type(values.get("covered")) is int
            and 0 < values["count"] == values["covered"],
            f"{MODULE}: incomplete {name} coverage {values}",
        )


def measure(revision):
    checked("cargo-llvm-cov")
    require(
        run(["cargo", "llvm-cov", "--version"]).strip()
        == "cargo-llvm-cov " + RUST["versions"]["cargo_llvm_cov"],
        "wrong cargo-llvm-cov",
    )
    spec = toml(ROOT / "ci/stage.toml")["rust"]
    files = {ROOT / p for p in spec["sources"]}
    report = REPORTS / "rax-core-llvm.json"
    report.unlink(missing_ok=True)
    with TemporaryDirectory(prefix="ghidrarax-profile-") as d:
        # Fresh build and profile roots prevent reuse across toolchains or revisions.
        env = dict(os.environ, RUSTUP_TOOLCHAIN=NIGHTLY, CARGO_TARGET_DIR=d)
        out = run(
            ["cargo", "rax-coverage", "--workspace", "--offline", "--output-path", report],
            env=env,
            timeout=360,
        )
        (REPORTS / "coverage-tests.log").write_text(out)
        detail = run(["cargo", "llvm-cov", "report", "--branch", "--show-missing-lines"], env=env)
        (REPORTS / "missing-lines.log").write_text(detail)
        run(
            [
                "cargo",
                "llvm-cov",
                "report",
                "--branch",
                "--html",
                "--output-dir",
                REPORTS / "coverage",
            ],
            env=env,
        )
    suite_counts(out, spec["tests"])
    require(
        (REPORTS / "coverage/html/index.html").stat().st_size > 0 and detail.strip(),
        "incomplete coverage reports",
    )
    coverage.check_rust(report, files)
    totals = json.loads(report.read_text())["data"][0]["totals"]
    metrics = {name: {k: totals[name][k] for k in ("count", "covered")} for name in METRICS}
    proof = {
        "module": MODULE,
        "revision": revision,
        "toolchain": NIGHTLY,
        "report_sha256": sha256(report),
        "metrics": metrics,
    }
    check_measurement(proof, revision)
    write_json(REPORTS / "rax-core-coverage.json", proof)
    print(MODULE, ", ".join(f"{k} {v['covered']}/{v['count']}" for k, v in metrics.items()))
    return {MODULE: len(files)}, proof


def requires_red(changed):
    return any(
        path.startswith("crates/") or path in {"Cargo.toml", "Cargo.lock", "ci/red.toml"}
        for path in changed
    )
