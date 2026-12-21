"""Product membership, source identity and execution counts for Cargo and the extension."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import version
from .bootstrap import RUST
from .common import REPORTS, ROOT, CheckError, require, run, sha256, toml

MODULE = "rax-core"
RUST_MODULES = tuple(toml(ROOT / "ci/architecture.toml")["rust"])
MODULES = (*RUST_MODULES, "extension")
METRICS = ("lines", "functions", "regions", "branches")
JAVA_METRICS = ("LINE", "METHOD", "INSTRUCTION", "BRANCH")
NIGHTLY = RUST["versions"]["nightly"]
JAVA_TOOL = "JaCoCo-" + toml(ROOT / "ci/toolchains.toml")["versions"]["jacoco"]
SEMANTIC_SUITES = (
    "values",
    "bitwise",
    "ports",
    "execution",
    "trace",
    "instructions",
    "native",
    "history",
    "arithmetic",
    "provenance",
    "evidence",
    "paths",
    "path_wire",
    "path_scope",
    "pages",
    "elf",
    "process",
    "process_session",
    "process_wire",
    "runtime",
    "reconstruction",
    "sandbox",
    "configuration",
    "prepare",
)
DISPLAY_UNIT = "display"
ALLOWED_EXTERNAL = {"rax-ui": {"gpui", "gpui_platform"}, "rax-protocol": {"serde", "serde_json"}}


def suite_files(rust):
    return {
        name: Path("crates")
        / owner
        / "tests"
        / ("unit" if name == DISPLAY_UNIT else "")
        / (name + ".rs")
        for name, owner in rust["owners"].items()
    }


def inventory(config, paths):
    rust = config["rust"]
    sources = set(rust["sources"])
    tests = rust["tests"]
    require(sources and len(sources) == len(rust["sources"]), "empty or duplicate Rust inventory")
    require(
        all(
            len(Path(p).parts) >= 4
            and Path(p).parts[0] == "crates"
            and Path(p).parts[1] in RUST_MODULES
            and Path(p).parts[2] == "src"
            and p.endswith(".rs")
            for p in sources
        ),
        "invalid Rust source path",
    )
    require(set(rust["declarations"]) < sources, "unregistered Rust declarations")
    require(
        set(SEMANTIC_SUITES) <= tests.keys() == rust["owners"].keys(), "missing Rust semantic suite"
    )
    for name, methods in tests.items():
        require(
            re.fullmatch(r"[a-z][a-z0-9_]*", name)
            and methods
            and len(set(methods)) == len(methods)
            and rust["owners"][name] in RUST_MODULES,
            "invalid Rust test inventory",
        )
    expected = sources | set(map(str, suite_files(rust).values())) | {"Cargo.toml", "Cargo.lock"}
    expected.update(f"crates/{name}/Cargo.toml" for name in RUST_MODULES)
    actual = {
        str(p)
        for p in paths
        if p.parts[:2] != ("tests", "fixtures")
        and (p.suffix == ".rs" or p.name in {"Cargo.toml", "Cargo.lock"})
    }
    require(expected == actual, f"Rust inventory mismatch: {sorted(actual ^ expected)}")
    java = config["java"]
    jpaths = set(java["sources"] + java["test_sources"])
    discovered = {str(p) for p in paths if p.parts[0] == "extension" and p.suffix == ".java"}
    require(
        jpaths == discovered and all(java["tests"].values()),
        f"Java inventory mismatch: {sorted(jpaths ^ discovered)}",
    )
    require(
        (expected | jpaths) <= set(config["required_tests"] + config["required_files"]),
        "unregistered required product file",
    )


def identity(config, root=ROOT):
    """A local worktree may contain uncommitted inputs. Bind every job to the same bytes."""
    info = version.declaration(root)
    require(
        info["protocol_version"] == 1 and info["schema_version"] == 1,
        "unexpected initial protocol or schema",
    )
    for name in RUST_MODULES:
        pkg = toml(root / "crates" / name / "Cargo.toml")["package"]
        require(
            pkg["name"] == name and pkg["version"] == {"workspace": True},
            f"{name} must inherit version",
        )
        require(pkg.get("publish") is False, "publication must remain disabled")
    packages = toml(root / "Cargo.lock")["package"]
    local = [p for p in packages if "source" not in p]
    require(
        sorted(p["name"] for p in local) == sorted(RUST_MODULES)
        and all(p["version"] == info["product_version"] for p in local),
        "workspace lock version or membership mismatch",
    )
    require(
        all(
            p.get("source") == "registry+https://github.com/rust-lang/crates.io-index"
            and re.fullmatch("[0-9a-f]{64}", p.get("checksum", ""))
            for p in packages
            if "source" in p
        ),
        "unverified external Cargo source",
    )
    paths = set(config["required_files"] + config["required_tests"])
    hashes = {name: sha256(root / name) for name in paths}
    digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    return {**info, "source_sha256": digest}


def workspace():
    data = json.loads(run(["cargo", "rax-metadata", "--offline"]))
    info = version.workspace(ROOT, metadata=data)
    members = {p["name"]: p for p in data["packages"] if p["id"] in data["workspace_members"]}
    require(members.keys() == set(RUST_MODULES), "unexpected product members")
    rust = toml(ROOT / "ci/stage.toml")["rust"]
    graph = toml(ROOT / "ci/architecture.toml")["rust"]
    for name, package in members.items():
        require(
            package["publish"] == []
            and package["license"] == ("MIT AND LGPL-2.1-or-later" if name == "rax-core" else "MIT")
            and package["edition"] == "2024",
            f"{name}: unexpected Cargo publication, license or edition",
        )
        require(
            Path(package["manifest_path"]) == ROOT / "crates" / name / "Cargo.toml",
            f"{name}: unexpected product path",
        )
        deps = {dep["name"] for dep in package["dependencies"]}
        require(
            deps == set(graph[name]) | ALLOWED_EXTERNAL.get(name, set()),
            f"{name}: unapproved dependency set {deps}",
        )
        targets = {tuple(t["kind"] + [t["name"]]) for t in package["targets"]}
        expected = {
            ("test", test)
            for test, owner in rust["owners"].items()
            if owner == name and test != DISPLAY_UNIT
        }
        if name != "rax-ui":
            expected.add(("lib", name.replace("-", "_")))
        if name in version.BINS:
            expected.add(("bin", name))
        require(targets == expected, f"{name}: unexpected Cargo targets {targets ^ expected}")
    print(
        f"{len(members)} crates, {info['product_version']}, protocol {info['protocol_version']}, schema {info['schema_version']}"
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


def suite_counts(output, spec, owners=None):
    """Check each test binary instead of accepting an aggregate pass count."""
    counts = {}
    for block in re.split(r"(?m)^[ \t]*(?:Running |Doc-tests )", output)[1:]:
        target = re.match(r"tests/(\w+)\.rs ", block)
        if target:
            name = target[1]
        elif re.match(r"unittests src/main\.rs .*[/\\]rax_ui-", block):
            name = DISPLAY_UNIT
        else:
            require(
                "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
                in block,
                "unexpected test binary in Cargo inventory",
            )
            continue
        require(
            name in spec and name not in counts, f"unexpected or repeated {name} in Cargo inventory"
        )
        counts[name] = test_counts(block, set(spec[name]))
    require(
        counts and counts.keys() == spec.keys(),
        f"Cargo inventory mismatch: {counts.keys() ^ spec.keys()}",
    )
    return {f"{(owners or {}).get(name, MODULE)}.{name}": count for name, count in counts.items()}


def cargo_tests(*, semantic=False):
    rust = toml(ROOT / "ci/stage.toml")["rust"]
    spec = rust["tests"]
    command = ["cargo", "rax-test", "--offline"]
    if semantic:
        spec = {name: spec[name] for name in SEMANTIC_SUITES}
        for name in spec:
            command.extend(["--test", name])
    log = REPORTS / ("semantic-rust.log" if semantic else "rust-tests.log")
    log.parent.mkdir(parents=True, exist_ok=True)
    try:
        output = run([*command, "--", "--test-threads=1", "--show-output"], timeout=1200)
    except CheckError as error:
        log.write_text(str(error))
        raise
    log.write_text(output)
    counts = suite_counts(output, spec, rust["owners"])
    for name, count in counts.items():
        print(f"{name}: {count} passed")
    return counts


def check_measurement(data, revision, module=MODULE):
    require(
        isinstance(data, dict)
        and data.get("module") == module
        and data.get("toolchain") == (JAVA_TOOL if module == "extension" else NIGHTLY)
        and data.get("revision") == revision,
        "coverage identity or revision mismatch",
    )
    digest = data.get("report_sha256")
    require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest), "missing LLVM digest")
    metrics = data.get("metrics")
    require(
        isinstance(metrics, dict)
        and set(metrics) == set(JAVA_METRICS if module == "extension" else METRICS),
        "missing coverage metrics",
    )
    for name, values in metrics.items():
        require(
            isinstance(values, dict)
            and type(values.get("count")) is int
            and type(values.get("covered")) is int
            and 0 < values["count"] == values["covered"],
            f"{module}: incomplete {name} coverage {values}",
        )


def check_modules(data, revision):
    require(
        isinstance(data, dict) and data.keys() == set(MODULES), "coverage: missing product module"
    )
    for name in MODULES:
        check_measurement(data[name], revision, name)


def requires_red(changed):
    return any(
        path.startswith(("crates/", "extension/"))
        or path in {"Cargo.toml", "Cargo.lock", "ci/red.toml"}
        for path in changed
    )
