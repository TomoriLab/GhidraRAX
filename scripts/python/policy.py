"""Admission policy for the staged implementation and the final status check."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import distribution, lint, measurement, product, semantics
from .common import ROOT, CheckError, files, require, run, sha256, toml
from .red import Repository

STAGES = ("0", "1a", "1b", "2", "3", "4", "5", "6", "7", "8")
BASE_JOBS = frozenset(
    {
        "preflight",
        "architecture",
        "license-check",
        "lint",
        "verification-tests",
        "semantic-checks",
        "quality-gate",
    }
)
SUPPORTED = "8"
VERIFICATION_SUITES = (
    "entrypoints",
    "core",
    "policy",
    "version",
    "red",
    "coverage",
    "lint",
    "desktop",
)
BROWSERS = ("chromium", "firefox", "webkit")


def expected_counts(config, *, base=None):
    """Recompute required denominators without reading any job's reported totals."""
    red = toml(ROOT / "ci/red.toml")
    required_assertions = len(red["assertions"])
    if base and red.get("mode") == "series":
        from .series import pending

        required_assertions = sum(
            len(suites) for _, suites in pending(config, red, Repository(ROOT).tree(base))
        )
    suites = config["suites"]
    require(
        set(suites) == {*VERIFICATION_SUITES, "licenses", "architecture", "semantics"},
        "unknown or missing test suite",
    )
    tests = {name: len(cases) for name, cases in suites.items()}
    require(
        all(
            test_count > 0 and test_count == len(set(suites[key]))
            for key, test_count in tests.items()
        ),
        "empty or duplicate test inventory",
    )
    verification = {key: tests[key] for key in VERIFICATION_SUITES}
    for browser in BROWSERS:
        verification[browser + ".views"] = 2 * 18
        verification[browser + ".layouts"] = 2 * 10 * 2
        verification[browser + ".exports"] = 4
    encodings = {}
    for case, rule in config["ports"].items():
        # One extra low-word wrap vector for ADD EAX,0x20. All flag seeds are required.
        x86 = rule["language_id"] == "x86:LE:64:default"
        pairs = 9 if rule["code_bytes"] == "0x83c020" else 8
        encodings[case] = pairs * (64 if x86 else 16)
    owners = config["rust"]["owners"]
    rust = {f"{owners[key]}.{key}": len(cases) for key, cases in config["rust"]["tests"].items()}
    semantic = {
        f"{owners[key]}.{key}": rust[f"{owners[key]}.{key}"] for key in product.SEMANTIC_SUITES
    }
    return {
        "preflight": {
            "files": len(config["required_files"]),
            "tests": len(config["required_tests"]),
        },
        "architecture": {
            "architecture": tests["architecture"],
            "members": len(product.RUST_MODULES),
            "sources": len(config["java"]["sources"]),
        },
        "license-check": {
            "ports": len(toml(ROOT / "ci/third-party.toml")["ports"]),
            "licenses": tests["licenses"],
        },
        "lint": {key: len(paths) for key, paths in lint.targets().items()},
        "verification-tests": verification,
        "semantic-checks": {
            **encodings,
            "semantics": tests["semantics"],
            "port-review": 2,
            "analysis": 6,
            "qemu": 18,
            **semantic,
        },
        "rust-tests": rust,
        "coverage": measurement.denominators(config),
        "java-tests": {key: len(methods) for key, methods in config["java"]["tests"].items()},
        "integration": {
            "branches": 2,
            "linux-X11": 1,
            "linux-Wayland": 1,
            "handshake": 8,
            "isolation": 7,
            "lost-peer": 3,
            "X11": 2,
            "Wayland": 2,
        },
        "package-smoke": {
            "zip": 1,
            "relink": 1,
            **{
                f"{host}.{backend}": 1
                for host in distribution.hosts(config)
                for backend in distribution.BACKENDS
            },
        },
        "desktop-acceptance": {"environments": 4},
        "red-proof": {"assertions": required_assertions},
    }


def check_counts(name, actual, expected):
    require(
        isinstance(actual, dict) and actual.keys() == expected.keys(),
        f"{name}: evidence inventory mismatch",
    )
    for key, value in expected.items():
        require(
            type(actual[key]) is int and value > 0 and actual[key] == value,
            f"{name}: {key} expected {value} checks, observed {actual[key]!r}",
        )
    return sum(actual.values())


@dataclass(frozen=True)
class Stage:
    name: str
    languages: set[str]

    @property
    def rank(self) -> int:
        require(self.name in STAGES, f"unknown stage {self.name!r}")
        return STAGES.index(self.name)


def stage_jobs(stage, languages, changes=False, event="local"):
    rank = Stage(stage, languages).rank
    jobs = set(BASE_JOBS)
    if rank >= 1:
        require(languages and languages <= {"rust", "java"}, "unknown or missing product language")
        jobs.update(f"{lang}-tests" for lang in languages)
        jobs.add("coverage")
        if changes:
            jobs.add("red-proof")
    if rank >= 2:
        require(languages == {"rust", "java"}, "ZIP requires both languages")
        jobs.update({"integration", "package-smoke"})
    if rank >= 3 and event in ("tag", "workflow_dispatch"):
        jobs.add("desktop-acceptance")
    return jobs


def active_jobs(event, base="", head="", root=ROOT):
    changed = False
    if event == "pull_request":
        history = Repository(root)
        history.commit(base)
        history.commit(head)
        paths = history.git("diff", "--name-only", "--no-renames", "-z", f"{base}...{head}", "--")
        changed = product.requires_red(paths.split("\0"))
    return stage_jobs(SUPPORTED, {"rust", "java"}, changes=changed, event=event)


def detect(paths: list[Path]) -> Stage:
    languages = set()
    packages = set()
    for path in paths:
        if path.parts[:2] == ("tests", "fixtures") or path == Path(
            "scripts/java/ArchiveMetadata.java"
        ):
            continue
        if path.suffix == ".rs" or path.name == "Cargo.toml":
            languages.add("rust")
            if path.parts[0] == "crates":
                packages.add(path.parts[1])
        if (
            path.suffix in {".java", ".gradle"}
            or path.name.endswith(".gradle.kts")
            or path.parts[0] == "extension"
        ):
            languages.add("java")
    if Path("extension/src/main/java/ghidrarax/infrastructure/records/LocalRecords.java") in paths:
        return Stage("8", languages)
    if Path("crates/rax-core/src/domain/process/elf.rs") in paths:
        return Stage("7", languages)
    if Path("crates/rax-analysis/src/domain/symbolic.rs") in paths:
        return Stage("6", languages)
    if Path("extension/src/main/java/ghidrarax/infrastructure/edit/ProgramEditor.java") in paths:
        return Stage("5", languages)
    if set(paths) & {
        Path("crates/rax-core/src/domain/execution/memory.rs"),
        Path("extension/src/main/java/ghidrarax/application/cpu/Checkpoints.java"),
    }:
        return Stage("4", languages)
    if (
        Path("extension/src/main/java/ghidrarax/infrastructure/analysis/FunctionReader.java")
        in paths
    ):
        return Stage("3", languages)
    if Path("extension/src/main/java/ghidrarax/infrastructure/guest/PcodeGuest.java") in paths:
        return Stage("2", languages)
    if {"rax-ui", "rax-worker"} <= packages and "java" in languages:
        return Stage("1b", languages)
    return Stage("1a" if languages else "0", languages)


def check_transition(base: Stage, candidate: Stage):
    require(candidate.rank >= base.rank, f"stage downgrade: {base.name} -> {candidate.name}")
    require(base.languages <= candidate.languages, "module language removed")


def validate_gate(required: set[str], jobs: dict):
    for job in sorted(required):
        require(jobs.get(job) == "success", f"{job}: expected success, got {jobs.get(job)!r}")
    require(not set(jobs) - required, "unclassified job in gate")


def read_manifest(data: dict) -> Stage:
    stage = Stage(data["ci_gate_stage"], set(data["languages"]))
    if stage.name == "1a":
        require(
            data["modules"] == [product.MODULE] and data["languages"] == ["rust"],
            "1a requires only the rax-core Rust library",
        )
    if stage.rank >= 2:
        require(
            data["modules"] == list(product.MODULES) and data["languages"] == ["rust", "java"],
            "complete product inventory is required",
        )
    mandatory = stage_jobs(stage.name, stage.languages)
    require(set(data["required_jobs"]) == mandatory, "stage and required_jobs differ")
    require(len(data["required_jobs"]) == len(mandatory), "duplicate required job")
    require(
        bool(data["required_files"]) and bool(data["required_tests"]), "empty file or test manifest"
    )
    paths = data["required_files"] + data["required_tests"]
    require(len(set(paths)) == len(paths), "duplicate required file or test")
    return stage


def base_manifest(revision: str):
    import tomllib

    require(re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", revision), "invalid base SHA")
    require(
        run(["git", "rev-parse", "--verify", revision + "^{commit}"]).strip() == revision,
        "expected full base SHA",
    )
    listing = run(["git", "ls-tree", "--name-only", revision, "ci/stage.toml"]).strip()
    if not listing:
        # The first pipeline may be introduced on a commit without a previous policy.
        return None
    return tomllib.loads(run(["git", "show", revision + ":ci/stage.toml"]))


def preflight(
    event: str, ref: str = "", base: str = "", root: Path = ROOT, *, head: str = ""
) -> dict:
    require(
        event in {"local", "pull_request", "merge_group", "push", "tag", "workflow_dispatch"},
        "unsupported event",
    )
    require(
        not (event == "tag" or ref.startswith("refs/tags/")),
        "publishing requires stage 2 or higher and a non-development version with release approvals",
    )
    config = toml(root / "ci/stage.toml")
    declared = read_manifest(config)
    paths = files(root)
    present = detect(paths)
    require(
        declared.rank >= present.rank and declared.languages == present.languages,
        f"stage {declared.name} hides product sources requiring {present.name}",
    )
    require(declared.name == SUPPORTED, "product checks are not installed for this stage")
    if event in ("pull_request", "merge_group"):
        require(base, "missing protected base SHA")
    changed_inputs = []
    if base and not (event == "push" and base in ("0" * 40, "0" * 64)):
        prior = base_manifest(base)
        if prior is not None:
            check_transition(read_manifest(prior), declared)
            for key in ("required_files", "required_tests", "modules", "ports", "inputs"):
                require(set(prior[key]) <= set(config[key]), f"protected {key} removed")
            for name, methods in prior["suites"].items():
                require(
                    set(methods) <= set(config["suites"].get(name, ())),
                    f"{name}: mandatory tests removed",
                )
            for name, methods in prior.get("rust", {}).get("tests", {}).items():
                require(
                    set(methods) <= set(config["rust"]["tests"].get(name, ())),
                    f"{name}: mandatory Rust tests removed",
                )
            for name, methods in prior.get("java", {}).get("tests", {}).items():
                require(
                    set(methods) <= set(config["java"]["tests"].get(name, ())),
                    f"{name}: mandatory Java tests removed",
                )
            changed_inputs = sorted(
                key
                for key, digest in config["inputs"].items()
                if prior["inputs"].get(key) != digest
            )
            if changed_inputs:
                print("Changed verification inputs:", ", ".join(changed_inputs))
            for port, contract in prior["ports"].items():
                require(
                    json.dumps(config["ports"][port], sort_keys=True)
                    == json.dumps(contract, sort_keys=True),
                    f"{port}: protected contract changed",
                )
    specification = toml(root / "ci/red.toml")
    if specification.get("mode") == "series":
        from .series import groups

        groups(config, specification)
    product.inventory(config, paths)
    jobs = active_jobs(event, base, head, root)
    excluded = {}
    if "desktop-acceptance" not in jobs:
        excluded["desktop-acceptance"] = "reserved for release rehearsal or a release candidate"
    if "red-proof" not in jobs:
        excluded["red-proof"] = "only required for a PR changing product inputs"
    require(len(config["ports"]) == 10, "expected ten required encodings")
    for name in config["required_files"] + config["required_tests"]:
        path = root / name
        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size
            and path.resolve().is_relative_to(root.resolve()),
            f"missing or invalid input: {name}",
        )
    for name, digest in config["inputs"].items():
        require(sha256(root / name) == digest, f"input hash mismatch: {name}")
    semantics.port_rows(root)
    semantics.verify_smoke(semantics.smoke_rows(root), root=root, decode=False)
    return {
        "changed_inputs": changed_inputs,
        "product": product.identity(config, root),
        "stage": declared.name,
        "jobs": sorted(jobs),
        "red_required": "red-proof" in jobs,
        "coverage": "pending",
        "publication": "blocked",
        "product_zip": False,
        "event": event,
        "files": len(config["required_files"]) + len(config["required_tests"]),
        "not_applicable": excluded,
    }


def check_receipts(needs, revision, event, base="", head=""):
    config = toml(ROOT / "ci/stage.toml")
    stage = read_manifest(config)
    require(stage.name == SUPPORTED, "wrong gate stage")
    identity = product.identity(config)
    jobs = active_jobs(event, base, head)
    planned = expected_counts(config, base=base if "red-proof" in jobs else None)
    expected = jobs - {"quality-gate"}
    require(
        isinstance(needs, dict) and all(isinstance(v, dict) for v in needs.values()),
        "malformed job results",
    )
    statuses = {k: v.get("result") for k, v in needs.items()}
    if "desktop-acceptance" not in jobs and "desktop-acceptance" in statuses:
        require(statuses.pop("desktop-acceptance") == "skipped", "unexpected desktop approval")
    if "red-proof" not in jobs and "red-proof" in statuses:
        require(statuses.pop("red-proof") == "skipped", "unexpected red-proof result")
    validate_gate(expected, statuses)
    for name in sorted(expected):
        try:
            item = json.loads(needs[name]["outputs"]["receipt"])
        except (ValueError, KeyError, TypeError) as error:
            raise CheckError(f"{name}: missing or malformed receipt") from error
        require(
            isinstance(item, dict) and item.get("result") == "success",
            f"{name}: unsuccessful or malformed evidence",
        )
        require(
            item.get("job") == name
            and item.get("revision") == revision
            and item.get("stage") == SUPPORTED
            and item.get("product") == identity,
            f"{name}: wrong SHA, job, stage or product",
        )
        require(
            item.get("event") == event
            and item.get("publication") == "blocked"
            and item.get("coverage") == ("100%" if name == "coverage" else "pending")
            and item.get("product_zip") is (name == "package-smoke"),
            f"{name}: invalid policy result",
        )
        total = check_counts(name, item.get("counts"), planned[name])
        require(
            type(item.get("count")) is int and item["count"] == total,
            f"{name}: expected {total} checks, got {item.get('count')!r}",
        )
        if name == "coverage":
            product.check_modules(item.get("measurement"), revision)
        if name == "package-smoke":
            distribution.check_artifact(item.get("archive"), revision, config)
        if name == "desktop-acceptance":
            from .acceptance import fetch

            package = needs["package-smoke"]["outputs"]
            verified = fetch(json.loads(package["receipt"]), package["artifact_id"])
            require(verified == item.get("review"), "desktop evidence changed after approval")
        if name == "red-proof":
            from .cargo_red import check_proof

            check_proof(item.get("proof"), base, head, revision)
        if name == "preflight":
            require(
                item.get("jobs") == sorted(jobs)
                and item.get("red_required") is ("red-proof" in jobs)
                and type(item.get("files")) is int
                and item["files"] == total,
                "preflight: required job or file inventory mismatch",
            )
        require(
            item.get("manifest") == sha256(ROOT / "ci/stage.toml"), f"{name}: different manifest"
        )
    require(
        event != "tag" and not os.getenv("GITHUB_REF", "").startswith("refs/tags/"),
        "publication blocked",
    )
    return len(expected)
