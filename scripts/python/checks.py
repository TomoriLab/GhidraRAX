"""Verification jobs run the same checks locally and on GitHub-hosted runners."""

from __future__ import annotations

import io
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from . import (
    analysis,
    architecture,
    ghidra,
    integration,
    licenses,
    lint,
    linux_reference,
    policy,
    process_checks,
    product,
    semantics,
)
from .bootstrap import CONFIG, RUST, STABLE, checked
from .common import CARGO, JDK, REPORTS, ROOT, TOOLS, require, run, toml


def suite(name: str) -> int:
    selection = unittest.defaultTestLoader.loadTestsFromName("tests.python.test_" + name)

    def cases(items):
        for item in items:
            if isinstance(item, unittest.TestSuite):
                yield from cases(item)
            else:
                yield item.id()

    actual = list(cases(selection))
    required = toml(ROOT / "ci/stage.toml")["suites"][name]
    wanted = {f"tests.python.test_{name}.{case}" for case in required}
    require(
        wanted and len(wanted) == len(required) == len(actual) and set(actual) == wanted,
        f"{name} test inventory mismatch: {set(actual) ^ wanted}",
    )
    output = io.StringIO()
    result = unittest.TextTestRunner(stream=output, verbosity=2).run(selection)
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"tests-{name}.log").write_text(output.getvalue())
    print(output.getvalue(), end="")
    require(
        result.wasSuccessful()
        and result.testsRun == len(wanted)
        and not result.skipped
        and not result.expectedFailures,
        f"failed, skipped or missing {name} self-tests",
    )
    return result.testsRun


def toolchains(*, coverage=False):
    checked("jdk")
    require(
        run([JDK / "javac", "-version"]).strip()
        == "javac " + CONFIG["tools"]["jdk"]["version"].split("+")[0],
        "JDK 25 mismatch",
    )
    require(
        run(["rustc", "--version"]).startswith("rustc " + STABLE["channel"] + " "),
        "wrong stable compiler",
    )
    if coverage:
        checked("cargo-llvm-cov")
        versions = RUST["versions"]
        require(versions["rustfmt"] in run(["cargo", "fmt", "--version"]), "rustfmt mismatch")
        require(versions["clippy"] in run(["cargo", "clippy", "--version"]), "Clippy mismatch")
        require(
            run(["cargo", "llvm-cov", "--version"]).strip()
            == "cargo-llvm-cov " + versions["cargo_llvm_cov"],
            "coverage tool mismatch",
        )


def browser_tests() -> dict[str, int]:
    cases = semantics.smoke_rows(ROOT)
    semantics.verify_smoke(cases)
    output = run(["node", "tests/js/ui.mjs"], input_text=json.dumps(cases), timeout=260)
    (REPORTS / "tests-browser.log").write_text(output)
    counts = {}
    browsers = set()
    for line in output.splitlines():
        item = json.loads(line)
        browser = item["browser"]
        require(browser in policy.BROWSERS and browser not in browsers, "unexpected browser result")
        browsers.add(browser)
        for key in ("views", "layouts", "exports"):
            counts[f"{browser}.{key}"] = item[key]
        print(
            browser,
            item["version"],
            item["views"],
            "CPU views,",
            item["layouts"],
            "layouts and",
            item["exports"],
            "history exports",
        )
    return counts


def review():
    # This test compiles the reviewed source separately from the packaged worker.
    with TemporaryDirectory() as temp:
        out = Path(temp) / "flags-review"
        run(
            [
                "rustc",
                "--edition=2024",
                "-Dwarnings",
                "--test",
                "tests/fixtures/x86/compare.rs",
                "-o",
                out,
            ]
        )
        output = run([out, "--test-threads=1"])
        (REPORTS / "flags-review.log").write_text(output)
        return product.test_counts(
            output, {"known_auxiliary_borrow", "exhaustive_and_boundary_pairs"}
        )


def verify(name):
    if name == "architecture":
        toolchains()
        architecture.verify()
        return {
            "architecture": suite("architecture"),
            "members": architecture.check_rust(ROOT),
            "sources": architecture.check_java(
                ghidra.EXTENSION / "src/main/java", classpath=ghidra.compile_path()
            ),
        }
    if name == "license-check":
        return {"ports": licenses.check_sources(), "licenses": suite("licenses")}
    if name == "semantic-checks":
        return {
            **semantics.verify(),
            "port-review": review(),
            "semantics": suite("semantics"),
            **product.cargo_tests(semantic=True),
            "analysis": analysis.verify(),
            "qemu": linux_reference.verify(),
        }
    if name == "lint":
        return lint.check()
    if name == "java-tests":
        return ghidra.test()
    if name == "integration":
        run(["cargo", "build", "--workspace", "--locked", "--offline"], timeout=1800)
        folder = ROOT / "target/debug"
        return {
            **process_checks.check(folder),
            "branches": integration.branches(folder),
            **{
                f"linux-{backend}": linux_reference.display(folder, backend)
                for backend in ("X11", "Wayland")
            },
            **{backend: integration.desktop(folder, backend) for backend in ("X11", "Wayland")},
        }
    if name == "rust-tests":
        product.workspace()
        return product.cargo_tests()
    if name == "check-version":
        toolchains()
        product.workspace()
        return {"version": suite("version"), "workspace": 1}
    if name == "verification-tests":
        toolchains(coverage=True)
        groups = policy.VERIFICATION_SUITES
        required = toml(ROOT / "ci/stage.toml")["required_tests"]
        known = set(groups) | {"architecture", "semantics", "licenses"}
        expected = {f"tests/python/test_{group}.py" for group in known}
        actual = {str(p.relative_to(ROOT)) for p in (ROOT / "tests/python").glob("test_*.py")}
        require(
            expected == actual == {f for f in required if f.startswith("tests/python/test_")},
            f"unclassified test modules {actual ^ expected}",
        )
        return {**{group: suite(group) for group in groups}, **browser_tests()}
    raise ValueError("unknown job " + name)


def environment():
    os.environ.update(
        RUSTUP_HOME=str(CARGO / "rustup"),
        CARGO_HOME=str(CARGO / "home"),
        RUSTUP_TOOLCHAIN=STABLE["channel"],
        PLAYWRIGHT_BROWSERS_PATH=str(TOOLS / "browsers"),
        PATH=str(CARGO / "bin") + os.pathsep + os.environ["PATH"],
        CARGO_NET_OFFLINE="true",
    )
