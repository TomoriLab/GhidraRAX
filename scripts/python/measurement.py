"""Fresh LLVM and JaCoCo profiles with per-module denominators and guest display evidence."""

import json
import os
import re
import shlex
import shutil
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from . import (
    coverage,
    distribution,
    ghidra,
    integration,
    licenses,
    linux_reference,
    process_checks,
    product,
)
from .bootstrap import RUST, checked
from .common import JDK, REPORTS, ROOT, CheckError, require, run, sha256, toml, write_json


def denominators(config):
    rust = config["rust"]
    files = set(rust["sources"]) - set(rust["declarations"])
    result = {
        module: sum(Path(p).parts[1] == module for p in files) for module in product.RUST_MODULES
    }
    result["extension"] = len(config["java"]["sources"])
    for backend in distribution.BACKENDS:
        result[backend] = 2
        result[f"linux-{backend}"] = 2
    return result


def instrumented_environment(folder, metadata):
    checked("cargo-llvm-cov")
    require(
        run(["cargo", "llvm-cov", "--version"]).strip()
        == "cargo-llvm-cov " + RUST["versions"]["cargo_llvm_cov"],
        "wrong cargo-llvm-cov",
    )
    env = dict(
        os.environ,
        **distribution.rust_env(metadata),
        RUSTUP_TOOLCHAIN=product.NIGHTLY,
        CARGO_TARGET_DIR=str(folder),
    )
    text = run(["cargo", "llvm-cov", "show-env", "--branch", "--sh"], env=env)
    # Consume the pinned tool's assignments as data, without running a shell.
    for line in text.split("\n"):
        if not line.startswith("export "):
            continue
        _, entry = shlex.split(line)
        key, value = entry.split("=", 1)
        env[key] = value
    require(
        "coverage-options=branch" in env.get("__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS", ""),
        "branch instrumentation missing",
    )
    env["LLVM_PROFILE_FILE"] = str(folder / "rax-%p-%m.profraw")
    return env


def profile_evidence(folder, env, backend, *, windows=2):
    llvm = (
        Path(run(["rustc", "--print", "sysroot"], env=env).strip())
        / "lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata"
    )
    hits = {}
    for path in sorted(folder.glob(f"{backend}-*.profraw")):
        report = run([llvm, "show", "--all-functions", "--counts", path], env=env)
        for binary, pattern in [
            ("rax-worker", "rax_worker.*server.*serve"),
            ("rax-ui", "rax_ui.*history.*render"),
        ]:
            if re.search(
                rf"(?m)^  \S*{pattern}\S*:\n    Hash: .*\n    Counters: .*\n    Function count: [1-9]",
                report,
            ):
                hits.setdefault(binary, []).append({"file": path.name, "sha256": sha256(path)})
    require(
        len(hits.get("rax-worker", ())) == 1 and len(hits.get("rax-ui", ())) == windows,
        f"{backend}: expected one worker and {windows} rendered window profiles, got {hits}",
    )
    write_json(REPORTS / f"profiles-{backend}.json", hits)
    return len(hits)


def rust_report(env, cfg, revision):
    path = REPORTS / "workspace-llvm.json"
    log = REPORTS / "missing-lines.log"
    run(
        [
            "cargo",
            "llvm-cov",
            "report",
            "--branch",
            "--json",
            "--summary-only",
            "--output-path",
            path,
        ],
        env=env,
        timeout=240,
    )
    log.write_text(
        run(
            ["cargo", "llvm-cov", "report", "--branch", "--show-missing-lines"],
            env=env,
            timeout=240,
        )
    )
    run(
        ["cargo", "llvm-cov", "report", "--branch", "--html", "--output-dir", REPORTS / "coverage"],
        env=env,
        timeout=240,
    )
    require(
        (REPORTS / "coverage/html/index.html").stat().st_size > 0 and log.stat().st_size,
        "incomplete Rust detail",
    )
    declarations = set(cfg["declarations"])
    for name in declarations:
        require(
            not re.search(
                r"\bfn\s+[^;{]+[{]|\b(?:static|const)\s+\w+\s*:", (ROOT / name).read_text()
            ),
            f"{name}: executable code in a declaration-only input",
        )
    sources = {ROOT / p for p in set(cfg["sources"]) - declarations}
    coverage.check_rust(path, sources)
    files = json.loads(path.read_text())["data"][0]["files"]
    results = {}
    counts = {}
    for module in product.RUST_MODULES:
        subset = [
            entry["summary"]
            for entry in files
            if Path(entry["filename"]).resolve().relative_to(ROOT).parts[1] == module
        ]
        counts[module] = len(subset)
        metrics = {
            key: {
                field: sum(summary[key][field] for summary in subset)
                for field in ("count", "covered")
            }
            for key in product.METRICS
        }
        results[module] = {
            "module": module,
            "toolchain": product.NIGHTLY,
            "report_sha256": sha256(path),
            "revision": revision,
            "metrics": metrics,
        }
    return counts, results


def java_report(execs, cfg, revision):
    path = REPORTS / "extension-jacoco.xml"
    classes = ghidra.EXTENSION / "build/classes/java/main"
    html = REPORTS / "coverage/java"
    for file in execs:
        require(file.is_file() and file.stat().st_size > 0, f"missing JVM profile: {file}")
    status = run(
        [
            JDK / "java",
            "-jar",
            checked("jacoco_cli"),
            "report",
            *execs,
            "--classfiles",
            classes,
            "--sourcefiles",
            ghidra.EXTENSION / "src/main/java",
            "--xml",
            path,
            "--html",
            html,
        ]
    )
    require(
        "does not match" not in status and (html / "index.html").stat().st_size > 0,
        "JaCoCo class identity mismatch",
    )
    expected = {str(p.relative_to(classes).with_suffix("")) for p in classes.rglob("*.class")}
    root = ET.parse(path).getroot()
    # Abstract interfaces and the empty private constructor of the DTO container
    # have no executable JaCoCo counters. They still have to be in the report.
    empty = {
        "ghidrarax/application/execution/" + name
        for name in ("Guest", "WorkerPort", "NativePort", "InstrumentedGuest", "Model")
    }
    empty.add("ghidrarax/infrastructure/analysis/TrialRunner$Factory")
    for name in empty:
        bytecode = run([JDK / "javap", "-p", "-c", classes / (name + ".class")])
        instructions = re.findall(r"^\s+\d+:\s+(\w+)", bytecode, re.MULTILINE)
        require(
            instructions
            == (["aload_0", "invokespecial", "return"] if name.endswith("/Model") else []),
            f"{name}: code added to declarative input",
        )
    coverage.check_java(path, expected, declarations=empty)
    actual = {
        f"extension/src/main/java/{package.get('name')}/{file.get('name')}"
        for package in root.findall("package")
        for file in package.findall("sourcefile")
    }
    require(
        actual == set(cfg["sources"]),
        f"JaCoCo source inventory mismatch {actual ^ set(cfg['sources'])}",
    )
    metrics = {
        e.get("type"): {
            "count": int(e.get("missed")) + int(e.get("covered")),
            "covered": int(e.get("covered")),
        }
        for e in root.findall("counter")
        if e.get("type") in product.JAVA_METRICS
    }
    return len(actual), {
        "module": "extension",
        "revision": revision,
        "toolchain": product.JAVA_TOOL,
        "report_sha256": sha256(path),
        "metrics": metrics,
    }


def jvm(folder, env, metadata, cfg):
    native = folder / "staged"
    native.mkdir()
    for name in ("rax-worker", "rax-ui"):
        # Ghidra limits each member to 100 MiB. Strip symbols only on a copy
        # and keep the exact instrumented objects for LLVM's counter lookup.
        run(["objcopy", "--strip-unneeded", folder / "debug" / name, native / name])
    execs = []

    def agent(name):
        path = REPORTS / f"{name}.exec"
        path.unlink(missing_ok=True)
        execs.append(path)
        return f"-javaagent:{checked('jacoco_agent')}=destfile={path},includes=ghidrarax.*,append=false"

    run(["cargo", "build", "--offline", "--locked", "-p", "rax-worker"], timeout=900)
    package = distribution.assemble(
        metadata, native, tests=True, agent=agent("junit"), process_env=env
    )
    failure = None
    try:
        ghidra.host_tests(agent("pcode"))
        ghidra.java_tests()
    except CheckError as exc:
        # Collect the class and line reports even after a real emulation mismatch.
        failure = exc
    for backend in distribution.BACKENDS:
        ghidra.installed(
            package,
            "official",
            backend,
            agent=agent("ghidra-" + backend),
            extra={"LLVM_PROFILE_FILE": str(folder / f"jvm-{backend}-%p-%m.profraw")},
        )
    # Do not leave an instrumented build in the installation output directory.
    package.unlink()
    result = java_report(execs, cfg, metadata["source_revision"])
    if failure:
        raise failure
    return result


def report_notices():
    # The workflow retains HTML even on a failed measurement. Supply the resource
    # notices before generating either report, independently of the product ZIP.
    folder = REPORTS / "coverage/licenses"
    folder.mkdir(parents=True, exist_ok=True)
    for item in ("NOTICE.md", "LLVM-LICENSE.txt", "EPL-2.0.txt"):
        shutil.copyfile(ROOT / "licenses/reports" / item, folder / item)
    with zipfile.ZipFile(checked("jacoco_cli")) as jar:
        (folder / "JaCoCo-about.html").write_bytes(jar.read("about.html"))
    shutil.copyfile(ROOT / "LICENSE", folder / "LICENSE")
    for name in licenses.BUNDLED:
        if name.startswith(("qemu/", "unicorn/")):
            dest = folder / name
            dest.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / "licenses" / name, dest)


def measure(revision):
    report_notices()
    cfg = toml(ROOT / "ci/stage.toml")
    metadata = distribution.info(revision)
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="rax-instrumented-") as d:
        folder = Path(d)
        env = instrumented_environment(folder, metadata)
        for label, cmd in [
            ("build", ["cargo", "build", "--workspace", "--locked", "--offline"]),
            ("tests", ["cargo", "rax-test", "--offline", "--", "--test-threads=1"]),
        ]:
            output = run(cmd, env=env, timeout=2400)
            (REPORTS / f"coverage-{label}.log").write_text(output)
        product.suite_counts(output, cfg["rust"]["tests"], cfg["rust"]["owners"])
        process_checks.check(
            folder / "debug", {"LLVM_PROFILE_FILE": str(folder / "fault-%p-%m.profraw")}
        )
        integration.branches(
            folder / "debug", {"LLVM_PROFILE_FILE": str(folder / "branches-%p-%m.profraw")}
        )
        counts = {}
        for backend in distribution.BACKENDS:
            integration.desktop(
                folder / "debug",
                backend,
                {"LLVM_PROFILE_FILE": str(folder / f"{backend}-%p-%m.profraw")},
            )
            counts[backend] = profile_evidence(folder, env, backend)
            label = f"linux-{backend}"
            linux_reference.display(
                folder / "debug",
                backend,
                {"LLVM_PROFILE_FILE": str(folder / f"{label}-%p-%m.profraw")},
            )
            counts[label] = profile_evidence(folder, env, label, windows=1)
        failures = []
        try:
            counts["extension"], extension = jvm(folder, env, metadata, cfg["java"])
        except (OSError, CheckError, ValueError, KeyError) as error:
            failures.append(str(error))
        try:
            rust, proof = rust_report(env, cfg["rust"], revision)
        except (OSError, CheckError, ValueError, KeyError) as error:
            failures.append(str(error))
        require(not failures, "\n".join(failures))
        proof["extension"] = extension
        product.check_modules(proof, revision)
        write_json(REPORTS / "modules.json", proof)
        for module, item in proof.items():
            print(
                module,
                ", ".join(
                    f"{key} {v['covered']}/{v['count']}" for key, v in item["metrics"].items()
                ),
            )
        return counts | rust, proof
