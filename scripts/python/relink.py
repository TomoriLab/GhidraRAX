"""Build the worker's corresponding sources and prove the library can be replaced."""

import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from . import integration
from .common import REPORTS, ROOT, require, run, sha256, toml, write_json

SOURCE = Path("crates/rax-core/src/domain/instruction/unicorn.rs")
MEMBERS = ("rax-core", "rax-analysis", "rax-application", "rax-protocol", "rax-worker")


def component_closure(package):
    output = run(
        [
            "cargo",
            "tree",
            "--offline",
            "--locked",
            "-p",
            package,
            "--prefix",
            "none",
            "-e",
            "normal,build",
            "--format",
            "{p}",
        ]
    )
    return {(row.split()[0], row.split()[1][1:]) for row in output.splitlines()}


def collect(work, identity):
    worker = component_closure("rax-worker")
    inspector = component_closure("rax-ui")
    require(
        {name for name, _ in worker if name.startswith("rax-")} == set(MEMBERS),
        "unexpected Rust link closure",
    )
    require(
        not {"rax-core", "rax-application", "rax-worker"}.intersection(
            name for name, _ in inspector
        ),
        "worker code in Inspector dependencies",
    )
    for name in MEMBERS:
        shutil.copytree(
            ROOT / "crates" / name, work / "crates" / name, ignore=shutil.ignore_patterns("target")
        )
    for name in (
        "LICENSE",
        "rust-toolchain.toml",
        "ci/third-party.toml",
        "docs/engine-port-matrix.csv",
        "tests/fixtures/branch-proofs.tsv",
        "tests/fixtures/analysis-cases.tsv",
        "ci/analysis.toml",
    ):
        target = work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    shutil.copytree(ROOT / "licenses/unicorn", work / "licenses/unicorn")
    shutil.copy2(ROOT / "THIRD_PARTY_NOTICES", work)
    shutil.copy2(REPORTS / "cargo.txt", work / "licenses/cargo.txt")
    for dataset in ("x86", "process"):
        shutil.copytree(ROOT / "tests/fixtures" / dataset, work / "tests/fixtures" / dataset)
    pristine = work / "original"
    pristine.mkdir()
    for file in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml"):
        shutil.copy2(ROOT / file, pristine / Path(file).name)
    build = (pristine / "Cargo.toml").read_text().replace('    "crates/rax-ui",\n', "")
    (work / "Cargo.toml").write_text(build)
    shutil.copyfile(pristine / "Cargo.lock", work / "Cargo.lock")
    write_json(work / "build-info.json", identity)
    # Resolve only the already locked workspace subset. Refuse a single changed version.
    run(["cargo", "metadata", "--format-version", "1", "--offline"], work)
    packages = toml(work / "Cargo.lock")["package"]
    actual = {(p["name"], p["version"]) for p in packages}
    require(actual == worker, f"relink lock mismatch {actual ^ worker}")
    locked = {
        (p["name"], p["version"]): p.get("checksum")
        for p in toml(pristine / "Cargo.lock")["package"]
    }
    for p in packages:
        require(locked[p["name"], p["version"]] == p.get("checksum"), "relink checksum changed")
    run(
        ["cargo", "vendor", "--offline", "--locked", "--versioned-dirs", "vendor"],
        work,
        timeout=480,
    )
    (work / ".cargo").mkdir()
    config = [
        "[source.crates-io]",
        'replace-with = "vendored-sources"',
        "[source.vendored-sources]",
        'directory = "vendor"',
        "[env]",
    ]
    for key, value in identity.items():
        if key != "product_version":
            config.append(
                f"RAX_{key.upper()} = {{ value = {json.dumps(str(value))}, force = true }}"
            )
    (work / ".cargo/config.toml").write_text("\n".join(config) + "\n")
    shutil.copyfile(ROOT / "licenses/unicorn/RELINK.md", work / "README.md")
    sums = [
        f"{sha256(path)}  {path.relative_to(work)}"
        for path in sorted(work.rglob("*"))
        if path.is_file()
    ]
    (work / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    return len(packages)


def probe(folder, env):
    with integration.session(folder, env, "relink") as (_, request):
        target = {
            "session": 7,
            "revision": 1,
            "program": "relink",
            "language": "x86:LE:64:default",
            "space": "ram",
            "address_bits": 64,
            "byte_order": "little",
            "start": "0x0000000000401000",
            "end": "0x0000000000401002",
        }
        request("open", "snapshot", target=target, run=1)
        key = {"session": 7, "run": 1, "request": 1}
        request("request", "snapshot", command="step", key=key)
        cells = [integration.word("RAX", 0), integration.word("RCX", 1)]
        for c in cells:
            c["value"].update(width=64, known="0xffffffffffffffff")
        decision = request(
            "decide",
            "decision",
            key=key,
            sequence=1,
            input={"pc": target["start"], "code": [41, 200], "reads": cells},
        )
        step = decision["step"]
        change = step["change"]
        require(
            change["route"] == "rust_port" and change["rule"] == "compute_all_sub",
            "unexpected relink path",
        )
        flags = [c for c in change["writes"] if c["name"] == "AF"]
        require(len(flags) == 1 and int(flags[0]["value"]["known"], 16) == 1, "missing AF write")
        return int(flags[0]["value"]["bits"], 16)


def build(archive, original, metadata):
    with zipfile.ZipFile(archive) as z:
        require(
            json.loads(z.read("GhidraRAX/data/build-info.json")) == metadata,
            "source and ZIP build differ",
        )
        require(
            z.read("GhidraRAX/os/linux_x86_64/rax-worker")
            == (original / "rax-worker").read_bytes(),
            "original worker and ZIP differ",
        )
        require(
            z.read("GhidraRAX/licenses/unicorn/unicorn.rs") == (ROOT / SOURCE).read_bytes(),
            "source port and notice differ",
        )
    filename = f"GhidraRAX-{metadata['product_version']}-worker-source.zip"
    source = REPORTS / "sources" / filename
    source.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix="rax-relink-") as tmp:
        directory = Path(tmp)
        work = directory / "GhidraRAX-worker"
        packages = collect(work, metadata)
        with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for path in sorted(work.rglob("*")):
                if path.is_file():
                    z.write(path, path.relative_to(directory))
        unpacked = directory / "rebuild"
        with zipfile.ZipFile(source) as z:
            z.extractall(unpacked)
        rebuilt = unpacked / work.name
        run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], rebuilt)
        require(sha256(rebuilt / SOURCE) == sha256(ROOT / SOURCE), "embedded port source differs")
        code = (rebuilt / SOURCE).read_text()
        needle = "let af = (auxiliary & 0x10) as u16;"
        require(code.count(needle) == 1, "relink control missing")
        (rebuilt / SOURCE).write_text(
            code.replace(needle, "let af = ((auxiliary & 0x10) as u16) ^ 0x10;")
        )
        env = dict(
            os.environ,
            CARGO_HOME=str(directory / "empty-cargo"),
            CARGO_NET_OFFLINE="true",
            CARGO_TARGET_DIR=str(directory / "target"),
        )
        run(
            ["cargo", "build", "--frozen", "--offline", "--release", "-p", "rax-worker"],
            rebuilt,
            env=env,
            timeout=1200,
        )
        modified = directory / "target/release"
        require(
            json.loads(run([modified / "rax-worker", "--build-info"], env=env)) == metadata,
            "relink metadata mismatch",
        )
        before, after = probe(original, os.environ.copy()), probe(modified, env)
        require((before, after) == (1, 0), "control modification not observed in rebuilt worker")
        require(sha256(rebuilt / SOURCE) != sha256(ROOT / SOURCE), "control did not change source")
        evidence = {
            "filename": filename,
            "sha256": sha256(source),
            "build_id": metadata["build_id"],
            "zip_sha256": sha256(archive),
            "packages": packages,
            "original_af": before,
            "modified_af": after,
        }
        write_json(REPORTS / "relink.json", evidence)
        print(
            f"Offline worker rebuild: {packages} exact packages, SUB auxiliary flag {before} -> {after}"
        )
        return evidence
