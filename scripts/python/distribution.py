"""Build one non-instrumented extension and bind all installation checks to its bytes."""

import os
import re
import uuid
import zipfile
from pathlib import Path

from . import ghidra, version
from .common import REPORTS, ROOT, require, run, sha256, toml, write_json

BACKENDS = ("X11", "Wayland")


def hosts(config):
    return ("official",) if config["ci_gate_stage"] == "1b" else ("official", "debian")


def info(revision):
    identity = version.declaration(ROOT)
    return {
        **identity,
        "target": version.TARGET,
        "source_revision": revision,
        "build_id": str(uuid.uuid4()),
        "ghidra_version": toml(ROOT / "ci/toolchains.toml")["hosts"]["official"]["ghidra"],
    }


def rust_env(metadata):
    return {
        f"RAX_{name.upper()}": str(value)
        for name, value in metadata.items()
        if name != "product_version"
    }


def assemble(metadata, native, *, tests=False, agent=None, process_env=None):
    manifest = REPORTS / "build-info.json"
    write_json(manifest, metadata)
    env = {"RAX_BUILD_INFO": str(manifest), "RAX_NATIVE_DIR": str(native)}
    if agent:
        env["RAX_JAVA_AGENT"] = agent
    tasks = ["clean", "compileTestJava"]
    if tests:
        tasks.append("test")
    ghidra.gradle(*tasks, "buildExtension", env=env, log="build-extension")
    package = ghidra.EXTENSION / "dist" / version.filename(metadata)
    require(package.is_file(), "Gradle did not emit the expected extension")
    known = {binary: native / binary for binary in version.BINS}
    version.check_zip(
        package, metadata, known, packaged=ghidra.package_files(), process_env=process_env
    )
    with zipfile.ZipFile(package) as zipped:
        built = ghidra.EXTENSION / "build/libs/GhidraRAX.jar"
        require(zipped.read(version.JAR) == built.read_bytes(), "different JAR in extension")
    return package


def check_artifact(proof, revision, config):
    require(isinstance(proof, dict), "package-smoke: missing ZIP evidence")
    metadata = proof.get("build")
    require(
        isinstance(metadata, dict) and metadata.get("source_revision") == revision,
        "package-smoke: wrong build revision",
    )
    for name, expected in version.declaration(ROOT).items():
        require(
            metadata.get(name) == expected and type(metadata[name]) is type(expected),
            f"package-smoke: wrong {name}",
        )
    require(
        metadata.get("target") == version.TARGET
        and metadata.get("ghidra_version")
        == toml(ROOT / "ci/toolchains.toml")["hosts"]["official"]["ghidra"]
        and isinstance(metadata.get("build_id"), str)
        and re.fullmatch("[a-zA-Z0-9-]+", metadata["build_id"]),
        "package-smoke: incomplete build identity",
    )
    require(
        proof.get("filename") == version.filename(metadata), "package-smoke: ZIP filename mismatch"
    )
    digest = proof.get("sha256")
    require(
        isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
        "package-smoke: missing digest",
    )
    expected = {f"{host}.{backend}": digest for host in hosts(config) for backend in BACKENDS}
    require(proof.get("installations") == expected, "package-smoke: ZIP or host set changed")


def execute(revision):
    config = toml(ROOT / "ci/stage.toml")
    metadata = info(revision)
    env = dict(os.environ, **rust_env(metadata))
    run(
        [
            "cargo",
            "build",
            "-p",
            "rax-worker",
            "-p",
            "rax-ui",
            "--locked",
            "--offline",
            "--release",
        ],
        env=env,
        timeout=2700,
    )
    native = Path(env.get("CARGO_TARGET_DIR", ROOT / "target")) / "release"
    package = assemble(metadata, native)
    digest = sha256(package)
    installations = {}
    counts = {"zip": 1}
    for host in hosts(config):
        for backend in BACKENDS:
            label = host + "." + backend
            counts[label] = ghidra.installed(package, host, backend)
            require(sha256(package) == digest, f"{label}: extension changed")
            installations[label] = digest
    proof = {
        "build": metadata,
        "filename": package.name,
        "sha256": digest,
        "installations": installations,
    }
    check_artifact(proof, revision, config)
    write_json(REPORTS / "extension.json", proof)
    return counts, proof
