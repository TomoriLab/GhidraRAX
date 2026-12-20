"""Validate upstream provenance. No stage-zero record can authorize shipping code."""

import re
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import ROOT, TOOLS, require, run, sha256, toml

BASIS = {
    "qemu": ("MIT", "MIT", "tcg/optimize.c"),
    "unicorn": ("LGPL-2.0-or-later", "LGPL-2.1-or-later", "qemu/target/i386/cc_helper_template.h"),
}


def check_manifest(data):
    require(set(data.get("ports", {})) == set(BASIS), "missing or extra planned port")
    dist = data["distribution"]
    require(
        dist
        == {
            "zip": [],
            "separate": [],
            "test_only": ["capstone", "unicorn", "qemu"],
            "external_host": ["ghidra"],
        },
        "unexpected stage-zero distribution",
    )
    require(
        set(data["reference"]) == set(dist["test_only"] + dist["external_host"]),
        "unknown reference component",
    )
    for name, item in data["ports"].items():
        for field in (
            "version",
            "repo",
            "revision",
            "source",
            "sha256",
            "functions",
            "notice",
            "upstream_license",
            "review_basis",
            "module",
            "usage",
            "status",
        ):
            require(item.get(field), f"{name}: absent {field}")
        require(
            item["status"] == "pending" and item["module"] == "rax-core",
            f"{name}: unresolved approval",
        )
        require(
            (item["upstream_license"], item["review_basis"], item["source"]) == BASIS[name],
            f"{name}: wrong license basis",
        )
        require(
            re.fullmatch(r"[a-f0-9]{40}", item["revision"])
            and re.fullmatch(r"[a-f0-9]{64}", item["sha256"]),
            f"{name}: invalid revision or digest",
        )
        require(item["version"] == data["reference"][name]["version"], f"{name}: version mismatch")
        require(
            item["repo"]
            == "https://github.com/"
            + ("qemu/qemu" if name == "qemu" else "unicorn-engine/unicorn"),
            "unknown repository",
        )


def check_sources(*, download=False):
    data = toml(ROOT / "ci/third-party.toml")
    check_manifest(data)
    tools = toml(ROOT / "ci/toolchains.toml")
    for name in data["distribution"]["test_only"]:
        require(
            data["reference"][name]["version"] == tools["reference"][name],
            f"{name}: toolchain mismatch",
        )
    require(
        data["reference"]["ghidra"]["version"] == tools["hosts"]["official"]["ghidra"],
        "host mismatch",
    )
    sources = TOOLS / "upstream"
    if download:
        sources.mkdir(parents=True, exist_ok=True)
    for name, item in data["ports"].items():
        path = sources / item["sha256"]
        if not path.exists() and download:
            with TemporaryDirectory(dir=sources) as tmp:
                file = Path(tmp) / "upstream"
                url = (
                    item["repo"].replace("github.com/", "raw.githubusercontent.com/")
                    + "/"
                    + item["revision"]
                    + "/"
                    + item["source"]
                )
                run(
                    [
                        "curl",
                        "-fsSL",
                        "--retry",
                        "2",
                        "--max-time",
                        "30",
                        "--proto",
                        "=https",
                        "-o",
                        file,
                        url,
                    ]
                )
                require(sha256(file) == item["sha256"], f"{name}: upstream checksum mismatch")
                file.replace(path)
        require(
            path.is_file() and sha256(path) == item["sha256"],
            f"{name}: missing or corrupt original, run scripts/sh/bootstrap.sh license-check",
        )
        text = path.read_text()
        for token in (item["notice"], *item["functions"]):
            require(token in text, f"{name}: original lacks {token}")
        print(
            f"{name} {item['revision']} {item['review_basis']} verified, not approved for distribution"
        )
    return len(data["ports"])


def check_fixture(record, revision, build):
    """Exercise the approval schema only, not the future binary relink."""
    expected = {
        "approval": "fixture-reviewed",
        "license": "LGPL-2.1-or-later",
        "scope": "worker-static",
        "modules": ["rax-core", "rax-worker"],
        "source_revision": revision,
        "build_id": build,
    }
    for key, value in expected.items():
        require(record.get(key) == value, f"mismatch: {key}")
    for key in (
        "notice",
        "license_text",
        "change_log",
        "headers",
        "link_map",
        "source",
        "relink_inputs",
        "build_install",
        "modification_rights",
        "relink_passed",
    ):
        require(record.get(key) is True, f"missing evidence: {key}")
