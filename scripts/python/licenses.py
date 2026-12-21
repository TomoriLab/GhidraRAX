"""Validate upstream provenance. Local operation ports do not authorize binary distribution."""

import hashlib
import re
from datetime import date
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
        "unexpected pre-release distribution",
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
            item["status"] == ("ported" if name == "qemu" else "local-verification")
            and item["module"] == "rax-core",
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

    qemu = data["ports"]["qemu"]
    for key in (
        "destination",
        "ranges",
        "modified",
        "inputs",
        "tests",
        "distribution",
        "ranges_sha256",
        "ported_sha256",
    ):
        require(qemu.get(key), f"QEMU port missing {key}")
    require(
        qemu["destination"] == "crates/rax-core/src/domain/instruction/qemu.rs"
        and qemu["tests"] == "crates/rax-core/tests/bitwise.rs"
        and qemu["usage"] == "source-port"
        and qemu["distribution"] == "blocked",
        "QEMU target or distribution mismatch",
    )
    require(
        set(qemu["functions"])
        == {"fold_and", "fold_or", "fold_xor", "fold_xx_to_i", "args_are_copies", "ts_are_copies"},
        "QEMU upstream functions missing",
    )
    date.fromisoformat(qemu["modified"])
    evidence = data["review"]["x86"]
    donor = data["ports"]["unicorn"]
    require(
        evidence["worker_link"] is True
        and evidence["distribution"] is False
        and evidence["reviewer"] == "project-user"
        and evidence["scope"] == "local-verification"
        and evidence["links"] == ["rax-core", "rax-application", "rax-worker"]
        and evidence["separate"] == ["GhidraRAX.jar", "Ghidra", "rax-ui"]
        and evidence["decision"]
        and evidence["reviewed_at"]
        and (ROOT / evidence["notice"]).is_file()
        and donor["usage"] == "source-port-static-rax-worker",
        "unapproved x86 linkage",
    )
    require(
        evidence["basis"] == donor["review_basis"]
        and evidence["revision"] == donor["revision"]
        and evidence["ranges"] == ["42-54", "82-94"],
        "unverified x86 donor",
    )
    for path, digest in [
        ("path", "source_sha256"),
        ("license", "license_sha256"),
        ("original_license", "original_license_sha256"),
    ]:
        require(
            sha256(ROOT / evidence[path]) == evidence[digest], "unverified x86 license or source"
        )
    require((ROOT / evidence["test"]).is_file(), "missing independent x86 oracle")


def check_qemu_port(record, original, port):
    notice = original.partition("*/")[0] + "*/"
    require(
        record["notice"] in notice and port.startswith(notice),
        "QEMU copyright and MIT notice missing",
    )
    require(
        record["revision"] in port and record["modified"] in port,
        "QEMU adaptation metadata mismatch",
    )
    source = original.splitlines(keepends=True)
    named = {"ts_are_copies": "args_are_copies"}
    for name in record["functions"]:
        require(
            re.search(r"^fn " + re.escape(named.get(name, name)) + r"\(", port, re.MULTILINE),
            f"{name} not mapped to Rust",
        )
    previous = 0
    reviewed = hashlib.sha256()
    for span in record["ranges"]:
        require(re.fullmatch(r"[0-9]+-[0-9]+", span), "invalid QEMU range")
        start, end = map(int, span.split("-"))
        require(previous < start <= end <= len(source), f"invalid QEMU line range {span}")
        reviewed.update("".join(source[start - 1 : end]).encode())
        previous = end
    require(
        reviewed.hexdigest() == record["ranges_sha256"],
        "QEMU source ranges differ from reviewed fragments",
    )
    require((ROOT / record["tests"]).is_file(), "QEMU port tests absent")
    require(
        hashlib.sha256(port.encode()).hexdigest() == record["ported_sha256"],
        "QEMU port changed without updating provenance",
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
        if name == "unicorn":
            review = data["review"]["x86"]
            code = (ROOT / review["path"]).read_text()
            require(
                code.startswith(text[: text.index("*/") + 2])
                and item["revision"] in code
                and review["modified"] in code,
                "x86 donor notice or history missing",
            )
        if name == "qemu":
            check_qemu_port(item, text, (ROOT / item["destination"]).read_bytes().decode())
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
