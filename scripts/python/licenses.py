"""Validate upstream provenance. Local operation ports do not authorize binary distribution."""

import hashlib
import re
import shutil
import zipfile
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory

from .common import REPORTS, ROOT, TOOLS, require, run, sha256, toml

BASIS = {
    "qemu": ("MIT", "MIT", "tcg/optimize.c"),
    "unicorn": ("LGPL-2.0-or-later", "LGPL-2.1-or-later", "qemu/target/i386/cc_helper_template.h"),
}


# Both archives use the same public notice paths. Build-only tools stay in the repository.
PORT_HEADERS = {"qemu": "LICENSE", "unicorn": "HEADER"}
PORT_ROOT = Path("crates/rax-core/src/domain/instruction")
BUNDLED = (
    "qemu/LICENSE",
    "qemu/NOTICE.md",
    "unicorn/HEADER",
    "unicorn/NOTICE.md",
    "unicorn/COPYING.LESSER",
    "unicorn/COPYING.LIB-2.0",
    "unicorn/RELINK.md",
    "artwork/NOTICE.md",
    "artwork/GHIDRA-LICENSE",
    "artwork/EB-GARAMOND-OFL.txt",
    "uchu/NOTICE.md",
    "uchu/UNLICENSE",
    "mpl/option-ext-0.2.0.LICENSE",
    "freetype/FTL.TXT",
    "rust/COPYRIGHT",
    "rust/LICENSE-APACHE",
    "rust/LICENSE-MIT",
)


def bundle_files():
    return {
        "THIRD_PARTY_NOTICES": ROOT / "THIRD_PARTY_NOTICES",
        "licenses/LICENSE": ROOT / "LICENSE",
        "licenses/third-party.toml": ROOT / "ci/third-party.toml",
        "licenses/cargo.txt": REPORTS / "cargo.txt",
        "licenses/rust/COPYRIGHT-library.html": REPORTS / "COPYRIGHT-library.html",
        "licenses/mpl/option-ext-0.2.0.crate": REPORTS / "option-ext-0.2.0.crate",
        **{f"licenses/{name}": ROOT / "licenses" / name for name in BUNDLED},
        **{
            f"licenses/{name}/{name}.rs": ROOT / PORT_ROOT / (name + ".rs") for name in PORT_HEADERS
        },
    }


def copy_bundle(destination):
    for path, source in bundle_files().items():
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def check_bundle(archive, prefix):
    expected = {prefix + name: file for name, file in bundle_files().items()}
    entries = [
        name
        for name in archive.namelist()
        if not name.endswith("/")
        and (name == prefix + "THIRD_PARTY_NOTICES" or name.startswith(prefix + "licenses/"))
    ]
    require(
        len(entries) == len(expected) and set(entries) == expected.keys(),
        f"{prefix} missing, duplicate or unexpected license entry",
    )
    for name, file in expected.items():
        require(archive.read(name) == file.read_bytes(), f"license content mismatch: {name}")


def check_port_notice(name, record):
    header = f"licenses/{name}/{PORT_HEADERS[name]}"
    notice = f"licenses/{name}/NOTICE.md"
    require(
        record.get("header_file") == header and record.get("notice_file") == notice,
        f"{name}: unexpected standalone attribution paths",
    )
    for path in [header, notice]:
        require(
            (ROOT / path).is_file() and not (ROOT / path).is_symlink(), f"{name}: missing {path}"
        )
    require(
        sha256(ROOT / header) == record.get("header_sha256"), f"{name}: changed standalone notice"
    )
    text = (ROOT / notice).read_text(encoding="utf-8")
    for part in (
        record["revision"],
        record["review_basis"],
        record["notice"],
        *record["functions"],
    ):
        require(part in text, f"{name}: missing {part} in {notice}")


def compare_headers(name, record, original, port):
    header, marker, _ = original.partition("*/")
    require(marker and port.startswith(header + marker), f"{name}: missing upstream code notice")
    # Remove only the C comment delimiters and margin. Keep the attribution and grant intact.
    content = (
        "\n".join(row.removeprefix(" *").removeprefix(" ") for row in header.splitlines()[1:-1])
        + "\n"
    )
    require(
        (ROOT / record["header_file"]).read_bytes() == content.encode(),
        f"{name}: source and standalone notices differ",
    )
    require(
        f"// SPDX-License-Identifier: {record['review_basis']}\n" in port,
        f"{name}: wrong source license identifier",
    )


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

        check_port_notice(name, item)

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
        and evidence["ranges"]
        == [
            "42-60",
            "61-81",
            "82-102",
            "103-125",
            "126-138",
            "139-154",
            "155-170",
            "171-189",
            "190-206",
            "207-219",
        ],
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
    require(evidence["notice"] == donor["notice_file"], "inconsistent x86 notice")
    require((ROOT / evidence["test"]).is_file(), "missing independent x86 oracle")
    with zipfile.ZipFile(ROOT / "extension/gradle/wrapper/gradle-wrapper.jar") as wrapper:
        require(
            wrapper.read("META-INF/LICENSE") == (ROOT / "licenses/gradle/LICENSE").read_bytes(),
            "Gradle Wrapper license differs from its standalone copy",
        )
    references = (ROOT / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")
    for entry in BUNDLED:
        require(
            (ROOT / "licenses" / entry).is_file() and "licenses/" + entry in references,
            f"missing notice or index reference: {entry}",
        )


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
        compare_headers(
            name, item, text, (ROOT / PORT_ROOT / (name + ".rs")).read_text(encoding="utf-8")
        )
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
