"""Collect Rust package notices from the exact, locked Linux build inputs."""

import hashlib
import json
import os
import re
import shutil
import tarfile
import tomllib
from pathlib import Path, PurePosixPath

from .common import REPORTS, ROOT, require, run, sha256, toml
from .relink import component_closure

SUPPLEMENTS = ROOT / "licenses/cargo"
FILE = re.compile(
    r"^(?:(?:unlicen[cs]e|licen[cs]e|copying|copyright|notices?|authors|ftl|ofl)(?:[-.].*)?"
    r"|.+[_.-]licen[cs]e(?:[.-].*)?)$",
    re.IGNORECASE,
)
MPL_SOURCE = "option-ext-0.2.0.crate"
# The bundled FreeType sources point to additional notices in READMEs and C headers.
FREETYPE_NOTICES = {
    "freetype2/src/bdf/README": 0,
    "freetype2/src/pcf/README": 0,
    "freetype2/src/base/fthash.c": 2,
    "freetype2/include/freetype/internal/fthash.h": 2,
    "freetype2/src/autofit/ft-hb.c": 1,
    "freetype2/src/autofit/ft-hb.h": 1,
    "freetype2/src/gzip/zlib.h": 1,
    "freetype2/docs/GPLv2.TXT": 0,
}


def read_archive(archive, package, expected):
    """Read the archive directly so edits to the local source cache cannot replace attributions."""
    require(archive.is_file() and sha256(archive) == expected, f"{package}: changed Cargo archive")
    docs = {}
    with tarfile.open(archive, "r:gz") as crate:
        for member in crate:
            if not member.isfile():
                continue
            path = PurePosixPath(member.name)
            require(path.parts[0] == package and ".." not in path.parts, "unexpected crate path")
            key = path.relative_to(package).as_posix()
            if key in {"Cargo.toml", ".cargo_vcs_info.json"} or FILE.fullmatch(path.name):
                require(key not in docs, f"{package}: duplicate {key}")
                docs[key] = crate.extractfile(member).read()
        manifest = tomllib.loads(docs.pop("Cargo.toml").decode())["package"]
        revision = json.loads(docs.pop(".cargo_vcs_info.json", b"{}")).get("git", {}).get("sha1")
        if manifest["name"] == "pathfinder_geometry":
            for member in crate.getmembers():
                if member.name.startswith(f"{package}/src/") and member.name.endswith(".rs"):
                    body = crate.extractfile(member).read()
                    header = body.split(b"\n\n", 1)[0]
                    require(
                        b"The Pathfinder Project Developers" in header,
                        "missing Pathfinder attribution",
                    )
                    docs[member.name.removeprefix(package + "/") + " (file header)"] = header
        if manifest["name"] == "freetype-sys":
            for name, comments in FREETYPE_NOTICES.items():
                raw = crate.extractfile(f"{package}/{name}").read()
                if comments:
                    parts = raw.split(b"*/", comments)
                    require(len(parts) > comments, f"FreeType: missing notice in {name}")
                    docs[name + " (file header)"] = b"*/".join(parts[:-1]) + b"*/"
                else:
                    docs[name] = raw
    return manifest, revision, docs


def supplement(config, manifest, revision, files):
    name = manifest["name"]
    record = config["packages"][name]
    require(
        manifest["version"] == record["version"] and record["revision"] == revision,
        f"{name}: changed source of additional notice",
    )
    match record["basis"]:
        case "upstream":
            for filename in record["files"]:
                path = SUPPLEMENTS / filename
                require(
                    Path(filename).name == filename
                    and path.is_file()
                    and not path.is_symlink()
                    and sha256(path) == config["checksums"][filename],
                    f"{name}: missing or modified upstream notice",
                )
                project = manifest["repository"].rsplit("/", 1)[-1]
                source = filename.removeprefix(project + "-").removesuffix(".txt")
                link = f"{manifest['repository']}/blob/{revision}/{source}"
                files[link] = path.read_bytes()
        case "debian-copyright":
            filename = record["file"]
            path = SUPPLEMENTS / filename
            require(
                filename == name + "-debian-copyright.txt"
                and path.is_file()
                and not path.is_symlink()
                and sha256(path) == config["checksums"][filename],
                f"{name}: changed Debian notice",
            )
            files["Debian copyright metadata for " + name] = path.read_bytes()
            return f"Supplement from {record['deb_url']} (package SHA-256 {record['deb_sha256']})."
        case _:
            raise ValueError("unknown notice origin")
    return "Additional notice from the recorded upstream revision."


def copy_runtime(process_env):
    # Coverage and uninstrumented packages can be built by different Rust toolchains.
    sysroot = Path(run(["rustc", "--print", "sysroot"], env=process_env).strip())
    copyright_file = sysroot / "share/doc/rust/COPYRIGHT-library.html"
    approved = toml(ROOT / "ci/third-party.toml")["rust_library"]["reports"]
    toolchain = (os.environ if process_env is None else process_env).get("RUSTUP_TOOLCHAIN")
    require(
        copyright_file.is_file() and sha256(copyright_file) == approved.get(toolchain),
        "unverified Rust standard library copyright report",
    )
    shutil.copyfile(copyright_file, REPORTS / "COPYRIGHT-library.html")


def render(*, process_env=None):
    REPORTS.mkdir(parents=True, exist_ok=True)
    copy_runtime(process_env)
    targets = {name: component_closure(name) for name in ("rax-worker", "rax-ui")}
    desired = set.union(*targets.values())
    locked = {(p["name"], p["version"]): p for p in toml(ROOT / "Cargo.lock")["package"]}
    config = toml(ROOT / "ci/cargo-notices.toml")
    metadata = json.loads(run(["cargo", "rax-metadata", "--offline"]))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    used = set()
    documents = {}
    supplied_sources = set()
    index = [
        "Rust build inputs for Linux x86-64",
        "Includes normal and build dependencies. Package declarations are reproduced as recorded.",
        "The index identifies unique notice texts below by SHA-256. Publication is blocked.",
    ]
    for ident in sorted(desired):
        name, version = ident
        entry = packages[ident]
        if not entry["source"]:
            require(name.startswith("rax-"), f"{name}: unexpected path dependency")
            continue
        package = f"{name}-{version}"
        require(
            entry["source"] == "registry+https://github.com/rust-lang/crates.io-index",
            f"{package}: unsupported package source",
        )
        root = Path(entry["manifest_path"]).parent
        archive = root.parents[2] / "cache" / root.parent.name / (package + ".crate")
        expected = locked[ident]["checksum"]
        manifest, revision, files = read_archive(archive, package, expected)
        require((manifest["name"], manifest["version"]) == ident, "notice package mismatch")
        users = ", ".join(app for app, keys in targets.items() if ident in keys)
        index.extend(
            [
                "",
                f"{name} {version}   [{users}]",
                "Cargo license: " + manifest["license"],
                "Archive SHA-256: " + expected,
                f"https://crates.io/crates/{name}/{version}",
                f"Source: https://static.crates.io/crates/{name}/{package}.crate",
            ]
        )
        if "MPL-2.0" in manifest["license"]:
            require(archive.name == MPL_SOURCE, f"{name}: review new MPL source obligations")
            shutil.copyfile(archive, REPORTS / MPL_SOURCE)
            require(sha256(REPORTS / MPL_SOURCE) == expected, "changed MPL source archive")
            supplied_sources.add(archive.name)
            index.append("MPL-2.0 source supplied unmodified in licenses/mpl/" + archive.name)
        if config["packages"].get(name, {}).get("version") == version:
            used.add(name)
            index.append(supplement(config, manifest, revision, files))
            index.append(f"{manifest['repository']}  {revision}")
        require(files, f"{name}: no license text or reviewed reference")
        for source, text in sorted(files.items()):
            require(text.strip() and b"\x00" not in text, f"empty or binary notice in {name}")
            digest = hashlib.sha256(text).hexdigest()
            documents[digest] = text
            index.append(f"{digest}  {source}")
    require(used == config["packages"].keys(), "stale Rust notice supplements")
    require(supplied_sources == {MPL_SOURCE}, "missing MPL source archive")
    content = ["\n".join(index).encode()]
    for digest, text in sorted(documents.items()):
        content.extend([f"\n\n--- SHA-256 {digest} ---\n".encode(), text])
    output = REPORTS / "cargo.txt"
    output.write_bytes(b"".join(content))
    print(
        f"Checked Rust notices for {len(desired)} packages including the workspace, {len(documents)} distinct texts"
    )
    return output
