"""Collect Rust package notices from the exact, locked Linux build inputs."""

import hashlib
import json
import re
import tarfile
import tomllib
from pathlib import Path, PurePosixPath

from .common import REPORTS, ROOT, require, run, sha256, toml
from .relink import component_closure

SUPPLEMENTS = ROOT / "licenses/cargo"
FILE = re.compile(r"^(?:licen[cs]e|copying|copyright|notices?|authors)(?:[-.].*)?$", re.IGNORECASE)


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
        if not docs and manifest["name"] == "pathfinder_geometry":
            body = crate.extractfile(f"{package}/src/lib.rs").read()
            docs["src/lib.rs (file header)"] = body.split(b"\n//!")[0]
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
        case "source-header":
            require(
                name == "pathfinder_geometry"
                and b"The Pathfinder Project Developers" in files["src/lib.rs (file header)"],
                "missing Pathfinder attribution",
            )
            return "Published source header only. Review before distribution."
        case "manifest-only":
            require(name == "seahash" and manifest["license"] == "MIT", "unknown notice gap")
            # The archive and repository have no separate license file at this revision.
            files["Standard MIT grant (project license body, no substituted attribution)"] = (
                (ROOT / "LICENSE").read_bytes().split(b"\n\n", 2)[2]
            )
            return "Cargo metadata only. Upstream copyright notice requires separate review."
        case _:
            raise ValueError("unknown notice origin")
    return "Additional notice from the recorded upstream revision."


def render():
    targets = {name: component_closure(name) for name in ("rax-worker", "rax-ui")}
    desired = set.union(*targets.values())
    locked = {(p["name"], p["version"]): p for p in toml(ROOT / "Cargo.lock")["package"]}
    config = toml(ROOT / "ci/cargo-notices.toml")
    metadata = json.loads(run(["cargo", "rax-metadata", "--offline"]))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    used = set()
    documents = {}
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
            ]
        )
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
    content = ["\n".join(index).encode()]
    for digest, text in sorted(documents.items()):
        content.extend([f"\n\n--- SHA-256 {digest} ---\n".encode(), text])
    output = REPORTS / "cargo.txt"
    output.write_bytes(b"".join(content))
    print(
        f"Checked Rust notices for {len(desired)} packages including the workspace, {len(documents)} distinct texts"
    )
    return output
