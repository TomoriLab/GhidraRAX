"""Validate source and package identity without running downloaded ZIP members."""

import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .common import JDK, ROOT, require, run, toml

BASE = "GhidraRAX/"
JAR = BASE + "lib/GhidraRAX.jar"
INFO = BASE + "data/build-info.json"
PROP = BASE + "extension.properties"
TARGET = "linux_x86_64"
BINS = {name: BASE + "os/" + TARGET + "/" + name for name in ("rax-worker", "rax-ui")}
SEMVER = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
FIELDS = {
    "Implementation-Version": "product_version",
    "Rax-Source-Revision": "source_revision",
    "Rax-Build-Id": "build_id",
    "Rax-Target": "target",
    "Rax-Protocol-Version": "protocol_version",
}


def release_order(tag):
    match = re.fullmatch("v" + SEMVER + r"(?:-rc\.([1-9][0-9]*))?", tag)
    require(match, f"invalid release tag: {tag!r}")
    major, minor, patch, rc = match.groups()
    return int(major), int(minor), int(patch), rc is None, int(rc or "0")


def check_tag(tag, product, previous):
    order = release_order(tag)
    require(tag == "v" + product, "tag does not match product_version")
    for prior in previous:
        require(order > release_order(prior), f"{tag} must follow {prior}")


def declaration(root):
    spec = toml(root / "Cargo.toml")["workspace"]
    v = spec["package"]["version"]
    require(re.fullmatch(SEMVER + r"(?:-dev|-rc\.[1-9][0-9]*)?", v), "unsupported product_version")
    meta = spec["metadata"]["ghidrarax"]
    require(
        set(meta) == {"protocol_version", "schema_version"}, "unexpected workspace metadata keys"
    )
    for key in ("protocol_version", "schema_version"):
        require(type(meta.get(key)) is int and meta[key] > 0, key + " must be positive")
    return {"product_version": v, **meta}


def workspace(root, *, metadata=None):
    declared = declaration(root)
    v = declared["product_version"]
    # --no-deps skips lockfile resolution. Only members inherit the product version.
    data = metadata
    if data is None:
        data = json.loads(run(["cargo", "rax-metadata", "--offline"], root))
    members = set(data["workspace_members"])
    require(members, "no workspace packages")
    for crate in data["packages"]:
        if crate["id"] not in members:
            continue
        version = toml(Path(crate["manifest_path"]))["package"]["version"]
        require(version == {"workspace": True}, crate["name"] + " must inherit version")
        require(crate["version"] == v, crate["name"] + " package version mismatch")
    if not v.endswith("-dev"):
        notes = (root / "CHANGELOG.md").read_text()
        require(
            re.search(r"^## \[?" + re.escape(v) + r"\]?(?: |$)", notes, re.MULTILINE),
            "version absent in CHANGELOG",
        )
    return declared


def filename(info):
    return (
        f"GhidraRAX-{info['product_version']}-ghidra{info['ghidra_version']}-{info['target']}.zip"
    )


def check_zip(path, expected, known, *, packaged=None, process_env=None):
    require(path.name == filename(expected), "ZIP filename mismatch")
    require(
        expected["target"] == TARGET
        and re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", expected["source_revision"]),
        "bad build identity",
    )
    with zipfile.ZipFile(path) as z:
        seen = set()
        required = {JAR, INFO, PROP, *BINS.values()}
        if packaged is not None:
            required.update(packaged)

        for member in z.infolist():
            name = member.filename
            p = PurePosixPath(name)
            require(
                name.startswith(BASE)
                and ".." not in p.parts
                and "\\" not in name
                and str(p) == name.rstrip("/"),
                "invalid ZIP path " + name,
            )
            require(
                name not in seen and (name == BASE or str(p.parent) + "/" in seen),
                "duplicate or unordered ZIP entry " + name,
            )
            require(member.file_size <= 100 * 1024 * 1024, "oversize member " + name)
            mode = member.external_attr >> 16
            require(not stat.S_ISLNK(mode), "symlink " + name)
            if not member.is_dir():
                require(name in required, "unexpected file " + name)
                if name in BINS.values():
                    require(stat.S_IMODE(mode) == 0o755, "executable mode " + name)
            seen.add(name)
        require(required <= seen, "missing archive members " + str(required - seen))
        if packaged is not None:
            for entry, source in packaged.items():
                require(z.read(entry) == source.read_bytes(), f"archive source mismatch: {entry}")
        actual = json.loads(z.read(INFO))
        for key, value in expected.items():
            require(
                type(actual.get(key)) is type(value) and actual[key] == value,
                f"{key}: expected {value}, got {actual.get(key)}",
            )
        # Copy just the two validated entries. Never execute code from the archive.
        with TemporaryDirectory() as directory:
            tmp = Path(directory)
            prop = tmp / "extension.properties"
            jar = tmp / "extension.jar"
            prop.write_bytes(z.read(PROP))
            jar.write_bytes(z.read(JAR))
            fields = [v for k, f in FIELDS.items() for v in (k, str(expected[f]))]
            run(
                [
                    JDK / "java",
                    "--source",
                    "25",
                    ROOT / "scripts/java/ArchiveMetadata.java",
                    prop,
                    jar,
                    expected["ghidra_version"],
                    *fields,
                ],
                cwd=tmp,
            )
        for binary, member in BINS.items():
            # Execute only a locally built binary after comparing every byte.
            exe = known[binary]
            require(z.read(member) == exe.read_bytes(), "binary content " + binary)
            require(
                run([exe, "--version"], env=process_env).strip()
                == binary + " " + expected["product_version"],
                "version " + binary,
            )
            require(
                json.loads(run([exe, "--build-info"], env=process_env)) == expected,
                "build metadata " + binary,
            )


def example_info():
    return {
        "product_version": "0.1.0-dev",
        "ghidra_version": "12.2",
        "protocol_version": 1,
        "schema_version": 1,
        "source_revision": "a" * 40,
        "build_id": "test-1",
        "target": TARGET,
    }


def build_examples(root, info):
    source = root / "fixture.rs"
    source.write_text("""fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--version") => println!("{} {}", env!("APP"), env!("VERSION")),
        Some("--build-info") => println!("{}", env!("BUILD_INFO")),
        _ => std::process::exit(2),
    }
}
""")
    import os

    paths = {}
    for app in BINS:
        exe = root / app
        run(
            ["rustc", "--edition=2024", "-Dwarnings", source, "-o", exe],
            root,
            env=dict(
                os.environ, APP=app, VERSION=info["product_version"], BUILD_INFO=json.dumps(info)
            ),
        )
        paths[app] = exe
    manifest = root / "MANIFEST.MF"
    manifest.write_text(
        "Manifest-Version: 1.0\n" + "".join(f"{k}: {info[f]}\n" for k, f in FIELDS.items()) + "\n"
    )
    (root / "Stub.java").write_text("public final class Stub {}\n")
    run([JDK / "javac", "--release", "25", "Stub.java"], root)
    paths["jar"] = root / "GhidraRAX.jar"
    run(
        [JDK / "jar", "--create", "--file", paths["jar"], "--manifest", manifest, "Stub.class"],
        root,
    )
    return paths


def fixture_zip(root, info, paths):
    path = root / filename(info)
    with zipfile.ZipFile(path, "w") as z:
        for folder in (
            BASE,
            BASE + "data/",
            BASE + "lib/",
            BASE + "os/",
            BASE + "os/" + TARGET + "/",
        ):
            z.mkdir(folder)
        z.writestr(INFO, json.dumps(info))
        z.writestr(PROP, "version=" + info["ghidra_version"] + "\n")
        z.write(paths["jar"], JAR)
        for name, member in BINS.items():
            item = zipfile.ZipInfo(member)
            item.external_attr = (stat.S_IFREG | 0o755) << 16
            z.writestr(item, paths[name].read_bytes())
    return path
