"""Install only the stage-specific, checksum-locked development tools."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from .common import CARGO, ROOT, TOOLS, CheckError, host, require, run, sha256, toml

CONFIG = toml(ROOT / "ci/toolchains.toml")
RUST = toml(ROOT / ".cargo/ci.toml")
STABLE = toml(ROOT / "rust-toolchain.toml")["toolchain"]
HOST = CONFIG["hosts"]["official"]
PACKAGES = (
    CONFIG["tools"] | RUST["tools"] | {"ghidra": {"url": HOST["archive"], "sha256": HOST["sha256"]}}
)


def package(key):
    return (
        (CARGO if key == "cargo-llvm-cov" else TOOLS)
        / "downloads"
        / Path(urlsplit(PACKAGES[key]["url"]).path).name
    )


def checked(key):
    path = package(key)
    require(
        path.is_file() and sha256(path) == PACKAGES[key]["sha256"],
        f"missing or corrupt {key}, run scripts/sh/bootstrap.sh",
    )
    return path


def install(key):
    path = package(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with TemporaryDirectory(dir=path.parent) as temp:
            tmp = Path(temp) / "download"
            run(
                [
                    "curl",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "-fsSL",
                    "--max-time",
                    "240",
                    "--retry",
                    "2",
                    "-o",
                    tmp,
                    PACKAGES[key]["url"],
                ],
                timeout=750,
            )
            require(sha256(tmp) == PACKAGES[key]["sha256"], f"checksum mismatch for {key}")
            tmp.replace(path)
    checked(key)
    if key == "qemu_user":
        run(["dpkg-deb", "--extract", path, TOOLS / "qemu"])
    if key == "ghidra":
        run(["unzip", "-q", "-o", path, "-d", TOOLS], timeout=480)
    if key == "jdk":
        dest = TOOLS / "java"
        dest.mkdir(exist_ok=True)
        run(["tar", "-xf", path, "--strip-components=1", "-C", dest])
    if key in ("shellcheck", "actionlint", "cargo-llvm-cov"):
        dest = (CARGO if key == "cargo-llvm-cov" else TOOLS) / "bin"
        dest.mkdir(exist_ok=True)
        member = (
            [key]
            if key != "shellcheck"
            else ["--strip-components=1", "shellcheck-v0.11.0/shellcheck"]
        )
        run(["tar", "-xf", path, "-C", dest, *member])
    print(f"verified {path.name}", flush=True)


def setup(group):
    host()
    require(sys.version_info >= (3, 13), "Python 3.13+ required")

    def needs(*jobs):
        return group == "all" or group in jobs

    if needs("semantic-checks"):
        install("qemu_user")
    if needs("license-check"):
        from .licenses import check_sources

        check_sources(download=True)
    if needs(
        "architecture",
        "verification-tests",
        "lint",
        "rust-tests",
        "coverage",
        "semantic-checks",
        "red-proof",
        "integration",
        "java-tests",
        "package-smoke",
    ):
        rust = STABLE["channel"]
        os.environ.update(RUSTUP_HOME=str(CARGO / "rustup"), CARGO_HOME=str(CARGO / "home"))
        cmd = [
            "rustup",
            "toolchain",
            "install",
            rust,
            "--profile",
            "minimal",
            "--component",
            ",".join(STABLE["components"]),
            "--no-self-update",
        ]
        subprocess.run(cmd, check=True)
        if group != "verification-tests":
            subprocess.run(["cargo", "fetch", "--locked"], check=True)
    if needs(
        "architecture",
        "verification-tests",
        "coverage",
        "lint",
        "package-smoke",
        "java-tests",
        "red-proof",
    ):
        install("jdk")
    if needs("architecture", "coverage", "lint", "package-smoke", "java-tests", "red-proof"):
        for item in ("ghidra", "junit", "annotations"):
            install(item)
        wrapper = ROOT / "extension/gradle/wrapper"
        require(
            f"distributionSha256Sum={CONFIG['versions']['gradle_sha256']}"
            in (wrapper / "gradle-wrapper.properties").read_text(),
            "Gradle wrapper checksum is not pinned",
        )
        jdk = TOOLS / "java"
        env = dict(os.environ, JAVA_HOME=str(jdk), GRADLE_USER_HOME=str(TOOLS / "gradle-cache"))
        run(["./gradlew", "--no-daemon", "--version"], ROOT / "extension", env=env, timeout=480)
    if needs("coverage", "lint", "java-tests", "red-proof"):
        install("checkstyle")
    if needs("lint", "verification-tests"):
        for name in ("actionlint", "shellcheck", "checkstyle"):
            install(name)
        require(
            run(["node", "--version"]).strip() == "v" + CONFIG["versions"]["node"],
            "wrong Node.js version",
        )
        subprocess.run(
            ["npm", "--prefix", "scripts/js", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
            check=True,
        )
    if needs("verification-tests", "coverage"):
        nightly = RUST["versions"]["nightly"]
        subprocess.run(
            [
                "rustup",
                "toolchain",
                "install",
                nightly,
                "--profile",
                "minimal",
                "--component",
                "llvm-tools-preview",
                "--no-self-update",
            ],
            check=True,
        )
        install("cargo-llvm-cov")
    if needs("verification-tests", "coverage"):
        for name in ("jacoco_agent", "jacoco_cli"):
            install(name)
    if needs("verification-tests"):
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(TOOLS / "browsers")
        subprocess.run(
            [
                "scripts/js/node_modules/.bin/playwright-core",
                "install",
                "--only-shell",
                "chromium",
                "firefox",
                "webkit",
            ],
            check=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "group",
        nargs="?",
        default="all",
        choices=[
            "all",
            "license-check",
            "architecture",
            "lint",
            "semantic-checks",
            "rust-tests",
            "coverage",
            "red-proof",
            "integration",
            "java-tests",
            "package-smoke",
            "verification-tests",
        ],
    )
    try:
        setup(parser.parse_args().group)
    except (OSError, CheckError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
