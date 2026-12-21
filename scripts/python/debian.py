"""Run Debian installation checks where the runner has no Debian Ghidra profile."""

import shutil
import tempfile
from pathlib import Path

from .common import REPORTS, ROOT, TOOLS, CheckError, require, run, sha256, toml
from .ghidra import installed


def packages(config):
    target = TOOLS / "debian"
    target.mkdir(parents=True, exist_ok=True)
    for filename, digest in config["archives"].items():
        path = target / filename
        if not path.exists():
            origin = (
                "https://deb.debian.org/debian/pool/main/o/openjdk-29/"
                if filename.startswith("openjdk-")
                else "https://repo.tomori.dev/pool/main/g/ghidra/"
            )
            with tempfile.TemporaryDirectory(dir=target) as folder:
                part = Path(folder) / "part"
                run(
                    [
                        "curl",
                        "-fsSL",
                        "--proto",
                        "=https",
                        "--proto-redir",
                        "=https",
                        "--retry",
                        "3",
                        "--retry-all-errors",
                        "--retry-delay",
                        "10",
                        "--max-time",
                        "300",
                        "-A",
                        "GhidraRAX-CI/0.1.0-dev (https://github.com/TomoriLab/GhidraRAX)",
                        "-o",
                        part,
                        origin + filename,
                    ],
                    timeout=960,
                )
                require(sha256(part) == digest, f"Debian download checksum mismatch {filename}")
                part.replace(path)
        require(sha256(path) == digest, f"Debian package checksum mismatch {filename}")
    require(
        {p.name for p in target.glob("*.deb")} == config["archives"].keys(),
        "unregistered Debian package",
    )
    return target


def container(archive):
    config = toml(ROOT / "ci/toolchains.toml")["hosts"]["debian"]
    directory = packages(config)
    with tempfile.TemporaryDirectory(prefix="ghidrarax-debian-") as tmp:
        work = Path(tmp)
        for name in ("common", "displays", "ghidra", "debian", "__init__"):
            file = Path("scripts/python") / (name + ".py")
            (work / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / file, work / file)
        for file in (
            "ci/toolchains.toml",
            "scripts/sh/test-debian.sh",
            "tests/fixtures/process/aarch64-hello.hex",
        ):
            (work / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / file, work / file)
        classes = Path("extension/build/classes/java/test")
        (work / classes).mkdir(parents=True)
        for source in (ROOT / classes).glob("HostSmoke*.class"):
            shutil.copy2(source, work / classes)
        shutil.copyfile(archive, work / "verified.zip")
        digest = sha256(archive)
        log = REPORTS / "debian-host.log"
        try:
            result = run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--env",
                    "RAX_TEST_CONTAINER=1",
                    "--volume",
                    f"{directory}:/packages:ro",
                    "--volume",
                    f"{work}:/input:ro",
                    config["image"],
                    "sh",
                    "/input/scripts/sh/test-debian.sh",
                ],
                timeout=1800,
            )
        except CheckError as error:
            log.write_text(str(error))
            raise CheckError("Debian container check failed\n" + str(error)[-2000:]) from error
        log.write_text(result)
        for backend in ("X11", "Wayland"):
            require(f"verified {backend} {digest}" in result, "missing Debian profile evidence")
        return {"debian.X11": 1, "debian.Wayland": 1}


if __name__ == "__main__":
    for name in ("X11", "Wayland"):
        try:
            installed(ROOT / "verified.zip", "debian", name)
        finally:
            for path in sorted(REPORTS.glob("*.log")):
                print(path.name, path.read_text()[-1800:])
        print("verified", name, sha256(ROOT / "verified.zip"), flush=True)
