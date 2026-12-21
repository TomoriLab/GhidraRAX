"""Shared paths and diagnostics for local and hosted checks."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / ".ci-tools"
CARGO = ROOT / ".cargo" / "local"
REPORTS = Path(os.environ.get("RAX_REPORT_DIR", ROOT / ".ci-results"))
JDK = TOOLS / "java" / "bin"
NODE = ROOT / "scripts" / "js" / "node_modules" / ".bin"
IGNORED = {
    ".git",
    ".ci-tools",
    ".ci-results",
    ".venv",
    ".ruff_cache",
    "__pycache__",
    "node_modules",
    "target",
    ".gradle",
}


class CheckError(Exception):
    """A failed invariant, with a message suitable for CI logs."""


def require(condition: object, reason: str) -> None:
    if not condition:
        raise CheckError(reason)


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def toml(path: Path) -> dict:
    with path.open("rb") as file:
        return tomllib.load(file)


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def files(root: Path) -> list[Path]:
    found = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in IGNORED
            and Path(folder) / name
            not in {
                root / ".cargo/local",
                root / "extension/build",
                root / "extension/dist",
                root / "extension/lib",
            }
        )
        for name in sorted(names):
            path = Path(folder) / name
            found.append(path.relative_to(root))
    return found


def run(args, cwd=ROOT, *, env=None, timeout=180, input_text=None, expected=0) -> str:
    command = list(map(str, args))
    try:
        done = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            input=input_text,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckError(f"{command[0]}: {error}") from error
    require(
        done.returncode == expected,
        f"{' '.join(command)} exited {done.returncode}, expected {expected}\n{done.stdout}",
    )
    return done.stdout


def host() -> None:
    require(
        (platform.system(), platform.machine()) == ("Linux", "x86_64"),
        "verification requires Linux x86-64",
    )
