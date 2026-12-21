"""Compare only the fixed, independently assembled fixtures under isolated QEMU user mode."""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import integration
from .bootstrap import CONFIG, checked
from .common import REPORTS, ROOT, TOOLS, require, run, sha256, toml, write_json
from .process_cases import ARCHES, CASES, elf

PROFILES = {
    "x86_64": ("qemu64", "x86:LE:64:default"),
    "aarch64": ("cortex-a53", "AARCH64:LE:64:v8A"),
}


def validate(arch, name, data):
    relative = f"tests/fixtures/process/{arch}-{name}.hex"
    path = ROOT / relative
    require(
        sha256(path) == toml(ROOT / "ci/stage.toml")["inputs"][relative], "unverified ELF fixture"
    )
    require(
        data == elf(arch, name) == bytes.fromhex(path.read_text()),
        "ELF differs from reviewed bytes",
    )
    return hashlib.sha256(data).hexdigest()


def returns(stderr):
    rows = re.findall(
        rb"^\d+ (?:read|write)\([^\n]+\) = (-?\d+)(?: errno=(\d+))?", stderr, re.MULTILINE
    )
    return [-int(error) if error else int(value) for value, error in rows]


def command(reference, sample, cpu):
    arguments = ["/qemu", "-cpu", cpu, "-strace", "/sample"]
    if shutil.which("bwrap") and not os.environ.get("GITHUB_ACTIONS"):
        return [
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--clearenv",
            "--ro-bind",
            reference,
            "/qemu",
            "--ro-bind",
            sample,
            "/sample",
            "--",
            *arguments,
        ]
    return [
        "docker",
        "run",
        "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--network=none",
        "--pids-limit=32",
        "--memory=256m",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--volume",
        f"{reference}:/qemu:ro",
        "--volume",
        f"{sample}:/sample:ro",
        "--interactive",
        CONFIG["hosts"]["debian"]["image"],
        *arguments,
    ]


def start(call, arch, name):
    language = PROFILES[arch][1]
    data = elf(arch, name)
    digest = validate(arch, name, data)
    target = {
        "session": 1,
        "program": "synthetic",
        "revision": 1,
        "language": language,
        "space": "ram",
        "start": "0x0000000000400000",
        "end": "0x0000000000402000",
        "byte_order": "little",
        "address_bits": 64,
    }
    call("open", "snapshot", target=target, run=1)
    for offset in range(0, len(data), 256):
        call(
            "file_part",
            session=1,
            run=1,
            path="/app",
            digest=digest,
            size=len(data),
            offset=offset,
            bytes=data[offset : offset + 256].hex(),
        )
    call(
        "boot",
        "snapshot",
        session=1,
        run=1,
        program="/app",
        arguments=[],
        environment=[],
        seed="0x0000000000000007",
        limit=128 << 20,
        stdin=CASES[name][0].hex(),
    )
    return call("advance", "snapshot", key={"session": 1, "run": 1, "request": 1}, limit=10000)[
        "view"
    ]


def verify():
    checked("qemu_user")
    run(["cargo", "build", "--locked", "--offline", "-p", "rax-worker"], timeout=1200)
    folder = ROOT / "target/debug"
    records = []
    with tempfile.TemporaryDirectory(prefix="rax-samples-") as work:
        sample = Path(work) / "sample"
        for arch in ARCHES:
            cpu = PROFILES[arch][0]
            binary = TOOLS / "qemu/usr/bin" / f"qemu-{arch}"
            tool = CONFIG["reference"]
            require(sha256(binary) == tool["qemu_bins"][arch], "wrong QEMU executable")
            require(f"version {tool['qemu']} " in run([binary, "--version"]), "wrong QEMU version")
            for name, (stdin, stdout, exit_code, values) in CASES.items():
                data = elf(arch, name)
                digest = validate(arch, name, data)
                sample.unlink(missing_ok=True)
                sample.write_bytes(data)
                sample.chmod(0o555)
                expected = None
                for attempt in range(3):
                    reference = subprocess.run(
                        command(binary, sample, cpu),
                        input=stdin,
                        capture_output=True,
                        check=False,
                        timeout=120,
                    )
                    where = f"{arch} {name} run {attempt + 1}"
                    require(
                        (reference.stdout, reference.returncode, returns(reference.stderr))
                        == (stdout, exit_code, values),
                        f"{where}: unexpected reference result {reference.stderr[-300:]!r}",
                    )
                    with integration.session(folder, os.environ.copy(), "linux") as (_, call):
                        view = start(call, arch, name)
                    guest = view["process"]
                    results = [row["result"] for row in guest["calls"]]
                    require(
                        view["state"] == f"Exited({exit_code})"
                        and bytes.fromhex(guest["stdout"]) == stdout
                        and guest["stderr"] == ""
                        and guest["fault"] is None
                        and results == [*values, None]
                        and guest["modules"][0]["digest"] == digest,
                        f"{where}: guest output mismatch",
                    )
                    require(expected is None or view == expected, f"{where}: unstable guest trace")
                    expected = view
                    records.append(
                        {
                            "case": where,
                            "guest": arch,
                            "cpu": cpu,
                            "sha256": digest,
                            "stdout": stdout.hex(),
                            "exit_code": exit_code,
                            "returns": values,
                            "steps": view["confirmed"],
                        }
                    )
    write_json(REPORTS / "process-reference.json", records)
    print("QEMU differential runs", len(records))
    return len(records)


def display(folder, backend, extra=None):
    """Pin a guest syscall and navigate from the rendered Inspector under a private display."""
    from .displays import screen

    with (
        screen(backend) as env,
        integration.session(folder, env | (extra or {}), "process-" + backend) as (worker, call),
    ):
        view = start(call, "aarch64", "hello")
        row = view["process"]["calls"][0]
        selected = {"session": 1, "run": 1, "sequence": row["sequence"]}
        call("select", "snapshot", id=selected)
        call("show")
        event = integration.read(worker.stdout, 35)
        require(
            event == {"op": "presented", "backend": backend, "selected": selected, "confirmed": 9},
            "wrong guest row",
        )
        lookup = ["--name", "^GhidraRAX Inspector$"] if backend == "X11" else ["--class", "Weston"]
        window = run(["xdotool", "search", "--onlyvisible", *lookup], env=env).splitlines()[0]
        run(["xdotool", "windowfocus", "--sync", window, "key", "Return"], env=env, timeout=6)
        event = integration.read(worker.stdout, 5)
        require(
            event["op"] == "listing" and event["pc"] == row["pc"] and event["id"] == selected,
            "syscall did not navigate to its instruction",
        )
        call("follow", "snapshot")
        call("close")
        require(not integration.children(worker), "guest Inspector leaked")
        print(backend, "guest call", row["name"], row["sequence"], row["pc"])
        return 1
