"""Exercise process failures in disposable directories using reviewed synthetic packets."""

import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from .common import REPORTS, ROOT, require, run
from .displays import screen
from .integration import children, read, seed, session, write


def hello(executable, role, env):
    return {
        "op": "hello",
        "role": role,
        "build": json.loads(run([executable, "--build-info"], env=env)),
        "capabilities": ["masked-values", "step-history"],
    }


def encoded(*packets):
    data = bytearray()
    for packet in packets:
        body = json.dumps(packet).encode()
        data.extend(struct.pack(">I", len(body)) + body)
    return bytes(data)


def refused(folder, env):
    worker = folder / "rax-worker"
    ui = folder / "rax-ui"
    greeting = hello(worker, "worker", env)
    for exe, data in [
        (worker, b""),
        (ui, b""),
        (ui, encoded({"op": "ok"})),
        (ui, encoded(greeting)),
        (ui, encoded(greeting, {"op": "ok"})),
    ]:
        result = subprocess.run(
            [exe], check=False, input=data, env=env, capture_output=True, timeout=6
        )
        require(
            result.returncode != 0 and b"Error:" in result.stderr,
            f"invalid greeting accepted by {exe}",
        )
    with Path("/dev/full").open("wb") as full:
        for exe, role in [(worker, "host"), (ui, "worker")]:
            result = subprocess.run(
                [exe],
                check=False,
                input=encoded(hello(worker, role, env)),
                stdout=full,
                stderr=subprocess.PIPE,
                env=env,
                timeout=6,
            )
            require(result.returncode != 0, "write to closed peer appeared to succeed")
    peer = subprocess.Popen(
        [worker],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        bufsize=0,
    )
    try:
        write(peer.stdin, hello(worker, "host", env))
        require(read(peer.stdout)["role"] == "worker", "handshake absent")
        peer.stdout.close()
        write(peer.stdin, {"op": "status"})
        require(peer.wait(timeout=4) != 0, "lost host output was not detected")
    finally:
        if peer.poll() is None:
            peer.kill()
            peer.wait()
        peer.stdin.close()
        peer.stderr.close()
    return 8


def inspector_faults(folder, env):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        shutil.copy2(folder / "rax-worker", directory / "rax-worker")
        fake = directory / "rax-ui"
        with session(directory, env, "faults") as (_, call):
            call("show", "error")
            seed(call)
            call("show", "error")
        shutil.copy2(ROOT / "tests/fixtures/inspector_peer.py", fake)
        fake.chmod(0o700)
        for mode in ("wrong", "no-hello", "unresponsive", "unauthorized", "lost-reader"):
            child_env = dict(
                env,
                RAX_PEER_MODE=mode,
                RAX_PEER_HELLO=json.dumps(hello(directory / "rax-worker", "inspector", env)),
            )
            with session(directory, child_env, "faults") as (worker, call):
                seed(call)
                call("show", "error" if mode in {"wrong", "no-hello"} else "ok")
                if mode in {"unauthorized", "lost-reader", "unresponsive"}:
                    ready = read(worker.stdout, 4)
                    require(
                        ready["op"] == "presented" and ready["backend"] == mode, "missing test peer"
                    )
                    call("follow", "snapshot")
                    call("close")
                require(
                    call("status", "snapshot")["view"]["confirmed"] == 2, "child corrupted session"
                )
                require(not children(worker), "leaked test child")
    return 7


def orphan(folder, extra):
    with screen("X11") as env:
        env.update(extra)
        with session(folder, env, "orphan") as (_, call):
            seed(call)
            initial = call("status", "snapshot")
        args = encoded(hello(folder / "rax-worker", "worker", env), initial)
        report = REPORTS / "orphan.log"
        with report.open("wb") as log:
            peer = subprocess.Popen(
                [folder / "rax-ui"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                env=env,
                stderr=log,
                bufsize=0,
            )
            try:
                require(read(peer.stdout)["role"] == "inspector", "role mismatch")
                peer.stdout.close()
                peer.stdin.write(args + encoded({"op": "ok"}))
                time.sleep(1.4)
                peer.stdin.close()
                require(peer.wait(timeout=8) == 0, "Inspector failed to observe peer close")
            finally:
                if peer.poll() is None:
                    peer.kill()
                    peer.wait()
        env.update(
            __EGL_VENDOR_LIBRARY_FILENAMES="/nonexistent/rax.json",
            LIBGL_DRIVERS_PATH="/nonexistent",
            WGPU_BACKEND="vulkan",
            VK_DRIVER_FILES="/nonexistent/rax-invalid-icd.json",
            VK_ICD_FILENAMES="/nonexistent/rax-invalid-icd.json",
        )
        with report.open("ab") as log:
            disabled = subprocess.run(
                [folder / "rax-ui"],
                check=False,
                input=args,
                env=env,
                stdout=subprocess.PIPE,
                stderr=log,
                timeout=10,
            )
            require(
                b'"op":"presented"' not in disabled.stdout
                and "Inspector window failed" in report.read_text(),
                "missing GPU failure diagnostic",
            )
        with session(folder, env, "disabled") as (worker, call):
            seed(call)
            call("show")
            deadline = time.monotonic() + 8
            while children(worker) and time.monotonic() < deadline:
                time.sleep(0.05)
            require(not children(worker), "worker failed to reap the unavailable Inspector")
            require(
                call("status", "snapshot")["view"]["confirmed"] == 2,
                "GPU error invalidated the run",
            )
    return 3


def check(folder, extra=None):
    env = dict(os.environ, **(extra or {}))
    return {
        "handshake": refused(folder, env),
        "isolation": inspector_faults(folder, env),
        "lost-peer": orphan(folder, extra or {}),
    }
