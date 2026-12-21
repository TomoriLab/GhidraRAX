"""Black-box protocol probes with synthetic inputs and real worker processes."""

import json
import os
import select
import struct
import subprocess
import time
from contextlib import contextmanager

from .common import REPORTS, ROOT, CheckError, require, run
from .displays import screen

MAX = 1024 * 1024


def write(stream, packet):
    body = json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode()
    stream.write(struct.pack(">I", len(body)) + body)
    stream.flush()


def read(stream, timeout=15):
    deadline = time.monotonic() + timeout

    def take(needed):
        body = bytearray()
        while len(body) < needed:
            require(
                select.select([stream], [], [], max(0, deadline - time.monotonic()))[0],
                "frame timed out",
            )
            block = os.read(stream.fileno(), needed - len(body))
            require(block, "peer closed before response")
            body.extend(block)
        return body

    size = struct.unpack(">I", take(4))[0]
    require(0 < size <= MAX, "peer sent invalid length")
    return json.loads(take(size))


@contextmanager
def session(folder, env, backend):
    exe = folder / "rax-worker"
    info = json.loads(run([exe, "--build-info"], env=env))
    with (REPORTS / f"session-{backend}.log").open("a") as log:
        process = subprocess.Popen(
            [exe],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=log,
            bufsize=0,
            cwd=ROOT,
        )
        try:

            def call(op, expect="ok", **fields):
                write(process.stdin, dict(op=op, **fields))
                packet = read(process.stdout)
                require(packet["op"] == expect, f"{backend}: {op} expected {expect}, got {packet}")
                return packet

            hello = call(
                "hello",
                "hello",
                role="host",
                build=info,
                capabilities=["masked-values", "step-history"],
            )
            require(
                hello["build"] == info and hello["role"] == "worker", "worker identity mismatch"
            )
            yield process, call
        finally:
            process.stdin.close()
            try:
                result = process.wait(timeout=6)
            except subprocess.TimeoutExpired as error:
                process.kill()
                process.wait()
                raise CheckError("worker did not exit on EOF") from error
            finally:
                process.stdout.close()
            require(result == 0, f"worker exited {result}")


def word(name, bits):
    return {
        "name": name,
        "version": 0,
        "value": {
            "width": 32,
            "bits": f"0x{bits:016x}",
            "known": "0x00000000ffffffff",
            "unknown": [],
        },
    }


def seed(call):
    target = {
        "session": 1,
        "revision": 4,
        "program": "synthetic",
        "space": "ram",
        "language": "AARCH64:LE:64:v8A",
        "address_bits": 64,
        "byte_order": "little",
        "start": "0x0000000000401000",
        "end": "0x0000000000401100",
    }
    call("open", "snapshot", target=target, run=16)
    for seq in [1, 2]:
        key = {"session": 1, "run": 16, "request": seq}
        view = call("request", "snapshot", key=key, command="step")["view"]
        instruction = {"pc": view["pc"], "code": [], "reads": [word("W0", 0x55), word("W1", 0x33)]}
        step = call("decide", "decision", key=key, sequence=seq, input=instruction)["step"]
        require(
            step["change"]["writes"] == [word("W0", 0x66) | {"version": 1}], "XOR readback mismatch"
        )
        call("applied", key=key, step=step)
        args = {"key": key, "version": view["version"], "steps": [step], "stop": None}
        ack = call("save", "receipt", **args)
        require(ack == call("save", "receipt", **args), "replayed acknowledgement changed")
    return {"session": 1, "run": 16, "sequence": 1}


def desktop(folder, backend, extra=None):
    with screen(backend) as env, session(folder, env | (extra or {}), backend) as (worker, call):
        id = seed(call)
        selection = call("select", "snapshot", id=id)["view"]
        require(selection["confirmed"] == 2 and selection["pinned"] == id, "incorrect pinned row")
        for attempt in range(2):
            call("show")
            event = read(worker.stdout, 35)
            require(
                event == {"op": "presented", "backend": backend, "selected": id, "confirmed": 2},
                f"{backend}: wrong window or stale selection {event}",
            )
            call("show")
            require(
                call("status", "snapshot")["view"] == selection,
                "opening a second window changed execution",
            )
            require(len(children(worker)) == 1, "expected exactly one Inspector process")
            if backend == "X11" and attempt == 0:
                interact(worker, call, env, id)
            if attempt == 1:
                call(
                    "request",
                    "snapshot",
                    key={"session": 1, "run": 16, "request": 10},
                    command="reset",
                )
                call("follow", "snapshot")
                time.sleep(0.25)
            call("close")
            require(not children(worker), "child leaked on window close")
            print(f"{backend} frame {attempt + 1}, selected 1, confirmed 2")
        return 2


def interact(worker, call, env, id):
    """Only target the Inspector inside the private Xvfb server."""

    def x(*args):
        return run(["xdotool", *args], env=env, timeout=6).strip()

    window = x("search", "--onlyvisible", "--name", "^GhidraRAX Inspector$").splitlines()
    require(len(window) == 1, "multiple or missing Inspector windows")
    handle = window[0]
    x("windowfocus", "--sync", handle)

    def wait_at(sequence):
        until = time.monotonic() + 4
        want = id | {"sequence": sequence} if sequence else None
        while time.monotonic() < until:
            if call("status", "snapshot")["view"]["pinned"] == want:
                time.sleep(0.09)
                return
            time.sleep(0.04)
        raise CheckError(f"expected pinned {want}")

    def navigation():
        result = read(worker.stdout, 4)
        require(
            result
            == {
                "op": "listing",
                "id": id,
                "pc": "0x0000000000401000",
                "space": "ram",
                "program": "synthetic",
                "revision": 4,
            },
            f"wrong explicit navigation {result}",
        )

    x("key", "Down")
    wait_at(2)
    x("key", "Up")
    wait_at(1)
    x("key", "Return")
    navigation()
    x("key", "End")
    wait_at(None)
    x(
        "mousemove",
        "--window",
        handle,
        "112",
        "160",
        "click",
        "--repeat",
        "2",
        "--delay",
        "150",
        "1",
    )
    navigation()
    wait_at(1)
    x("mousemove", "--window", handle, "832", "584", "click", "1")
    wait_at(None)
    x("key", "a")
    call("select", "snapshot", id=id)
    wait_at(1)
    x("key", "Escape")
    until = time.monotonic() + 5
    while time.monotonic() < until:
        if not children(worker):
            return
        time.sleep(0.03)
    raise CheckError("Inspector process was not reaped")


def children(worker):
    path = f"/proc/{worker.pid}/task/{worker.pid}/children"
    with open(path) as stream:
        return stream.read().split()
