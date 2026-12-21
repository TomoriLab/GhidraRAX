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
        call("describe", session=1, run=16, title="synthetic function", navigation="Listing ready")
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
                if backend == "X11":
                    target = run(
                        ["xdotool", "search", "--onlyvisible", "--name", "^GhidraRAX Inspector$"],
                        env=env,
                    ).splitlines()[0]
                    run(["xdotool", "windowfocus", "--sync", target, "key", "c"], env=env)
                    require(
                        call("status", "snapshot")["view"]["confirmed"] == 0,
                        "empty copy changed the run",
                    )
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
    x("key", "Home")
    wait_at(1)
    x("key", "Page_Down")
    wait_at(2)
    x("key", "Page_Up")
    wait_at(1)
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

    def clipboard(needle):
        until = time.monotonic() + 4
        while time.monotonic() < until:
            time.sleep(0.08)
            data = run(["xclip", "-selection", "clipboard", "-out"], env=env, timeout=4)
            if needle in data:
                return data
        raise CheckError("Inspector clipboard did not update")

    x("key", "c")
    require("Read" in clipboard("mask"), "step copy omitted the read set")
    x("key", "i")
    info = clipboard("build_id")
    require(
        "synthetic" not in info
        and "401000" not in info
        and json.loads(info)["ghidra_version"] == "12.2",
        "unexpected diagnostic data",
    )
    x("mousemove", "--window", handle, "836", "348", "click", "1")
    clipboard("mask")
    x("mousemove", "--window", handle, "733", "30", "click", "1")
    clipboard("build_id")
    x("key", "Tab")
    x("key", "t")
    x("windowmove", "--sync", handle, "10", "20")
    x("windowsize", "--sync", handle, "1280", "660")
    time.sleep(0.35)
    x("key", "Tab")
    time.sleep(0.12)
    x("windowsize", "--sync", handle, "720", "570")
    time.sleep(0.16)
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


def branch_evidence(folder, env):
    """Exercise the branch display using synthetic host observations."""

    with session(folder, env, "branch") as (worker, call):
        target = {
            "session": 1,
            "revision": 4,
            "program": "branch",
            "space": "ram",
            "language": "x86:LE:64:default",
            "address_bits": 64,
            "byte_order": "little",
            "start": "0x0000000000401000",
            "end": "0x0000000000401100",
        }
        call("open", "snapshot", target=target, run=16)
        call("inputs", "ok", session=1, run=16, manual=["RDI"])
        key = {"session": 1, "run": 16, "request": 1}
        view = call("request", "snapshot", key=key, command="run")["view"]
        steps = []
        pc = view["pc"]
        reads = [
            {
                "name": "RDI",
                "version": 0,
                "value": {
                    "width": 64,
                    "bits": "0x0000000000000000",
                    "known": "0xffffffffffffffff",
                    "unknown": [],
                },
            }
        ]
        for seq, code in enumerate(([0x85, 0xFF], [0x74, 4]), start=1):
            data = {"pc": pc, "code": code, "reads": reads}
            step = call("decide", "decision", key=key, sequence=seq, input=data)["step"]
            steps.append(step)
            writes = step["change"]["writes"]
            names = [w["name"] for w in writes] + ["PC"]
            result = call(
                "observed",
                "verified",
                key=key,
                step=step,
                monitored=True,
                applications=1,
                executions=1,
                loads=[],
                writes=names,
            )
            require(result["entered"] == result["returned"] == 0, "Ghidra route used a port")
            pc = step["change"]["next_pc"]
            reads = writes
        call("save", "receipt", key=key, version=view["version"], steps=steps, stop="complete")
        view = call("status", "snapshot")["view"]
        note = view["notes"][-1]
        require(
            note
            == {
                "sequence": 2,
                "producer": 1,
                "condition": "ZF",
                "taken": True,
                "reads": ["ZF"],
                "assumptions": ["RDI (manual)"],
                "visits": 1,
            },
            "unbound branch evidence",
        )
        id = {"session": 1, "run": 16, "sequence": 1}
        call("show")
        require(read(worker.stdout, 20)["confirmed"] == 2, "empty branch view")
        window = run(
            ["xdotool", "search", "--name", "^GhidraRAX Inspector$"], env=env
        ).splitlines()[0]
        run(["xdotool", "windowfocus", "--sync", window], env=env)
        time.sleep(0.2)
        if env.get("RAX_TEST_CAPTURE"):
            run(["import", "-window", window, env["RAX_TEST_CAPTURE"]], env=env)
        run(["xdotool", "key", "c"], env=env)
        time.sleep(0.15)
        copied = run(["xclip", "-selection", "clipboard", "-out"], env=env, timeout=4)
        require("Source #1" in copied and "RDI (manual)" in copied, "missing clipboard provenance")
        run(["xdotool", "key", "p"], env=env)
        time.sleep(0.15)
        require(call("status", "snapshot")["view"]["pinned"] == id, "producer not selected")
        run(["xdotool", "key", "p"], env=env)
        run(["xdotool", "key", "End"], env=env)
        time.sleep(0.18)
        run(["xdotool", "mousemove", "--window", window, "120", "502", "click", "1"], env=env)
        time.sleep(0.15)
        require(call("status", "snapshot")["view"]["pinned"] == id, "click did not select producer")
        call("close")
        call("request", "snapshot", key=key | {"request": 2}, command="reset")
        call("navigate", "error", id=id)
        call("show")
        event = read(worker.stdout, 20)
        require(
            event
            == {
                "op": "presented",
                "backend": env["XDG_SESSION_TYPE"]
                .replace("x11", "X11")
                .replace("wayland", "Wayland"),
                "selected": id,
                "confirmed": 0,
            },
            "reopened history lost its active run",
        )
        call("close")
        call("follow", "snapshot")
        key = {"session": 1, "run": 17, "request": 3}
        call("inputs", "ok", session=1, run=17, manual=["ZF"])
        before = call("request", "snapshot", key=key, command="step")["view"]
        zero = {
            "name": "ZF",
            "version": 1,
            "value": {
                "width": 1,
                "bits": "0x0000000000000000",
                "known": "0x0000000000000001",
                "unknown": [],
            },
        }
        data = {"pc": before["pc"], "code": [0x74, 4], "reads": [zero]}
        step = call("decide", "decision", key=key, sequence=1, input=data)["step"]
        call(
            "observed",
            "verified",
            key=key,
            step=step,
            monitored=True,
            applications=1,
            executions=1,
            loads=[],
            writes=["PC"],
        )
        call("save", "receipt", key=key, steps=[step], version=before["version"], stop=None)
        note = call("status", "snapshot")["view"]["notes"][0]
        require(
            note["producer"] is None and note["taken"] is False,
            "input should have no producing instruction",
        )
        call("show")
        require(read(worker.stdout, 20)["confirmed"] == 1, "missing input condition")
        time.sleep(0.2)
        window = run(
            ["xdotool", "search", "--name", "^GhidraRAX Inspector$"], env=env
        ).splitlines()[0]
        run(["xdotool", "mousemove", "--window", window, "120", "502", "click", "1"], env=env)
        require(call("status", "snapshot")["view"]["pinned"] is None, "synthetic source step")
        call("close")
    return 2


def branches(folder, extra=None):
    with screen("X11") as env:
        return branch_evidence(folder, env | (extra or {}))
