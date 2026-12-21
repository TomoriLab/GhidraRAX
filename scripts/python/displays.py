"""Private virtual displays for the executable and installed-extension tests."""

import os
import select
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .common import REPORTS, TOOLS, CheckError, require


def environment(runtime):
    env = dict(os.environ)
    for key in (
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "WAYLAND_SOCKET",
        "XAUTHORITY",
        "SESSION_MANAGER",
        "DBUS_SESSION_BUS_ADDRESS",
    ):
        env.pop(key, None)
    env.update(XDG_RUNTIME_DIR=str(runtime), LIBGL_ALWAYS_SOFTWARE="1")
    drivers = sorted(Path("/usr/share/vulkan/icd.d").glob("lvp_icd*.json"))
    require(drivers, "Mesa lavapipe is required")
    env["VK_DRIVER_FILES"] = str(drivers[0])
    prefix = TOOLS / "virtual/usr"
    if prefix.is_dir():
        libs = prefix / "lib/x86_64-linux-gnu"
        env["PATH"] = str(prefix / "bin") + os.pathsep + env["PATH"]
        env["LD_LIBRARY_PATH"] = os.pathsep.join(map(str, [libs, libs / "weston"]))
        modules = [*libs.glob("libweston-*/x11-backend.so"), libs / "weston/kiosk-shell.so"]
        env["WESTON_MODULE_MAP"] = ";".join(f"{p.name}={p}" for p in modules)
    return env


@contextmanager
def display(backend, parent=None):
    require(backend in {"Wayland", "X11"}, "unknown virtual display")
    with tempfile.TemporaryDirectory(prefix="ghidrarax-display-") as tmp:
        folder = Path(tmp)
        env = environment(folder)
        wayland = backend == "Wayland"
        env["XDG_SESSION_TYPE"] = backend.lower()
        if wayland:
            env["DISPLAY"] = parent
            env["WAYLAND_DISPLAY"] = "rax-wayland"
            command = [
                "weston",
                "--renderer=pixman",
                "--no-config",
                "--backend=x11-backend.so",
                "--shell=kiosk-shell.so",
                "--width=1440",
                "--height=900",
                "--idle-time=0",
                "--socket=rax-wayland",
            ]
        else:
            command = [
                "Xvfb",
                "-displayfd",
                "1",
                "-screen",
                "0",
                "1440x900x24",
                "-nolisten",
                "tcp",
                "-noreset",
            ]
        require(shutil.which(command[0], path=env["PATH"]), f"{command[0]} is required")
        REPORTS.mkdir(exist_ok=True, parents=True)
        with (REPORTS / f"display-{backend}.log").open("a") as log:
            process = subprocess.Popen(
                command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=log
            )
            try:
                deadline = time.monotonic() + 10
                if wayland:
                    while not (folder / "rax-wayland").is_socket():
                        if process.poll() is not None or time.monotonic() > deadline:
                            raise CheckError("Weston did not open its private display")
                        time.sleep(0.02)
                else:
                    require(
                        select.select([process.stdout], [], [], 10)[0], "Xvfb startup timed out"
                    )
                    number = process.stdout.readline().strip()
                    require(number.isdigit(), "Xvfb did not start")
                    env["DISPLAY"] = ":" + number.decode()
                yield env
            finally:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                process.stdout.close()


@contextmanager
def screen(backend):
    # Weston's headless backend has no seat. A private X server supplies
    # input devices to the compositor and an X display for the Swing host.
    with display("X11") as x11:
        if backend == "X11":
            yield x11
        else:
            with display(backend, x11["DISPLAY"]) as env:
                yield env
