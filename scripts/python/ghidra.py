"""Build, archive and load the extension in an isolated Ghidra process."""

import os
import subprocess
import tempfile
import time
from pathlib import Path

from .common import JDK, REPORTS, ROOT, TOOLS, CheckError, require, run, toml
from .displays import screen

EXTENSION = ROOT / "extension"
OFFICIAL = TOOLS / "ghidra_12.2_PUBLIC"


def gradle(*tasks, env=None, log="gradle"):
    settings = dict(
        os.environ,
        JAVA_HOME=str(JDK.parent),
        GRADLE_USER_HOME=str(TOOLS / "gradle-cache"),
        GHIDRA_INSTALL_DIR=str(OFFICIAL),
    )
    settings.update(env or {})
    REPORTS.mkdir(parents=True, exist_ok=True)
    cmd = ["./gradlew", "--no-daemon", "--offline", "--max-workers=4", "--console=plain", *tasks]
    target = REPORTS / (log + ".log")
    try:
        result = run(cmd, EXTENSION, env=settings, timeout=540)
    except CheckError as error:
        target.write_text(str(error))
        raise
    target.write_text(result)
    return result


def classpath(host):
    if host == "official":
        jars = sorted((OFFICIAL / "Ghidra").glob("*/*/lib/*.jar"))
        require(jars, "Ghidra official JARs absent")
        return JDK, OFFICIAL, os.pathsep.join(map(str, jars))
    require(host == "debian", "unexpected Ghidra profile")
    home = Path("/usr/share/ghidra")
    return (
        Path("/usr/lib/jvm/java-29-openjdk-amd64/bin"),
        home,
        (home / "classpath").read_text().strip(),
    )


def installed(zip_path, host, backend, *, agent=None, extra=None):
    jdk, install, jars = classpath(host)
    report = REPORTS / f"host-{host}-{backend}.log"
    with screen(backend) as env, tempfile.TemporaryDirectory(prefix="ghidrarax-profile-") as d:
        env.update(
            HOME=d,
            XDG_CONFIG_HOME=d + "/config",
            XDG_CACHE_HOME=d + "/cache",
            XDG_DATA_HOME=d + "/share",
        )
        env.update(extra or {})
        cp = str(EXTENSION / "build/classes/java/test") + os.pathsep + jars
        command = [
            jdk / "java",
            "-Xmx1g",
            f"-Duser.home={d}",
            f"-Djava.io.tmpdir={d}",
            "-Duser.language=en",
            "-Duser.country=US",
        ]
        if agent:
            command.append(agent)
        command.extend(["-cp", cp, "HostSmoke", install, zip_path, backend])
        with report.open("w") as stream:
            proc = subprocess.Popen(
                command, env=env, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT
            )
            try:
                until = time.monotonic() + 80
                sent = 0
                while proc.poll() is None:
                    if time.monotonic() > until:
                        raise CheckError(
                            f"{host} {backend}: launch timed out\n{report.read_text()[-1200:]}"
                        )
                    signals = [f"RAX_FRAME {backend}", f"RAX_STALE {backend}"]
                    if sent < len(signals) and signals[sent] in report.read_text():
                        name = "GhidraRAX Inspector" if backend == "X11" else "Weston"
                        finder = [
                            "xdotool",
                            "search",
                            "--onlyvisible",
                            "--name" if backend == "X11" else "--class",
                            name,
                        ]
                        window = run(finder, env=env).splitlines()[0]
                        run(
                            ["xdotool", "windowfocus", "--sync", window, "key", "Return"],
                            env=env,
                            timeout=5,
                        )
                        sent += 1
                    time.sleep(0.04)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        body = report.read_text()
        require(
            proc.returncode == 0 and sent == 2 and f"RAX_HOST_OK 12.2 {backend}" in body,
            f"{host} {backend}: Ghidra host check failed\n{body[-2000:]}",
        )
        print(host, backend, "Ghidra 12.2, ZIP loaded, Listing navigation verified")
        return 1


def compile_path():
    from .bootstrap import checked

    # Compile against host module JARs and the host's JSON API. Other libraries
    # are runtime details and can have stale manifest classpaths of their own.
    jars = sorted(
        j
        for j in (OFFICIAL / "Ghidra").glob("*/*/lib/*.jar")
        if j.stem == j.parent.parent.name or j.name.startswith("gson-")
    )
    require(jars, "Ghidra host not installed")
    return os.pathsep.join(map(str, [*jars, checked("annotations")]))


def java_tests():
    import xml.etree.ElementTree as ET

    suites = toml(ROOT / "ci/stage.toml")["java"]["tests"]
    counts = {}
    for path in (EXTENSION / "build/test-results/test").glob("TEST-*.xml"):
        suite = ET.parse(path).getroot()
        name = suite.get("name")
        require(name in suites and name not in counts, f"unexpected Java suite {name}")
        cases = suite.findall("testcase")
        observed = {x.get("name").removesuffix("()") for x in cases}
        require(
            len(observed) == len(cases) == len(suites[name]) > 0 and observed == set(suites[name]),
            f"{name}: JUnit case mismatch {observed ^ set(suites[name])}",
        )
        require(
            all(suite.get(k) == "0" for k in ("errors", "failures", "skipped")),
            f"{name}: failed or skipped test",
        )
        counts[name] = len(cases)
    require(counts.keys() == suites.keys(), f"missing JUnit suite {counts.keys() ^ suites.keys()}")
    return counts


def test():
    run(["cargo", "build", "--locked", "--offline", "-p", "rax-worker"], timeout=900)
    gradle("test", "--rerun-tasks", log="junit")
    return java_tests()


def package_files():
    return {
        "GhidraRAX/Module.manifest": EXTENSION / "Module.manifest",
        "GhidraRAX/lib/GhidraRAX-src.zip": EXTENSION / "build/tmp/src/GhidraRAX-src.zip",
        "GhidraRAX/licenses/LICENSE": ROOT / "LICENSE",
        "GhidraRAX/licenses/third-party.toml": ROOT / "ci/third-party.toml",
        "GhidraRAX/licenses/qemu.rs": ROOT / "crates/rax-core/src/domain/instruction/qemu.rs",
    }
