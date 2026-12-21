"""Build, archive and load the extension in an isolated Ghidra process."""

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .common import JDK, REPORTS, ROOT, TOOLS, CheckError, require, run, sha256, toml, write_json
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
        return JDK, OFFICIAL
    require(host == "debian", "unexpected Ghidra profile")
    home = Path("/usr/share/ghidra")
    return Path("/usr/lib/jvm/java-29-openjdk-amd64/bin"), home


def validate_host(host, root):
    config = toml(ROOT / "ci/toolchains.toml")["hosts"][host]
    if host == "debian":
        for pkg, want in [
            ("ghidra", config["ghidra"]),
            ("libghidra-java", config["ghidra"]),
            ("ghidra-processors", config["ghidra"]),
            ("openjdk-29-jdk-headless", config["jdk"]),
        ]:
            got = run(["dpkg-query", "-W", "-f=${Version}", pkg]).strip()
            require(got == want, f"wrong {pkg} {got}")
    else:
        from .bootstrap import HOST, package

        require(
            sha256(package("ghidra")) == HOST["sha256"], "official distribution digest mismatch"
        )
    inputs = {}
    for name, digest in config["installed"].items():
        paths = list((root / "Ghidra").rglob(name))
        require(len(paths) == 1 and sha256(paths[0]) == digest, f"{host}: wrong {name}")
        inputs[name] = digest
    write_json(REPORTS / f"language-{host}.json", inputs)


def installed(zip_path, host, backend, *, agent=None, extra=None):
    jdk, install = classpath(host)
    validate_host(host, install)
    report = REPORTS / f"host-{host}-{backend}.log"
    with screen(backend) as env, tempfile.TemporaryDirectory(prefix="ghidrarax-profile-") as d:
        env.update(
            HOME=d,
            XDG_CONFIG_HOME=d + "/config",
            XDG_CACHE_HOME=d + "/cache",
            XDG_DATA_HOME=d + "/share",
        )
        env.update(extra or {})
        tests = EXTENSION / "build/classes/java/test"
        loader = Path(d) / "loader"
        loader.mkdir()
        shutil.copy2(tests / "HostSmokeLauncher.class", loader)
        utility = install / "Ghidra/Framework/Utility/lib/Utility.jar"
        cp = os.pathsep.join(map(str, (loader, utility)))
        command = [
            jdk / "java",
            "-Xmx1g",
            "-Djava.system.class.loader=ghidra.GhidraClassLoader",
            f"-Duser.home={d}",
            f"-Djava.io.tmpdir={d}",
            f"-Drax.root={ROOT}",
            "-Duser.language=en",
            "-Duser.country=US",
        ]
        if agent:
            command.append(agent)
        command.extend(["-cp", cp, "HostSmokeLauncher", install, zip_path, backend, tests])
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
                    signals = [
                        f"RAX_FIRST {backend}",
                        f"RAX_PROCESS {backend}",
                        f"RAX_FRAME {backend}",
                        f"RAX_STALE {backend}",
                    ]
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
                        keys = ["key", "Home", "sleep", "0.4"] if sent == 0 else []
                        run(
                            ["xdotool", "windowfocus", "--sync", window, *keys, "key", "Return"],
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
            proc.returncode == 0
            and sent == 4
            and "RAX_CODEBROWSER_OK 00402005" in body
            and f"RAX_HOST_OK 12.2 {backend}" in body,
            f"{host} {backend}: Ghidra host check failed\n{body[-2000:]}",
        )
        print(host, backend, "Ghidra 12.2, installed plugin and CodeBrowser navigation verified")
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
    from collections import defaultdict

    suites = toml(ROOT / "ci/stage.toml")["java"]["tests"]
    base = EXTENSION / "build/test-results"
    results = defaultdict(list)
    reports = [
        *sorted((base / "test").glob("TEST-*.xml")),
        base / "ghidraTest/TEST-junit-jupiter.xml",
    ]
    for path in reports:
        suite = ET.parse(path).getroot()
        cases = suite.findall("testcase")
        require(
            len(cases) == int(suite.get("tests")) > 0
            and all(suite.get(k) == "0" for k in ("errors", "failures", "skipped")),
            f"{path.name}: failed, empty or skipped Java tests",
        )
        for case in cases:
            name = case.get("classname")
            require(
                not any(case.find(tag) is not None for tag in ("failure", "error", "skipped")),
                f"{name}: non-passing Java test",
            )
            results[name].append(case.get("name").removesuffix("()"))
    require(
        results.keys() == suites.keys(),
        f"JUnit suite inventory mismatch: {results.keys() ^ suites.keys()}",
    )
    for name, cases in results.items():
        require(
            len(cases) == len(suites[name]) and set(cases) == set(suites[name]),
            f"{name}: JUnit case mismatch",
        )
    return {name: len(cases) for name, cases in results.items()}


def host_tests(agent=None):
    gradle("ghidraTest", env={"RAX_HOST_AGENT": agent} if agent else {}, log="pcode-guest")


def test():
    run(["cargo", "build", "--locked", "--offline", "-p", "rax-worker"], timeout=900)
    gradle("test", "--rerun-tasks", log="junit")
    host_tests()
    return java_tests()


def package_files():
    return {
        "GhidraRAX/THIRD_PARTY_NOTICES": ROOT / "THIRD_PARTY_NOTICES",
        "GhidraRAX/licenses/cargo.txt": REPORTS / "cargo.txt",
        **{
            "GhidraRAX/licenses/unicorn/" + n: ROOT / "licenses/unicorn" / n
            for n in ("NOTICE.md", "COPYING.LESSER", "COPYING.LIB-2.0", "RELINK.md")
        },
        "GhidraRAX/licenses/unicorn/unicorn.rs": ROOT
        / "crates/rax-core/src/domain/instruction/unicorn.rs",
        "GhidraRAX/Module.manifest": EXTENSION / "Module.manifest",
        "GhidraRAX/lib/GhidraRAX-src.zip": EXTENSION / "build/tmp/src/GhidraRAX-src.zip",
        "GhidraRAX/licenses/LICENSE": ROOT / "LICENSE",
        "GhidraRAX/licenses/third-party.toml": ROOT / "ci/third-party.toml",
        "GhidraRAX/licenses/qemu.rs": ROOT / "crates/rax-core/src/domain/instruction/qemu.rs",
    }
