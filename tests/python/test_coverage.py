"""Generate real branch profiles in private test directories."""

import json
import os
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.python.bootstrap import RUST, checked
from scripts.python.common import CARGO, JDK, CheckError, run
from scripts.python.coverage import check_java, check_rust
from tests.python.projects import cargo_project


class CoverageTests(unittest.TestCase):
    def test_real_rust_branch(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            cargo_project(root)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "Cargo.toml").write_text(
                '[package]\nname="sample"\nedition="2024"\nversion="0.1.0"\n'
            )
            code = root / "src/lib.rs"
            code.write_text("pub fn choose(a:u32,b:u32)->u32 { if a==b { 1 } else { 0 } }\n")
            tests = root / "tests/cases.rs"
            tests.write_text("#[test] fn current(){assert_eq!(sample::choose(1,1),1);}\n")
            env = dict(
                os.environ,
                RUSTUP_TOOLCHAIN=RUST["versions"]["nightly"],
                RUSTUP_HOME=str(CARGO / "rustup"),
                CARGO_HOME=str(CARGO / "home"),
                CARGO_TARGET_DIR=str(root / "target"),
                PATH=str(CARGO / "bin") + os.pathsep + os.environ["PATH"],
            )
            run(["cargo", "generate-lockfile", "--offline"], root, env=env)
            cmd = [
                "cargo",
                "rax-coverage",
                "--output-path",
                "result.json",
                "--offline",
                "--test",
                "cases",
            ]
            run(cmd, root, env=env)
            report = root / "result.json"
            raw = json.loads(report.read_text())
            self.assertEqual(raw["data"][0]["totals"]["lines"]["percent"], 100)
            self.assertEqual(raw["data"][0]["totals"]["branches"]["covered"], 1)
            with self.assertRaisesRegex(CheckError, "branches"):
                check_rust(report, {code}, branch_probe=True)
            tests.write_text(
                tests.read_text() + "#[test] fn previous(){assert_eq!(sample::choose(1,0),0);}\n"
            )
            run(cmd, root, env=env)
            check_rust(report, {code}, branch_probe=True)
            with self.assertRaisesRegex(CheckError, "source"):
                check_rust(report, {code, root / "missing.rs"})
            for probe in (False, True):
                for value in [0, 1, 3]:
                    data = json.loads(report.read_text())
                    file = data["data"][0]["files"][0]["summary"]
                    file["branches"].update(count=value, covered=value)
                    bad = root / "bad-branches.json"
                    bad.write_text(json.dumps(data))
                    with (
                        self.subTest(probe=probe, branches=value),
                        self.assertRaisesRegex(CheckError, "branches"),
                    ):
                        check_rust(bad, {code}, branch_probe=probe)
            for defect in ["empty", "missing", "round", "no-branches", "missing-file", "bad-total"]:
                data = json.loads(report.read_text())
                block = data["data"][0]
                summary = block["files"][0]["summary"]
                if defect == "missing":
                    del summary["branches"]
                if defect == "no-branches":
                    summary["branches"] = {"count": 0, "covered": 0}
                if defect == "round":
                    summary["functions"].update(count=1000001, covered=1000000, percent=100)
                if defect == "empty":
                    summary["regions"] = {"count": 0, "covered": 0}
                if defect == "missing-file":
                    block["files"] = []
                if defect == "bad-total":
                    block["totals"]["lines"]["covered"] = 0
                target = root / "bad.json"
                target.write_text(json.dumps(data))
                with self.subTest(defect=defect), self.assertRaises(CheckError):
                    check_rust(target, {code}, branch_probe=True)

    def test_real_java_branch(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            (root / "classes").mkdir()
            (root / "Decision.java").write_text(
                "final class Decision { static int choose(int x) { return x==0?0:1; } }\n"
            )
            (root / "Driver.java").write_text(
                "class Driver {public static void main(String[] a){new Decision(); Decision.choose(a.length);}}\n"
            )
            run(
                [
                    JDK / "javac",
                    "--release",
                    "25",
                    "-g",
                    "-d",
                    "classes",
                    "Decision.java",
                    "Driver.java",
                ],
                root,
            )

            def profile(name, extra):
                run(
                    [
                        JDK / "java",
                        f"-javaagent:{checked('jacoco_agent')}=destfile={name}.exec,includes=Decision",
                        "-cp",
                        "classes",
                        "Driver",
                        *extra,
                    ],
                    root,
                )

            def report(*files):
                run(
                    [
                        JDK / "java",
                        "-jar",
                        checked("jacoco_cli"),
                        "report",
                        *files,
                        "--classfiles",
                        "classes/Decision.class",
                        "--xml",
                        "result.xml",
                    ],
                    root,
                )

            xml = root / "result.xml"
            profile("current", [])
            report("current.exec")
            with self.assertRaisesRegex(CheckError, "BRANCH"):
                check_java(xml, {"Decision"}, branch_probe=True)
            profile("prior", ["other"])
            report("current.exec", "prior.exec")
            check_java(xml, {"Decision"}, branch_probe=True)
            with self.assertRaisesRegex(CheckError, "class"):
                check_java(xml, {"Decision", "Missing"})
            for probe in (False, True):
                for value in [None, 1, 3]:
                    tree = ET.parse(xml)
                    item = tree.find(".//class")
                    branch = item.find("counter[@type='BRANCH']")
                    if value is None:
                        item.remove(branch)
                    else:
                        branch.set("covered", str(value))
                    bad = root / "bad-branches.xml"
                    tree.write(bad)
                    with (
                        self.subTest(probe=probe, branches=value),
                        self.assertRaisesRegex(CheckError, "BRANCH"),
                    ):
                        check_java(bad, {"Decision"}, branch_probe=probe)
            xml.write_text("<invalid>")
            with self.assertRaises(CheckError):
                check_java(xml, {"Decision"})

    def test_empty_or_absent(self):
        with TemporaryDirectory() as d:
            path = Path(d) / "report"
            for content in [None, "", "{}", "[]", "null", '{"data": []}', "<report/>"]:
                if content is not None:
                    path.write_text(content)
                with self.assertRaises(CheckError):
                    check_java(path, {"D"})
                with self.assertRaises(CheckError):
                    check_rust(path, {Path("x.rs")})
