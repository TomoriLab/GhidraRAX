"""Run each linter on both a defective and a repaired sample."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.python.bootstrap import checked
from scripts.python.common import JDK, NODE, ROOT, TOOLS, CheckError, run
from scripts.python.lint import shell_files, workflow_files
from tests.python.projects import workspace


class LintTests(unittest.TestCase):
    def test_required_inventory(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(CheckError):
                workflow_files(root)
            with self.assertRaises(CheckError):
                shell_files(root)
            for suffix in ("yml", "yaml"):
                path = root / ".github/workflows" / ("test." + suffix)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            (root / "no-extension").write_text("#!/usr/bin/env bash\ntrue\n")
            self.assertEqual(len(workflow_files(root)), 2)
            self.assertEqual(shell_files(root), [Path("no-extension")])

    def test_shell_and_workflow(self):
        with TemporaryDirectory() as d:
            tmp = Path(d)
            shell = TOOLS / "bin/shellcheck"
            workflow = tmp / "test.yml"
            yaml = "on: push\njobs:\n  lint:\n    runs-on: ubuntu-latest\n"
            cmd = [TOOLS / "bin/actionlint", "-no-color", "-shellcheck", shell, workflow]
            for defect, expected in [
                ("    needs: missing\n    steps:\n      - run: true\n", "job-needs"),
                ("    steps:\n      - run: echo $GITHUB_SHA\n", "SC2086"),
            ]:
                workflow.write_text(yaml + defect)
                self.assertIn(expected, run(cmd, tmp, expected=1))
            workflow.write_text(yaml + '    steps:\n      - run: echo "$GITHUB_SHA"\n')
            run(cmd, tmp)
            script = tmp / "check"
            script.write_text("#!/bin/sh\necho $1\n")
            self.assertIn("SC2086", run([shell, script], tmp, expected=1))
            script.write_text('#!/bin/sh\necho "$1"\n')
            run([shell, script], tmp)

    def test_docs_html_and_assets(self):
        with TemporaryDirectory() as d:
            tmp = Path(d)
            path = tmp / "test.md"
            path.write_text("# Title\n\n### Sub\n")
            self.assertIn("MD001", run([NODE / "markdownlint-cli2", "test.md"], tmp, expected=1))
            path.write_text("# Title\n\n## Sub\n")
            run([NODE / "markdownlint-cli2", "test.md"], tmp)
            for ref in ("#nonexistent", "missing.md"):
                path.write_text(f"# Title\n\n[local]({ref})\n")
                self.assertIn(
                    "broken",
                    run(["node", ROOT / "scripts/js/links.mjs", "test.md"], tmp, expected=1),
                )
            path.write_text("# Title\n\n[local](#title)\n")
            run(["node", ROOT / "scripts/js/links.mjs", "test.md"], tmp)
            svg = tmp / "bad.svg"
            svg.write_text("<svg>")
            with self.assertRaisesRegex(CheckError, "parser error"):
                run(["xmllint", "--nonet", "--noout", svg], tmp)
            svg.write_text("<svg/>")
            run(["xmllint", "--nonet", "--noout", svg], tmp)
            page = tmp / "sample.html"
            cmd = [NODE / "biome", "lint", "--error-on-warnings", page]
            for html, diagnostic in [
                ("<button>x</button>", "useButtonType"),
                ("<script>let x=1;let x=2;</script>", "noRedeclare"),
                ("<style>p{color:red;color:blue}</style>", "noDuplicateProperties"),
                ("<style>p{color:red!important}</style>", "noImportantStyles"),
            ]:
                page.write_text(html)
                self.assertIn(diagnostic, run(cmd, tmp, expected=1))
            page.write_text('<button type="button">x</button>')
            run(cmd, tmp)

    def test_java_controls(self):
        with TemporaryDirectory() as d:
            tmp = Path(d)
            source = tmp / "Sample.java"
            check = [
                JDK / "java",
                "-jar",
                checked("checkstyle"),
                "-c",
                ROOT / "ci/checkstyle.xml",
                source,
            ]
            compile_cmd = [JDK / "javac", "--release", "25", "-Werror", "-Xlint:all", source]
            source.write_text(
                "import java.util.List;\nclass Sample {void check(boolean b){if(b) return;}}\n"
            )
            issues = run(check, tmp, expected=2)
            self.assertIn("UnusedImports", issues)
            self.assertIn("NeedBraces", issues)
            source.write_text("class Sample { java.util.List raw; }\n")
            self.assertIn("rawtypes", run(compile_cmd, tmp, expected=1))
            source.write_text("class Sample { java.util.List<String> names; }\n")
            run(check, tmp)
            run(compile_cmd, tmp)

    def test_rust_controls(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            workspace(root, ["rax-core"])
            path = root / "crates/rax-core"
            (path / "tests").mkdir()
            case = path / "tests/flag.rs"
            case.write_text("#[test]fn simple(){assert_eq!(rax_core::marker(),true);}\n")
            run(["cargo", "generate-lockfile", "--offline"], root)
            fmt = ["cargo", "fmt", "--all"]
            self.assertIn("Diff in", run(["cargo", "rax-fmt"], root, expected=1))
            run(fmt, root)
            for alias in ["rax-clippy", "rax-clippy-all"]:
                clippy = ["cargo", "--offline", alias]
                self.assertIn("bool_assert_comparison", run(clippy, root, expected=101))
            case.write_text("#[test]\nfn simple() {\n    assert!(rax_core::marker());\n}\n")
            run(["cargo", "rax-fmt"], root)
            run(clippy, root)
