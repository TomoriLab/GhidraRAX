"""Black-box checks of the checked-in stage and release boundaries."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class EntryPoints(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.report = Path(folder.name) / "reports"
        self.env = dict(os.environ, RAX_REPORT_DIR=str(self.report))

    def test_base_revision_is_full_length(self):
        if not (ROOT / ".git").exists():
            # The offline archive has no Git history. Its identity is checked separately.
            self.assertTrue((ROOT / "ci/stage.toml").is_file())
            return
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        check = subprocess.run(
            [
                "sh",
                "scripts/sh/verify.sh",
                "preflight",
                "--base",
                revision,
                "--event",
                "pull_request",
            ],
            check=False,
            capture_output=True,
            text=True,
            env=self.env,
            cwd=ROOT,
        )
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_isolated_debian_checker_imports_without_packaging_tools(self):
        import sys
        from unittest.mock import patch

        from scripts.python import debian
        from scripts.python.common import CheckError

        self.report.mkdir()
        archive = self.report / "input.zip"
        archive.write_bytes(b"unverified test data")

        def check_import(command, *, timeout):
            self.assertEqual(command[:2], ["docker", "run"])
            mount = next(arg for arg in command if arg.endswith(":/input:ro"))
            folder = Path(mount.removesuffix(":/input:ro"))
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    "import sys; sys.path.insert(0, '.'); from scripts.python.debian import installed",
                ],
                cwd=folder,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            # Importing the isolated checker does not prove an installation took place.
            return ""

        with (
            patch.object(debian, "REPORTS", self.report),
            patch.object(debian, "packages", return_value=self.report),
            patch.object(debian, "run", side_effect=check_import),
            self.assertRaisesRegex(CheckError, "missing Debian profile evidence"),
        ):
            debian.container(archive)

    def test_required_files(self):
        for name in (
            "AGENTS.md",
            "scripts/sh/check-architecture.sh",
            "scripts/sh/check-version.sh",
            "scripts/sh/check-semantics.sh",
            "scripts/sh/check-licenses.sh",
            "scripts/sh/lint.sh",
            "scripts/sh/verify.sh",
            "ci/stage.toml",
            "ci/third-party.toml",
            ".github/workflows/ci.yml",
            ".github/workflows/verify.yml",
            ".github/workflows/release.yml",
        ):
            with self.subTest(path=name):
                self.assertTrue((ROOT / name).is_file(), f"missing stage 0 file: {name}")

    def test_productless_dry_run(self):
        result = subprocess.run(
            ["sh", "scripts/sh/verify.sh", "preflight", "--event", "workflow_dispatch"],
            env=self.env,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pending", result.stdout)
        self.assertIn("blocked", result.stdout)
        self.assertTrue(
            (self.report / "preflight.json").exists(), "nested preflight needs its own report"
        )
        receipt = json.loads((self.report / "preflight.json").read_text())
        self.assertEqual(receipt["event"], "workflow_dispatch")
        from scripts.python.policy import SUPPORTED

        self.assertEqual(receipt["stage"], SUPPORTED)
        self.assertIn("package-smoke", receipt["jobs"])
        self.assertIn("java-tests", receipt["jobs"])
        self.assertFalse(receipt["product_zip"])
        self.assertFalse(receipt["red_required"])
        self.assertIn("coverage", receipt["jobs"])
        self.assertIn("rust-tests", receipt["jobs"])
        self.assertNotIn("red-proof", receipt["jobs"])

    def test_tag_fails_before_packaging(self):
        result = subprocess.run(
            ["sh", "scripts/sh/verify.sh", "preflight", "--event", "tag", "--ref", "v0.1.0-rc.1"],
            env=self.env,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires stage 2", result.stderr)

    def test_rejection_replaces_previous_pass(self):
        self.report.mkdir()
        gate = self.report / "quality-gate.json"
        gate.write_text('{"result":"success"}')
        result = subprocess.run(
            ["sh", "scripts/sh/verify.sh", "--event", "tag", "--ref", "v0.1.0"],
            env=self.env,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires stage 2", result.stderr)
        self.assertEqual(json.loads(gate.read_text())["result"], "failure")
        self.assertFalse((self.report / "verification-tests.json").exists())

    def test_required_check_uses_the_reusable_job_context(self):
        import re

        def named_job(workflow, job):
            text = (ROOT / ".github/workflows" / workflow).read_text()
            match = re.search(rf"^  {job}:\n((?:    .*\n)+)", text, re.MULTILINE)
            self.assertIsNotNone(match, f"missing job {job} in {workflow}")
            name = re.search(r"^    name: ([\w-]+)$", match[1], re.MULTILINE)
            return (name[1] if name else job, match[1])

        caller, body = named_job("ci.yml", "checks")
        self.assertIn("uses: ./.github/workflows/verify.yml", body)
        job, _ = named_job("verify.yml", "quality-gate")
        context = f"{caller} / {job}"
        for name in ("docs/stage-0.ko.md", "docs/implementation-plan.ko.md"):
            with self.subTest(name=name):
                self.assertRegex(
                    (ROOT / name).read_text(),
                    rf"(?s)(?:`{context}`.{{0,75}}필수 상태 검사|필수 상태 검사.{{0,180}}`{context}`)",
                )
