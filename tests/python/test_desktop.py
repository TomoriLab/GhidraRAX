"""Approval policy tests use fabricated identities and no repository access."""

import json
import unittest
from copy import deepcopy
from hashlib import sha256
from itertools import product

from scripts.python.desktop import KEY, validate_approval


class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.archive = b"stage-zero archive fixture"
        self.identity = dict(
            zip(
                KEY,
                ["4100", "7", "a" * 40, "build-731", "8607", sha256(self.archive).hexdigest()],
                strict=True,
            )
        )
        self.targets = {
            (host, session): (session, version, jdk, "fixture-6", "fixture-hangul")
            for (host, version, jdk), session in product(
                (("official", "12.2", "25"), ("debian", "12.2+ds3-1", "29")), ("wayland", "x11")
            )
        }
        self.record = {
            "v": 1,
            "id": list(self.identity.values()),
            "r": [[*key, *value, "111111"] for key, value in self.targets.items()],
        }

    def entry(self, record=None):
        return {
            "state": "approved",
            "user": {"id": 262},
            "environments": [{"id": 739}],
            "comment": json.dumps(
                self.record if record is None else record, ensure_ascii=False, separators=(",", ":")
            ),
        }

    def accept(self, *history, archive=None, ident=None):
        return validate_approval(
            history,
            self.identity if ident is None else ident,
            self.archive if archive is None else archive,
            739,
            {262, 263},
            self.targets,
        )

    def test_identity_and_history(self):
        ok = self.entry()
        self.assertTrue(self.accept(ok))
        self.assertFalse(self.accept())
        self.assertFalse(self.accept(ok, ok))
        self.assertFalse(self.accept(ok, archive=self.archive + b"replacement"))
        for i in range(6):
            changed = deepcopy(self.record)
            changed["id"][i] += "0"
            self.assertFalse(self.accept(self.entry(changed)))
            if i == 1:
                self.assertTrue(self.accept(self.entry(changed), ok))
            changed["id"].pop(i)
            self.assertFalse(self.accept(self.entry(changed)))
        for change in [
            {"user": {"id": 0}},
            {"state": "rejected"},
            {"environments": [{"id": 740}]},
            {"comment": None},
            {"comment": ""},
            {"comment": "{}"},
            {"comment": ok["comment"][:-1]},
            {"comment": '{"v":1,' + ok["comment"][1:]},
            {"comment": ok["comment"] + "\n"},
        ]:
            with self.subTest(change=change):
                self.assertFalse(self.accept({**ok, **change}))

    def test_exactly_four_environments(self):
        data = self.record
        rows = data["r"]
        for invalid in [
            {"v": True},
            {"v": 2},
            {"other": True},
            {"r": rows[:3]},
            {"r": rows[:3] + rows[:1]},
        ]:
            self.assertFalse(self.accept(self.entry({**data, **invalid})))
        for i in range(4):
            for j in range(8):
                record = deepcopy(data)
                record["r"][i][j] = "wrong"
                self.assertFalse(self.accept(self.entry(record)))
                record["r"][i].pop(j)
                self.assertFalse(self.accept(self.entry(record)))
            for flags in (
                True,
                111111,
                "11111",
                "000000",
                "011111",
                "101111",
                "110111",
                "111011",
                "111101",
                "111110",
            ):
                wrong = deepcopy(data)
                wrong["r"][i][-1] = flags
                self.assertFalse(self.accept(self.entry(wrong)))
            substituted = deepcopy(data)
            substituted["r"][i][2] = "xwayland"
            self.assertFalse(self.accept(self.entry(substituted)))

    def test_limit_is_bytes(self):
        for n in (800, 801, 1025):
            probe = deepcopy(self.record)
            probe["id"][3] = "가"
            probe["id"][3] += "x" * (n - len(self.entry(probe)["comment"].encode()))
            receipt = self.entry(probe)
            self.assertEqual(len(receipt["comment"].encode()), n)
            self.assertEqual(
                self.accept(receipt, ident=dict(self.identity, build_id=probe["id"][3])), n <= 800
            )

    def test_protected_rehearsal_binds_reviewer_attempt_and_download(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from scripts.python.common import ROOT, CheckError

        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn("\n  desktop-acceptance:\n", workflow, "manual review job")
        self.assertIn("environment: desktop-review", workflow)
        self.assertNotIn("contents: write", workflow)
        from scripts.python import acceptance

        digest = sha256(self.archive).hexdigest()
        build = "c4d507d9-eb68-4b15-accc-8ce4bd5501f6"
        meta = {
            "archive": {
                "filename": "test.zip",
                "sha256": digest,
                "build": {"source_revision": "a" * 40, "build_id": build},
            }
        }
        env = {
            "GITHUB_RUN_ID": "4100",
            "GITHUB_RUN_ATTEMPT": "7",
            "GITHUB_SHA": "a" * 40,
            "RAX_REVIEW_ENVIRONMENT": "739",
            "RAX_REVIEWERS": "262,263",
            "RAX_PLASMA_VERSION": "6.7.1",
            "RAX_IME": "test-hangul",
            "GITHUB_REPOSITORY": "demo/repo",
        }
        with TemporaryDirectory() as folder, patch.dict("os.environ", env):
            archive = Path(folder) / "test.zip"
            archive.write_bytes(self.archive)
            identity = acceptance.identity(meta, "8607")
            record = json.loads(acceptance.template(identity))
            self.assertEqual(len(record["r"]), 4)
            self.assertEqual({r[-1] for r in record["r"]}, {"000000"})
            for row in record["r"]:
                row[-1] = "111111"
            approval = self.entry(record)
            result = acceptance.verify(meta, "8607", archive, [approval])
            self.assertEqual(result["reviewer"], 262)
            self.assertEqual(result["identity"]["build_id"], build)
            self.assertEqual(len(result["environments"]), 4)
            for history in (
                [],
                [approval, approval],
                [{**approval, "user": {"id": True}}],
                [self.entry()],
            ):
                with self.assertRaises(CheckError):
                    acceptance.verify(meta, "8607", archive, history)
            for key in env:
                if key == "GITHUB_REPOSITORY":
                    continue
                with patch.dict("os.environ", {key: ""}), self.assertRaises(CheckError):
                    acceptance.verify(meta, "8607", archive, [approval])
            with (
                patch.dict("os.environ", {"GITHUB_RUN_ATTEMPT": "8"}),
                self.assertRaises(CheckError),
            ):
                acceptance.verify(meta, "8607", archive, [approval])
            archive.write_bytes(self.archive + b"replaced")
            with self.assertRaises(CheckError):
                acceptance.verify(meta, "8607", archive, [approval])
