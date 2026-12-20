import unittest
from copy import deepcopy

from scripts.python import licenses
from scripts.python.common import ROOT, CheckError, toml


class LicenseTests(unittest.TestCase):
    def test_pending_is_not_shippable(self):
        config = toml(ROOT / "ci/third-party.toml")
        licenses.check_manifest(config)
        for name in config["ports"]:
            for field in (
                "revision",
                "source",
                "functions",
                "notice",
                "sha256",
                "review_basis",
                "usage",
                "module",
            ):
                changed = deepcopy(config)
                del changed["ports"][name][field]
                with self.subTest(name=name, key=field), self.assertRaises(CheckError):
                    licenses.check_manifest(changed)
            changed = deepcopy(config)
            changed["ports"][name]["status"] = "approved"
            with self.assertRaises(CheckError):
                licenses.check_manifest(changed)
        for distribution in ("zip", "separate"):
            for tool in config["reference"]:
                changed = deepcopy(config)
                changed["distribution"][distribution].append(tool)
                with self.assertRaises(CheckError):
                    licenses.check_manifest(changed)

    def test_simulated_static_distribution(self):
        record = {
            "approval": "fixture-reviewed",
            "license": "LGPL-2.1-or-later",
            "scope": "worker-static",
            "modules": ["rax-core", "rax-worker"],
            "source_revision": "a" * 40,
            "build_id": "build-A",
            "notice": True,
            "license_text": True,
            "change_log": True,
            "headers": True,
            "link_map": True,
            "source": True,
            "relink_inputs": True,
            "build_install": True,
            "modification_rights": True,
            "relink_passed": True,
        }

        def validate(sample):
            licenses.check_fixture(sample, "a" * 40, "build-A")

        validate(record)
        for key in record:
            with self.subTest(missing=key), self.assertRaises(CheckError):
                validate({k: v for k, v in record.items() if k != key})
        for key, value in [
            ("scope", "test-only"),
            ("scope", "unlisted"),
            ("source_revision", "b" * 40),
            ("build_id", "another"),
            ("license", "MIT"),
            ("modules", ["rax-worker", "unicorn"]),
            ("relink_passed", False),
        ]:
            with self.subTest(field=key), self.assertRaises(CheckError):
                validate({**record, key: value})
