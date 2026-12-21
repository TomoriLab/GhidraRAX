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

    def test_reviewed_qemu_fragments_and_port_are_bound(self):
        from scripts.python.common import TOOLS

        record = toml(ROOT / "ci/third-party.toml")["ports"]["qemu"]
        original = (TOOLS / "upstream" / record["sha256"]).read_text()
        port = (ROOT / record["destination"]).read_text()
        licenses.check_qemu_port(record, original, port)
        for bad_ranges in (["45-46"], [*record["ranges"], "285-291"], ["1-4"], ["0-1"]):
            with self.subTest(ranges=bad_ranges), self.assertRaisesRegex(CheckError, "range"):
                licenses.check_qemu_port({**record, "ranges": bad_ranges}, original, port)
        for change, category in [
            (port.replace("Copyright", "Contributor"), "notice"),
            (port.replace(record["modified"], "2000-01-01"), "metadata"),
            (port.replace("fn fold_xx_to_i", "fn unknown"), "mapped"),
            (port.replace("a.z_mask & b.z_mask", "a.z_mask | b.z_mask"), "provenance"),
        ]:
            with self.subTest(reason=category), self.assertRaisesRegex(CheckError, category):
                licenses.check_qemu_port(record, original, change)

    def test_approval_scope_cannot_be_inferred_from_an_arithmetic_test(self):
        data = toml(ROOT / "ci/third-party.toml")
        for field, new in [
            ("worker_link", False),
            ("distribution", True),
            ("reviewer", "auto"),
            ("basis", "MIT"),
            ("revision", "0" * 40),
            ("ranges", ["1-5"]),
        ]:
            with self.subTest(field=field), self.assertRaises(CheckError):
                modified = deepcopy(data)
                modified["review"]["x86"][field] = new
                licenses.check_manifest(modified)

    def test_notice_sources_bind_the_archive_and_repository_version(self):
        import io
        import tarfile
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from scripts.python import notices
        from scripts.python.common import sha256

        with TemporaryDirectory() as folder:
            archive = Path(folder) / "sample.crate"
            with tarfile.open(archive, "w:gz") as sample:
                for name, text in {
                    "Cargo.toml": b'[package]\nname="sample"\nversion="1.2.3"\nlicense="MIT"',
                    "LICENSE": b"Notice with exact spacing\n",
                    "nested/COPYRIGHT": b"Nested attribution",
                    "src/lib.rs": b"// Source code stays outside the notice.",
                }.items():
                    info = tarfile.TarInfo(f"sample-1.2.3/{name}")
                    info.size = len(text)
                    sample.addfile(info, io.BytesIO(text))
            digest = sha256(archive)
            manifest, rev, documents = notices.read_archive(archive, "sample-1.2.3", digest)
            self.assertEqual(manifest["license"], "MIT")
            self.assertIsNone(rev)
            self.assertEqual(set(documents), {"LICENSE", "nested/COPYRIGHT"})
            self.assertEqual(documents["LICENSE"], b"Notice with exact spacing\n")
            archive.write_bytes(archive.read_bytes() + b"changed")
            with self.assertRaisesRegex(CheckError, "changed Cargo archive"):
                notices.read_archive(archive, "sample-1.2.3", digest)

        data = toml(ROOT / "ci/cargo-notices.toml")
        for name, source in data["packages"].items():
            if source["basis"] != "upstream":
                continue
            package = {
                "name": name,
                "version": source["version"],
                "repository": "https://example.org/test",
            }
            files = {}
            notices.supplement(data, package, source["revision"], files)
            self.assertTrue(files)
            with self.assertRaisesRegex(CheckError, "changed source"):
                notices.supplement(data, package, "0" * 40, {})
            bad = deepcopy(data)
            bad["checksums"][source["files"][0]] = "0" * 64
            with self.assertRaisesRegex(CheckError, "modified upstream notice"):
                notices.supplement(bad, package, source["revision"], {})

    def test_extension_includes_port_and_dependency_notices(self):
        from scripts.python import ghidra

        files = ghidra.package_files()
        self.assertIn("GhidraRAX/THIRD_PARTY_NOTICES", files, "missing top-level notice")
        body = files["GhidraRAX/THIRD_PARTY_NOTICES"].read_text()
        for part in ["Unicorn", "LGPL-2.1-or-later", "rax-worker", "QEMU", "licenses/cargo.txt"]:
            self.assertIn(part, body)
        self.assertIn("GhidraRAX/licenses/cargo.txt", files)

    def test_static_port_requires_corresponding_sources_and_both_notices(self):
        from scripts.python import ghidra

        files = ghidra.package_files()
        for name in ("COPYING.LESSER", "COPYING.LIB-2.0", "NOTICE.md", "unicorn.rs", "RELINK.md"):
            item = "GhidraRAX/licenses/unicorn/" + name
            with self.subTest(member=item):
                self.assertIn(item, files)
                self.assertTrue(files[item].is_file())
