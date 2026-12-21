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
                    "UNLICENSE": b"Public domain text",
                    "assets/font-LICENSE": b"Font attribution",
                    "image.svg.LICENSE": b"Drawing attribution",
                    "freetype2/docs/FTL.TXT": b"FreeType terms",
                    "update-copyright-year": b"Helper, not a notice",
                    "src/lib.rs": b"// Source code stays outside the notice.",
                }.items():
                    info = tarfile.TarInfo(f"sample-1.2.3/{name}")
                    info.size = len(text)
                    sample.addfile(info, io.BytesIO(text))
            digest = sha256(archive)
            manifest, rev, documents = notices.read_archive(archive, "sample-1.2.3", digest)
            self.assertEqual(manifest["license"], "MIT")
            self.assertIsNone(rev)
            self.assertEqual(
                set(documents),
                {
                    "LICENSE",
                    "nested/COPYRIGHT",
                    "UNLICENSE",
                    "assets/font-LICENSE",
                    "image.svg.LICENSE",
                    "freetype2/docs/FTL.TXT",
                },
            )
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

    def test_port_notices_live_in_both_source_and_license_directories(self):
        from scripts.python.common import TOOLS

        config = toml(ROOT / "ci/third-party.toml")
        for name, file in (("qemu", "LICENSE"), ("unicorn", "HEADER")):
            with self.subTest(name=name):
                record = config["ports"][name]
                source = TOOLS / "upstream" / record["sha256"]
                header = source.read_text().split("*/", 1)[0] + "*/"
                code = ROOT / f"crates/rax-core/src/domain/instruction/{name}.rs"
                self.assertTrue(
                    code.read_text().startswith(header), "missing original source header"
                )
                directory = ROOT / "licenses" / name
                self.assertTrue((directory / file).is_file(), f"{name}: missing standalone notice")
                stripped = (
                    "\n".join(
                        line.removeprefix(" *").removeprefix(" ")
                        for line in header.splitlines()[1:-1]
                    )
                    + "\n"
                )
                self.assertEqual((directory / file).read_text(), stripped)
                notice = (directory / "NOTICE.md").read_text()
                for token in (
                    record["notice"],
                    record["revision"],
                    record["review_basis"],
                    *record["functions"],
                ):
                    self.assertIn(token, notice)

    def test_all_packaged_notices_have_unambiguous_paths(self):
        from scripts.python import ghidra

        files = ghidra.package_files()
        index = (ROOT / "THIRD_PARTY_NOTICES").read_text()
        for entry in (
            "qemu/NOTICE.md",
            "qemu/LICENSE",
            "unicorn/HEADER",
            "unicorn/NOTICE.md",
            "unicorn/COPYING.LESSER",
            "unicorn/COPYING.LIB-2.0",
            "unicorn/RELINK.md",
            "uchu/UNLICENSE",
            "rust/COPYRIGHT-library.html",
        ):
            with self.subTest(entry=entry):
                self.assertIn("GhidraRAX/licenses/" + entry, list(files), entry)
                self.assertIn("licenses/" + entry, index)
        self.assertNotIn("licenses/qemu.rs for the MIT text", index)

    def test_standard_library_notice_tracks_the_actual_compiler(self):
        import hashlib
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        from scripts.python import notices

        with TemporaryDirectory() as temp:
            folder = Path(temp)
            report = folder / "share/doc/rust/COPYRIGHT-library.html"
            report.parent.mkdir(parents=True)
            report.write_bytes(b"nightly")
            digests = {
                name: hashlib.sha256(data).hexdigest()
                for name, data in [("1.100.1", b"stable"), ("nightly-2026-12-20", b"nightly")]
            }
            data = {"rust_library": {"reports": digests}}
            with (
                patch.object(notices, "REPORTS", folder),
                patch.object(notices, "run", return_value=str(folder)),
                patch.object(notices, "toml", return_value=data),
            ):
                with self.assertRaisesRegex(CheckError, "standard library"):
                    notices.copy_runtime({"RUSTUP_TOOLCHAIN": "1.100.1"})
                notices.copy_runtime({"RUSTUP_TOOLCHAIN": "nightly-2026-12-20"})
                self.assertEqual((folder / report.name).read_bytes(), b"nightly")

    def test_coverage_resources_have_separate_license_texts(self):
        for filename in ("EPL-2.0.txt", "LLVM-LICENSE.txt", "NOTICE.md"):
            self.assertTrue(
                (ROOT / "licenses/reports" / filename).is_file(), "missing report license"
            )
            self.assertNotIn("licenses/reports/" + filename, licenses.bundle_files())

    def test_archives_require_each_matching_source_and_standalone_notice(self):
        from io import BytesIO
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from zipfile import ZipFile

        with TemporaryDirectory() as temp, patch.object(licenses, "REPORTS", Path(temp)):
            for name in ["COPYRIGHT-library.html", "option-ext-0.2.0.crate", "cargo.txt"]:
                (Path(temp) / name).write_text("synthetic " + name)
            folder = Path(temp) / "bundle"
            licenses.copy_bundle(folder)
            inputs = {
                str(f.relative_to(folder)): f.read_bytes() for f in folder.rglob("*") if f.is_file()
            }

            def check(payload, prefix):
                data = BytesIO()
                with ZipFile(data, "w") as output:
                    for entry, raw in payload.items():
                        output.writestr(prefix + entry, raw)
                with ZipFile(data) as archive:
                    licenses.check_bundle(archive, prefix)

            for root in ("GhidraRAX/", "GhidraRAX-worker/"):
                check(inputs, root)
                for file in inputs:
                    with self.subTest(root=root, file=file):
                        omitted = inputs.copy()
                        del omitted[file]
                        with self.assertRaisesRegex(CheckError, "missing"):
                            check(omitted, root)
                        with self.assertRaisesRegex(CheckError, "mismatch"):
                            check({**inputs, file: b"modified"}, root)

    def test_original_credit_cannot_be_removed_from_either_copy(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        data = toml(ROOT / "ci/third-party.toml")
        from scripts.python.common import TOOLS

        for name, record in data["ports"].items():
            original = (TOOLS / "upstream" / record["sha256"]).read_text()
            port = (ROOT / licenses.PORT_ROOT / (name + ".rs")).read_text()
            licenses.compare_headers(name, record, original, port)
            with self.assertRaisesRegex(CheckError, "upstream code notice"):
                licenses.compare_headers(
                    name, record, original, port.replace("Copyright", "Removed")
                )
            with self.assertRaisesRegex(CheckError, "license identifier"):
                licenses.compare_headers(
                    name, record, original, port.replace("SPDX-License-Identifier", "Changed")
                )
            with TemporaryDirectory() as temp, patch.object(licenses, "ROOT", Path(temp)):
                file = Path(temp) / record["header_file"]
                file.parent.mkdir(parents=True)
                file.write_text("Incomplete")
                with self.assertRaisesRegex(CheckError, "standalone notices differ"):
                    licenses.compare_headers(name, record, original, port)

    def test_port_metadata_cannot_hide_a_standalone_notice(self):
        data = toml(ROOT / "ci/third-party.toml")
        for name in ("qemu", "unicorn"):
            for field in ("header_file", "header_sha256", "notice_file"):
                modified = deepcopy(data)
                modified["ports"][name][field] = "LICENSE"
                with self.subTest(name=name, field=field), self.assertRaises(CheckError):
                    licenses.check_manifest(modified)

    def test_build_wrapper_and_its_redistribution_terms_are_identified(self):
        from zipfile import ZipFile

        with ZipFile(ROOT / "extension/gradle/wrapper/gradle-wrapper.jar") as jar:
            license_file = ROOT / "licenses/gradle/LICENSE"
            self.assertTrue(license_file.is_file(), "missing Gradle license")
            self.assertEqual(license_file.read_bytes(), jar.read("META-INF/LICENSE"))
        self.assertIn(
            "SPDX-License-Identifier: Apache-2.0", (ROOT / "extension/gradlew").read_text()
        )
        self.assertTrue((ROOT / "licenses/gradle/NOTICE").is_file())

    def test_static_port_requires_corresponding_sources_and_both_notices(self):
        from scripts.python import ghidra

        files = ghidra.package_files()
        for name in ("COPYING.LESSER", "COPYING.LIB-2.0", "NOTICE.md", "unicorn.rs", "RELINK.md"):
            item = "GhidraRAX/licenses/unicorn/" + name
            with self.subTest(member=item):
                self.assertIn(item, files)
                self.assertTrue(files[item].is_file())
