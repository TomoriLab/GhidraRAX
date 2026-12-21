import stat
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.python import version
from scripts.python.common import CheckError, run
from tests.python.projects import workspace


class VersionTests(unittest.TestCase):
    def test_source_bundle_keeps_its_identity_under_the_workspace(self):
        import os
        import shutil

        from scripts.python.common import ROOT, toml

        config = ROOT / ".cargo/config.toml"
        for key, value in toml(config)["env"].items():
            with self.subTest(setting=key):
                self.assertIsInstance(value, dict, "source ZIP requires mergeable Cargo settings")
                self.assertIs(value.get("force"), False)
        with TemporaryDirectory() as directory:
            outer = Path(directory)
            (outer / ".cargo").mkdir()
            shutil.copyfile(config, outer / ".cargo/config.toml")
            inner = outer / "GhidraRAX-worker"
            (inner / ".cargo").mkdir(parents=True)
            (inner / "src").mkdir()
            (inner / "Cargo.toml").write_text(
                '[package]\nname="source-check"\nversion="0.0.0"\nedition="2024"\n'
            )
            (inner / ".cargo/config.toml").write_text(
                '[env]\nRAX_BUILD_ID = { value = "verified-build", force = true }\n'
            )
            (inner / "src/main.rs").write_text('fn main() {print!("{}", env!("RAX_BUILD_ID"));}\n')
            env = dict(os.environ, RAX_BUILD_ID="ambient", CARGO_TARGET_DIR=str(outer / "target"))
            built = run(["cargo", "run", "--quiet", "--offline"], inner, env=env)
            self.assertEqual(built, "verified-build", "source ZIP metadata lost")

    def test_monotone_release(self):
        for tag, previous in [
            ("v0.1.0", []),
            ("v0.1.0-rc.1", []),
            ("v0.1.0-rc.10", ["v0.1.0-rc.2"]),
            ("v0.1.0", ["v0.1.0-rc.2"]),
            ("v0.1.1", ["v0.1.0"]),
            ("v1.0.0", ["v0.9.0"]),
        ]:
            version.check_tag(tag, tag[1:], previous)
        for tag in [
            "v0.1.0-dev",
            "v0.1.0+1",
            "vv0.1.0",
            "0.1.0",
            "v01.1.0",
            "v0.1",
            "v0.1.0-rc.0",
            "v0.1.0-rc.01",
            "v0.1.0-rc",
            "v0.1.0-rc.1+build",
            "v0.1.0-beta.2",
            "v0.1.0-rc.1\n",
        ]:
            with self.subTest(tag=tag), self.assertRaises(CheckError):
                version.check_tag(tag, tag.removeprefix("v"), [])
        for previous in ["v0.1.0-rc.2", "v0.1.0-rc.10", "v0.1.0", "v0.2.0"]:
            with self.assertRaises(CheckError):
                version.check_tag("v0.1.0-rc.2", "0.1.0-rc.2", [previous])
        with self.assertRaises(CheckError):
            version.check_tag("v1.0.0", "0.1.0", [])

    def test_real_metadata(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            workspace(root)
            run(["cargo", "generate-lockfile", "--offline"], root)
            self.assertEqual(version.workspace(root)["product_version"], "0.1.0-dev")
            file = root / "crates/rax-core/Cargo.toml"
            file.write_text(
                file.read_text().replace("version.workspace=true", 'version="0.1.0-dev"')
            )
            with self.assertRaisesRegex(CheckError, "inherit"):
                version.workspace(root)

    def test_zip_receipts(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            info = version.example_info()
            bins = version.build_examples(root, info)
            path = version.fixture_zip(root, info, bins)
            version.check_zip(path, info, bins)
            entries = []
            with zipfile.ZipFile(path) as z:
                for obj in z.infolist():
                    entries.append((obj.filename, z.read(obj), obj.external_attr))

            def with_errors(replace=None, remove="", mode="", reverse=False):
                with zipfile.ZipFile(path, "w") as z:
                    for name, data, attrs in reversed(entries) if reverse else entries:
                        if name == remove:
                            continue
                        item = zipfile.ZipInfo(name)
                        item.external_attr = (stat.S_IFREG | 0o644) << 16 if name == mode else attrs
                        z.writestr(item, (replace or {}).get(name, data))
                with self.assertRaises(CheckError):
                    version.check_zip(path, info, bins)

            for name in (version.JAR, version.INFO, version.PROP, *version.BINS.values()):
                with_errors(remove=name)
            for name in version.BINS.values():
                with_errors(mode=name)
            with_errors(reverse=True)
            with_errors({version.PROP: b"version=0.1.0-dev\n"})
            import json

            for field in info:
                with_errors({version.INFO: json.dumps({**info, field: "wrong"}).encode()})
            other = root / "other"
            other.mkdir()
            mismatch = dict(info, build_id="rebuilt")
            other_bins = version.build_examples(other, mismatch)
            for name in (*version.BINS.values(), version.JAR):
                replacement = next(p for p in other_bins.values() if p.name == Path(name).name)
                with_errors({name: replacement.read_bytes()})
            version.fixture_zip(root, info, bins)
            with self.assertRaisesRegex(CheckError, "source_revision"):
                version.check_zip(path, dict(info, source_revision="b" * 40), bins)
            with self.assertRaisesRegex(CheckError, "filename"):
                version.check_zip(path.rename(root / "wrong.zip"), info, bins)

    def test_version_metadata_cannot_override_cargo(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            workspace(root)
            run(["cargo", "generate-lockfile", "--offline"], root)
            file = root / "Cargo.toml"
            original = file.read_text()
            for key in ("product_version", "source_revision", "build_id", "target"):
                file.write_text(original + f'{key}="9.9.9"\n')
                with self.subTest(key=key), self.assertRaisesRegex(CheckError, "metadata"):
                    version.workspace(root)
            file.write_text(original.replace("0.1.0-dev", "0.2.0-dev"))
            with self.assertRaisesRegex(CheckError, "locked"):
                version.workspace(root)

    def test_jdk_property_and_manifest_scope(self):
        from scripts.python.common import JDK

        with TemporaryDirectory() as d:
            root = Path(d)
            info = version.example_info()
            bins = version.build_examples(root, info)
            path = version.fixture_zip(root, info, bins)
            with zipfile.ZipFile(path) as archive:
                entries = [(item, archive.read(item)) for item in archive.infolist()]

            def rewrite(properties, body):
                (root / "case.mf").write_text(body)
                run(
                    [
                        JDK / "jar",
                        "--create",
                        "--file",
                        "case.jar",
                        "--manifest",
                        "case.mf",
                        "Stub.class",
                    ],
                    root,
                )
                with zipfile.ZipFile(path, "w") as archive:
                    for item, content in entries:
                        archive.writestr(
                            item,
                            {
                                version.PROP: properties.encode(),
                                version.JAR: (root / "case.jar").read_bytes(),
                            }.get(item.filename, content),
                        )
                version.check_zip(path, info, bins)

            main = (root / "MANIFEST.MF").read_text()
            for text in ("version = 12.3", r"vers\u0069on:12.3", "version:12.2"):
                with self.subTest(text=text), self.assertRaisesRegex(CheckError, "duplicate"):
                    rewrite("version=12.2\n" + text + "\n", main)
            wrong = main.replace("Rax-Build-Id: test-1", "Rax-Build-Id: test-2")
            with self.assertRaisesRegex(CheckError, "Rax-Build-Id"):
                rewrite("version=12.2\n", wrong + "Name: Stub.class\nRax-Build-Id: test-1\n\n")
            rewrite("version = 12.2\n", main + "Name: Stub.class\nRax-Build-Id: other\n\n")
