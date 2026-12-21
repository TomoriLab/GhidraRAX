import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.python import architecture as arch
from scripts.python.common import CheckError, run
from tests.python.projects import java_layers, workspace


class BoundaryTests(unittest.TestCase):
    def test_real_rust_declarations_and_renames(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(root)
            run(["cargo", "generate-lockfile", "--offline"], root)
            run(["cargo", "rax-check", "--offline"], root)
            arch.check_rust(root)
            core = root / "crates/rax-core"
            (core / "src/lib.rs").write_text("pub use rax_protocol::marker;\n")
            diag = run(
                ["cargo", "check", "-p", "rax-core", "--locked", "--offline"], root, expected=101
            )
            self.assertIn("E0432", diag)
            manifest = core / "Cargo.toml"
            original = manifest.read_text()
            for section, optional in [
                ("", True),
                ("", False),
                ("[dev-dependencies]", False),
                ("[build-dependencies]", False),
                ("[target.'cfg(windows)'.dependencies]", False),
            ]:
                manifest.write_text(
                    original
                    + section
                    + '\nwire={package="rax-protocol", path="../rax-protocol", optional='
                    + str(optional).lower()
                    + "}\n"
                )
                run(["cargo", "generate-lockfile", "--offline"], root)
                with (
                    self.subTest(section=section, optional=optional),
                    self.assertRaisesRegex(CheckError, "rax-core.*rax-protocol"),
                ):
                    arch.check_rust(root)

    def test_isolated_java_and_internal_edges(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            java_layers(root)
            arch.check_java(root)
            file = root / "ghidrarax/infrastructure/Item.java"
            file.write_text(
                "package ghidrarax.infrastructure; public class Item { public ghidrarax.domain.Item expose(){return null;} }\n"
            )
            with self.assertRaisesRegex(CheckError, "infrastructure.*domain"):
                arch.check_java(root)
            (root / "ghidrarax/domain/Item.java").write_text(
                "package ghidrarax.domain; public class Item { javax.swing.JPanel panel; }\n"
            )
            with self.assertRaisesRegex(CheckError, "java.desktop|javax.swing"):
                arch.check_java(root)

    def test_deep_dependencies_and_cycle(self):
        for edges, expected in [
            ({"rax-core": ["lib"], "lib": ["tokio"]}, "rax-core.*lib.*tokio"),
            ({"rax-worker": ["lib"], "lib": ["gpui"]}, "rax-worker.*gpui"),
            ({"rax-core": ["rax-analysis"], "rax-analysis": ["rax-core"]}, "cycle"),
        ]:
            with self.subTest(edges=edges), self.assertRaisesRegex(CheckError, expected):
                arch.check_graph(edges, arch.policy())

    def test_java_packages_cannot_escape_the_class_inventory(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            java_layers(root)
            relay = root / "bridge/Relay.java"
            relay.parent.mkdir()
            relay.write_text(
                "package bridge; public final class Relay { public ghidrarax.domain.Item value; }\n"
            )
            (root / "ghidrarax/infrastructure/Item.java").write_text(
                "package ghidrarax.infrastructure; public class Item { public bridge.Relay value; }\n"
            )
            with self.assertRaisesRegex(CheckError, "bridge"):
                arch.check_java(root)

    def test_java_package_does_not_depend_on_source_location(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            java_layers(root)
            source = root / "ghidrarax/application/Item.java"
            source.write_text(
                source.read_text().replace(
                    "class Item {", "class Item { public javax.swing.JLabel view;"
                )
            )
            with self.assertRaisesRegex(CheckError, "java.desktop|javax.swing"):
                arch.check_java(root)
            moved = root / "alternate/Item.java"
            moved.parent.mkdir()
            source.rename(moved)
            with self.assertRaisesRegex(CheckError, "package|java.desktop|javax.swing"):
                arch.check_java(root)

    def test_core_separates_values_instructions_and_sessions(self):
        from scripts.python.common import ROOT

        src = ROOT / "crates/rax-core/src"
        for relative in [
            "domain/value/masked.rs",
            "domain/value/operand.rs",
            "domain/instruction/qemu.rs",
            "domain/instruction/contracts.rs",
            "domain/execution/session.rs",
        ]:
            with self.subTest(path=relative):
                self.assertTrue((src / relative).is_file(), f"missing domain source {relative}")
        self.assertEqual({path.name for path in src.glob("*.rs")}, {"lib.rs"})
