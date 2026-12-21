"""Admission controls for the first compiled product crate."""

import unittest
from copy import deepcopy
from pathlib import Path

from scripts.python import licenses, policy, product
from scripts.python.common import ROOT, CheckError, toml


class CoreTests(unittest.TestCase):
    def test_stage_requires_the_library_only(self):
        cfg = toml(ROOT / "ci/stage.toml")
        # Keep the admission test for a library-only PR as the product advances.
        cfg.update(
            ci_gate_stage="1a",
            modules=["rax-core"],
            languages=["rust"],
            required_jobs=sorted(policy.BASE_JOBS | {"coverage", "rust-tests"}),
        )
        self.assertEqual(cfg["ci_gate_stage"], "1a")
        self.assertEqual(cfg["modules"], ["rax-core"])
        self.assertEqual(cfg["languages"], ["rust"])
        self.assertEqual(policy.read_manifest(cfg).name, "1a")
        jobs = set(cfg["required_jobs"])
        self.assertEqual(jobs, policy.BASE_JOBS | {"coverage", "rust-tests"})
        self.assertTrue(
            jobs.isdisjoint({"java-tests", "integration", "package-smoke", "desktop-acceptance"})
        )
        for key in ("modules", "languages", "required_jobs"):
            damaged = deepcopy(cfg)
            damaged[key].pop()
            with self.subTest(key=key), self.assertRaises(CheckError):
                policy.read_manifest(damaged)

    def test_analysis_is_measured_separately_per_guest(self):
        files = [
            Path("extension/src/main/java/ghidrarax/infrastructure/analysis/FunctionReader.java")
        ]
        self.assertEqual(policy.detect(files).name, "3", "analysis stage")
        cfg = toml(ROOT / "ci/stage.toml")
        self.assertEqual(policy.expected_counts(cfg)["semantic-checks"]["analysis"], 6)
        from scripts.python import analysis

        lines = [
            f"RAX_ANALYSIS {guest} {feature} {count} 0 0 2 0 0 {cases}"
            for guest in ("x86-64", "AArch64")
            for feature, count, cases in [
                ("branch", 4, 6),
                ("fields", 3 if guest == "x86-64" else 4, 4),
                ("strings", 2, 4),
            ]
        ]
        full = "\n".join(lines)
        valid = analysis.scores(full)
        self.assertEqual(len(valid), 6)
        self.assertEqual(valid["x86-64.fields"]["tp"], 3)
        self.assertEqual(valid["AArch64.branch"]["recall"], 1)
        for damaged in (
            "",
            full + "\n" + lines[0],
            full.replace(" 4 0 0 2", " 3 0 1 2", 1),
            full.replace(" 4 0 0 2", " 4 1 0 2", 1),
            full.replace(" 4 0 0 2", " 4 1 0 1", 1),
            full.replace(" 2 0 0 6", " 2 1 0 6", 1),
            full.replace(" 2 0 0 6", " 2 0 1 6", 1),
            full.replace(" 2 0 0 6", " 2 0 0 5", 1),
            full.replace("AArch64", "x86-64"),
            full.replace("fields", "arithmetic"),
            full.replace("branch", "branch broken"),
        ):
            with self.subTest(data=damaged), self.assertRaises(CheckError):
                analysis.scores(damaged)

    def test_sessions_require_the_guest_and_restoration_checks(self):
        cfg = toml(ROOT / "ci/stage.toml")
        self.assertEqual(
            policy.detect([Path("crates/rax-core/src/domain/execution/memory.rs")]).name, "4"
        )
        for item in ("sandbox", "configuration", "prepare"):
            self.assertIn(item, product.SEMANTIC_SUITES)
            self.assertIn(item, cfg["rust"]["tests"])
        self.assertIn(
            "restoresStackStateAndMaskOnANewRun",
            cfg["java"]["tests"]["ghidrarax.infrastructure.guest.InstructionTest"],
        )

    def test_reviewer_activation_requires_the_real_transaction_tests(self):
        cfg = toml(ROOT / "ci/stage.toml")
        gate = Path("extension/src/main/java/ghidrarax/infrastructure/edit/ProgramEditor.java")
        self.assertEqual(policy.detect([gate]).name, "5")
        self.assertIn(
            "concurrentEditorCannotJoinBetweenReadbackAndCommit",
            cfg["java"]["tests"]["ghidrarax.infrastructure.edit.EditorTest"],
        )

    def test_paths_require_a_real_replay(self):
        self.assertEqual(
            policy.detect([Path("crates/rax-analysis/src/domain/symbolic.rs")]).name, "6"
        )
        self.assertLessEqual({"paths", "path_scope", "path_wire"}, set(product.SEMANTIC_SUITES))
        cfg = toml(ROOT / "ci/stage.toml")
        self.assertIn(
            "replaysTheAlternativeUsingRealPcodeOnBothGuests",
            cfg["java"]["tests"]["ghidrarax.infrastructure.guest.InstructionTest"],
        )

    def test_process_gate_requires_both_guests_and_the_fixed_fixture(self):
        self.assertEqual(
            policy.detect([Path("crates/rax-core/src/domain/process/elf.rs")]).name, "7"
        )
        cfg = toml(ROOT / "ci/stage.toml")
        self.assertEqual(policy.expected_counts(cfg)["semantic-checks"]["qemu"], 18)
        from scripts.python import linux_reference as reference
        from scripts.python.process_cases import elf

        for arch in ("aarch64", "x86_64"):
            for example in ("hello", "echo", "badfd"):
                fixture = elf(arch, example)
                reference.validate(arch, example, fixture)
                with self.assertRaises(CheckError):
                    reference.validate(arch, example, fixture[:-1] + b"X")
        for architecture, case in [("mips", "hello"), ("x86_64", "other")]:
            with self.assertRaises(ValueError):
                elf(architecture, case)
        self.assertEqual(
            reference.returns(b"1 write(1,0x0,4) = 4\n2 write(42,0x0,4) = -1 errno=9 (Bad)"),
            [4, -9],
        )

    def test_record_stage_requires_migration_and_unpinned_history(self):
        cfg = toml(ROOT / "ci/stage.toml")
        storage = Path("extension/src/main/java/ghidrarax/infrastructure/records/LocalRecords.java")
        self.assertEqual(policy.detect([storage]).name, "8")
        self.assertIn("pages", product.SEMANTIC_SUITES)
        self.assertIn(
            "migrateTheDraftWithoutModifyingItsSource",
            cfg["java"]["tests"]["ghidrarax.infrastructure.records.LocalRecordsTest"],
        )

    def test_cargo_source_inventory(self):
        cfg = toml(ROOT / "ci/stage.toml")
        paths = [Path(p) for p in cfg["required_files"] + cfg["required_tests"]]
        product.inventory(cfg, paths)
        for extra in [
            "crates/other/src/lib.rs",
            "crates/rax-core/src/main.rs",
            "crates/rax-core/src/bin/other.rs",
            "crates/rax-core/build.rs",
            "unregistered/Cargo.toml",
            "crates/rax-core/tests/noop.rs",
        ]:
            with self.subTest(extra=extra), self.assertRaisesRegex(CheckError, "inventory"):
                product.inventory(cfg, [*paths, Path(extra)])
        with self.assertRaisesRegex(CheckError, "inventory"):
            product.inventory(cfg, [p for p in paths if p.name != "qemu.rs"])

    def test_unmeasured_or_missing_module_cannot_pass(self):
        metrics = {k: {"count": 2, "covered": 2} for k in product.METRICS}
        evidence = {
            "module": "rax-core",
            "toolchain": product.NIGHTLY,
            "metrics": metrics,
            "report_sha256": "b" * 64,
            "revision": "c" * 40,
        }
        product.check_measurement(evidence, "c" * 40)
        for key in ("module", "toolchain", "metrics", "revision", "report_sha256"):
            bad = deepcopy(evidence)
            del bad[key]
            with self.subTest(missing=key), self.assertRaises(CheckError):
                product.check_measurement(bad, "c" * 40)
        for key in metrics:
            for row in (
                {},
                {"count": 0, "covered": 0},
                {"count": 2, "covered": 1},
                {"count": True, "covered": True},
            ):
                bad = deepcopy(evidence)
                bad["metrics"][key] = row
                with self.subTest(metric=key, counts=row), self.assertRaises(CheckError):
                    product.check_measurement(bad, "c" * 40)

    def test_incomplete_cargo_output_is_rejected(self):
        expected = {"case_a", "case_b"}
        complete = "test case_a ... ok\ntest case_b ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        self.assertEqual(product.test_counts(complete, expected), 2)
        for bad in (
            "",
            complete.replace("case_b", "case_a"),
            complete.replace("2 passed", "1 passed"),
            complete.replace("case_a ... ok", "case_a ... ignored"),
            complete.replace("0 ignored", "1 ignored"),
            complete.replace("0 filtered", "1 filtered"),
        ):
            with self.subTest(output=bad), self.assertRaises(CheckError):
                product.test_counts(bad, expected)

    def test_definition_and_upstream_are_bound(self):
        cfg = toml(ROOT / "ci/third-party.toml")
        source = cfg["ports"]["qemu"]
        self.assertEqual(source["status"], "ported")
        self.assertEqual(cfg["ports"]["unicorn"]["status"], "local-verification")
        for field in ("destination", "ranges", "modified", "inputs", "tests", "distribution"):
            bad = deepcopy(cfg)
            del bad["ports"]["qemu"][field]
            with self.subTest(missing=field), self.assertRaises(CheckError):
                licenses.check_manifest(bad)
        with self.assertRaisesRegex(CheckError, "notice"):
            licenses.check_qemu_port(source, "no notice", "wrong origin")

    def test_pr_proof_selection(self):
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            "crates/rax-core/src/domain/value/masked.rs",
            "crates/rax-core/tests/values.rs",
            "ci/red.toml",
        ]:
            self.assertTrue(product.requires_red([name]))
        self.assertFalse(product.requires_red(["docs/stage-1a.ko.md", "README.md"]))

    def test_preflight_checks_versions_and_inputs_without_installing_rust(self):
        import shutil
        from tempfile import TemporaryDirectory

        cfg = toml(ROOT / "ci/stage.toml")
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for name in [*cfg["required_files"], *cfg["required_tests"], "ci/stage.toml"]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            for name, before, after, reason in [
                ("Cargo.lock", "0.1.0-dev", "0.2.0-dev", "lock"),
                ("Cargo.toml", "protocol_version = 1", "protocol_version = 2", "protocol"),
                ("crates/rax-core/Cargo.toml", "publish = false", "publish = true", "publication"),
                (
                    "crates/rax-core/Cargo.toml",
                    "version.workspace = true",
                    'version = "0.1.0-dev"',
                    "inherit",
                ),
            ]:
                path = root / name
                data = path.read_text()
                self.assertIn(before, data)
                path.write_text(data.replace(before, after))
                with self.subTest(item=before), self.assertRaisesRegex(CheckError, reason):
                    policy.preflight("local", root=root)
                path.write_text(data)
            valid = policy.preflight("local", root=root)
            self.assertIn("product", valid)
            self.assertRegex(valid["product"]["source_sha256"], "^[a-f0-9]{64}$")
            for name in [
                "crates/rax-core/src/domain/execution/session.rs",
                "crates/rax-core/tests/values.rs",
            ]:
                path = root / name
                path.write_text(path.read_text() + "\n")
                modified = policy.preflight("local", root=root)
                self.assertNotEqual(valid["product"], modified["product"])
                shutil.copyfile(ROOT / name, path)

    def test_instrumented_tests_must_match_the_stable_inventory(self):
        spec = {"example": ["case_a", "case_b"]}
        run = "     Running tests/example.rs (temporary/example)\n\nrunning 2 tests\ntest case_a ... ok\ntest case_b ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        self.assertEqual(product.suite_counts(run, spec), {"rax-core.example": 2})
        for bad in (
            "",
            run + run,
            run.replace("example.rs", "extra.rs"),
            run.replace("case_a", "unlisted"),
            run.replace("case_a ... ok", "case_a ... ignored"),
            run.replace("0 ignored", "1 ignored"),
        ):
            with self.subTest(output=bad), self.assertRaisesRegex(CheckError, "inventory"):
                product.suite_counts(bad, spec)

    def test_full_stack_registers_each_module_and_host_gate(self):
        cfg = toml(ROOT / "ci/stage.toml")
        self.assertIn("extension", cfg["modules"])
        self.assertEqual(
            set(cfg["modules"]), {*toml(ROOT / "ci/architecture.toml")["rust"], "extension"}
        )
        self.assertIn("package-smoke", cfg["required_jobs"])
        self.assertIn("java-tests", cfg["required_jobs"])
        self.assertIn("integration", cfg["required_jobs"])
        self.assertTrue(
            product.requires_red(["extension/src/main/java/ghidrarax/domain/Value.java"])
        )
        for field in ("modules", "languages", "required_jobs"):
            damaged = deepcopy(cfg)
            damaged[field].pop()
            with self.subTest(field=field), self.assertRaises(CheckError):
                policy.read_manifest(damaged)
