"""Mutation controls on synthetic data. No product execution is claimed."""

import unittest
from copy import deepcopy

from scripts.python.common import ROOT, CheckError
from scripts.python.semantics import (
    compare_fields,
    compare_steps,
    expected_trace,
    masked,
    smoke_rows,
    verify_smoke,
)


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.rows = expected_trace(ROOT)

    def test_per_step_counts_and_writes(self):
        self.assertEqual(len(self.rows), 10)
        compare_steps(self.rows, deepcopy(self.rows))
        for i, row in enumerate(self.rows):
            for key, value in [
                ("rust", 0),
                ("rust", 2),
                ("java", 0),
                ("java", 2),
                ("ghidra", 1),
                ("healthy", False),
                ("rule", "local_zero"),
                ("route", "ghidra_corrected"),
                ("complete", False),
                ("writes", row["writes"][:-1]),
                ("writes", row["writes"] + ["RAX"]),
                ("seq", row["seq"] + 1),
                ("same_source", not row["same_source"]),
                ("evidence", row["evidence"] + 1),
                ("next_pc", 0),
                ("pc", 1),
            ]:
                changed = deepcopy(self.rows)
                changed[i][key] = value
                with self.subTest(index=i, field=key), self.assertRaisesRegex(CheckError, key):
                    compare_steps(self.rows, changed)
        for key in ("rust", "java"):
            bad = deepcopy(self.rows)
            bad[0][key] = 0
            bad[1][key] = 2
            with self.assertRaises(CheckError):
                compare_steps(self.rows, bad)

    def test_flags_values_and_invalid_reports(self):
        for i, field, bit in [
            (1, "flags", 4),
            (2, "flags", 11),
            (7, "flags", 0),
            (5, "value", 32),
            (0, "value", 60),
        ]:
            bad = deepcopy(self.rows)
            bad[i][field] ^= 1 << bit
            with self.assertRaisesRegex(CheckError, field):
                compare_steps(self.rows, bad)
        for bad in ([], self.rows[1:], self.rows + self.rows[:1]):
            with self.assertRaises(CheckError):
                compare_steps(self.rows, bad)
        for field in ["java", "rust", "ghidra", "flags", "healthy", "mask"]:
            bad = deepcopy(self.rows)
            del bad[0][field]
            with self.assertRaises(CheckError):
                compare_steps(self.rows, bad)

    def test_masks_and_causes(self):
        original = masked(8, 0x4A, 0x0F, [(4, 4, "arch_undefined")])
        self.assertEqual(
            original, masked(8, 0x0A, 15, [(4, 2, "arch_undefined"), (6, 2, "arch_undefined")])
        )
        missing = masked(8, 0x4A, 15, [(4, 4, "missing_input")])
        with self.assertRaisesRegex(CheckError, "cause"):
            compare_fields(original, missing, "masked value")
        for spans in [
            [],
            [(4, 5, "missing_input")],
            [(3, 5, "missing_input")],
            [(4, 4, "error")],
            [(4, 4, "missing_input")] * 2,
        ]:
            with self.assertRaises(CheckError):
                masked(8, 0, 15, spans)
        changed = deepcopy(self.rows)
        changed[0]["mask"] ^= 1
        with self.assertRaisesRegex(CheckError, "mask"):
            compare_steps(self.rows, changed)

    def test_memory_and_branch(self):
        steps = [
            {
                "seq": 1,
                "accesses": [
                    ["write", 0x70000004, 4, "44332211"],
                    ["read", 0x70000004, 4, "44332211"],
                ],
                "target": 0x401020,
            }
        ]
        for k, v in [(0, "read"), (1, 0x70000008), (2, 8), (3, "11223344")]:
            changed = deepcopy(steps)
            changed[0]["accesses"][0][k] = v
            with self.assertRaisesRegex(CheckError, "accesses"):
                compare_fields(steps[0], changed[0], "step 1")
        with self.assertRaisesRegex(CheckError, "target"):
            compare_fields(steps[0], dict(steps[0], target=0x401010), "step 1")

    def test_inputs(self):
        rows = smoke_rows(ROOT)
        for bad in (rows[1:], rows + rows[:1], [*rows[:-1], rows[0]]):
            with self.assertRaises(CheckError):
                verify_smoke(bad)
        for key, replacement in [
            ("final_pc", "0x401010"),
            ("store_count", "1"),
            ("case", "unknown"),
            ("stop_reason", "missing_input"),
        ]:
            bad = deepcopy(rows)
            bad[0][key] = replacement
            with self.assertRaises(CheckError):
                verify_smoke(bad)

    def test_port_output_contracts(self):
        from unittest.mock import patch

        from scripts.python.semantics import port_rows

        for field, value in [
            ("flags_written", "SF|ZF"),
            ("flags_preserved", "AF"),
            ("operand_bits", "64"),
            ("source_rule", "local_zero"),
            ("destination_effect", "preserve_rax"),
            ("ghidra_executions", "1"),
        ]:
            mutated = port_rows(ROOT)
            mutated[0][field] = value
            with (
                self.subTest(field=field),
                patch("scripts.python.semantics.read_csv", return_value=mutated),
                self.assertRaises(CheckError),
            ):
                port_rows(ROOT)

    def test_rule_version_is_an_integer_in_the_manifest(self):
        from unittest.mock import patch

        from scripts.python.common import toml
        from scripts.python.semantics import port_rows

        config = toml(ROOT / "ci/stage.toml")
        for version in (2, True, 1.0, "1", None):
            config["ports"]["x64_add_eax_ecx"]["rule_version"] = version
            with (
                self.subTest(version=repr(version)),
                patch("scripts.python.semantics.toml", return_value=config),
                self.assertRaisesRegex(CheckError, "rule_version"),
            ):
                port_rows(ROOT)

    def test_contradictory_inputs(self):
        for arch, seed in [
            ("x86:LE:64:default", "EDI=0x0|RSP=0x70000000"),
            ("AARCH64:LE:64:v8A", "w0=0|sp=0x70000000"),
        ]:
            cases = smoke_rows(ROOT)
            missing = next(
                r for r in cases if r["language_id"] == arch and r["case"] == "zeroMissing"
            )
            missing["register_seeds"] = seed
            with self.subTest(arch=arch), self.assertRaisesRegex(CheckError, "input|seed"):
                verify_smoke(cases)
        for field, value in [
            ("register_seeds", ""),
            ("register_seeds", "EDI=1|edi=0"),
            ("code_bytes", "0x90"),
            ("decoded_instructions", "bad / bad / bad / bad / bad"),
        ]:
            cases = smoke_rows(ROOT)
            cases[0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(CheckError):
                verify_smoke(cases)

    def test_independent_provenance_is_required_even_on_matching_steps(self):
        for field, value in [
            ("oracle_sources", []),
            ("oracle_sources", ["unicorn"]),
            ("oracle_sources", ["unicorn", "qemu"]),
            ("oracle_sources", ["imaginary"]),
            ("spec", ""),
            ("spec", "arm-v1"),
            ("evidence", 0),
        ]:
            for side in ("both", "observed"):
                want = deepcopy(self.rows)
                got = deepcopy(want)
                got[0][field] = value
                if side == "both":
                    want[0][field] = value
                with (
                    self.subTest(field=field, value=value, side=side),
                    self.assertRaises(CheckError),
                ):
                    compare_steps(want, got)
        # Even two identically truncated instruction records cannot certify one another.
        stripped = [{"seq": 1, "value": 0, "rust": 1, "java": 1, "ghidra": 0}]
        with self.assertRaisesRegex(CheckError, "evidence|encoding|oracle"):
            compare_steps(stripped, deepcopy(stripped))
        for field in ("oracle_sources", "spec", "evidence"):
            want = deepcopy(self.rows)
            want[0].pop(field, None)
            with self.subTest(field=field), self.assertRaises(CheckError):
                compare_steps(want, deepcopy(want))

    def test_add_immediate_exercises_zero_and_preserves_fixed_af(self):
        import csv
        from unittest.mock import patch

        from scripts.python import reference as ref
        from scripts.python.semantics import port_rows

        row = next(row for row in port_rows(ROOT) if row["case_id"] == "x64_add_eax_20")
        with (ROOT / "tests/fixtures/step-values.csv").open() as f:
            sample = next(v for v in csv.DictReader(f) if v["case_id"] == row["case_id"])
        transitions = set()
        original = ref.arithmetic

        def record(op, width, lhs, rhs):
            value, flags = original(op, width, lhs, rhs)
            transitions.add((lhs, value, flags))
            return value, flags

        with patch.object(ref, "arithmetic", side_effect=record):
            ref.check_instruction(row, sample)
        self.assertIn((0x12345678FFFFFFE0, 0, 0x45), transitions)
        self.assertFalse(any(flags & 0x10 for _, _, flags in transitions))
