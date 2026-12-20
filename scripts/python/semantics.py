"""Stage-zero instruction evidence, masked values and fixed regression inputs."""

from __future__ import annotations

import csv
import re
from collections import Counter
from importlib import metadata
from pathlib import Path

from .common import ROOT, CheckError, require, run, sha256, toml

LANGS = {"x86:LE:64:default": "x86", "AARCH64:LE:64:v8A": "a64"}
START = 0x401000
COLUMNS = [
    "language_id",
    "case",
    "start_pc",
    "code_bytes",
    "register_seeds",
    "decoded_instructions",
    "completed_instructions",
    "stop_reason",
    "final_pc",
    "observed",
    "load_count",
    "store_count",
]
PORT_COLUMNS = [
    "case_id",
    "language_id",
    "code_bytes",
    "instruction",
    "operand_bits",
    "length_bytes",
    "route",
    "source_rule",
    "destination_effect",
    "flags_written",
    "flags_preserved",
    "rust_calculations",
    "ghidra_executions",
    "java_applications",
]


def read_csv(path, fields):
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        require(reader.fieldnames == fields, f"{path}: unexpected columns")
        result = list(reader)
        require(
            result and all(None not in r and None not in r.values() for r in result),
            f"{path}: malformed or empty",
        )
        return result


def smoke_rows(root):
    return read_csv(root / "docs/cpu-smoke-cases.csv", COLUMNS)


def parse_seeds(text):
    seeds = {}
    for part in text.split("|"):
        name, sep, value = part.lower().partition("=")
        require(
            sep and re.fullmatch(r"[a-z][a-z0-9]*", name) and name not in seeds,
            f"invalid or duplicate input register: {part}",
        )
        require(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", value), f"invalid seed: {part}")
        seeds[name] = int(value, 16 if value.startswith("0x") else 10)
        require(seeds[name] < 1 << 64, f"seed outside 64 bits: {part}")
    return tuple(sorted(seeds.items()))


def _check_decode(arch, code, row, steps):
    from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs

    def normalize(instruction):
        # Spelling and radix differ between Ghidra and Capstone.
        text = re.sub(r"^je\b", "jz", instruction.strip().lower())
        text = re.sub(r"0x[0-9a-f]+", lambda m: str(int(m[0], 16)), text)
        return re.sub(r"[\s#]", "", text)

    decoder = Cs(CS_ARCH_X86, CS_MODE_64) if arch == "x86" else Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    decoded = list(decoder.disasm(code, START))
    require(sum(i.size for i in decoded) == len(code), f"{row['case']}: incomplete decode")
    # The input diagnostic names the first blocked instruction, not the rest of the block.
    visible = decoded if steps else decoded[:1]
    actual = [normalize(i.mnemonic + " " + i.op_str) for i in visible]
    expected = [normalize(op) for op in row["decoded_instructions"].split(" / ")]
    require(
        expected == actual, f"{row['case']}: decoded instructions {actual} differ from {expected}"
    )


def verify_smoke(rows, *, root=ROOT, decode=True):
    spec = toml(root / "tests/fixtures/smoke.toml")
    require(len(rows) == 18, "expected 18 CPU cases")
    seen = set()
    conditions = {}
    for row in rows:
        key = (row["language_id"], row["case"])
        require(key not in seen and key[0] in LANGS, f"duplicate or unknown case: {key}")
        seen.add(key)
        arch = LANGS[key[0]]
        target = spec[arch].get(key[1])
        require(isinstance(target, list), f"unknown case: {key}")
        steps, offset, loads, stores, description = target
        expected = {
            "start_pc": hex(START),
            "final_pc": hex(START + offset),
            "observed": description,
            "stop_reason": "completed" if steps else "missing_input",
            "completed_instructions": str(steps),
            "load_count": str(loads),
            "store_count": str(stores),
        }
        for k, v in expected.items():
            require(row[k] == v, f"{key} {k}: expected {v}, observed {row[k]}")
        require(re.fullmatch("0x(?:[a-f0-9]{2})+", row["code_bytes"]), f"invalid bytes: {key}")
        code = bytes.fromhex(row["code_bytes"][2:])
        seeds = parse_seeds(row["register_seeds"])
        identity = (arch, START, code, seeds)
        require(identity not in conditions, f"{key}: duplicate input of {conditions.get(identity)}")
        conditions[identity] = key
        expected_code, expected_seeds = spec["inputs"][arch][key[1]]
        require(
            code.hex() == expected_code and seeds == parse_seeds(expected_seeds),
            f"{key}: input bytes or register seeds differ from the approved fixture",
        )
        if key[1] in ("zero0", "zero1", "zeroMissing"):
            zero_reg = "edi" if arch == "x86" else "w0"
            seed = {"zero0": 0, "zero1": 1, "zeroMissing": None}[key[1]]
            require(dict(seeds).get(zero_reg) == seed, f"{key}: contradictory input for {zero_reg}")
        require(
            len(row["decoded_instructions"].split(" / ")) == max(steps, 1),
            f"{key}: instruction count",
        )
        if decode:
            _check_decode(arch, code, row, steps)
    require(
        Counter(lang for lang, _ in seen) == dict.fromkeys(LANGS, 9), "expected nine per language"
    )


def port_rows(root):
    rows = read_csv(root / "docs/engine-port-matrix.csv", PORT_COLUMNS)
    ports = toml(root / "ci/stage.toml")["ports"]
    require(
        len(ports) == len(rows) == 10 and {r["case_id"] for r in rows} == ports.keys(),
        "missing port or duplicate ID",
    )
    require(len({(r["language_id"], r["code_bytes"]) for r in rows}) == 10, "duplicate encoding")
    for row in rows:
        require(set(row) == set(PORT_COLUMNS), "unexpected port fields")
        item = ports[row["case_id"]]
        expected = ("SF|ZF|CF|OF|PF|AF", "") if LANGS[row["language_id"]] == "x86" else ("", "NZCV")
        require(
            (row["flags_written"], row["flags_preserved"]) == expected,
            f"{row['case_id']}: flag effects",
        )
        for key in (
            "language_id",
            "code_bytes",
            "operand_bits",
            "source_rule",
            "destination_effect",
            "route",
        ):
            require(item.get(key) == row[key], f"{row['case_id']}: {key} differs from stage.toml")
        require(
            type(item.get("rule_version")) is int and item["rule_version"] == 1,
            f"{row['case_id']}: unsupported rule_version",
        )
        require(
            row["route"] == "rust_port",
            "unsupported route",
        )
        require([row[k] for k in PORT_COLUMNS[-3:]] == ["1", "0", "1"], "expected counts 1,0,1")
    return rows


def masked(width, value, known, spans):
    require(
        all(type(x) is int for x in (width, value, known)) and 0 < width <= 64, "invalid bit width"
    )
    require(0 <= known < 1 << width and 0 <= value < 1 << width, "out of range value or mask")
    causes = {}
    for start, count, reason in spans:
        require(type(start) is int and type(count) is int, "invalid span type")
        require(reason in ("arch_undefined", "missing_input"), "invalid cause")
        require(0 <= start < start + count <= width, "invalid reason range")
        for bit in range(start, start + count):
            require(not known >> bit & 1 and bit not in causes, "overlapping or known bit")
            causes[bit] = reason
    require(len(causes) == width - known.bit_count(), "missing cause")
    return {"width": width, "value": value & known, "mask": known, "cause": causes}


# The integer calculation is independent of the shared Unicorn/QEMU implementation lineage.
SOURCE_FAMILY = {"integer-spec": "specification", "unicorn": "qemu", "qemu": "qemu"}
SPEC_BY_OPCODE = {
    "01c8": "Intel-SDM-093-Vol2-ADD",
    "4801c8": "Intel-SDM-093-Vol2-ADD",
    "83c020": "Intel-SDM-093-Vol2-ADD",
    "29c8": "Intel-SDM-093-Vol2-SUB",
    "4829c8": "Intel-SDM-093-Vol2-SUB",
    "39c8": "Intel-SDM-093-Vol2-CMP",
    "83f865": "Intel-SDM-093-Vol2-CMP",
    "83f864": "Intel-SDM-093-Vol2-CMP",
    "0000014a": "Arm-DDI0602-2024-12-EOR-shifted-register",
    "0000004a": "Arm-DDI0602-2024-12-EOR-shifted-register",
}


def verify_provenance(step):
    where = f"step {step.get('seq')}"
    code = step.get("code")
    require(isinstance(code, str) and code.startswith("0x"), f"{where}: missing encoding")
    spec = SPEC_BY_OPCODE.get(code[2:])
    require(spec and spec == step.get("spec"), f"{where}: missing or incorrect specification")
    sources = step.get("oracle_sources")
    require(
        isinstance(sources, list)
        and sources
        and all(isinstance(name, str) and name in SOURCE_FAMILY for name in sources)
        and len(set(sources)) == len(sources),
        f"{where}: missing or invalid oracle_sources",
    )
    families = {SOURCE_FAMILY[name] for name in sources}
    require("specification" in families, f"{where}: no independent oracle")
    require(
        type(step.get("evidence")) is int and step["evidence"] > 0, f"{where}: missing evidence"
    )


def value_rows(root):
    return read_csv(
        root / "tests/fixtures/step-values.csv",
        [
            "case_id",
            "lhs",
            "rhs",
            "expected_accumulator",
            "expected_flags",
            "spec",
            "oracle_sources",
        ],
    )


def expected_trace(root):
    values = value_rows(root)
    ports = port_rows(root)
    require(len(values) == len(ports), "expected one value case per encoding")
    results = []
    for index, (row, value) in enumerate(zip(ports, values, strict=True), 1):
        require(row["case_id"] == value["case_id"], "mismatched trace fixture")
        writes = ["PC"]
        if row["destination_effect"] != "preserve_rax":
            writes.append("X0" if LANGS[row["language_id"]] == "a64" else "RAX")
        if row["flags_written"]:
            writes.extend(row["flags_written"].split("|"))
        results.append(
            {
                "seq": index,
                "pc": START,
                "next_pc": START + int(row["length_bytes"]),
                "code": row["code_bytes"],
                "rule": row["source_rule"],
                "route": "rust_port",
                "rust": 1,
                "ghidra": 0,
                "java": 1,
                "healthy": True,
                "complete": True,
                "same_source": row["destination_effect"] == "zero_x0_same_source",
                "writes": writes,
                "evidence": index,
                "spec": value["spec"],
                "oracle_sources": value["oracle_sources"].split("|"),
                "value": int(value["expected_accumulator"], 16),
                "mask": (1 << 64) - 1,
                "flags": int(value["expected_flags"], 16),
            }
        )
        verify_provenance(results[-1])
    return results


def compare_fields(want, got, where):
    require(
        isinstance(want, dict) and want and isinstance(got, dict) and want.keys() == got.keys(),
        f"{where}: missing or extra fields",
    )
    for key, value in want.items():
        actual = got[key]
        if type(value) != type(actual) or actual != value:
            diff = (
                f", different bits {actual ^ value:#x}"
                if type(actual) is int and type(value) is int
                else ""
            )
            raise CheckError(f"{where} {key}: expected {value}, observed {actual}{diff}")


def compare_steps(expected, observed):
    require(expected and len(expected) == len(observed), "missing or additional step")
    for sequence, (want, got) in enumerate(zip(expected, observed, strict=True), 1):
        compare_fields(want, got, f"step {sequence}")
        # Missing provenance on both sides must fail as well as a unilateral mismatch.
        verify_provenance(want)
        verify_provenance(got)


def reference_environment():
    cfg = toml(ROOT / "ci/toolchains.toml")
    ref = cfg["reference"]
    for name in ("capstone", "unicorn"):
        require(metadata.version(name) == ref[name], f"{name} package mismatch")
    import capstone
    import unicorn

    require(
        capstone.__version__ == ref["capstone_module"] and unicorn.__version__ == ref["unicorn"],
        "module mismatch",
    )
    paths = {Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()}
    for name, key in [
        ("libcapstone.so", "libcapstone_sha256"),
        ("libunicorn.so.2", "libunicorn_sha256"),
    ]:
        loaded = [p for p in paths if p.name == name]
        require(len(loaded) == 1 and sha256(loaded[0]) == ref[key], f"wrong loaded {name}")
    version = re.search(r"LLVM version ([0-9.]+)", run(["llvm-mc", "--version"]))
    require(version and version[1] in cfg["versions"]["llvm_mc"], "unsupported llvm-mc")
    print(
        f"LLVM {version[1]}, Capstone {ref['capstone']} (module {capstone.__version__}), Unicorn {unicorn.__version__}"
    )


def verify():

    require(__debug__, "Python optimization would disable fixture assertions")
    inputs = toml(ROOT / "ci/stage.toml")["inputs"]
    for name, digest in inputs.items():
        require(sha256(ROOT / name) == digest, f"input hash mismatch: {name}")
    reference_environment()
    verify_smoke(smoke_rows(ROOT))
    expected_trace(ROOT)
    from .reference import verify_instructions

    results = verify_instructions()
    return results
