"""Independent expectations for the ten fixed arithmetic instructions, never product code."""

import operator
import re

from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
from unicorn import UC_ARCH_ARM64, UC_ARCH_X86, UC_MODE_64, UC_MODE_ARM, Uc
from unicorn import arm64_const as arm
from unicorn import x86_const as x86

from .common import ROOT, require, run
from .semantics import START, port_rows, value_rows

X86 = (x86.UC_X86_REG_RAX, x86.UC_X86_REG_RCX, x86.UC_X86_REG_RIP, x86.UC_X86_REG_EFLAGS)
ARM = (arm.UC_ARM64_REG_X0, arm.UC_ARM64_REG_X1, arm.UC_ARM64_REG_PC, arm.UC_ARM64_REG_NZCV)
FLAGS = (7, 6, 0, 11, 2, 4)
GOLD = {
    "01c8": "ADD EAX,ECX",
    "29c8": "SUB EAX,ECX",
    "4801c8": "ADD RAX,RCX",
    "4829c8": "SUB RAX,RCX",
    "39c8": "CMP EAX,ECX",
    "83f865": "CMP EAX,0x65",
    "83f864": "CMP EAX,0x64",
    "83c020": "ADD EAX,0x20",
    "0000014a": "EOR W0,W0,W1",
    "0000004a": "EOR W0,W0,W0",
}


def arithmetic(op, width, lhs, rhs):
    modulus = 1 << width
    high = modulus // 2

    def signed(x):
        return x if x < high else x - modulus

    apply = operator.add if op == "ADD" else operator.sub
    a, b = lhs % modulus, rhs % modulus
    raw = apply(a, b)
    result = raw % modulus
    # Compute each flag directly from integer bounds and low digits.
    bits = (
        result >= high,
        result == 0,
        not 0 <= raw < modulus,
        not -high <= apply(signed(a), signed(b)) < high,
        (result % 256).bit_count() % 2 == 0,
        not 0 <= apply(a % 16, b % 16) < 16,
    )
    flags = sum(int(bit) << i for bit, i in zip(bits, FLAGS, strict=True))
    return (lhs if op == "CMP" else result), flags


def verify_encoding(row):
    key = row["code_bytes"][2:]
    require(key in GOLD and GOLD[key] == row["instruction"], f"unknown encoding {key}")
    text = GOLD[key]
    binary = bytes.fromhex(key)
    a64 = text.startswith("EOR")
    width = 64 if key.startswith("48") else 32
    require(
        int(row["operand_bits"]) == width and len(binary) == int(row["length_bytes"]),
        f"width/length {key}",
    )
    triple = "aarch64" if a64 else "x86_64"
    asm = ("" if a64 else ".intel_syntax noprefix\n") + text + "\n"
    out = run(["llvm-mc", "-triple=" + triple, "-show-encoding"], input_text=asm)
    encoded = bytes.fromhex("".join(re.findall("0x([a-f0-9]{2})", out.split("encoding:")[1])))
    require(encoded == binary, f"LLVM {text}: {encoded.hex()} expected {key}")
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if a64 else Cs(CS_ARCH_X86, CS_MODE_64)
    parsed = list(decoder.disasm(binary, START))
    require(len(parsed) == 1 and parsed[0].size == len(binary), f"Capstone length {key}")
    decoded = (parsed[0].mnemonic + " " + parsed[0].op_str).replace(", ", ",").upper()
    require(decoded == text.upper(), f"Capstone {key}: {decoded} expected {text}")
    return binary, width, a64


def check_instruction(row, sample):
    binary, width, a64 = verify_encoding(row)
    name = row["case_id"]
    require(sample["case_id"] == name, f"{name}: mismatched fixed operands")
    require(
        sample["oracle_sources"].split("|") == ["integer-spec", "unicorn"],
        f"{name}: declared oracle_sources differ from the executed references",
    )
    ins = row["instruction"].split()[0]
    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM) if a64 else Uc(UC_ARCH_X86, UC_MODE_64)
    dst, source, pc, flags = ARM if a64 else X86
    consumer = bytes.fromhex("02040091" if a64 else "9f")
    emu.mem_map(START, 4096)
    emu.mem_write(START, binary + consumer)
    next_pc = START + len(binary)

    def oracle(a, b, seed):
        if a64:
            return (a ^ (a if binary == bytes.fromhex("0000004a") else b)) & 0xFFFFFFFF, seed << 28
        return arithmetic(ins, width, a, binary[-1] if binary[0] == 0x83 else b)

    fixed = oracle(int(sample["lhs"], 16), int(sample["rhs"], 16), 10)
    want = (
        int(sample["expected_accumulator"], 16),
        int(sample["expected_flags"], 16) << (28 if a64 else 0),
    )
    require(fixed == want, f"{name}: hand calculation {want} differs from {fixed}")
    high = 1 << (width - 1)
    maximum = 2 * high - 1
    operands = [
        (0, 1),
        (1, 1),
        (15, 1),
        (high - 1, 1),
        (high, 1),
        (maximum, 1),
        (0x65, 0x64),
        (0x64, maximum),
    ]
    immediate_add = binary == bytes.fromhex("83c020")
    if immediate_add:
        # An imm8 of 0x20 wraps EAX exactly to zero for this operand.
        operands.append((0xFFFFFFE0, 1))
    transitions = {bit: set() for bit in FLAGS}
    count = 0
    for a, b in operands:
        if width == 32:
            a |= 0x1234567800000000
            b |= 0xCCCCDDDD00000000
        for seed in range(16 if a64 else 64):
            before = (
                seed << 28 if a64 else 2 + sum(((seed >> k) & 1) << i for k, i in enumerate(FLAGS))
            )
            final, bits = oracle(a, b, seed)
            emu.reg_write(dst, a)
            emu.reg_write(source, b)
            emu.reg_write(flags, before)
            if a64:
                emu.reg_write(arm.UC_ARM64_REG_X2, 99)
            emu.emu_start(START, next_pc, count=1)
            mask = 0xF0000000 if a64 else 0x8D5
            where = f"{name} lhs={a:#x} rhs={b:#x} seed={seed}"
            actual = (
                emu.reg_read(dst),
                emu.reg_read(source),
                emu.reg_read(pc),
                emu.reg_read(flags) & mask,
            )
            require(
                actual == (final, b, next_pc, bits),
                f"{where} expected {(final, b, next_pc, bits)}, observed {actual}",
            )
            if not a64:
                for bit in FLAGS:
                    transitions[bit].add(((before >> bit) & 1, (actual[3] >> bit) & 1))
            end = next_pc + len(consumer)
            emu.emu_start(next_pc, end, count=1)
            if a64:
                require(emu.reg_read(arm.UC_ARM64_REG_X2) == final + 1, where + " ADD consumer")
            else:
                final = (final & ~0xFF00) | (((bits & 0xD5) | 2) << 8)
            require(
                (
                    emu.reg_read(pc),
                    emu.reg_read(dst),
                    emu.reg_read(source),
                    emu.reg_read(flags) & mask,
                )
                == (end, final, b, bits),
                where + " consumer",
            )
            count += 1
    if not a64:
        for bit, seen in transitions.items():
            # The immediate has no low-nibble contribution, so AF cannot be set.
            outputs = (0,) if immediate_add and bit == 4 else (0, 1)
            required = {(previous, result) for previous in (0, 1) for result in outputs}
            require(
                seen == required,
                f"{name}: missing flag transitions at bit {bit}: {required - seen}",
            )
    return count


def verify_instructions():
    rows = port_rows(ROOT)
    values = value_rows(ROOT)
    results = {
        row["case_id"]: check_instruction(row, value)
        for row, value in zip(rows, values, strict=True)
    }
    for name, count in results.items():
        print(f"{name}: {count} reference checks")
    return results
