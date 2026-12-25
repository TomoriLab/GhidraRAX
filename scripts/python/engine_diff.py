"""Generate the LLVM/Unicorn differential fixture for rax-core.

Encodings come from llvm-mc and expected effects from Unicorn, never from
product code. The fixture is consumed by crates/rax-core/tests/differential.rs.
Regenerate with: uv run python -m scripts.python.engine_diff
"""

from __future__ import annotations

from unicorn import (
    UC_ARCH_ARM64,
    UC_ARCH_X86,
    UC_MODE_64,
    UC_MODE_ARM,
    Uc,
    UcError,
)
from unicorn import arm64_const as arm
from unicorn import x86_const as x86

from .common import ROOT, run

START = 0x401000
WINDOW = 0x70000000
WINDOW_SIZE = 256

X86_REGS = [
    "RAX",
    "RCX",
    "RDX",
    "RBX",
    "RSP",
    "RBP",
    "RSI",
    "RDI",
    "R8",
    "R9",
    "R10",
    "R11",
    "R12",
    "R13",
    "R14",
    "R15",
]
X86_REG_IDS = [
    x86.UC_X86_REG_RAX,
    x86.UC_X86_REG_RCX,
    x86.UC_X86_REG_RDX,
    x86.UC_X86_REG_RBX,
    x86.UC_X86_REG_RSP,
    x86.UC_X86_REG_RBP,
    x86.UC_X86_REG_RSI,
    x86.UC_X86_REG_RDI,
    x86.UC_X86_REG_R8,
    x86.UC_X86_REG_R9,
    x86.UC_X86_REG_R10,
    x86.UC_X86_REG_R11,
    x86.UC_X86_REG_R12,
    x86.UC_X86_REG_R13,
    x86.UC_X86_REG_R14,
    x86.UC_X86_REG_R15,
]
X86_XMM_IDS = [getattr(x86, f"UC_X86_REG_XMM{i}") for i in range(16)]
X86_YMM_IDS = [getattr(x86, f"UC_X86_REG_YMM{i}") for i in range(16)]
X86_FLAGS = [
    ("CF", 0),
    ("PF", 2),
    ("AF", 4),
    ("ZF", 6),
    ("SF", 7),
    ("OF", 11),
    ("DF", 10),
]
ARM_REGS = [f"X{i}" for i in range(31)] + ["SP"]
ARM_V_IDS = [getattr(arm, f"UC_ARM64_REG_V{i}") for i in range(32)]
ARM_REG_IDS = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)] + [arm.UC_ARM64_REG_SP]
ARM_FLAGS = ["N", "Z", "C", "V"]

X86_TEXTS = [
    "add eax, ecx",
    "add rax, rcx",
    "add edx, ebx",
    "sub eax, ecx",
    "sub rax, rcx",
    "sub r8d, r9d",
    "cmp eax, ecx",
    "cmp rax, rcx",
    "and eax, ecx",
    "or rax, rcx",
    "xor eax, ecx",
    "xor rax, rcx",
    "test eax, ecx",
    "test rax, rcx",
    "adc eax, ecx",
    "adc rax, rcx",
    "sbb eax, ecx",
    "sbb rax, rcx",
    "add eax, 0x20",
    "sub rax, 0x100",
    "cmp eax, -1",
    "xor eax, 0x55",
    "and ecx, 0xff",
    "or edx, 1",
    "adc eax, 1",
    "sbb rax, 2",
    "test eax, 0xff",
    "add ax, 1",
    "add al, 1",
    "add r8d, 5",
    "add r8, -1",
    "cmp r8d, -1",
    "add rsp, 8",
    "sub rsp, 0x10",
    "add r9w, 3",
    "cmp al, 1",
    "mov eax, ecx",
    "mov rax, rcx",
    "mov r8, r9",
    "mov eax, 0x11223344",
    "mov rax, 0x1122334455667788",
    "mov ax, bx",
    "mov al, cl",
    "mov ah, bl",
    "mov [rsp+4], eax",
    "mov eax, [rsp+4]",
    "mov rax, [rbp-8]",
    "mov [rbp-8], rax",
    "mov ecx, [rsi+8]",
    "mov [rdi], rdx",
    "movzx eax, byte ptr [rsp]",
    "movsx eax, byte ptr [rsp]",
    "movsx rax, word ptr [rsp]",
    "movsxd rax, ecx",
    "movsxd rax, dword ptr [rsp]",
    "mov eax, [rsi+rcx*4]",
    "mov [rsi+rcx*4], eax",
    "push rax",
    "push rbp",
    "push 0x10",
    "push -1",
    "pop rax",
    "pop rbx",
    "lea rax, [rbp-8]",
    "lea rcx, [rsp+16]",
    "lea rdx, [rsi+rcx*4]",
    "jmp 0x401010",
    "jz 0x401010",
    "jnz 0x401010",
    "jb 0x401010",
    "jae 0x401010",
    "js 0x401010",
    "jns 0x401010",
    "jp 0x401010",
    "jnp 0x401010",
    "jl 0x401010",
    "jge 0x401010",
    "jle 0x401010",
    "jg 0x401010",
    "jz 0x401010",
    "jnz 0x401010",
    "call 0x401010",
    "ret",
    "jmp rax",
    "call rax",
    "jmp [rsp]",
    "push qword ptr [rsp]",
    "shl rax, 1",
    "shl eax, cl",
    "sar rax, 3",
    "shr ecx, 2",
    "rol rdx, 1",
    "ror rdx, cl",
    "rcl rax, 1",
    "rcr rax, 1",
    "shl ax, 1",
    "shr al, 1",
    "shl rax, cl",
    "mul ebx",
    "imul ebx",
    "mul ecx",
    "div ecx",
    "idiv ecx",
    "imul eax, ecx",
    "imul rax, rcx, 3",
    "imul eax, ecx, -1",
    "neg rax",
    "not rax",
    "inc rax",
    "dec ecx",
    "inc byte ptr [rsp]",
    "dec qword ptr [rsp]",
    "nop",
    "xchg eax, ebx",
    "xchg rax, rcx",
    "cbw",
    "cwde",
    "cdqe",
    "cwd",
    "cdq",
    "cqo",
    "lahf",
    "sahf",
    "clc",
    "stc",
    "test eax, eax",
    "setz al",
    "setne byte ptr [rsp]",
    "cmove eax, ebx",
    "cmovne rax, rcx",
    "pushf",
    "popf",
    "endbr64",
    "nop dword ptr [rax]",
    "add byte ptr [rsp], 1",
    "sub byte ptr [rsp], 1",
    "xor byte ptr [rsp], 0xff",
    "mov byte ptr [rsp], 0x42",
    "mov word ptr [rsp], 0x4242",
    "mov dword ptr [rsp], 0x42424242",
    "mov qword ptr [rsp], 0x4242",
    "movzx eax, word ptr [rsp]",
    "movsx eax, word ptr [rsp]",
    "movsx eax, byte ptr [rsp]",
    "movzx rax, byte ptr [rsp]",
    "imul eax, [rsp]",
    "imul rax, [rsp], 3",
    "movss xmm0, xmm1",
    "movss xmm0, dword ptr [rsi]",
    "movsd xmm0, xmm1",
    "movsd xmm0, qword ptr [rsi]",
    "movups xmm0, xmm1",
    "movups xmm0, [rsi]",
    "movaps xmm0, xmm1",
    "movapd xmm0, xmm1",
    "addss xmm0, xmm1",
    "addss xmm0, dword ptr [rsi]",
    "addsd xmm0, xmm1",
    "subss xmm0, xmm1",
    "subsd xmm0, xmm1",
    "mulss xmm0, xmm1",
    "mulsd xmm0, xmm1",
    "divss xmm0, xmm1",
    "divsd xmm0, xmm1",
    "sqrtss xmm0, xmm1",
    "sqrtsd xmm0, xmm1",
    "cvtss2sd xmm0, xmm1",
    "cvtsd2ss xmm0, xmm1",
    "pxor xmm0, xmm1",
    "paddq xmm0, xmm1",
    "psubq xmm0, xmm1",
    "paddw xmm0, xmm1",
    "psubw xmm0, xmm1",
    "vmovups ymm0, ymm1",
    "vmovups ymm0, [rsi]",
    "vmovups xmm0, xmm1",
    "vmovaps ymm0, ymm1",
    # Unicorn 2.1.4 reads VEX src1 from the destination register, so only
    # vvvv == dest forms can be compared against the oracle.
    "vpaddq xmm0, xmm0, xmm2",
    "vpxor xmm0, xmm0, xmm2",
    "vpsubq xmm0, xmm0, xmm2",
    "vpaddw xmm0, xmm0, xmm2",
    "vmovups xmm0, xmm1",
    "vmovaps xmm0, xmm1",
    "pshufd xmm0, xmm1, 0x1b",
    "punpcklbw xmm0, xmm1",
    "punpcklqdq xmm0, xmm1",
    "punpckhbw xmm0, xmm1",
    "punpcklwd xmm0, xmm1",
    "punpckldq xmm0, xmm1",
    "punpckhwd xmm0, xmm1",
    "punpckhdq xmm0, xmm1",
    "punpckhqdq xmm0, xmm1",
    "pand xmm0, xmm1",
    "pandn xmm0, xmm1",
    "por xmm0, xmm1",
    "psrlw xmm0, xmm1",
    "psrld xmm0, xmm1",
    "psrlq xmm0, xmm1",
    "psrlw xmm0, 3",
    "psrld xmm0, 3",
    "psllw xmm0, xmm1",
    "pslld xmm0, xmm1",
    "psllq xmm0, xmm1",
    "psraw xmm0, xmm1",
    "psrad xmm0, xmm1",
    "psrldq xmm0, 4",
    "pslldq xmm0, 4",
    "pmovmskb eax, xmm0",
    "packssdw xmm0, xmm1",
    "pavgb xmm0, xmm1",
    "pmulhw xmm0, xmm1",
    "pmullw xmm0, xmm1",
    "psadbw xmm0, xmm1",
    "pshufd xmm0, xmm1, 0xe4",
    "cmpps xmm0, xmm1, 1",
    "cmpps xmm0, xmm1, 0",
    "cmpsd xmm0, xmm1, 1",
    # Predicates 2 (GT), 3 (LE) and 7 (NGE) are dropped: Unicorn 2.1.4
    # evaluates them incorrectly. Spec-correct behavior for those
    # predicates is covered by unit tests.
    "cmppd xmm0, xmm1, 1",
    "comiss xmm0, xmm1",
    "comisd xmm0, xmm1",
    "cvttss2si eax, xmm0",
    "cvttsd2si eax, xmm0",
    "cvtsi2ss xmm0, eax",
    "cvtsi2sd xmm0, rax",
    "cvtdq2pd xmm0, xmm1",
    "cvtpd2dq xmm0, xmm1",
    "cvtps2pd xmm0, xmm1",
    "cvtpd2ps xmm0, xmm1",
    "cvtdq2ps xmm0, xmm1",
    "cvtps2dq xmm0, xmm1",
    "movd xmm0, eax",
    "movq xmm0, rax",
    "movd eax, xmm0",
    "movq rax, xmm0",
    # pmovsxbd and pmovsxwq are dropped: Unicorn 2.1.4 sign-extends the
    # upper elements incorrectly. Spec-correct behavior is unit-tested.
    "pmovzxbw xmm0, xmm1",
    "pmovsxwd xmm0, xmm1",
    "pmovzxbd xmm0, xmm1",
    "pmovzxbq xmm0, xmm1",
]
ARM_TEXTS = [
    "add w0, w0, #1",
    "add x0, x1, #100",
    "sub w0, w0, #5",
    "adds x0, x1, #7",
    "subs w0, w1, #3",
    "cmp x0, #10",
    "cmn w0, #5",
    "add x0, x1, #4095, lsl #12",
    "add x0, x1, x2",
    "sub w0, w1, w2",
    "adds x0, x1, x2",
    "subs x0, x1, x2",
    "cmp x0, x1",
    "add x0, x1, x2, lsl #3",
    "sub x0, x1, x2, asr #2",
    "add x0, x1, w2, uxtw #1",
    "add x0, x1, x2, lsl #4",
    "sub x0, x1, w2, sxtw #2",
    "and x0, x1, #0xff",
    "orr x0, x1, #0x100",
    "eor x0, x1, #0xffff",
    "ands x0, x1, #0xff00",
    "orr w0, w1, #0x55555555",
    "and x0, x1, x2",
    "orr x0, x1, x2",
    "eor x0, x1, x2",
    "ands x0, x1, x2",
    "orr x0, xzr, x1",
    "eor w0, w0, w1",
    "and x0, x1, x2, lsl #2",
    "movz x0, #0x1234",
    "movz w0, #0xffff",
    "movn x0, #0",
    "movk x0, #0xabcd, lsl #48",
    "movz x1, #5, lsl #32",
    "lsl x0, x1, #3",
    "lsr x0, x1, #4",
    "asr x0, x1, #5",
    "mov x0, x1",
    "ubfx x0, x1, #2, #10",
    "sbfx x0, x1, #3, #8",
    "bfi x0, x1, #4, #8",
    "b .",
    "bl .+8",
    "b.eq .",
    "b.ne .",
    "b.lt .",
    "cbz x0, .",
    "cbnz w1, .",
    "tbz x0, #3, .",
    "tbnz x1, #5, .",
    "br x1",
    "blr x2",
    "ret",
    "csel x0, x1, x2, eq",
    "csinc x0, x1, x2, ne",
    "csinv x0, x1, x2, lt",
    "csneg x0, x1, x2, ge",
    "madd x0, x1, x2, x3",
    "msub x0, x1, x2, x3",
    "udiv x0, x1, x2",
    "sdiv x0, x1, x2",
    "smulh x0, x1, x2",
    "umulh x0, x1, x2",
    "str x0, [sp, #8]",
    "ldr x1, [sp, #8]",
    "str w0, [sp, #4]",
    "ldr w1, [sp, #4]",
    "ldrb w0, [x1]",
    "strb w0, [x1, #1]",
    "ldrh w0, [x1, #2]",
    "strh w0, [x1, #2]",
    "ldrsb x0, [x1]",
    "ldrsh x0, [x1, #2]",
    "ldrsw x0, [x1]",
    "str x0, [x1, #-8]",
    "ldr x0, [x1], #8",
    "str x0, [x1, #-8]!",
    "ldur x0, [x1, #-4]",
    "stur x0, [x1, #4]",
    "str x0, [x1, x2]",
    "ldr x0, [x1, x2, lsl #3]",
    "stp x0, x1, [sp, #-16]!",
    "ldp x0, x1, [sp, #16]",
    "adr x0, .",
    "adrp x0, .",
    "subs x0, x1, x2",
    "adds w0, w1, w2",
    "cmn x0, x1",
    "ccmp x0, #1, #0, eq",
    "ccmn x0, #1, #0, ne",
    "eor x0, x1, x2, asr #3",
    "ldr x0, [x1, #32]",
    "str x0, [x1, #32]",
    "add v0.16b, v1.16b, v2.16b",
    "add v0.8h, v1.8h, v2.8h",
    "add v0.4s, v1.4s, v2.4s",
    "add v0.2d, v1.2d, v2.2d",
    "sub v0.16b, v1.16b, v2.16b",
    "sub v0.4s, v1.4s, v2.4s",
    "and v0.16b, v1.16b, v2.16b",
    "orr v0.16b, v1.16b, v2.16b",
    "eor v0.16b, v1.16b, v2.16b",
    "fadd v0.2d, v1.2d, v2.2d",
    "fsub v0.4s, v1.4s, v2.4s",
    "fmul v0.2d, v1.2d, v2.2d",
    # Scalar FP forms are unit-tested only: Unicorn keeps the S/D
    # register file independent of the X file, so X-seeded differential
    # cases cannot observe them.
]
X86_UNSUPPORTED = [
    "movdqa xmm0, xmm1",
    "fld qword ptr [rsp]",
    "vmovdqa ymm0, ymm1",
    "syscall",
    "cpuid",
    "rdtsc",
    "mov rax, cr3",
]
ARM_UNSUPPORTED = ["ldr s0, [x1]", "svc #0"]


def splitmix(seed: int) -> int:
    seed = (seed + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = seed
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return z ^ (z >> 31)


def assemble(text: str, triple: str) -> bytes:
    syntax = ".intel_syntax noprefix\n" if triple == "x86_64" else ""
    if triple == "x86_64" and "0x401010" in text:
        text = "L: " + text.replace("0x401010", "L")
    out = run(
        ["llvm-mc", f"-triple={triple}", "-show-encoding"],
        input_text=syntax + text + "\n",
    )
    import re

    listing = out.split("encoding:")[1].split("]", 1)[0]
    # A fixup letter directly attached to a byte (0x10'A') marks that byte
    # rather than adding one; a standalone letter is a placeholder byte.
    raw = re.split(r",", listing)
    result = bytearray()
    for part in raw:
        byte = re.search(r"0x([0-9a-fA-F]{2})", part)
        if byte:
            result.append(int(byte.group(1), 16))
        elif re.search(r"[A-Z]", part):
            result.append(0)
    return bytes(result)


def x86_case(index: int, code: bytes) -> dict | None:
    emu = Uc(UC_ARCH_X86, UC_MODE_64)
    emu.mem_map(START, 4096)
    emu.mem_map(WINDOW, 4096)
    emu.mem_write(START, bytes([0x90]) * 4096)
    emu.mem_write(START, code)
    window = bytes((splitmix(index * 31 + i) & 0xFF) for i in range(WINDOW_SIZE))
    emu.mem_write(WINDOW, window)
    seeds = {}
    for j, reg in enumerate(X86_REG_IDS):
        seeds[reg] = splitmix(index * 131 + j * 17 + 3) & 0xFFFFFFFFFFFFFFFF
    seeds[x86.UC_X86_REG_RSP] = WINDOW + 0x80
    seeds[x86.UC_X86_REG_RBP] = WINDOW + 0x10
    seeds[x86.UC_X86_REG_RSI] = WINDOW + 0x20
    seeds[x86.UC_X86_REG_RDI] = WINDOW + 0x30
    seeds[x86.UC_X86_REG_RBX] = WINDOW + 0x40
    for reg, value in seeds.items():
        emu.reg_write(reg, value)
    ymm_seeds = {}
    for j, reg in enumerate(X86_YMM_IDS):
        value = (
            (splitmix(index * 131 + j * 17 + 7) << 192)
            | (splitmix(index * 131 + j * 17 + 9) << 128)
            | (splitmix(index * 131 + j * 17 + 11) << 64)
            | splitmix(index * 131 + j * 17 + 13)
        )
        ymm_seeds[reg] = value
        emu.reg_write(reg, value)
    xmm_seeds = {}
    for j, reg in enumerate(X86_XMM_IDS):
        value = (splitmix(index * 131 + j * 17 + 3) << 64) | splitmix(index * 131 + j * 17 + 5)
        xmm_seeds[reg] = value
        emu.reg_write(reg, value)
    # XMM writes overlay the low half of YMM; record the actual post-seed state.
    xmm_seeds = {reg: emu.reg_read(reg) for reg in X86_XMM_IDS}
    ymm_seeds = {reg: emu.reg_read(reg) for reg in X86_YMM_IDS}
    emu.reg_write(x86.UC_X86_REG_EFLAGS, splitmix(index * 7 + 1) & 0xFFFF)
    try:
        emu.emu_start(START, START + len(code), count=1)
    except UcError:
        return None
    post_regs = {reg: emu.reg_read(reg) for reg in X86_REG_IDS}
    post_xmm = {reg: emu.reg_read(reg) for reg in X86_XMM_IDS}
    post_ymm = {reg: emu.reg_read(reg) for reg in X86_YMM_IDS}
    post_flags = {}
    eflags = emu.reg_read(x86.UC_X86_REG_EFLAGS)
    for name, bit in X86_FLAGS:
        post_flags[name] = (eflags >> bit) & 1
    return {
        "arch": "x86",
        "code": code.hex(),
        "next_pc": emu.reg_read(x86.UC_X86_REG_RIP),
        "pre_regs": seeds,
        "pre_xmm": xmm_seeds,
        "pre_ymm": ymm_seeds,
        "pre_flags": splitmix(index * 7 + 1) & 0xFFFF,
        "post_regs": post_regs,
        "post_xmm": post_xmm,
        "post_ymm": post_ymm,
        "post_flags": post_flags,
        "pre_window": window.hex(),
        "post_window": emu.mem_read(WINDOW, WINDOW_SIZE).hex(),
    }


def arm_case(index: int, code: bytes) -> dict | None:
    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emu.mem_map(START, 4096)
    emu.mem_map(WINDOW, 4096)
    emu.mem_write(START, (0xD503201F).to_bytes(4, "little") * 1024)
    emu.mem_write(START, code)
    window = bytes((splitmix(index * 31 + i) & 0xFF) for i in range(WINDOW_SIZE))
    emu.mem_write(WINDOW, window)
    seeds = {}
    for j, reg in enumerate(ARM_REG_IDS):
        seeds[reg] = splitmix(index * 131 + j * 17 + 3) & 0xFFFFFFFFFFFFFFFF
    seeds[arm.UC_ARM64_REG_SP] = WINDOW + 0x80
    seeds[arm.UC_ARM64_REG_X1] = WINDOW + 0x10
    seeds[arm.UC_ARM64_REG_X2] = WINDOW + 0x20
    for reg, value in seeds.items():
        emu.reg_write(reg, value)
    v_seeds = {}
    for j, reg in enumerate(ARM_V_IDS):
        value = (splitmix(index * 131 + j * 17 + 3) << 64) | splitmix(index * 131 + j * 17 + 5)
        v_seeds[reg] = value
        emu.reg_write(reg, value)
    emu.reg_write(arm.UC_ARM64_REG_NZCV, (splitmix(index * 7 + 1) & 0xF) << 28)
    try:
        emu.emu_start(START, START + len(code), count=1)
    except UcError:
        return None
    post_regs = {reg: emu.reg_read(reg) for reg in ARM_REG_IDS}
    post_v = {reg: emu.reg_read(reg) for reg in ARM_V_IDS}
    nzcv = emu.reg_read(arm.UC_ARM64_REG_NZCV)
    return {
        "arch": "arm",
        "code": code.hex(),
        "next_pc": emu.reg_read(arm.UC_ARM64_REG_PC),
        "pre_regs": seeds,
        "pre_v": v_seeds,
        "pre_flags": splitmix(index * 7 + 1) & 0xF,
        "post_regs": post_regs,
        "post_v": post_v,
        "post_flags": {name: (nzcv >> (31 - i)) & 1 for i, name in enumerate(ARM_FLAGS)},
        "pre_window": window.hex(),
        "post_window": emu.mem_read(WINDOW, WINDOW_SIZE).hex(),
    }


def render(cases: list[dict]) -> str:
    lines = ["# LLVM/Unicorn differential fixture. Regenerate with engine_diff.py."]
    for case in cases:
        if case.get("expect"):
            lines.append(f"{case['arch']} {START:#x} {case['code']} {case['expect']} - - - -")
            continue
        reads = []
        if case["arch"] == "x86":
            for name, reg in zip(X86_REGS, X86_REG_IDS, strict=True):
                reads.append(f"{name}={case['pre_regs'][reg]:016x}:64")
            for i, reg in enumerate(X86_XMM_IDS):
                value = case["pre_xmm"][reg]
                reads.append(f"XMM{i}.LO={value & 0xFFFFFFFFFFFFFFFF:016x}:64")
                reads.append(f"XMM{i}.HI={value >> 64:016x}:64")
            for i, reg in enumerate(X86_YMM_IDS):
                value = case["pre_ymm"][reg]
                for lane in range(4):
                    reads.append(
                        f"YMM{i}.{lane}={(value >> (64 * lane)) & 0xFFFFFFFFFFFFFFFF:016x}:64"
                    )
            for name, bit in X86_FLAGS:
                reads.append(f"{name}={(case['pre_flags'] >> bit) & 1}:1")
        else:
            for name, reg in zip(ARM_REGS, ARM_REG_IDS, strict=True):
                reads.append(f"{name}={case['pre_regs'][reg]:016x}:64")
            for i, reg in enumerate(ARM_V_IDS):
                value = case["pre_v"][reg]
                reads.append(f"V{i}.LO={value & 0xFFFFFFFFFFFFFFFF:016x}:64")
                reads.append(f"V{i}.HI={value >> 64:016x}:64")
            for i, name in enumerate(ARM_FLAGS):
                reads.append(f"{name}={(case['pre_flags'] >> (3 - i)) & 1}:1")
        window = bytes.fromhex(case["pre_window"])
        for offset in range(0, WINDOW_SIZE, 8):
            reads.append(
                f"ram@{WINDOW + offset:016x}={int.from_bytes(window[offset : offset + 8], 'little'):016x}:64"
            )
        post = []
        if case["arch"] == "x86":
            for name, reg in zip(X86_REGS, X86_REG_IDS, strict=True):
                post.append(f"{name}={case['post_regs'][reg]:016x}:64")
            for i, reg in enumerate(X86_XMM_IDS):
                value = case["post_xmm"][reg]
                post.append(f"XMM{i}.LO={value & 0xFFFFFFFFFFFFFFFF:016x}:64")
                post.append(f"XMM{i}.HI={value >> 64:016x}:64")
            for i, reg in enumerate(X86_YMM_IDS):
                value = case["post_ymm"][reg]
                for lane in range(4):
                    post.append(
                        f"YMM{i}.{lane}={(value >> (64 * lane)) & 0xFFFFFFFFFFFFFFFF:016x}:64"
                    )
            for name, _bit in X86_FLAGS:
                post.append(f"{name}={case['post_flags'][name]}:1")
        else:
            for name, reg in zip(ARM_REGS, ARM_REG_IDS, strict=True):
                post.append(f"{name}={case['post_regs'][reg]:016x}:64")
            for name in ARM_FLAGS:
                post.append(f"{name}={case['post_flags'][name]}:1")
        lines.append(
            f"{case['arch']} {START:#x} {case['code']} ok {case['next_pc']:#x} "
            f"{','.join(reads)} {','.join(post)} {case['pre_window']} {case['post_window']}"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    cases = []
    for i, text in enumerate(X86_TEXTS):
        code = assemble(text, "x86_64")
        result = x86_case(i + 1, code)
        if result is not None:
            cases.append(result)
    for i, text in enumerate(ARM_TEXTS):
        code = assemble(text, "aarch64")
        result = arm_case(i + 1, code)
        if result is not None:
            cases.append(result)
    for text in X86_UNSUPPORTED:
        cases.append(
            {"arch": "x86", "code": assemble(text, "x86_64").hex(), "expect": "unsupported"}
        )
    for text in ARM_UNSUPPORTED:
        cases.append(
            {"arch": "arm", "code": assemble(text, "aarch64").hex(), "expect": "unsupported"}
        )
    out = ROOT / "tests" / "fixtures" / "engine-diff.txt"
    out.write_text(render(cases))
    print(f"wrote {len(cases)} cases to {out}")


if __name__ == "__main__":
    main()
