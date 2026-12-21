"""Independent assembly of the three small, reviewed Linux reference cases per guest."""

import struct

ARCHES = ("x86_64", "aarch64")
CASES = {
    "hello": (b"", b"RAX\n", 7, [4]),
    "echo": (b"abcd", b"abcd", 7, [4, 4]),
    "badfd": (b"", b"", 247, [-9]),
}
DATA = 0x401200
ENTRY = 0x400100


def word(value):
    return struct.pack("<I", value)


def code(arch, case):
    x86 = arch == "x86_64"
    if arch not in ARCHES or case not in CASES:
        raise ValueError("unknown synthetic process case")
    body = bytearray()

    def register(index, value):
        if x86:
            body.extend(bytes([0xB8 + index]) + word(value))
        else:
            body.extend(word(0xD2800000 | ((value & 65535) << 5) | index))
            if value >> 16:
                body.extend(word(0xF2A00000 | ((value >> 16) << 5) | index))

    def syscall(number):
        register(0 if x86 else 8, number)
        body.extend(bytes.fromhex("0f05" if x86 else "010000d4"))

    def transfer(fd, ordinal):
        register(7 if x86 else 0, fd)
        register(6 if x86 else 1, DATA)
        register(2, 4)
        syscall(ordinal)

    if case == "echo":
        transfer(0, 0 if x86 else 63)
    transfer(42 if case == "badfd" else 1, 1 if x86 else 64)
    if case != "badfd":
        register(7 if x86 else 0, 7)
    elif x86:
        body.extend(bytes.fromhex("89c7"))
    syscall(60 if x86 else 93)
    return body


def elf(arch, case):
    body = code(arch, case)
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    machine = 62 if arch == "x86_64" else 183
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, machine, 1, ENTRY, 64, 0, 0, 64, 56, 2, 0, 0, 0
    )
    size = 256 + len(body)
    text = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0, size, size, 4096)
    data = struct.pack("<IIQQQQQQ", 1, 6, 512, DATA, 0, 4, 256, 4096)
    return ((header + text + data).ljust(256, b"\0") + body).ljust(512, b"\0") + b"RAX\n"
