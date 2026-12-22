"""A PRX whose symbol values are offsets into their sections, as Sony's linker
leaves them, built by hand because the real one cannot be shipped.

It is small on purpose, and code starts at address 0 as in a real PRX, so that
every symbol read the wrong way lands on something: the import stubs' offsets
are the addresses of real functions, and ``g_counters``' offset is inside the
switch function, over its ``bctr``.
"""

from __future__ import annotations

import struct
from typing import Dict, Tuple

import synthetic as S
import synthetic_v06 as V

STUBS, DATA, OPD = 0x400, 0x1000, 0x1400
TABLE = DATA + 0x300
TOC = DATA + 0x8000
FIRST, SWITCH, HELPER, STUB_A, STUB_B = 0x0, 0x20, 0x200, STUBS, STUBS + 0x20
COUNTERS = DATA + 0x40

#: name -> (address, section index, size, st_info). Sections: 1 .text,
#: 2 .sceStub.text, 3 .data, 4 .opd.
SYMBOLS = {
    ".first": (FIRST, 1, 8, 0x12),
    ".pick": (SWITCH, 1, 0, 0x12),
    ".helper": (HELPER, 1, 8, 0x12),
    ".cellFsRead": (STUB_A, 2, 0x20, 0x12),
    ".cellFsOpen": (STUB_B, 2, 0x20, 0x12),
    "g_counters": (COUNTERS, 3, 0x80, 0x11),
    "pick": (OPD, 4, 8, 0x10),
    "helper": (OPD + 8, 4, 8, 0x10),
}


def _switch() -> Tuple[bytes, int, list]:
    """Four cases through a table of offsets. Calls the helper and both stubs."""
    words = list(V.PROLOGUE) + [V.cmplwi(7, 3, 3), 0] + list(S.load_addr(9, TABLE))
    words += [V.sldi(10, 3, 2), V.lwax(0, 9, 10), V.add(0, 0, 9), V.mtctr(0), V.BCTR]
    bctr = SWITCH + 4 * (len(words) - 1)
    cases = []
    for target in (HELPER, STUB_A, STUB_B, HELPER):
        at = SWITCH + 4 * len(words)
        cases.append(at)
        words += [S.bl(at, target), S.li(3, len(cases))]
    words[len(V.PROLOGUE) + 1] = V.bgt(7, SWITCH + 4 * (len(V.PROLOGUE) + 1), SWITCH + 4 * len(words))
    words += V.EPILOGUE
    return struct.pack(">%dI" % len(words), *words), bctr, cases


#: With *assembly*: a function written in assembly that nothing calls, with global
#: labels inside it and no symbol that says it is a function. Two more that nothing
#: calls: ``g_more``'s offset is just before ``.covered``, so the loader lays data over
#: the whole of it and Ghidra leaves no mark, and ``g_tail``'s is inside ``.cut``.
#: ``.jump`` begins with a branch to its next instruction, as empty Rust functions do.
JUMP, JUMP_END = 0x340, 0x34C
COVERED, CUT, CUT_END = 0x2C0, 0x300, 0x320
ASM, ASM_INNER, ASM_TAIL, ASM_END = 0x280, 0x288, 0x290, 0x298
ASM_SYMBOLS = {
    "asm_begin": (ASM, 1, 0, 0x10),
    "asm_inner": (ASM_INNER, 1, 0, 0x10),
    "asm_tail": (ASM_TAIL, 1, 0, 0x10),
    ".Lasm": (ASM_INNER + 4, 1, 0, 0x00),
    ".covered": (COVERED, 1, 8, 0x12),
    ".cut": (CUT, 1, CUT_END - CUT, 0x12),
    ".jump": (JUMP, 1, JUMP_END - JUMP, 0x12),
    "g_more": (DATA + COVERED - 8, 3, 0x20, 0x11),
    "g_tail": (DATA + CUT + 0x10, 3, 8, 0x11),
}


def build(section_relative: bool = True, e_type: int = 0xFFA4,
          assembly: bool = False) -> Tuple[bytes, Dict]:
    """``(file, truth)``. With *section_relative* false the symbols hold addresses."""
    symbols = dict(SYMBOLS, **(ASM_SYMBOLS if assembly else {}))
    body, bctr, cases = _switch()
    leaf = struct.pack(">2I", S.li(3, 1), S.BLR)
    text = bytearray(0x440)
    for at, code in ((FIRST, leaf), (SWITCH, body), (HELPER, leaf)):
        text[at:at + len(code)] = code
    if assembly:
        words = [V.PROLOGUE[-1], S.li(3, 1), S.li(4, 2), S.NOP, V.EPILOGUE[-2], S.BLR]
        text[ASM:ASM_END] = struct.pack(">6I", *words)
        text[COVERED:COVERED + 8] = leaf
        text[JUMP:JUMP_END] = struct.pack(">3I", 0x48000004, S.li(3, 0), S.BLR)
        text[CUT:CUT_END] = struct.pack(">8I", *[S.li(3, n) for n in range(7)], S.BLR)
    for at in (STUB_A, STUB_B):
        text[at:at + 0x20] = struct.pack(">8I", *[S.NOP] * 7, S.BLR)
    data = bytearray(0x500)
    struct.pack_into(">4i", data, TABLE - DATA, *[c - TABLE for c in cases])
    relocs = b""
    for i, code in enumerate((SWITCH, HELPER)):
        at = OPD - DATA + 8 * i  # the code address is left to a relocation
        struct.pack_into(">II", data, at, 0, TOC)
        relocs += struct.pack(">QHBBIQ", at, 0, 0, 1, 1, code)

    sections = [(".text", 0, STUBS, 6), (".sceStub.text", STUBS, 0x40, 6),
                (".data", DATA, OPD - DATA, 3), (".opd", OPD, 16, 3)]
    names, rows = b"\0", bytes(24)
    for name, (addr, shndx, size, info) in symbols.items():
        value = addr - sections[shndx - 1][1] if section_relative else addr
        rows += struct.pack(">IBBHQQ", len(names), info, 0, shndx, value, size)
        names += name.encode() + b"\0"

    out = bytearray(0x200)

    def put(blob: bytes) -> int:
        at = len(out)
        out.extend(blob + bytes(-len(blob) % 16))
        return at

    text_off, data_off, rela_off = put(bytes(text)), put(bytes(data)), put(relocs)
    sym_off, str_off = put(rows), put(names)
    shnames, table = b"\0", bytes(64)

    def section(name, kind, flags, addr, off, size, link=0, entsize=0):
        nonlocal shnames, table
        table += struct.pack(">IIQQQQIIQQ", len(shnames), kind, flags, addr, off, size, link, 0, 8, entsize)
        shnames += name.encode() + b"\0"

    for name, addr, size, flags in sections:
        base = (text_off, 0) if addr < DATA else (data_off, DATA)
        section(name, 1, flags, addr, base[0] + addr - base[1], size)
    section(".symtab", 2, 0, 0, sym_off, len(rows), link=6, entsize=24)
    section(".strtab", 3, 0, 0, str_off, len(names))
    section(".shstrtab", 3, 0, 0, len(out), len(shnames) + len(".shstrtab") + 1)
    put(shnames)
    shoff = put(table)
    out[:64] = b"\x7fELF\x02\x02\x01" + bytes(9) + struct.pack(
        ">HHIQQQIHHHHHH", e_type, 21, 1, 0, 64, shoff, 0, 64, 56, 3, 64, 8, 7)
    out[64:64 + 3 * 56] = b"".join(struct.pack(">IIQQQQQQ", *p) for p in (
        (1, 5, text_off, 0, 0, len(text), len(text), 0x10),
        (1, 6, data_off, DATA, DATA, len(data), len(data), 0x10),
        (0x700000A4, 4, rela_off, 0, 0, len(relocs), len(relocs), 8)))
    return bytes(out), {"bctr": bctr, "cases": cases, "functions": {
        n: a for n, (a, sec, _, info) in symbols.items() if info == 0x12 or n == "asm_begin"}}
