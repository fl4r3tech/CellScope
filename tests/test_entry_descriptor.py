"""The entry point's descriptor in the 32-bit form, in an otherwise 64-bit .opd.

rust-ps3's linker step writes every descriptor as {u64 code, u64 toc, {u32 code,
u32 toc}} and then puts the 32-bit pair over the entry point's first doubleword
as well. Read as 64-bit, that slot's code address is nowhere, so the descriptor
was rejected, and _start was missing from the functions."""

import hashlib
import json
import os
import struct

from cellscope import Options, analyze

TEXT, OPD, TOC, OTHER = 0x10000, 0x20000, 0x28000, 0x29000
DATA_END = 0x2A000
CODES = [TEXT + 0x20 * i for i in range(5)]
START = CODES[-1]
ENTRY = OPD + 24 * 4
SC = 0x44000002
CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def _slot(code, toc=TOC):
    return struct.pack(">QQII", code, toc, code, toc)


def _entry_slot(code=START, toc=TOC):
    """What rust-ps3 writes: the 32-bit pair over the 64-bit code address."""
    return struct.pack(">IIQII", code, toc, TOC, code, toc)


def _elf(*slots, entry=ENTRY):
    """A PPC64 ELF with a .opd section made of *slots*, and five functions that
    each make one syscall, numbered 801 and up."""
    text = b"".join(struct.pack(">8I", 0x39600000 | 801 + i, SC, 0x4E800020, *[0] * 5)
                    for i in range(len(CODES)))
    opd = b"".join(slots)
    data = opd + bytes(DATA_END - OPD - len(opd))
    names = b"\0.text\0.opd\0.shstrtab\0"
    text_at, data_at = 0x100, 0x200
    names_at = data_at + len(data)
    sections_at = names_at + 0x40
    head = b"\x7fELF\x02\x02\x01" + bytes(9) + struct.pack(
        ">HHIQQQIHHHHHH", 2, 21, 1, entry, 64, sections_at, 0, 64, 56, 2, 64, 4, 3)
    head += struct.pack(">IIQQQQQQ", 1, 5, text_at, TEXT, TEXT, len(text), len(text), 0x100)
    head += struct.pack(">IIQQQQQQ", 1, 6, data_at, OPD, OPD, len(data), len(data), 0x100)
    sections = bytes(64)
    for name, kind, flags, addr, at, size in (
            (1, 1, 6, TEXT, text_at, len(text)), (7, 1, 3, OPD, data_at, len(opd)),
            (12, 3, 0, 0, names_at, len(names))):
        sections += struct.pack(">IIQQQQIIQQ", name, kind, flags, addr, at, size, 0, 0, 8, 0)
    out = head.ljust(text_at, b"\0") + text
    out = out.ljust(data_at, b"\0") + data + names
    return out.ljust(sections_at, b"\0") + sections


def _analyze(*slots, **kw):
    return analyze(_elf(*slots, **kw), Options(verbose=False))


def _rejected(pm):
    return [w for w in pm.warnings if "failed validation" in w]


FOUR = [_slot(c) for c in CODES[:4]]


def test_an_entry_descriptor_in_the_32_bit_form_is_read():
    pm = _analyze(*FOUR, _entry_slot())
    assert pm.opd.entry_size == 24 and len(pm.opd) == 5
    entry = pm.opd.lookup(ENTRY)
    assert (entry.code, entry.toc) == (START, TOC)
    assert pm.entry_point == START
    assert not _rejected(pm)
    assert pm.opd.toc_base == TOC
    assert START in pm.analyzer.functions
    assert {s.number: s.function for s in pm.syscalls}[805] == START


def test_the_entry_descriptor_can_be_anywhere_in_the_table():
    pm = _analyze(_entry_slot(), *FOUR, entry=OPD)
    assert [e.descriptor for e in pm.opd.entries] == [OPD + 24 * i for i in range(5)]
    assert pm.entry_point == START and not _rejected(pm)


def test_a_bad_entry_descriptor_is_still_rejected_and_reported():
    for what, bad in {
        "code in data": _entry_slot(code=TOC),
        "code nowhere": _entry_slot(code=0x00F00000),
        "code not aligned": _entry_slot(code=START + 2),
        "r2 nowhere": _entry_slot(toc=0x00F00000),
        "r2 mapped, but no other descriptor uses it": _entry_slot(toc=OTHER),
        "r2 zero": _entry_slot(toc=0),
    }.items():
        pm = _analyze(*FOUR, bad)
        assert len(pm.opd) == 4 and pm.opd.lookup(ENTRY) is None, what
        assert _rejected(pm) == [".opd: 1 entries failed validation"], what
        assert pm.entry_point == ENTRY, what  # no code address is made up


def test_only_the_entry_point_may_use_the_32_bit_form():
    # The same bytes in a slot e_entry does not point at.
    pm = _analyze(*FOUR[:3], _entry_slot(code=CODES[3]), _entry_slot())
    assert pm.opd.lookup(OPD + 24 * 3) is None
    assert pm.opd.lookup(ENTRY).code == START
    assert _rejected(pm) == [".opd: 1 entries failed validation"]
    # And an e_entry that is not the start of a slot vouches for nothing.
    pm = _analyze(*FOUR, _entry_slot(), entry=ENTRY + 16)
    assert len(pm.opd) == 4 and _rejected(pm)


def _without_sections(elf):
    """The same file with no section table, so .opd is found from e_entry."""
    out = bytearray(elf)
    struct.pack_into(">Q", out, 40, 0)
    struct.pack_into(">H", out, 60, 0)
    return bytes(out)


def test_the_entry_descriptor_is_read_without_a_section_table():
    pm = analyze(_without_sections(_elf(*FOUR, _entry_slot())), Options(verbose=False))
    assert pm.opd.source == "entry-point region growth"
    assert len(pm.opd) == 5 and pm.opd.end == ENTRY + 24
    assert pm.entry_point == START and not _rejected(pm)


def test_a_bad_entry_descriptor_is_reported_without_a_section_table():
    pm = analyze(_without_sections(_elf(*FOUR, _entry_slot(toc=OTHER))), Options(verbose=False))
    assert len(pm.opd) == 4 and pm.entry_point == ENTRY
    assert len(_rejected(pm)) == 1 and f"0x{ENTRY:08X}" in _rejected(pm)[0]


def _hello_world():
    with open(os.path.join(CORPUS, "MANIFEST.json"), encoding="utf-8") as fh:
        (listed,) = [b for b in json.load(fh)["binaries"]
                     if b["name"] == "rust-hello-world-release"]
    with open(os.path.join(CORPUS, listed["file"]), "rb") as fh:
        data = fh.read()
    assert hashlib.sha256(data).hexdigest() == listed["sha256"]
    return data


def _start_symbol(data):
    """(index of .symtab, file offset of _start's code, size), read here and not
    by CellScope. The symbol's value is the descriptor, whose first word is the code."""
    u16, u32, u64 = (lambda at, f=f: struct.unpack_from(f, data, at)[0] for f in (">H", ">I", ">Q"))
    entry, sections_at, count = u64(24), u64(40), u16(60)
    load = [(u64(a + 16), u64(a + 8), u64(a + 32))
            for a in (u64(32) + 56 * i for i in range(u16(56))) if u32(a) == 1]

    def offset(addr):
        return next(addr - va + at for va, at, size in load if va <= addr < va + size)

    for i in range(count):
        sec = sections_at + 64 * i
        if u32(sec + 4) != 2:
            continue
        strings = u64(sections_at + 64 * u32(sec + 40) + 24)
        for sym in range(u64(sec + 24), u64(sec + 24) + u64(sec + 32), 24):
            if data[strings + u32(sym):].startswith(b"_start\0"):
                assert u64(sym + 8) == entry
                code = u32(offset(entry))
                return sec, code, offset(code), u64(sym + 16)
    raise AssertionError("no _start symbol")


def _check_start_holds_its_syscalls(stripped):
    data = bytearray(_hello_world())
    section, code, at, size = _start_symbol(data)
    want = {code + i for i in range(0, size, 4) if struct.unpack_from(">I", data, at + i)[0] == SC}
    assert len(want) == 32
    if stripped:
        struct.pack_into(">I", data, section + 4, 0)  # SHT_NULL: no symbol table
    pm = analyze(bytes(data), Options(verbose=False))
    assert pm.entry_point == code
    start = pm.analyzer.functions[code]
    # Not checked: where it ends. The walk runs on past a last call that never
    # returns, here as in other functions.
    assert start.end >= code + size
    assert {s.addr for s in pm.syscalls if s.function == code} == want
    assert len(pm.syscalls) == 39
    assert all(s.number is not None and s.function is not None for s in pm.syscalls)
    assert not _rejected(pm)
    if not stripped:
        assert start.name == "_start"


def test_start_holds_its_syscalls_in_a_rust_release_build():
    _check_start_holds_its_syscalls(stripped=False)


def test_start_holds_its_syscalls_in_a_stripped_rust_release_build():
    _check_start_holds_its_syscalls(stripped=True)
