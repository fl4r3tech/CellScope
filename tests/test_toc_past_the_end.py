"""A TOC whose r2 lies past the end of the mapped data.

r2 points 0x8000 past the start of the TOC. In a small program that is past
everything mapped, so every descriptor of a good .opd was rejected. On PSL1GHT
programs the second word of the entry point's own descriptor was then taken for
r2, and that word is a code address."""

import hashlib
import json
import os
import struct

import synthetic
from cellscope import Options, analyze
from cellscope.elf.elffile import ElfFile
from cellscope.ps3.opd import find_opd_table, resolve_toc_base

TEXT, DATA, ENTRY_AT = 0x10000, 0x40000, 0x10000000
OPD = DATA + 0x2D8  # not a multiple of 24 from the segment's start
CODES = [TEXT + 0x20 * i for i in range(20)]
CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


def _elf(segments, sections, entry):
    """A PPC64 ELF. *segments* are (address, bytes, flags), *sections* are
    (name, address, size) and may be empty."""
    out = bytearray(0x200)
    phdrs, at = b"", {}
    for addr, data, flags in segments:
        at[addr] = len(out)
        phdrs += struct.pack(">IIQQQQQQ", 1, flags, len(out), addr, addr, len(data), len(data), 0x100)
        out += data + bytes(-len(data) % 0x100)
    table = 0
    if sections:
        names, rows = b"\0.shstrtab\0", bytes(64)
        for name, addr, size in sections:
            base = max(a for a in at if a <= addr)
            rows += struct.pack(">IIQQQQIIQQ", len(names), 1, 3, addr, at[base] + addr - base,
                                size, 0, 0, 8, 0)
            names += name.encode() + b"\0"
        rows += struct.pack(">IIQQQQIIQQ", 1, 3, 0, 0, len(out), len(names), 0, 0, 1, 0)
        out += names + bytes(-len(names) % 8)
        table = len(out)
        out += rows
    count = len(sections) + 2 if sections else 0
    out[:64] = b"\x7fELF\x02\x02\x01" + bytes(9) + struct.pack(
        ">HHIQQQIHHHHHH", 2, 21, 1, entry, 64, table, 0, 64, 56, len(segments), 64, count,
        count - 1 if count else 0)
    out[64:64 + len(phdrs)] = phdrs
    return bytes(out)


def _text():
    """Function i makes one load, from slot i % 4 of a TOC that r2 is 0x8000 past."""
    return b"".join(struct.pack(">8I", synthetic.ld(3, 2, 8 * (i % 4) - 0x8000), synthetic.BLR,
                                *[0] * 6) for i in range(len(CODES)))


def _psl1ght(sections=True, count=len(CODES)):
    """What PSL1GHT's linker step writes: 24-byte slots, r2 past the end, and an
    entry point with a descriptor of its own that holds the code address twice."""
    got = OPD + 24 * count
    toc = got + 0x8000
    opd = b"".join(struct.pack(">QQII", c, toc, c, toc) for c in CODES[:count])
    data = bytes(OPD - DATA) + opd + struct.pack(">4Q", *[DATA] * 4)
    names = [(".opd", OPD, len(opd)), (".got", got, 32)] if sections else []
    entry = struct.pack(">II", CODES[0], CODES[0]) + bytes(16)
    return _elf([(TEXT, _text(), 5), (DATA, data, 6), (ENTRY_AT, entry, 6)], names, ENTRY_AT), toc


def _analyze(data):
    return analyze(data, Options(verbose=False))


def _toc(data, module_info_toc=None):
    elf = ElfFile(data)
    return resolve_toc_base(elf, find_opd_table(elf), module_info_toc)


def _check_psl1ght(data, toc):
    pm = _analyze(data)
    assert pm.toc_base == toc, "r2 0x%08X, want 0x%08X" % (pm.toc_base or 0, toc)
    assert pm.toc_confidence == 1.0
    assert (pm.opd.entry_size, pm.opd.start, len(pm.opd)) == (24, OPD, len(CODES))
    for i, code in enumerate(CODES):
        fn = pm.analyzer.functions[code]
        assert (fn.toc, fn.toc_from) == (toc, "descriptor")
        assert toc - 0x8000 + 8 * (i % 4) in [r.to for r in pm.analyzer.refs if r.frm == code]


def test_an_r2_past_the_end_of_the_data_is_read_from_the_descriptors():
    _check_psl1ght(*_psl1ght())


def test_an_r2_past_the_end_of_the_data_is_read_without_a_section_table():
    _check_psl1ght(*_psl1ght(sections=False))


def test_a_code_address_is_never_taken_for_r2():
    # Too few descriptors to find the table without its section: no r2 is right,
    # the entry point's code address is not.
    data, _ = _psl1ght(sections=False, count=3)
    assert _toc(data) == (None, "no evidence", 0.0)


def test_an_r2_with_no_data_where_its_toc_would_start_is_still_rejected():
    good, toc = _psl1ght()
    bad = good.replace(struct.pack(">Q", toc), struct.pack(">Q", 0x00900000)).replace(
        struct.pack(">I", toc), struct.pack(">I", 0x00900000))
    pm = _analyze(bad)
    assert len(pm.opd) == 0
    assert 0x00900000 not in (pm.toc_base, pm.opd.toc_base)


def test_the_descriptors_settle_r2_when_got_comes_before_toc():
    # A Rust debug build: 8 bytes of .got, then .toc, then .opd, and the entry
    # point's slot in the 32-bit form. .toc + 0x8000 is 8 too high.
    toc = DATA + 0x8000
    opd_at, last = DATA + 0x100, len(CODES) - 1
    slots = [struct.pack(">QQII", c, toc, c, toc) for c in CODES]
    slots[last] = struct.pack(">IIQII", CODES[last], toc, toc, CODES[last], toc)
    opd = b"".join(slots)
    data = _elf([(TEXT, _text(), 5), (DATA, bytes(0x100) + opd, 6)],
                [(".got", DATA, 8), (".toc", DATA + 8, 0xF8), (".opd", opd_at, len(opd))],
                opd_at + 24 * last)
    pm = _analyze(data)
    assert (pm.toc_base, pm.toc_confidence) == (toc, 1.0)
    assert pm.entry_point == CODES[last] and len(pm.opd) == len(CODES)


# -- programs whose r2 was right, and must stay as it was


def _sony(sections, entry=True):
    """8-byte descriptors and an r2 inside the data, as Sony's linker writes them."""
    toc = DATA + 0x8000
    opd = b"".join(struct.pack(">II", c, toc) for c in CODES)
    data = opd.ljust(0x200, b"\0") + bytes(0x9000)
    names = [(".opd", DATA, len(opd)), (".toc", DATA, 0x9000)] if sections else []
    return _elf([(TEXT, _text(), 5), (DATA, data, 6)], names, DATA if entry else 0), toc


def test_r2_of_a_program_shaped_like_the_retail_game_does_not_change(two_toc_image):
    # No section table, 8-byte descriptors grown from the entry point. With two
    # TOC groups, as in the retail game, the largest one wins.
    data, toc = _sony(sections=False)
    assert _toc(data) == (toc, "modal .opd toc (100% agreement) + entry point descriptor +4", 1.0)
    data, truth = two_toc_image
    data = bytearray(data)
    struct.pack_into(">Q", data, 40, 0)
    struct.pack_into(">H", data, 60, 0)
    elf = ElfFile(bytes(data))
    opd = find_opd_table(elf)
    assert (opd.entry_size, opd.source) == (8, "entry-point region growth")
    assert resolve_toc_base(elf, opd) == (
        truth["toc_base"], "largest of 2 .opd toc groups + entry point descriptor +4", 1.0)


def test_r2_of_a_prx_shaped_like_the_sdk_one_does_not_change():
    # .opd and .toc sections, r2 in the module information, no entry point.
    data, toc = _sony(sections=True, entry=False)
    assert _toc(data, module_info_toc=toc) == (
        toc, "sceModuleInfo.toc / gp_value + modal .opd toc (100% agreement)"
             " + section .toc + 0x8000", 1.0)


# -- a real PSL1GHT program


def _corpus_program(name):
    with open(os.path.join(CORPUS, "MANIFEST.json"), encoding="utf-8") as fh:
        (listed,) = [b for b in json.load(fh)["binaries"] if b["name"] == name]
    with open(os.path.join(CORPUS, listed["file"]), "rb") as fh:
        data = fh.read()
    assert hashlib.sha256(data).hexdigest() == listed["sha256"]
    return data


def _sections(data):
    """{name: (address, file offset, size)}, read here and not by CellScope."""
    table, (count, names) = struct.unpack_from(">Q", data, 40)[0], struct.unpack_from(">HH", data, 60)
    rows = [struct.unpack_from(">IIQQQQ", data, table + 64 * i) for i in range(count)]
    strings = rows[names][4]
    return {data[strings + r[0]:data.index(b"\0", strings + r[0])].decode(): r[3:6] for r in rows}


def _check_threadtest(sections):
    data = bytearray(_corpus_program("psl1ght-sys-threadtest"))
    sec = _sections(data)
    # _start loads r2 itself: "ld r2, 8(r2)" from the descriptor at 0x40368.
    opd_at, opd_off, opd_size = sec[".opd"]
    want = struct.unpack_from(">Q", data, opd_off + 0x40368 + 8 - opd_at)[0]
    assert want == 0x4AA00
    if not sections:
        struct.pack_into(">Q", data, 40, 0)
        struct.pack_into(">H", data, 60, 0)
    pm = _analyze(bytes(data))
    assert pm.toc_base == want, "r2 0x%08X, want 0x%08X" % (pm.toc_base or 0, want)
    assert (pm.opd.start, len(pm.opd)) == (opd_at, opd_size // 24) == (0x402D8, 426)
    assert {e.toc for e in pm.opd.entries} == {want}
    # Every TOC load in main reaches .got, and CellScope has the reference.
    got_at, _, got_size = sec[".got"]
    text_at, text_off, _ = sec[".text"]
    main = pm.analyzer.functions[pm.opd.code_for(0x403C8)]
    assert main.toc == want
    refs = {(r.frm, r.to) for r in pm.analyzer.refs}
    loads = 0
    for addr in range(main.start, main.end, 4):
        word = struct.unpack_from(">I", data, text_off + addr - text_at)[0]
        if word >> 26 == 58 and word >> 16 & 31 == 2 and not word & 3:
            slot = want + (word & 0xFFFC) - 0x10000
            assert got_at <= slot < got_at + got_size and (addr, slot) in refs
            loads += 1
    assert loads >= 10


def test_a_psl1ght_program_gets_its_own_r2():
    _check_threadtest(sections=True)


def test_a_psl1ght_program_gets_its_own_r2_without_a_section_table():
    _check_threadtest(sections=False)
