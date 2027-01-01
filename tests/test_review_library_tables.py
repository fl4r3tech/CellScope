"""Review findings for PR #4, chunk 2: library tables and entry sizes.

Each test here reproduced a review finding on the branch head before the fix
(see docs/REVIEW_FINDINGS.md) and stays as its regression test.
"""

import struct

from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.libraries import parse_libraries

BASE = 0x10000
SIZE = 0x1000
NAME = BASE + 0x800
TABLES = BASE + 0x900


def _words(*ws):
    return b"".join(struct.pack(">I", w) for w in ws)


def _libent(size, attr, nfunc, nvar, name, nids, addrs, ntls=0):
    head = struct.pack(">BBHHHHHBBBB", size, 0, 1, attr, nfunc, nvar, ntls, 0, 0, 0, 0)
    return head + struct.pack(">III", name, nids, addrs) + bytes(size - 0x1C)


def _space(blobs, regions=None):
    """One file-backed region at BASE unless *regions* says otherwise.

    *regions* is a list of ``(vaddr, memsz, filesz)``; each region's bytes sit
    at file offset ``vaddr - BASE`` of one buffer.
    """
    regions = regions or [(BASE, SIZE, SIZE)]
    top = max(v + m for v, m, _ in regions)
    buf = bytearray(top - BASE)
    for addr, data in blobs.items():
        buf[addr - BASE: addr - BASE + len(data)] = data
    return AddressSpace(bytes(buf), [
        Region(vaddr=v, memsz=m, offset=v - BASE, filesz=f, flags=4 | 2, name=f".r{i}")
        for i, (v, m, f) in enumerate(regions)
    ])


# Finding A9: a table must be readable at every word, not only at its ends.

def test_a9_an_export_table_over_an_unmapped_gap_is_rejected():
    # Two regions with a gap of 0x10 bytes. The NID table starts 8 bytes before
    # the gap and its last word lands in the second region: both ends mapped.
    gap = BASE + 0xA00
    nids = gap - 8
    ent = BASE + 0x100
    regions = [(BASE, 0xA00, 0xA00), (gap + 0x10, 0x5F0, 0x5F0)]
    space = _space({
        ent: _libent(0x1C, 0x0001, 7, 0, NAME, nids, TABLES),
        NAME: b"myLib\0",
        nids: _words(1, 2),
        gap + 0x10: _words(3, 4, 5),
        TABLES: _words(*[BASE + 0x400 + 4 * i for i in range(7)]),
    }, regions)
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert t.exported_symbols == []
    assert any("export nid table" in w and "unreadable" in w for w in t.warnings)


def test_a9_an_export_table_into_zero_filled_memory_is_rejected():
    # One region whose last 0x100 bytes are memory only (past filesz, like .bss).
    ent = BASE + 0x100
    addrs = BASE + 0xEF8  # two words in the file, the rest past filesz
    space = _space({
        ent: _libent(0x1C, 0x0001, 4, 0, NAME, TABLES, addrs),
        NAME: b"myLib\0",
        TABLES: _words(1, 2, 3, 4),
        addrs: _words(BASE + 0x400, BASE + 0x404),
    }, [(BASE, SIZE, 0xF00)])
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert t.exported_symbols == []
    assert any("export addr table" in w and "unreadable" in w for w in t.warnings)


def test_a9_a_whole_readable_table_still_passes():
    ent = BASE + 0x100
    space = _space({
        ent: _libent(0x1C, 0x0001, 2, 0, NAME, TABLES, TABLES + 0x10),
        NAME: b"myLib\0",
        TABLES: _words(1, 2),
        TABLES + 0x10: _words(BASE + 0x400, BASE + 0x404),
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert [s.nid for s in t.exported_symbols] == [1, 2]
    assert not t.warnings


# Finding A10: a variable's own STT_OBJECT symbol still names an exported variable.

def _harvest_case():
    from cellscope.elf.symbols import ElfSymbol, SymbolTable
    from cellscope.ps3.libraries import LibraryTables, Symbol
    from cellscope.ps3.nid import nid_for_name

    func, var = 0x2000, 0x3000
    tables = LibraryTables(symbols=[
        Symbol("myLib", nid_for_name("myFunc"), None, "func", 0x4000, func, code_addr=func),
        Symbol("myLib", nid_for_name("myTable"), None, "var", 0x4004, var),
    ])
    syms = SymbolTable([
        ElfSymbol(".myFunc", func, 0, 0x12, 0, 1, ".symtab"),     # STT_FUNC, global
        ElfSymbol("myTable", var, 0x40, 0x11, 0, 2, ".symtab"),   # STT_OBJECT, global
        ElfSymbol("_local_label", var, 0, 0x00, 0, 2, ".symtab"),  # STT_NOTYPE, local
    ])
    return syms, tables


def test_a10_an_exported_variable_is_named_from_its_object_symbol():
    from cellscope.ps3.nidharvest import harvest_from_symbols

    syms, tables = _harvest_case()
    pairs = harvest_from_symbols(syms, tables)
    assert sorted((p.name, p.address) for p in pairs) == [("myFunc", 0x2000), ("myTable", 0x3000)]


def test_a10_an_object_symbol_never_names_a_function_entry():
    from cellscope.elf.symbols import ElfSymbol, SymbolTable
    from cellscope.ps3.libraries import LibraryTables, Symbol
    from cellscope.ps3.nidharvest import harvest_from_symbols

    # A data symbol sharing a function's address is not the function's name.
    tables = LibraryTables(symbols=[Symbol("myLib", 0x12345678, None, "func", 0x4000, 0x2000,
                                           code_addr=0x2000)])
    syms = SymbolTable([ElfSymbol("some_data", 0x2000, 4, 0x11, 0, 1, ".symtab")])
    assert harvest_from_symbols(syms, tables) == []


# Finding A11: each table is checked on its own. Every test below breaks exactly
# one table and leaves the others valid, so removing that one check fails it.

UNMAPPED = 0x7FFF0000


def _libstub(nfunc, nvar, ntls, fn=(0, 0), var=(0, 0), tls=(0, 0)):
    head = struct.pack(">BBHHHHHI", 0x2C, 0, 1, 9, nfunc, nvar, ntls, 0)
    return head + struct.pack(">IIIIIII", NAME, fn[0], fn[1], var[0], var[1], tls[0], tls[1])


def _parse_import(stub_bytes):
    stub = BASE + 0x100
    space = _space({
        stub: stub_bytes,
        NAME: b"cellSysmodule\0",
        TABLES: _words(0x11111111),          # a valid NID table
        TABLES + 0x10: _words(BASE + 0x500),  # a valid address table
    })
    return parse_libraries(space, (stub, stub + 0x2C), (0, 0))


def _rejected(t, text):
    return t.symbols == [] and any(text in w for w in t.warnings)


def test_a11_an_import_function_addr_table_alone_is_checked():
    t = _parse_import(_libstub(1, 0, 0, fn=(TABLES, UNMAPPED)))
    assert _rejected(t, "function addr table 0x7FFF0000 unmapped")


def test_a11_an_import_variable_addr_table_alone_is_checked():
    t = _parse_import(_libstub(0, 1, 0, var=(TABLES, UNMAPPED)))
    assert _rejected(t, "variable addr table 0x7FFF0000 unmapped")


def test_a11_an_import_tls_nid_table_alone_is_checked():
    t = _parse_import(_libstub(0, 0, 1, tls=(UNMAPPED, TABLES + 0x10)))
    assert _rejected(t, "tls nid table 0x7FFF0000 unmapped")


def test_a11_an_import_tls_addr_table_alone_is_checked():
    t = _parse_import(_libstub(0, 0, 1, tls=(TABLES, UNMAPPED)))
    assert _rejected(t, "tls addr table 0x7FFF0000 unmapped")


def test_a11_a_valid_import_tls_table_is_read():
    t = _parse_import(_libstub(0, 0, 1, tls=(TABLES, TABLES + 0x10)))
    assert [(s.kind, s.nid, s.target) for s in t.symbols] == [("tls", 0x11111111, BASE + 0x500)]
    assert not t.warnings


def _parse_export(nfunc, ntls, nids, addrs, blobs):
    ent = BASE + 0x100
    blobs = dict(blobs)
    blobs[ent] = _libent(0x1C, 0x0001, nfunc, 0, NAME, nids, addrs, ntls=ntls)
    blobs[NAME] = b"myLib\0"
    return parse_libraries(_space(blobs), (0, 0), (ent, ent + 0x1C))


def test_a11_an_export_addr_table_alone_is_checked_when_unmapped():
    t = _parse_export(1, 0, TABLES, UNMAPPED, {TABLES: _words(1)})
    assert _rejected(t, "export addr table 0x7FFF0000 unmapped")


def test_a11_an_export_addr_table_alone_is_checked_at_its_end():
    tail = BASE + SIZE - 4  # room for one word, the entry claims two
    t = _parse_export(2, 0, TABLES, tail, {TABLES: _words(1, 2), tail: _words(BASE + 0x400)})
    assert _rejected(t, "export addr table runs off the end of memory")


def test_a11_an_export_counts_its_tls_entries_in_the_table_length():
    # One function and one TLS variable share the export's tables: the tables
    # hold one word each, so the second (TLS) word runs off memory.
    tail = BASE + SIZE - 4
    t = _parse_export(1, 1, tail, tail, {tail: _words(BASE + 0x400)})
    assert _rejected(t, "export nid table runs off the end of memory")


# Finding A12: no source gives a 0x28 export layout, so a 0x28 entry is
# reported, not decoded with the 0x1C fields and a guess at the rest.

def test_a12_a_0x28_export_entry_is_reported_not_decoded():
    ent = BASE + 0x200
    space = _space({
        ent: _libent(0x28, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10),
        NAME: b"myLib\0",
        TABLES: _words(0x55555555),
        TABLES + 0x10: _words(BASE + 0x600),
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x28))
    assert t.exported_symbols == []
    assert any("libent entry at 0x10200 skipped: size byte 0x28" in w for w in t.warnings)


# Finding A13: an entry must fit in the table, and bad entries in a row are each
# reported, not lost after the first.

def _two_exports(first, second):
    ent = BASE + 0x100
    blobs = {
        ent: first,
        ent + len(first): second,
        NAME: b"myLib\0",
        TABLES: _words(0x11111111, 0x22222222),
        TABLES + 0x10: _words(BASE + 0x400, BASE + 0x404),
    }
    return ent, _space(blobs)


def test_a13_an_entry_that_runs_past_the_table_end_is_reported():
    ent, space = _two_exports(_libent(0x1C, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10), b"")
    # The table ends 0x10 bytes into the entry: its name and tables lie outside.
    t = parse_libraries(space, (0, 0), (ent, ent + 0x10))
    assert t.exported_symbols == []
    assert any("libent entry at 0x10100" in w and "past the table end 0x10110" in w
               for w in t.warnings)


def test_a13_two_unsupported_entries_in_a_row_are_both_reported():
    bad = _libent(0x20, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10)
    ent, space = _two_exports(bad, bad)
    t = parse_libraries(space, (0, 0), (ent, ent + 0x40))
    assert t.exported_symbols == []
    assert any("libent entry at 0x10100 skipped: size byte 0x20" in w for w in t.warnings)
    assert any("libent entry at 0x10120 skipped: size byte 0x20" in w for w in t.warnings)


def test_a13_a_good_entry_after_an_unsupported_one_is_read():
    bad = _libent(0x20, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10)
    good = _libent(0x1C, 0x0001, 2, 0, NAME, TABLES, TABLES + 0x10)
    ent, space = _two_exports(bad, good)
    t = parse_libraries(space, (0, 0), (ent, ent + 0x3C))
    assert [s.nid for s in t.exported_symbols] == [0x11111111, 0x22222222]
    assert len(t.warnings) == 1


def test_a13_a_rejected_entry_is_stepped_over_whole_and_the_next_one_checked():
    # Both entries decode but their tables are unmapped: each gets its own reason.
    bad = _libent(0x1C, 0x0001, 1, 0, NAME, 0x7FFF0000, 0x7FFF0010)
    ent, space = _two_exports(bad, bad)
    t = parse_libraries(space, (0, 0), (ent, ent + 0x38))
    rejected = [w for w in t.warnings if "rejected" in w]
    assert [w.split(" rejected")[0] for w in rejected] == [
        "libent entry at 0x10100", "libent entry at 0x1011C"]


def test_a13_bytes_skipped_while_looking_for_an_entry_are_reported():
    # A size byte of 0 cannot be stepped over, so the walk looks 4 bytes at a
    # time for the next entry, and says which bytes it passed over when they
    # are not all zero.
    junk = b"\x00\x00\x00\x00" + b"\xAB" * 0x0C
    good = _libent(0x1C, 0x0001, 2, 0, NAME, TABLES, TABLES + 0x10)
    ent, space = _two_exports(junk, good)
    t = parse_libraries(space, (0, 0), (ent, ent + 0x10 + 0x1C))
    assert [s.nid for s in t.exported_symbols] == [0x11111111, 0x22222222]
    assert any("0x10100 to 0x10110" in w for w in t.warnings)


def test_a13_zero_padding_after_the_last_entry_adds_no_warning_beyond_its_own():
    good = _libent(0x1C, 0x0001, 2, 0, NAME, TABLES, TABLES + 0x10)
    ent, space = _two_exports(good, bytes(8))
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C + 8))
    assert [s.nid for s in t.exported_symbols] == [0x11111111, 0x22222222]
    assert len(t.warnings) <= 1


# Finding A14: every size CellScope used to accept and no longer does is tested,
# the old 0x1C import size included.

def test_a14_every_dropped_entry_size_is_reported():
    for kind, size in (("libstub", 0x1C), ("libstub", 0x30), ("libent", 0x20), ("libent", 0x28)):
        entry = BASE + 0x100
        if kind == "libstub":
            body = _libstub(1, 0, 0, fn=(TABLES, TABLES + 0x10))
            body = bytes([size]) + body[1:size] + bytes(max(0, size - len(body)))
        else:
            body = _libent(size, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10)
        space = _space({
            entry: body,
            NAME: b"cellSysmodule\0",
            TABLES: _words(0x11111111),
            TABLES + 0x10: _words(BASE + 0x500),
        })
        rng = (entry, entry + size)
        t = parse_libraries(space, rng if kind == "libstub" else (0, 0),
                            rng if kind == "libent" else (0, 0))
        assert t.symbols == [], (kind, hex(size))
        assert any(f"{kind} entry at 0x10100 skipped: size byte 0x{size:02X}" in w
                   for w in t.warnings), (kind, hex(size))
