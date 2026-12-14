"""Import and export tables: variable-only entries and entry sizes.

Hand-built tables, laid out as psdevwiki documents them and as RPCS3's loader
(rpcs3/Emu/Cell/PPUModule.cpp) reads them:

* an export entry (0x1C) holds one NID table and one address table, functions
  first, then variables;
* an import entry (0x2C) has a function table pair at 0x14/0x18 and a
  variable table pair at 0x1C/0x20.

Until v0.6.2 an export entry with no functions was dropped with all its
variables, the checks looked only at the function tables, and the decoders
accepted entry sizes no source documents (0x20 for exports, 0x1C and 0x30 for
imports).
"""

import struct

from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.libraries import parse_libraries

BASE = 0x10000
SIZE = 0x1000
NAME = BASE + 0x800  # library name string
TABLES = BASE + 0x900  # nid / address tables


def _space(blobs):
    buf = bytearray(SIZE)
    for addr, data in blobs.items():
        buf[addr - BASE: addr - BASE + len(data)] = data
    return AddressSpace(bytes(buf), [
        Region(vaddr=BASE, memsz=SIZE, offset=0, filesz=SIZE, flags=4 | 2, name=".data")
    ])


def _libent(size, attr, nfunc, nvar, name, nids, addrs):
    head = struct.pack(">BBHHHHHBBBB", size, 0, 1, attr, nfunc, nvar, 0, 0, 0, 0, 0)
    return head + struct.pack(">III", name, nids, addrs) + bytes(size - 0x1C)


def _libstub(size, nfunc, nvar, name, fnids, fstubs, vnids, vstubs):
    head = struct.pack(">BBHHHHHI", size, 0, 1, 9, nfunc, nvar, 0, 0)
    body = struct.pack(">IIIIIII", name, fnids, fstubs, vnids, vstubs, 0, 0)
    return (head + body)[:size] + bytes(max(0, size - 0x2C))


def _words(*ws):
    return b"".join(struct.pack(">I", w) for w in ws)


def test_an_export_entry_with_only_variables_keeps_them():
    ent = BASE + 0x100
    space = _space({
        ent: _libent(0x1C, 0x0001, 0, 2, NAME, TABLES, TABLES + 0x10),
        NAME: b"myLib\0",
        TABLES: _words(0x11111111, 0x22222222),
        TABLES + 0x10: _words(BASE + 0x400, BASE + 0x404),
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    exported = [(s.nid, s.kind, s.target) for s in t.exported_symbols]
    assert exported == [(0x11111111, "var", BASE + 0x400), (0x22222222, "var", BASE + 0x404)]
    assert not t.warnings


def test_an_export_entry_mixes_functions_then_variables_in_one_table():
    # The shape of a PRX's own module entry: module_start and module_stop,
    # then the module_info variable.
    ent = BASE + 0x100
    space = _space({
        ent: _libent(0x1C, 0x8000, 2, 1, 0, TABLES, TABLES + 0x10),
        TABLES: _words(0xBC9A0086, 0xAB779874, 0xD7F43016),
        TABLES + 0x10: _words(BASE + 0x400, BASE + 0x408, BASE + 0x410),
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert [s.kind for s in t.exported_symbols] == ["func", "func", "var"]


def test_an_export_entry_whose_variable_table_runs_off_memory_is_rejected():
    ent = BASE + 0x100
    tail = BASE + SIZE - 4  # room for one entry, the entry claims three
    space = _space({
        ent: _libent(0x1C, 0x0001, 0, 3, NAME, tail, tail),
        NAME: b"myLib\0",
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert t.exported_symbols == []
    assert any("runs off the end of memory" in w for w in t.warnings)


def test_an_import_entry_with_only_variables_keeps_them():
    stub = BASE + 0x100
    space = _space({
        stub: _libstub(0x2C, 0, 1, NAME, 0, 0, TABLES, TABLES + 0x10),
        NAME: b"cellSysmodule\0",
        TABLES: _words(0x33333333),
        TABLES + 0x10: _words(BASE + 0x500),
    })
    t = parse_libraries(space, (stub, stub + 0x2C), (0, 0))
    assert [(s.nid, s.kind, s.is_import) for s in t.symbols] == [(0x33333333, "var", True)]


def test_an_import_entry_whose_variable_tables_are_unmapped_is_rejected():
    stub = BASE + 0x100
    space = _space({
        stub: _libstub(0x2C, 0, 1, NAME, 0, 0, 0x7FFF0000, 0x7FFF0010),
        NAME: b"cellSysmodule\0",
    })
    t = parse_libraries(space, (stub, stub + 0x2C), (0, 0))
    assert t.symbols == []
    assert any("variable nid table" in w for w in t.warnings)


def test_only_documented_entry_sizes_are_read_and_others_are_reported():
    # 0x30 imports and 0x20 exports appear in no source and no test program.
    stub, ent = BASE + 0x100, BASE + 0x200
    space = _space({
        stub: _libstub(0x30, 1, 0, NAME, TABLES, TABLES + 0x10, 0, 0),
        ent: _libent(0x20, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10),
        NAME: b"myLib\0",
        TABLES: _words(0x44444444),
        TABLES + 0x10: _words(BASE + 0x600),
    })
    t = parse_libraries(space, (stub, stub + 0x30), (ent, ent + 0x20))
    assert t.symbols == []
    assert any("libstub entry at 0x10100 skipped: size byte 0x30" in w for w in t.warnings)
    assert any("libent entry at 0x10200 skipped: size byte 0x20" in w for w in t.warnings)


def test_the_documented_sizes_are_read():
    stub, ent = BASE + 0x100, BASE + 0x200
    space = _space({
        stub: _libstub(0x2C, 1, 0, NAME, TABLES, TABLES + 0x10, 0, 0),
        ent: _libent(0x28, 0x0001, 1, 0, NAME, TABLES, TABLES + 0x10),
        NAME: b"myLib\0",
        TABLES: _words(0x55555555),
        TABLES + 0x10: _words(BASE + 0x600),
    })
    t = parse_libraries(space, (stub, stub + 0x2C), (ent, ent + 0x28))
    assert [(s.is_import, s.nid) for s in t.symbols] == [(True, 0x55555555), (False, 0x55555555)]
    assert not t.warnings


def test_a_variable_only_export_entry_in_a_whole_executable():
    import synthetic_varexport as V
    from cellscope import Options, analyze

    data, truth = V.build()
    pm = analyze(data, Options(analyze_code=False))
    got = [(s.library, s.nid, s.kind, s.target) for s in pm.libraries.exported_symbols
           if s.library == V.VAR_LIBRARY]
    assert got == [(V.VAR_LIBRARY, nid, "var", addr) for nid, addr in truth["var_exports"]]
    # the existing function exports are still there, unchanged
    assert {s.kind for s in pm.libraries.exported_symbols if s.library != V.VAR_LIBRARY} == {"func"}


def test_the_modules_own_exports_are_named_without_a_database():
    # module_start, module_stop and module_info have fixed NIDs (not hashes),
    # exported by the library with no name. RPCS3 names them the same way.
    ent = BASE + 0x100
    space = _space({
        ent: _libent(0x1C, 0x8000, 2, 1, 0, TABLES, TABLES + 0x10),
        TABLES: _words(0xBC9A0086, 0xAB779874, 0xD7F43016),
        TABLES + 0x10: _words(BASE + 0x400, BASE + 0x408, BASE + 0x410),
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert [(s.name, s.kind) for s in t.exported_symbols] == [
        ("module_start", "func"), ("module_stop", "func"), ("module_info", "var")]
