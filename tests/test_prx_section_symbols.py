"""Symbol values of a PRX are offsets into their sections (issue #3, chunk 7c).

Found on a PRX built with Sony's SDK, which cannot be shipped. Read as addresses,
its symbols named functions that are not there and put data over code in Ghidra,
where 29 parts of the import failed and 3 of 4 switch tables were left out. The
program here is a hand-built one of the same shape: tests/synthetic_prx_symbols.py.
"""

import os

import synthetic_prx_symbols as P

from cellscope import cli
from cellscope.elf.elffile import ElfFile
from cellscope.elf.symbols import parse_symbols
from cellscope.pipeline import Options, analyze

ADDRESSES = {name: row[0] for name, row in P.SYMBOLS.items()}


def _values(data):
    return {s.name: s.value for s in parse_symbols(ElfFile(data)).symbols if s.name}


def _raw_values(data):
    """The stored values, read here and not by the code under test."""
    import struct

    shoff = struct.unpack_from(">Q", data, 40)[0]
    _, _, _, _, off, size = struct.unpack_from(">IIQQQQ", data, shoff + 5 * 64)
    return [struct.unpack_from(">Q", data, off + i + 8)[0] for i in range(24, size, 24)]


def test_section_relative_symbols_are_read_as_addresses():
    assert _values(P.build()[0]) == ADDRESSES


def test_symbols_that_hold_addresses_are_left_alone():
    data = P.build(section_relative=False)[0]
    assert _values(data) == ADDRESSES
    assert _raw_values(analyze(data, Options()).image_to_load()) == list(ADDRESSES.values())


def test_only_a_prx_is_read_that_way():
    # The same table in an ordinary executable is taken at its word.
    data = P.build(e_type=2)[0]
    assert list(_values(data).values()) == _raw_values(data)


def test_no_function_is_made_at_an_offset():
    data, truth = P.build()
    pm = analyze(data, Options())
    assert sorted(pm.analyzer.functions) == sorted(truth["functions"].values())
    names = pm.function_names()
    assert names[P.STUB_A] == ".cellFsRead" and names[P.STUB_B] == ".cellFsOpen"
    assert names[P.SWITCH] == ".pick"
    spans = sorted((f.start, f.end) for f in pm.analyzer.functions.values())
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    switches = {sw.addr: sw.cases for f in pm.analyzer.functions.values() for sw in f.switches}
    assert switches == {truth["bctr"]: truth["cases"]}


def test_the_copy_for_ghidra_holds_addresses():
    data, _ = P.build()
    image = analyze(data, Options()).image_to_load()
    assert _raw_values(image) == list(ADDRESSES.values())
    # Only symbol values and relocated words differ from the file.
    assert len(image) == len(data)
    changed = [i for i in range(len(data)) if image[i] != data[i]]
    assert len(changed) < 8 * len(P.SYMBOLS)
    assert _values(image) == ADDRESSES, "reading the copy again changes nothing"


def test_a_file_that_is_fine_is_not_copied(elf_bytes):
    assert analyze(elf_bytes, Options()).image_to_load() is None


def test_both_commands_that_write_the_image_write_addresses(tmp_path):
    prx = os.path.join(str(tmp_path), "mod.prx")
    with open(prx, "wb") as fh:
        fh.write(P.build()[0])
    for args in (["analyze", prx, "--write-relocated"], ["relocs", prx, "--out"]):
        out = os.path.join(str(tmp_path), args[0] + ".elf")
        assert cli.main(args + [out]) == 0
        with open(out, "rb") as fh:
            assert _raw_values(fh.read()) == list(ADDRESSES.values())


def test_a_fixed_nid_keeps_its_name_whatever_the_symbol_is_called():
    # The SDK calls it __psp_moduleinfo. With the symbol at its address it would
    # otherwise become the name of the NID in `--write-nids`.
    from cellscope.elf.symbols import ElfSymbol, SymbolTable
    from cellscope.ps3.libraries import LibraryTables, Symbol
    from cellscope.ps3.nidharvest import harvest_from_symbols

    symbols = SymbolTable([ElfSymbol("__psp_moduleinfo", 0x3FDC4, 52, 0x11, 0, 12, ".symtab"),
                           ElfSymbol("g_shared", 0x4000, 4, 0x11, 0, 12, ".symtab")])
    tables = LibraryTables(symbols=[
        Symbol("", 0xD7F43016, None, "var", 0x100, 0x3FDC4, is_import=False),
        Symbol("", 0x12345678, None, "var", 0x104, 0x4000, is_import=False)])
    assert [(p.nid, p.name) for p in harvest_from_symbols(symbols, tables)] == [
        (0xD7F43016, "module_info"), (0x12345678, "g_shared")]
