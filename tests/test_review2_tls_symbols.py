"""Finding R2-7 of the second review: a TLS entry is named from its STT_TLS symbol.

An STT_TLS symbol's value is an offset into the TLS template (PT_TLS), not an
address, and 0 is a real offset."""

import struct

from cellscope.elf.elffile import ElfFile
from cellscope.elf.symbols import ElfSymbol, SymbolTable, parse_symbols
from cellscope.ps3.libraries import LibraryTables, Symbol
from cellscope.ps3.nid import nid_for_name
from cellscope.ps3.nidharvest import harvest_from_symbols

TLS = 0x43278  # p_vaddr of PT_TLS
FIRST, SECOND = 0, 8  # offsets, as in the PSL1GHT programs


def _entry(name, target, kind="tls", is_import=False):
    return Symbol("myLib", nid_for_name(name), None, kind, 0x4000, target, is_import=is_import)


def _table(*symbols, base=TLS):
    table = SymbolTable([ElfSymbol(n, v, 8, info, 0, shndx, ".symtab")
                         for n, v, info, shndx in symbols])
    table.tls_base = base
    return table


def _names(table, *entries):
    pairs = harvest_from_symbols(table, LibraryTables(symbols=list(entries)))
    return sorted(p.name for p in pairs)


SYMS = (("t_first", FIRST, 0x16, 17), ("t_second", SECOND, 0x16, 17))


def test_a_tls_entry_is_named_from_its_tls_symbol():
    entries = [_entry("t_first", TLS + FIRST), _entry("t_second", TLS + SECOND)]
    assert _names(_table(*SYMS), *entries) == ["t_first", "t_second"]
    assert _names(_table(*SYMS), _entry("t_second", TLS + SECOND, is_import=True)) == ["t_second"]


def test_a_tls_entry_that_holds_the_offset_is_named_too():
    entries = [_entry("t_first", FIRST), _entry("t_second", SECOND)]
    assert _names(_table(*SYMS), *entries) == ["t_first", "t_second"]


def test_a_tls_name_has_to_hash_to_the_nid():
    # No reference says what the address word of a TLS entry holds, so the
    # symbol found there counts only when the NID agrees.
    assert _names(_table(*SYMS), _entry("somethingElse", TLS + SECOND)) == []


def test_a_tls_symbol_names_nothing_but_tls_entries():
    # 8 is an offset. A variable or function at address 8 is another thing.
    for kind in ("var", "func"):
        assert _names(_table(*SYMS), _entry("t_second", SECOND, kind)) == []
        assert _names(_table(*SYMS), _entry("t_second", TLS + SECOND, kind)) == []


def test_an_undefined_tls_symbol_names_nothing():
    table = _table(("t_first", 0, 0x16, 0))
    assert _names(table, _entry("t_first", TLS)) == []


def test_the_symbol_table_knows_where_the_tls_template_is():
    phdr = struct.pack(">IIQQQQQQ", 7, 4, 0, TLS, TLS, 0, 0x780, 8)
    head = b"\x7fELF" + bytes([2, 2, 1, 0]) + bytes(8)
    head += struct.pack(">HHIQQQIHHHHHH", 2, 21, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    assert parse_symbols(ElfFile(head + phdr)).tls_base == TLS
