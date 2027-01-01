"""NID extraction from the target binary itself."""

import os

from cellscope import Options, analyze
from cellscope.elf.elffile import ElfFile
from cellscope.elf.symbols import parse_symbols
from cellscope.ps3.nid import HASH_VARIANTS, NidDatabase, discover_hash_variant
from cellscope.ps3.nidharvest import (
    harvest_corpus,
    harvest_file,
    harvest_from_strings)

import synthetic
import synthetic_prx


# ---------------------------------------------------------------------------
# symbol tables
# ---------------------------------------------------------------------------


def test_symbol_table_parses():
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True)
    table = parse_symbols(ElfFile(prx))
    assert len(table) > 0
    names = set(table.names())
    assert set(truth["symbol_names"]) <= names
    assert all(s.is_function for s in table.functions)


def test_stripped_file_has_no_symbols(elf_bytes):
    table = parse_symbols(ElfFile(elf_bytes))
    assert len(table) == 0
    assert table.symbols == []


# ---------------------------------------------------------------------------
# exact harvest
# ---------------------------------------------------------------------------


def test_exact_harvest_joins_symbols_to_nids():
    """The exact path: name<->address from symtab, NID<->address from libstub."""
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True)
    from cellscope.ps3.relocs import relocate_file

    elf, _ = relocate_file(ElfFile(prx))
    result = harvest_file(elf, use_strings=False)

    exact = {p.name: p for p in result.exact_pairs}
    for name in truth["imports"] + truth["exports"]:
        assert name in exact, f"{name} not harvested (got {sorted(exact)})"
        assert exact[name].source.startswith("symbol-table")

    # The library name comes along too, which is what makes the pair reusable.
    assert any(p.library == "cellFsUtility" for p in result.exact_pairs)


def test_harvest_needs_relocation_on_a_prx():
    """Harvesting an unrelocated PRX must not silently produce garbage pairs."""
    prx, _, _ = synthetic_prx.build_prx(with_symbols=True)
    unrelocated = harvest_file(ElfFile(prx), use_strings=False)
    assert not unrelocated.exact_pairs, (
        "an unrelocated PRX has no valid table pointers, so no pair should be claimed"
    )


# ---------------------------------------------------------------------------
# hash variant discovery
# ---------------------------------------------------------------------------


def test_variant_discovery_finds_the_generating_variant():
    """Build the image with a deliberately non-default hash, and detect it.

    This is what makes the discovery meaningful: if it just restated the default
    it would pass on the default image and be useless on a real one.
    """
    odd = next(v for v in HASH_VARIANTS if v.label == "plain-le")
    prx, _, _ = synthetic_prx.build_prx(with_symbols=True, nid_variant=odd)
    from cellscope.ps3.relocs import relocate_file

    elf, _ = relocate_file(ElfFile(prx))
    result = harvest_file(elf, use_strings=False)

    assert result.adopted_variant is not None, result.summary()
    assert result.adopted_variant.label == "plain-le"
    best, matched, total = result.variant_ranking[0]
    assert matched == total


def test_variant_discovery_default_image():
    prx, _, _ = synthetic_prx.build_prx(with_symbols=True)
    from cellscope.ps3.relocs import relocate_file

    elf, _ = relocate_file(ElfFile(prx))
    result = harvest_file(elf, use_strings=False)
    assert result.adopted_variant is not None
    assert result.adopted_variant.label == "ps3-suffix-le"


def test_discovery_is_inconclusive_on_contradictory_pairs():
    ranked = discover_hash_variant([("cellFsOpen", 0xDEADBEEF), ("cellFsRead", 0x12345678)])
    assert all(matched == 0 for _, matched, _ in ranked)


# ---------------------------------------------------------------------------
# string brute force
# ---------------------------------------------------------------------------


def test_string_bruteforce_recovers_names():
    from cellscope.ps3.nid import DEFAULT_VARIANT

    targets = [("cellFs", DEFAULT_VARIANT.compute("cellFsOpen")),
               ("cellFs", DEFAULT_VARIANT.compute("cellFsClose"))]
    pool = [
        "some unrelated log line",
        "failed in cellFsOpen while loading %s",
        "cellFsClose",
        "maps/mp/whatever.gsc",
    ]
    found = harvest_from_strings(pool, targets)
    names = {p.name for p in found}
    assert {"cellFsOpen", "cellFsClose"} <= names
    assert all(not p.exact for p in found), "brute-force hits must be marked inferred"
    assert all(p.library == "cellFs" for p in found)


def test_string_bruteforce_tries_common_decorations():
    from cellscope.ps3.nid import DEFAULT_VARIANT

    # The binary only ever says "process_exit"; the real symbol is sys_process_exit.
    target = [("sysPrx", DEFAULT_VARIANT.compute("sys_process_exit"))]
    found = harvest_from_strings(["fatal: process_exit called"], target)
    assert [p.name for p in found] == ["sys_process_exit"]


# ---------------------------------------------------------------------------
# corpus
# ---------------------------------------------------------------------------


def test_corpus_harvest_names_a_stripped_module(tmp_path):
    """The user-visible payoff: one unstripped module names a stripped one's imports.

    Asserted on the outcome rather than on which internal round produced it. The
    corpus database is the deliverable, and whether a given pair came from the
    symbol join or the cross-join is an implementation detail.
    """
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True)
    stripped, _ = synthetic.build()

    root = str(tmp_path)
    with open(os.path.join(root, "with_symbols.sprx"), "wb") as fh:
        fh.write(prx)
    with open(os.path.join(root, "stripped.elf"), "wb") as fh:
        fh.write(stripped)

    result = harvest_corpus(root, use_strings=False)
    assert result.exact_pairs, result.summary()
    db = result.to_database()

    # Parse the stripped module's tables with NO resolver at all, so the test
    # measures the corpus database rather than whatever seed data ships.
    from cellscope.ps3.libraries import parse_libraries
    from cellscope.ps3.moduleinfo import parse_metadata
    from cellscope.ps3.nidharvest import apply_to_tables
    from cellscope.ps3.opd import find_opd_table

    elf = ElfFile(stripped)
    opd = find_opd_table(elf)
    md = parse_metadata(elf)
    tables = parse_libraries(
        elf.address_space, md.libstub_range, md.libent_range, opd=opd, nid_resolver=None
    )
    assert not any(s.name for s in tables.symbols), "should start unnamed"

    added = apply_to_tables(tables, db)
    assert added >= len(truth["imports"])
    named = {s.name for s in tables.symbols if s.name}
    assert set(truth["imports"]) <= named


def test_corpus_cross_join_fills_a_gap_the_symbol_join_cannot():
    """The cross-join only fires for (library, NID) pairs nothing else named.

    Same NID under a different library name is the realistic case: the global
    fallback resolves it, so a module that imports `cellFsOpen` from a
    differently-named stub library still gets named.
    """
    from cellscope.ps3.nid import DEFAULT_VARIANT
    from cellscope.ps3.libraries import LibraryTables, Symbol
    from cellscope.ps3.nidharvest import apply_to_tables

    db = NidDatabase()
    db.add(DEFAULT_VARIANT.compute("cellFsOpen"), "cellFsOpen", "cellFs")

    other = LibraryTables()
    other.symbols.append(
        Symbol(
            library="cellFsUtility",  # a different library name
            nid=DEFAULT_VARIANT.compute("cellFsOpen"),
            name=None,
            kind="func",
            table_addr=0,
            target=0)
    )
    assert apply_to_tables(other, db) == 1
    assert other.symbols[0].name == "cellFsOpen"


# ---------------------------------------------------------------------------
# pipeline integration
# ---------------------------------------------------------------------------


def test_pipeline_harvests_and_names_imports():
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True)
    pm = analyze(prx, Options())

    assert pm.nid_harvest is not None
    assert pm.nid_harvest.exact_pairs
    named = {s.name for s in pm.libraries.symbols if s.name}
    assert set(truth["imports"]) <= named, f"got {sorted(named)}"
    assert "nid harvest" in pm.report()


def test_pipeline_names_functions_from_retained_symbols():
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True)
    pm = analyze(prx, Options())
    names = {fn.name for fn in pm.analyzer.functions.values() if fn.name}
    assert "FS_ReadFile" in names
    assert "main" in names


def test_harvest_result_round_trips_through_a_database(tmp_path):
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True)
    from cellscope.ps3.relocs import relocate_file

    elf, _ = relocate_file(ElfFile(prx))
    result = harvest_file(elf, use_strings=False)

    path = str(tmp_path / "nids.json")
    result.save_json(path)

    db = NidDatabase()
    assert db.load_json(path) > 0
    for name in truth["imports"]:
        nid = next(p.nid for p in result.exact_pairs if p.name == name)
        assert db.resolve("cellFsUtility", nid) == name


def test_an_import_stub_symbol_is_a_nid_name_only_when_it_hashes_to_the_nid():
    """PSL1GHT names the stub for cellPadGetData `ioPadGetData_stub`; that is
    not the name the NID is made from, so it must not be harvested as one.
    A stub named after the real function (`cellFsOpen_stub`) still is."""
    from cellscope.elf.symbols import ElfSymbol, SymbolTable
    from cellscope.ps3.libraries import LibraryTables, Symbol
    from cellscope.ps3.nid import nid_for_name
    from cellscope.ps3.nidharvest import harvest_from_symbols

    pad, fs = 0x1000, 0x1010
    tables = LibraryTables(symbols=[
        Symbol("sys_io", nid_for_name("cellPadGetData"), None, "func", 0x2000, pad, code_addr=pad),
        Symbol("sys_fs", nid_for_name("cellFsOpen"), None, "func", 0x2004, fs, code_addr=fs),
    ])
    syms = SymbolTable([
        ElfSymbol("ioPadGetData_stub", pad, 0, 2, 0, 1, ".symtab"),
        ElfSymbol("cellFsOpen_stub", fs, 0, 2, 0, 1, ".symtab"),
    ])
    pairs = harvest_from_symbols(syms, tables)
    assert [(p.library, p.name) for p in pairs] == [("sys_fs", "cellFsOpen")]
