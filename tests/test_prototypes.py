"""Import prototypes: the shipped table, the loader, and the pipeline stage."""

import os

from cellscope.ps3.nid import NidDatabase
from cellscope.ps3.prototypes import Prototype, PrototypeDatabase


def test_shipped_table_loads_and_carries_its_license():
    db = PrototypeDatabase.load_default()
    assert len(db) > 500
    here = os.path.dirname(os.path.abspath(__file__))
    table = os.path.join(here, "..", "src", "cellscope", "data", "prototypes", "psl1ght.txt")
    with open(table, encoding="utf-8") as fh:
        head = fh.read(3000)
    assert "PSL1GHT" in head and "Permission is hereby granted" in head


def test_keyed_by_nid_not_by_name():
    """PSL1GHT says sysFsOpen; the retail name is cellFsOpen. Same NID."""
    db = PrototypeDatabase.load_default()
    nid = NidDatabase().variant.compute("cellFsOpen")
    proto = db.lookup(nid, "sys_fs")
    assert proto is not None and proto.name == "sysFsOpen"
    assert proto.c_declaration("imp_cellFsOpen") == (
        "int imp_cellFsOpen(const char *path, int oflags, int *fd, "
        "const void *arg, unsigned long long argsize)"
    )
    assert proto.param_count == 5


def test_only_plain_c_types_reach_the_table():
    """Ghidra parses these with no type archive, so no PSL1GHT typedefs."""
    allowed = {"void", "char", "unsigned", "short", "int", "long", "float", "double", "const"}
    db = PrototypeDatabase.load_default()
    for entries in db._by_nid.values():
        for p in entries:
            words = [p.returns] + [a for a in p.params.split(",") if a.strip()]
            for text in words:
                text = text.strip()
                if text == "...":
                    continue
                tokens = text.replace("*", " ").split()
                if text is not p.returns:
                    tokens = tokens[:-1]  # the last word is the parameter name
                assert set(tokens) <= allowed, (p.name, text)


def test_no_parameters_written_as_void():
    assert Prototype(1, "lib", "f", "int", "").c_declaration() == "int f(void)"
    assert Prototype(1, "lib", "f", "void *", "int a").c_declaration("g") == "void *g(int a)"


def test_shared_nid_needs_a_matching_library(tmp_path):
    path = tmp_path / "two.txt"
    with open(str(path), "w", encoding="utf-8") as fh:
        fh.write("0x00000001|libA|fa|int|int a\n0x00000001|libB|fb|int|void *b\n")
    db = PrototypeDatabase()
    db.load_text(str(path))
    assert db.lookup(1, "libB").name == "fb"
    assert db.lookup(1, "libC") is None, "two candidates and no match: no guess"


def test_bad_lines_are_skipped(tmp_path):
    path = tmp_path / "bad.txt"
    with open(str(path), "w", encoding="utf-8") as fh:
        fh.write("# comment\nnot a line\n0xZZ|l|n|int|\n0x2|l|bad name|int|\n0x3|l|ok|int|\n")
    db = PrototypeDatabase()
    assert db.load_text(str(path)) == 1


def test_pipeline_types_the_imports(program, truth):
    funcs = [s for s in program.libraries.symbols if s.kind == "func" and s.is_import]
    assert len(funcs) == len(truth["imports"])
    assert all(s.prototype is not None for s in funcs)
    assert "prototypes      : 4 of 6 library functions typed" in program.report()


def test_prototypes_can_be_turned_off(elf_bytes):
    from cellscope import Options, analyze

    pm = analyze(elf_bytes, Options(prototypes=False, analyze_code=False))
    assert all(s.prototype is None for s in pm.libraries.symbols)
