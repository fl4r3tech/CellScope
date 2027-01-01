"""Regression tests for the review findings about NID checks and coverage.

The findings are listed in docs/REVIEW_FINDINGS.md. compare_imports.py is run the
way docs/VERIFICATION_v0.6.2.md says, on the synthetic executable and a made-up
state file in DumpPs3State.java's format.
"""
import json
import os
import subprocess
import sys
import tempfile

from cellscope.elf.symbols import ElfSymbol, SymbolTable
from cellscope.pipeline import Options, analyze
from cellscope.ps3 import nidharvest
from cellscope.ps3.libraries import LibraryTables, Symbol
from cellscope.ps3.nid import DEFAULT_VARIANT, HASH_VARIANTS
from cellscope.ps3.nidharvest import harvest_from_symbols

import synthetic
import synthetic_prx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "verification", "compare_imports.py")




def _run_compare(wrong=None, drop_last_symbol=False, change=""):
    """Run the script on the synthetic executable, every entry labeled with
    CellScope's own name. *wrong* renames one entry in both tools.
    *drop_last_symbol* makes CellScope leave one entry out. *change* is code run
    on CellScope's own list, ``syms``, in the script's process."""
    with tempfile.TemporaryDirectory() as d:
        binary, state, out = (os.path.join(d, n) for n in ("a.elf", "state.tsv", "out.json"))
        with open(binary, "wb") as f:
            f.write(synthetic.build()[0])
        pm = analyze(binary, Options())
        tables, space = pm.libraries, pm.elf.address_space
        lines = []
        by_nid = {s.nid: s for s in tables.symbols}
        for header in tables.imports + tables.exports:
            for i in range(header.num_func + header.num_var + header.num_tls):
                at = header.nid_table + 4 * i
                sym = by_nid[space.u32(at)]
                name = sym.name or f"{sym.library}_0x{sym.nid:08X}"
                name = (wrong or {}).get(name, name)
                where = sym.code_addr or sym.target
                lines.append(f"sym\t{at:08x}\tLabel\tUSER_DEFINED\tGlobal\tFNID_{name}")
                lines.append(f"sym\t{where:08x}\tFunction\tUSER_DEFINED\tGlobal\t{name}")
        with open(state, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        # the same change inside CellScope, for the script's own process
        code = f"""
import runpy, sys
sys.argv = sys.argv[1:]
import cellscope.pipeline as pipeline
real, wrong = pipeline.analyze, {wrong or {}!r}
def analyze(*args, **kwargs):
    pm = real(*args, **kwargs)
    for s in pm.libraries.symbols:
        s.name = wrong.get(s.name, s.name)
    if {drop_last_symbol!r}:
        pm.libraries.symbols.pop()
    syms = pm.libraries.symbols
    exec({change!r})
    return pm
pipeline.analyze = analyze
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        src = os.path.join(ROOT, "src")
        done = subprocess.run([sys.executable, "-c", code, SCRIPT, src, binary, state, out],
                              capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=src))
        assert "Traceback" not in done.stderr, done.stderr
        return done.returncode, json.loads(done.stdout), len(tables.symbols)


# Finding A22: a name both tools agree on is hashed too.

def test_a22_a_wrong_name_both_tools_give_is_reported():
    code, result, _ = _run_compare()
    assert code == 0 and result["names that do not hash"] == []
    code, result, _ = _run_compare(wrong={"cellFsOpen": "cellFsWrongName"})
    assert code == 1
    assert sorted(b[0] for b in result["names that do not hash"]) == ["CellScope", "Ps3GhidraScripts"]
    assert result["rows"]["same name"] >= 1


# Finding A23: an import name must pass the PS3's hash, and names kept because
# they hash have no say in which hash is the right one.

def _import_join(names, variant):
    """Harvest imports whose stubs carry *names*, with NIDs made by *variant*."""
    tables, syms = LibraryTables(), []
    for i, name in enumerate(names):
        stub = 0x1000 + 16 * i
        tables.symbols.append(Symbol("sys_fs", variant.compute(name), None, "func",
                                     0x2000 + 4 * i, stub, code_addr=stub))
        syms.append(ElfSymbol(name + "_stub", stub, 0, 2, 0, 1, ".symtab"))
    return tables, SymbolTable(syms)


def test_a23_an_import_name_that_fails_the_ps3_hash_is_not_taken():
    names = ["cellFsOpen", "cellFsRead", "cellFsClose", "cellFsWrite"]
    for variant in HASH_VARIANTS:
        tables, syms = _import_join(names, variant)
        got = [p.name for p in harvest_from_symbols(syms, tables)]
        assert got == (names if variant is DEFAULT_VARIANT else []), variant.label


def test_a23_imports_do_not_vote_on_the_hash_variant():
    names = ["cellFsOpen", "cellFsRead", "cellFsClose", "cellFsWrite"]
    tables, syms = _import_join(names, DEFAULT_VARIANT)
    pairs = harvest_from_symbols(syms, tables)
    assert len(pairs) == 4 and all(p.hash_checked for p in pairs)
    assert nidharvest._rank_variants(pairs) == ([], None)


def test_a23_a_corpus_with_another_hash_still_names_its_imports():
    """The exports show which hash is in use, then the imports are checked under it."""
    odd = next(v for v in HASH_VARIANTS if v.label == "plain-le")
    prx, _, truth = synthetic_prx.build_prx(with_symbols=True, nid_variant=odd)
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.prx"), "wb") as f:
            f.write(prx)
        result = nidharvest.harvest_corpus(d)
    assert result.adopted_variant is odd
    assert set(truth["imports"]) <= {p.name for p in result.pairs}


# Finding A24: the entry list comes from the file, so one CellScope leaves out
# is counted.

def test_a24_an_entry_cellscope_leaves_out_is_reported():
    _, result, total = _run_compare()
    assert result["entry list"] == "read from the file"
    assert result["entries"] == total
    assert "entries CellScope leaves out" not in result["rows"]
    code, result, total = _run_compare(drop_last_symbol=True)
    assert code == 1  # R2-9: an entry left out is a failure by itself
    assert result["entries"] == total
    assert result["rows"]["entries CellScope leaves out"] == 1
