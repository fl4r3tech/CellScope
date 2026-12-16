"""A symbol that points at a descriptor names the descriptor's code (chunk 7c2).

CellScope also took the descriptor itself for code and made a function there.
ghidra-import then failed on it, and since chunk 7c that is exit code 1.
"""

import hashlib
import json
import os

from cellscope.ghidra import importer
from cellscope.ghidra.apply import apply_program_map
from cellscope.pipeline import Options, analyze
from test_apply import _RecordingFacade
from test_ghidra_import_exit import _run

CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


class _FunctionsFacade(_RecordingFacade):
    """Ghidra's functions as a fake. Its loader makes one of a single address at
    every function symbol and every descriptor's code, and it refuses a body
    that holds another function's start. tools/ghidra_smoke.py and the runs in
    docs/REVIEW_FINDINGS.md are the real thing."""

    def __init__(self, pm):
        super().__init__()
        starts = {s.value for s in pm.symbols.functions} | {e.code for e in pm.opd.entries}
        self.ends = {a: a + 1 for a in starts}

    def create_function(self, address, name="", end=None):
        there = address in self.ends
        if end is not None and end > self.ends.get(address, 0):
            if not any(address < a < end for a in self.ends):
                self.ends[address] = end
            elif there:
                self.errors.append("body 0x%08X: it overlaps another function" % address)
        self.ends.setdefault(address, address + 1)
        return True


def _corpus_path(name):
    with open(os.path.join(CORPUS, "MANIFEST.json"), encoding="utf-8") as fh:
        (listed,) = [b for b in json.load(fh)["binaries"] if b["name"] == name]
    path = os.path.join(CORPUS, listed["file"])
    with open(path, "rb") as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == listed["sha256"]
    return path


def test_a_psl1ght_program_with_symbols_imports_with_exit_0():
    path = _corpus_path("psl1ght-sys-threadtest")
    pm = analyze(path, Options())
    assert len(pm.symbols.functions) == 425, "the program has its symbols"
    report = apply_program_map(_FunctionsFacade(pm), pm)
    code, out, _ = _run([path], failures=importer.what_failed(pm, report))
    assert code == 0, out
    assert "failed" not in out
    assert not [a for a in pm.analyzer.functions if pm.opd.lookup(a)], "no function at a descriptor"
