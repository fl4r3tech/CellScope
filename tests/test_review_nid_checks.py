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

from cellscope.pipeline import Options, analyze

import synthetic

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "verification", "compare_imports.py")




def _run_compare(wrong=None, drop_last_symbol=False):
    """Run the script on the synthetic executable, every entry labeled with
    CellScope's own name. *wrong* renames one entry in both tools.
    *drop_last_symbol* makes CellScope leave one entry out."""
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
