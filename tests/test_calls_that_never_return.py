"""A function ends at a call that never returns (chunk 7c3).

A function that ends by calling a panic has no return after the call, so its
walk ran on into the next function. ghidra-import then failed on the overlap,
and since chunk 7c that is exit code 1.
"""

from cellscope.ghidra import importer
from cellscope.ghidra.apply import apply_program_map
from cellscope.pipeline import Options, analyze
from test_ghidra_import_exit import _run
from test_symbols_on_descriptors import _corpus_path, _FunctionsFacade

NOP = 0x60000000


def _is_call(word):
    return word >> 26 == 18 and word & 1 == 1  # bl


def test_a_rust_program_with_symbols_stops_at_calls_that_never_return():
    path = _corpus_path("rust-hello-world-release")
    pm = analyze(path, Options())
    functions, word = pm.analyzer.functions, pm.analyzer.space.try_u32
    # The program's own symbols say where each function ends.
    symbol_end = {}
    for sym in pm.symbols.functions:
        start = pm.opd.code_for(sym.value) or sym.value
        if start in functions and sym.size:
            symbol_end[start] = start + sym.size
    assert len(symbol_end) == 44, "the program has its symbols"

    # Ones whose last instruction is a call. Only nop and zero words follow it.
    last_call = {}
    for start, end in symbol_end.items():
        last = end - 4
        while last > start and word(last) in (0, NOP):
            last -= 4
        if _is_call(word(last)):
            last_call[start] = last
    assert len(last_call) == 14
    wrong = ["0x%08X ends at 0x%08X, its symbol at 0x%08X" % (a, functions[a].end, symbol_end[a])
             for a, call in sorted(last_call.items())
             if not call < functions[a].end <= symbol_end[a]]
    assert not wrong, wrong

    # And no function at all holds another one's start.
    starts = sorted(functions)
    over = ["0x%08X" % a for a, b in zip(starts, starts[1:]) if functions[a].end > b]
    assert not over, over

    report = apply_program_map(_FunctionsFacade(pm), pm)
    code, out, _ = _run([path], failures=importer.what_failed(pm, report))
    assert code == 0, out
    assert "failed" not in out
