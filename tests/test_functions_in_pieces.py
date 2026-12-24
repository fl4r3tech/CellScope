"""Auto-analysis first, then a script: functions that Ghidra cut into pieces.

Ghidra's analyzer "Disassemble Entry Points" makes a function at each global label,
also inside a function written in assembly. And where the first instruction of a
function branches to the next one, Ghidra makes a thunk of that instruction and a
function of the rest. The scripts then could not give the function its whole body.
Nothing in the program tells such a piece from one you made with F at the same place,
so it goes only with the cleanup option. The other half is what PS3_ImportSymbols.py
left undone after its cleanup until auto-analysis ran again.

tools/ghidra_smoke.py runs the same in a real Ghidra.
"""

import os
from contextlib import redirect_stdout
from io import StringIO

from cellscope import Options, analyze
from cellscope.ghidra.compat import GhidraFacade
from cellscope.report.exporters import write_symbols

from cellscope.analysis.xrefs import REF_INDIRECT, Ref

import synthetic_prx_symbols as P
from test_misplaced_symbols import (
    IMPORTED, SCRIPTS, USER, _by_the_script, _Data, _Function, _Program, _Set, _with_ghidra,
)

PIECES = {P.ASM: P.ASM_INNER, P.ASM_INNER: P.ASM_TAIL, P.ASM_TAIL: P.ASM_END,
          P.JUMP: P.JUMP + 4, P.JUMP + 4: P.JUMP_END}
NAMES = {P.ASM: "asm_begin", P.ASM_INNER: "asm_inner", P.ASM_TAIL: "asm_tail", P.JUMP: ".jump"}
INSIDE = {P.ASM_INNER: P.ASM, P.ASM_TAIL: P.ASM, P.JUMP + 4: P.JUMP}


def _pm():
    return analyze(P.build(assembly=True)[0], Options())


def _analyzed(pm):
    """The program after auto-analysis, with the functions in pieces."""
    program = _Program().load(pm)
    program.analyzed = True
    for at, end in PIECES.items():
        if at in NAMES:
            program.createLabel(at, NAMES[at], IMPORTED)
        program.functions[at] = _Function(program, at, NAMES.get(at, "FUN_%08x" % at),
                                          IMPORTED if at in NAMES else "DEFAULT", _Set(at, end - 1))
        program.code |= set(range(at, end, 4))
    program.functions[P.JUMP].thunked = P.JUMP + 4
    # A jump from inside, and an address taken from outside, are no reason to keep one.
    program.refs = [(P.JUMP, P.JUMP + 4, True), (P.HELPER, P.ASM_TAIL, False)]
    return program


def _facade(pm, program, folder, clean):
    """What PS3_Analyze.py does with these functions. Returns what it printed."""
    facade, out = GhidraFacade(program, program), StringIO()

    def work():
        found = facade.functions_inside({a: fn.end for a, fn in pm.analyzer.functions.items()},
                                        own=pm.ghidra_references())
        facade.settle_functions_inside(found, clean=clean)
        for start, fn in pm.analyzer.functions.items():
            if start in program.functions and isinstance(program.functions[start], _Function):
                facade._grow_body(program.functions[start], _At(start), fn.end)

    with redirect_stdout(out):
        _with_ghidra(work)
    assert facade.errors == []
    return out.getvalue()


class _At(int):
    def getOffset(self):
        return int(self)


def _script(pm, program, folder, clean):
    said = []
    _by_the_script(pm, program, folder, clean=clean, said=said)
    # r2 needs a Java class that is not part of the stand-in.
    assert not [line for line in said if "could not" in line and "r2" not in line], said
    return "\n".join(said)


BOTH = (_facade, _script)


def test_only_global_labels_inside_a_function_are_listed():
    # Not asm_begin, which starts it, and not .Lasm, which is local: Ghidra makes no
    # function at a local label.
    got = [(x.name, x.address, x.start, x.end) for x in _pm().labels_inside_functions()]
    assert got == [("asm_inner", P.ASM_INNER, P.ASM, P.ASM_END), ("asm_tail", P.ASM_TAIL, P.ASM, P.ASM_END)]
    assert analyze(P.build()[0], Options()).labels_inside_functions() == []


def test_the_symbol_file_has_the_bodies(tmp_path):
    # The body of each function with a name, and of asm_begin, which CellScope has no name for.
    pm, path = _pm(), os.path.join(str(tmp_path), "syms.txt")
    write_symbols(pm, path)
    with open(path, encoding="utf-8") as fh:
        lines = [tuple(int(x, 16) for x in line.split()[2:]) for line in fh if line.startswith("# BODY")]
    assert P.ASM not in pm.function_names() and (P.ASM, P.ASM_END) in lines
    assert lines == [(start, fn.end) for start, fn in sorted(pm.analyzer.functions.items())]
    # A function without a name is not brought, so its body isn't either.
    del pm.analyzer.functions[P.ASM]
    pm.analyzer.functions[P.HELPER].name = ""
    write_symbols(pm, path)
    with open(path, encoding="utf-8") as fh:
        assert not [line for line in fh if line.startswith("# BODY 0x%08X" % P.HELPER)]


def test_with_the_option_the_function_is_whole_again(tmp_path):
    pm = _pm()
    for script in BOTH:
        program = _analyzed(pm)
        said = script(pm, program, tmp_path, True)
        assert not set(INSIDE) & set(program.functions), script.__name__
        for start, end in ((P.ASM, P.ASM_END), (P.JUMP, P.JUMP_END)):
            assert set(program.functions[start].getBody()) == set(range(start, end)), script.__name__
        # Ghidra deletes a thunk together with its function. This one was freed first.
        assert program.functions[P.JUMP].thunked is None
        assert "kept function" not in said
        # The names stay as labels.
        assert {(P.ASM_INNER, "asm_inner"), (P.ASM_TAIL, "asm_tail")} <= program.names()


def test_without_the_option_they_stay_and_are_reported(tmp_path):
    pm = _pm()
    for script in BOTH:
        program = _analyzed(pm)
        said = script(pm, program, tmp_path, False)
        for at in PIECES:
            assert set(program.functions[at].getBody()) == set(range(at, PIECES[at])), script.__name__
        for at, start in INSIDE.items():
            line = "cellscope: kept function %s at 0x%08X, inside the function at 0x%08X" % (
                program.functions[at].name, at, start)
            assert line in said.splitlines(), said


def test_a_function_cellscope_found_is_never_a_piece(tmp_path):
    pm = _pm()
    pm.analyzer.functions[P.HELPER].end = P.ASM + 4  # as if it ran on into the next one
    for script in BOTH:
        for clean in (True, False):
            program = _analyzed(pm)
            said = script(pm, program, tmp_path, clean)
            assert P.ASM in program.functions and "asm_begin at" not in said, script.__name__


def test_a_function_that_shows_your_hand_stays_with_the_option(tmp_path):
    def named(p, f):
        f.name, f.source = "mine", USER

    def signature(p, f):
        f.signature = USER

    def variable(p, f):
        f.variables = [_Function(p, 0, "count", USER, _Set())]

    def convention(p, f):
        f.storage = True

    def flags(p, f):
        f.no_return = True

    def comment(p, f):
        f.comment = "mine"

    def tag(p, f):
        f.tags = ["mine"]

    def body(p, f):  # made from a selection
        f.body = _Set(f.at, f.at + 3)

    def no_entry(p, f):
        f.entry = False

    def thunk(p, f):
        f.thunks = [P.HELPER]

    def jumped_to(p, f):  # shared code, which Ghidra makes a function of its own
        p.refs.append((P.HELPER, f.at, True))

    def before_analysis(p, f):
        p.analyzed = False

    pm = _pm()
    for touch in (named, signature, variable, convention, flags, comment, tag, body, no_entry,
                  thunk, jumped_to, before_analysis):
        for script in BOTH:
            program = _analyzed(pm)
            mine = program.functions[P.ASM_INNER]
            touch(program, mine)
            left = set(mine.getBody())
            said = script(pm, program, tmp_path, True)
            assert program.functions.get(P.ASM_INNER) is mine, (script.__name__, touch.__name__)
            assert set(mine.getBody()) == left
            assert "kept function %s at 0x%08X" % (mine.name, P.ASM_INNER) in said
            # The function around it stays in pieces, so the other piece stays too. The
            # one elsewhere is still Ghidra's guess, except where nothing has been analyzed.
            assert P.ASM_TAIL in program.functions
            assert ("(another function in there stays)" in said) is (touch is not before_analysis)
            assert (P.JUMP + 4 in program.functions) is (touch is before_analysis), touch.__name__


def _kept_or_gone(tmp_path, touch, pm=None):
    """Whether asm_inner stays with the option, by each script, and what it printed."""
    pm, out = pm or _pm(), []
    for script in BOTH:
        program = _analyzed(pm)
        touch(program)
        said = script(pm, program, tmp_path, True)
        # Where it stays, the function around it stays in pieces.
        stays = P.ASM_INNER in program.functions
        assert (P.ASM_TAIL in program.functions) is stays and P.JUMP + 4 not in program.functions
        out.append((stays, said))
    return out


def test_a_function_with_your_bookmark_stays(tmp_path):
    # At its start and in the middle, a note and a type that a script of yours made.
    for kind in ("Note", "todo"):
        for at in (P.ASM_INNER, P.ASM_INNER + 4):
            for stays, said in _kept_or_gone(tmp_path, lambda p: p.bookmarks.update({kind: [at]})):
                assert stays and "asm_inner at 0x%08X, inside the function at 0x%08X (it has a bookmark)" % (
                    P.ASM_INNER, P.ASM) in said, (kind, hex(at), said)


def test_an_analyzers_bookmark_or_one_elsewhere_keeps_nothing(tmp_path):
    for kind, at in (("Analysis", P.ASM_INNER), ("Error", P.ASM_INNER), ("Warning", P.ASM_INNER + 4),
                     ("Info", P.ASM_INNER), ("Note", P.ASM), ("Note", P.HELPER)):
        for stays, said in _kept_or_gone(tmp_path, lambda p: p.bookmarks.update({kind: [at]})):
            assert not stays, (kind, hex(at), said)


def test_a_function_with_a_reference_of_yours_stays(tmp_path):
    inside, outside = P.ASM_INNER + 4, P.HELPER
    for name, ref in {
        "data, to it": (outside, inside, False, USER, "DATA"),
        "data, from it": (inside, outside, False, USER, "DATA"),
        "data, to its start": (outside, P.ASM_INNER, False, USER, "READ"),
        "flow, to its middle": (outside, inside, True, USER, "UNCONDITIONAL_CALL"),
        "flow, from it": (inside, outside, True, USER, "COMPUTED_JUMP"),
        "from the function around it": (P.ASM, inside, True, USER, "CONDITIONAL_JUMP"),
        "within it": (P.ASM_INNER, inside, False, USER, "DATA"),
        "to its stack": (inside, 8, False, USER, "STACK_READ"),
    }.items():
        for stays, said in _kept_or_gone(tmp_path, lambda p: p.refs.append(ref)):
            assert stays and "asm_inner at 0x%08X, inside the function at 0x%08X (a reference to or " \
                "from it is yours)" % (P.ASM_INNER, P.ASM) in said, (name, said)


def test_a_reference_of_an_analyzer_or_elsewhere_keeps_nothing(tmp_path):
    inside, outside = P.ASM_INNER + 4, P.HELPER
    for ref in ((outside, inside, False, "ANALYSIS", "DATA"), (inside, outside, True, "ANALYSIS", "COMPUTED_CALL"),
                (inside, outside, False, "DEFAULT", "READ"), (outside, inside, False, IMPORTED, "DATA"),
                (outside, P.ASM, False, USER, "DATA"), (P.ASM, outside, False, USER, "DATA")):
        for stays, said in _kept_or_gone(tmp_path, lambda p: p.refs.append(ref)):
            assert not stays, (ref, said)


def test_cellscopes_own_references_are_not_yours(tmp_path):
    """PS3_Analyze.py leaves user-defined references. On a second run with the option they
    must not keep the pieces, and the same place with another type is still yours."""
    pm = _pm()
    frm, to = P.ASM_INNER + 4, P.COUNTERS
    pm.analyzer.refs.append(Ref(frm, to, REF_INDIRECT, P.ASM))
    assert (frm, to, "READ") in pm.ghidra_references()
    for stays, said in _kept_or_gone(tmp_path, lambda p: p.refs.append((frm, to, False, USER, "READ")), pm):
        assert not stays, said
    for stays, said in _kept_or_gone(tmp_path, lambda p: p.refs.append((frm, to, False, USER, "WRITE")), pm):
        assert stays, said


def test_the_symbol_file_has_the_references_in_functions_that_ghidra_may_cut(tmp_path):
    pm, path = _pm(), os.path.join(str(tmp_path), "syms.txt")
    mine = [(P.ASM + 4, P.COUNTERS), (P.JUMP + 4, P.COUNTERS), (P.HELPER, P.ASM_TAIL)]
    for frm, to in mine + [(P.HELPER, P.COUNTERS)]:
        pm.analyzer.refs.append(Ref(frm, to, REF_INDIRECT, 0))
    before = pm.ghidra_references()
    write_symbols(pm, path)
    with open(path, encoding="utf-8") as fh:
        got = {line.rstrip("\n") for line in fh if line.startswith("# REFERENCE")}
    assert {"# REFERENCE 0x%08X 0x%08X READ" % pair for pair in mine} <= got
    assert (P.HELPER, P.COUNTERS, "READ") in before
    assert "# REFERENCE 0x%08X 0x%08X READ" % (P.HELPER, P.COUNTERS) not in got


def _analyze_script(program, clean, ask=None):
    """PS3_Analyze.py itself. Returns what it printed, and which pieces were still
    there when it began to apply the analysis."""
    from unittest.mock import patch

    path, said, seen = os.path.join(SCRIPTS, "PS3_Analyze.py"), [], []
    with open(path, encoding="utf-8") as fh:
        code = compile(fh.read(), path, "exec")
    facade = GhidraFacade(program, program)
    scope = {"__file__": path, "currentProgram": program, "print": said.append, "askYesNo": ask,
             "isRunningHeadless": lambda: ask is None,
             "getScriptArgs": lambda: ["--clean-conflicting-data"] if clean else []}

    def apply(*args, **options):
        seen.append(set(INSIDE) & set(program.functions))
        return "applied"

    with patch("cellscope.ghidra.compat.facade_from_globals", return_value=facade), \
            patch.object(facade, "original_file_bytes", return_value=P.build(assembly=True)[0]), \
            patch("cellscope.ghidra.apply.find_load_delta", return_value=0), \
            patch("cellscope.ghidra.apply.apply_program_map", apply):
        _with_ghidra(lambda: exec(code, scope))
    return "\n".join(said), seen


def test_a_function_that_goes_with_a_misplaced_symbol_is_no_piece(tmp_path):
    # The loader put g_counters inside .pick, and auto-analysis made a function there.
    pm = _pm()
    for name in ("PS3_Analyze.py", "PS3_ImportSymbols.py"):
        program, asked = _analyzed(pm), []
        program.functions[0x40] = _Function(program, 0x40, "g_counters", IMPORTED, _Set(0x40, 0x43))

        def ask(title, question):
            if "sweep" in question:
                return True
            return bool(asked.append(question))

        if name == "PS3_Analyze.py":
            said = _analyze_script(program, False, ask)[0]
        else:
            lines = []
            _by_the_script(pm, program, tmp_path, said=lines, ask=ask)
            said = "\n".join(lines)
        assert 0x40 not in program.functions
        assert "kept 3 functions inside" in said and "function g_counters" not in said, said
        assert len(asked) == 1 and "Delete 3 functions inside" in asked[0], asked


def test_the_analyze_script_settles_them_before_it_applies_anything():
    pm = _pm()
    for clean in (True, False):
        text, seen = _analyze_script(_analyzed(pm), clean)
        assert seen == [set() if clean else set(INSIDE)]
        assert ("kept 3 functions inside other functions" in text) is not clean
        # Data was cleared under code that auto-analysis had been over.
        assert ("Run auto-analysis once more only for" in text) is clean


def test_the_window_asks_about_them_once(tmp_path):
    pm = analyze(_pm().image_to_load(), Options())  # nothing is misplaced in this copy
    path = os.path.join(str(tmp_path), "syms.txt")
    write_symbols(pm, path)
    for name in ("PS3_Analyze.py", "PS3_ImportSymbols.py"):
        with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
            text = fh.read()
        asked = []
        scope = {"__name__": "x", "isRunningHeadless": lambda: False,
                 "askYesNo": lambda title, question: asked.append(question) or True}
        exec(text[text.index("def _want_cleanup"):text.index("def main(")], scope)
        assert scope["_want_cleanup"](0, 0) is False and asked == []
        assert scope["_want_cleanup"](0, 2) is True and scope["_want_cleanup"](3, 2) is True
        assert len(asked) == 2 and "Delete 2 functions inside" in asked[0]
        assert "misplaced" not in asked[0] and "misplaced" in asked[1] and "Delete 2 functions" in asked[1]


def test_a_function_at_address_0_keeps_its_name():
    # The code of a PRX starts at 0. Its symbol was taken for an undefined one.
    pm = _pm()
    assert pm.function_names()[P.FIRST] == ".first"
    assert pm.symbols.by_address()[0].name == ".first"


def test_the_import_symbols_script_reads_what_it_cleared(tmp_path):
    """.covered lay under data as a whole, with no mark. .cut was cut short by data."""
    pm = _pm()
    program = _analyzed(pm)
    at = P.COVERED - 8
    program.data[at] = _Data(at, 0x20, "undefined1[32]")
    program.data[P.CUT + 0x10] = _Data(P.CUT + 0x10, 8, "undefined8")
    for label, where in (("g_more", at), ("g_tail", P.CUT + 0x10)):
        program.createLabel(where, label, IMPORTED)
    one = program.functions[P.COVERED] = _Function(program, P.COVERED, ".covered", IMPORTED, _Set(P.COVERED))
    one.flow = _Set()  # no code there yet, so nothing to follow
    cut = program.functions[P.CUT] = _Function(program, P.CUT, ".cut", IMPORTED, _Set(P.CUT, P.CUT + 15))
    # A body of yours, on a function that has all its code.
    yours = program.functions[P.HELPER] = _Function(program, P.HELPER, ".helper", USER, _Set(P.HELPER, P.HELPER + 3))
    yours.flow = _Set(P.HELPER, P.HELPER + 7)
    program.code |= {P.CUT, P.HELPER}
    # Two labels no code leads to, and Ghidra's test for a start accepts one of them.
    for where, label in ((P.COVERED + 8, ".Lcode"), (P.COVERED + 12, ".Lwords")):
        program.createLabel(where, label, IMPORTED)
    program.valid = {P.COVERED + 8}
    _script(pm, program, tmp_path, True)
    assert P.COVERED in program.code and set(one.getBody()) == set(range(P.COVERED, P.COVERED + 8))
    assert set(cut.getBody()) == set(range(P.CUT, P.CUT_END))
    assert set(yours.getBody()) == set(range(P.HELPER, P.HELPER + 4))
    assert P.COVERED + 8 in program.code and P.COVERED + 12 not in program.code


def test_the_import_symbols_script_makes_whole_functions_before_any_analysis(tmp_path):
    """Then auto-analysis has nothing left to cut."""
    pm = _pm()
    program = _Program().load(pm)
    program.functions[P.JUMP] = _Function(program, P.JUMP, ".jump", IMPORTED, _Set(P.JUMP))  # the loader's
    program.createLabel(P.ASM, "asm_begin", IMPORTED)
    _script(pm, program, tmp_path, False)
    for start, end in ((P.ASM, P.ASM_END), (P.JUMP, P.JUMP_END)):
        assert set(program.functions[start].getBody()) == set(range(start, end))


def test_the_script_says_what_a_second_analysis_is_for(tmp_path):
    pm = _pm()
    for clean, analyzed in ((True, True), (True, False), (False, True)):
        program = _analyzed(pm)
        program.analyzed = analyzed
        said = _script(pm, program, tmp_path, clean)
        assert ("Run auto-analysis once more only for" in said) is (clean and analyzed)
