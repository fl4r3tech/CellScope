"""Findings R3-4 and R3-12 of the third review: the repair of a PRX loaded by
hand deletes and retries only where it moved something itself.

Both scripts are run, on the stand-in for a Ghidra program.
"""

from cellscope import Options, analyze

import synthetic_prx_symbols as P
from test_misplaced_symbols import (
    _by_the_facade, _by_the_script, _check_in_place, _Data, _Mark, _Program,
)

WAS, SIZE = 0x40, 0x80  # where the loader put g_counters, over the code
CONFLICT = "Failed to disassemble at %08X due to conflicting data"


def _both(tmp_path):
    """``(script, what it does, a program as the loader leaves it)``, for each script."""
    pm = analyze(P.build()[0], Options())
    yield "PS3_Analyze", lambda p: _by_the_facade(pm, p, clean_conflicting_data=True), _Program().load(pm), pm
    yield "PS3_ImportSymbols", lambda p: _by_the_script(pm, p, tmp_path, clean=True), _Program().load(pm), pm


def test_a_type_of_yours_stays_whatever_its_name_and_size(tmp_path):
    for name, size in (("undefined_custom", SIZE), ("undefined_custom", 4), ("undefined", SIZE),
                       ("undefined4", 4), ("undefined1[16]", 16)):
        for script, move, program, _ in _both(tmp_path):
            program.data[WAS] = _Data(WAS, size, name)
            assert move(program) == 5
            kept = program.data.get(WAS)
            assert kept is not None and (kept.type_name, kept.size) == (name, size), (script, name)


def test_data_where_no_variable_was_moved_from_stays(tmp_path):
    # .cellFsOpen is moved from 0x20. It is a function, so the loader made no data there.
    for script, move, program, _ in _both(tmp_path):
        for at in (0x20, 0x300):
            program.data[at] = _Data(at, 4, "undefined4")
        move(program)
        assert {0x20, 0x300} <= set(program.data), script


def test_a_mark_anywhere_else_stays_and_nothing_is_disassembled_there(tmp_path):
    for script, move, program, pm in _both(tmp_path):
        inside = [WAS, WAS + 4, WAS + SIZE - 4]
        outside = [WAS - 4, WAS + SIZE, 0x300]
        program.marks = [_Mark(at, CONFLICT % at) for at in inside + outside]
        move(program)
        assert [m.at for m in program.marks] == outside, script
        assert program.code == set(inside), script
        _check_in_place(program, pm)


def test_a_mark_at_a_type_of_yours_stays(tmp_path):
    # The data is kept, so nothing was freed and the mark is still right.
    for script, move, program, _ in _both(tmp_path):
        program.data[WAS] = _Data(WAS, SIZE, "undefined_custom")
        program.marks = [_Mark(WAS, CONFLICT % WAS)]
        move(program)
        assert [m.at for m in program.marks] == [WAS] and not program.code, script
