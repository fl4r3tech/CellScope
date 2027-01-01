"""``struct`` where two paths meet (R3-8).

The walk used to go through a function from top to bottom as if it were one
path, with rules for the cases someone had thought of. A register that was set
from another one on one path only kept that path's offset after the two met.
"""

import synthetic as S
from test_struct_moving_base import F, _offsets

BEQ = 0x41820000


def _at(words):
    return F + 4 * len(words)


def _beq(over):
    """A beq over the next *over* instructions."""
    return BEQ | (4 * (over + 1))


def _meet(*on_one_path):
    """r31 = r3, then *on_one_path* behind a branch, then 0x10(r31) is read."""
    return [S.mr(31, 3), S.cmpwi(4, 0), _beq(len(on_one_path)), *on_one_path,
            S.lwz(5, 31, 0x10)]


def test_a_register_set_from_another_on_one_path_has_no_offset_where_they_meet():
    assert _offsets(_meet(S.addi(31, 3, 4))) == []  # the review's case
    assert _offsets(_meet(S.addi(9, 3, 4), S.mr(31, 9))) == []
    assert _offsets(_meet(S.mr(31, 4))) == []  # something else on one path
    assert _offsets(_meet(S.lwz(31, 3, 8))) == [8]


def test_the_same_offset_on_both_paths_is_kept():
    assert _offsets(_meet(S.mr(31, 3))) == [0x10]
    assert _offsets(_meet(S.addi(9, 3, 4), S.addi(31, 9, -4))) == [0x10]
    # if (x) p = s + 4; else p = s + 4;
    words = [S.mr(30, 3), S.cmpwi(4, 0), _beq(2), S.addi(31, 30, 4), S.b(F + 16, F + 24),
             S.addi(31, 30, 4), S.lwz(5, 31, 0x10)]
    assert _offsets(words) == [0x14]


def test_each_arm_of_an_if_starts_with_what_held_at_the_branch():
    # The first arm ends in a return, so it never reaches the second one.
    words = [S.mr(31, 3), S.cmpwi(4, 0), _beq(3), S.addi(31, 3, 4),
             S.lwz(5, 31, 0), S.BLR, S.lwz(5, 31, 0x10)]
    assert _offsets(words) == [4, 0x10]


def test_a_volatile_register_is_kept_where_every_path_agrees():
    # It used to be dropped at the target of any branch.
    words = [S.cmpwi(4, 0), _beq(1), S.lwz(5, 3, 4), S.lwz(5, 3, 8)]
    assert _offsets(words) == [4, 8]
    words = [S.cmpwi(4, 0), _beq(1), S.addi(3, 3, 4), S.lwz(5, 3, 8)]
    assert _offsets(words) == []


def test_the_padding_in_front_of_a_label_is_not_a_path_to_it():
    # beq L; blr; nop; L:
    words = [S.mr(31, 3), S.cmpwi(4, 0), _beq(2), S.BLR, S.NOP, S.lwz(5, 31, 0x10)]
    assert _offsets(words) == [0x10]


def test_a_copy_made_inside_a_loop_has_no_offset_after_it():
    # do { last = p; p += 0x20; } while (x); last->y
    words = [S.mr(31, 3), S.mr(30, 31), S.lwz(5, 30, 8), S.addi(31, 31, 0x20), S.cmpwi(5, 0)]
    words += [S.bne(_at(words), F + 4), S.lwz(5, 30, 0xC)]
    assert _offsets(words) == [8]  # the first element's field, and no 0xC


def test_a_loop_that_leaves_the_pointer_alone_changes_nothing():
    words = [S.mr(31, 3), S.addi(6, 6, 1), S.lwz(5, 31, 8), S.cmpwi(5, 0)]
    words += [S.bne(_at(words), F + 4), S.lwz(5, 31, 0xC)]
    assert _offsets(words) == [8, 0xC]


def test_a_pointer_moved_by_the_outer_loop_is_the_first_element_in_the_inner_one():
    words = [S.mr(31, 3), S.lwz(5, 31, 8), S.cmpwi(5, 0), S.bne(F + 12, F + 4),
             S.addi(31, 31, 0x20), S.cmpwi(6, 0)]
    words += [S.bne(_at(words), F + 4), S.lwz(5, 31, 0xC)]
    assert _offsets(words) == [8]


def test_what_a_call_returns_is_not_there_on_the_path_around_the_call():
    # if (x) r31 = f(); r31->y
    from cellscope.analysis.callsites import CallSite
    from cellscope.analysis.structs import StructRecoverer
    from cellscope.analysis.xrefs import CodeAnalyzer
    from cellscope.elf.elffile import AddressSpace, Region
    import struct

    callee = F + 0x100

    def returned(words):
        code = b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words + [S.BLR])
        data = (code.ljust(0x100, b"\0") + struct.pack(">I", S.BLR)).ljust(0x200, b"\0")
        space = AddressSpace(data, [Region(
            vaddr=F, memsz=len(data), offset=0, filesz=len(data), flags=5, name=".text")])
        an = CodeAnalyzer(space)
        an.analyze_from_seeds([(F, "", "test")])
        site = F + 4 * next(i for i, w in enumerate(words) if w >> 26 == 18 and w & 1)

        class Sites:
            def sites_for(self, target):
                return [CallSite(addr=site, caller=F, callee=callee)]

        got = StructRecoverer(space, an).recover_returns("s", callee, call_sites=Sites())
        return [a.offset for a in got.accesses]

    call = [S.bl(F + 8, callee), S.mr(31, 3), S.lwz(5, 31, 8)]
    assert returned([S.cmpwi(4, 0), _beq(3)] + call + [S.lwz(5, 31, 0xC)]) == [8]
    assert returned([S.cmpwi(4, 0), S.cmpwi(4, 0)] + call + [S.lwz(5, 31, 0xC)]) == [8, 0xC]


def test_a_switch_leads_to_its_cases_and_an_unknown_jump_to_what_nothing_else_does():
    from cellscope.analysis.structs import _Flow
    from cellscope.analysis.xrefs import Function, SwitchTable
    from cellscope.analysis import ppc
    import struct

    bctr = 0x4E800420
    words = [S.mr(31, 3), bctr, S.addi(31, 31, 4), S.BLR, S.lwz(5, 31, 0), S.BLR]
    insns = ppc.decode_stream(b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words), F)
    switch = SwitchTable(F + 4, 0, [F + 8, F + 16], False, True)
    known = _Flow(insns, Function(F, F + 24, switches=[switch]))
    unknown = _Flow(insns, Function(F, F + 24))
    assert known.successors[F] == [F + 8, F + 16] == unknown.successors[F]


def test_conditional_calls_drop_volatile_pointers_and_arguments():
    from cellscope.analysis.callsites import CallSiteScanner
    from test_review3_own_address import G, _analyzer

    for call in (S.bne(F + 4, F - 0x20) | 1, 0x4C820021, 0x4C820421):
        assert _offsets([S.mr(31, 3), call, S.lwz(5, 3, 8), S.lwz(6, 31, 12)]) == [12]
        words = [S.li(0, 1), S.li(3, 7), S.li(31, 9), 0xC0210008,
                 call, S.mr(4, 0), S.mr(5, 31), S.bl(F + 28, G), S.BLR]
        an = _analyzer(words)
        sites = CallSiteScanner(an.space, an).scan().sites
        (site,) = [s for s in sites if s.addr == F + 28]
        assert site.args == {5: 9}
        assert not site.float_args
