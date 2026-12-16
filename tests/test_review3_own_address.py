"""A ``bl`` that only reads its own address is no call (R3-14).

``bl .+4; mflr r9`` puts the address of the code in r9. It was taken for a call,
its target for a function, and the function around it was cut in two there.
"""

import struct

import synthetic as S
from cellscope.analysis import hooks, ppc
from cellscope.analysis.callsites import CallSiteScanner
from cellscope.analysis.structs import StructRecoverer
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.syscalls import SyscallTable, find_syscalls

F = 0x00100000
G = F + 0x200
NEXT = 0x48000005  # bl .+4


def _analyzer(words, at_g=(S.BLR,), seeds=(F,), toc_of=None):
    data = b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words).ljust(G - F, b"\0")
    data += b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in at_g).ljust(0x200, b"\0")
    space = AddressSpace(data, [
        Region(vaddr=F, memsz=len(data), offset=0, filesz=len(data), flags=5, name=".text")])
    an = CodeAnalyzer(space, toc_of=toc_of)
    an.analyze_from_seeds([(a, "", "test") for a in seeds])
    an.split_overruns()
    return an


def _bounds(an):
    return {f.start - F: f.end - F for f in an.functions.values()}


def _whole(words, **kw):
    an = _analyzer(words, **kw)
    assert _bounds(an) == {0: 4 * len(words)}, _bounds(an)
    assert not an.functions[F].calls
    assert [r.kind for r in an.refs if r.frm == F + 4 * words.index(_the_bl(words))] == ["branch"]
    return an


def _the_bl(words):
    return next(w for w in words if w >> 26 == 18 and w & 1)


def test_a_function_that_reads_its_own_address_stays_whole():
    _whole([NEXT, S.mflr(9), S.addi(3, 9, 0x20), S.NOP, S.BLR])  # 20 bytes, the review's case
    _whole([S.mflr(0), NEXT, S.mflr(9), S.mtlr(0), S.lwz(3, 9, 0x10), S.BLR])
    _whole([S.mflr(12), NEXT, S.mflr(0), S.mr(9, 0), S.mtlr(12), S.BLR])  # through r0


def test_data_between_the_bl_and_the_mflr_is_jumped_over():
    # bl 1f; .long .., 0x44000002; 1: mflr r9
    words = [S.mflr(0), S.li(11, 801), S.bl(F + 8, F + 20), 0x1234, S.SC,
             S.mflr(9), S.mtlr(0), S.lwz(3, 9, 0), S.BLR]
    an = _whole(words)
    assert find_syscalls(an, SyscallTable.load_default()) == []


def _split(words, **kw):
    """The bl is a call, and what it calls is a function."""
    at = words.index(_the_bl(words))
    target = ppc.decode(words[at], F + 4 * at).target
    an = _analyzer(words, **kw)
    assert target in an.functions and target in an.functions[F].calls
    assert an.functions[F].end <= target
    return an


def test_a_call_of_the_next_function_is_still_a_call():
    frame = S.stdu(1, 1, -0x70)
    for saves in ([S.mflr(0), S.std(0, 1, 0x10), frame], [S.mflr(0), frame, S.std(0, 1, 0x80)],
                  [S.mflr(12), frame, S.std(12, 1, 0x80)], [S.mflr(0), S.bl(F + 8, G)]):
        _split([NEXT] + saves + [S.li(3, 0), S.BLR])


def test_a_function_that_returns_its_callers_address_is_still_a_function():
    for body in ([S.mflr(3), S.BLR], [S.mflr(12), S.NOP,
                                      S.mtlr(12), S.BLR]):
        _split([S.bl(F, F + 8), S.BLR] + body)


def test_a_target_that_is_known_as_a_function_is_a_function():
    words = [NEXT, S.mflr(9), S.addi(3, 9, 0x20), S.NOP, S.BLR]
    # Another function calls it, or it has a descriptor.
    _split(words, at_g=[S.bl(G, F + 4), S.BLR], seeds=(F, G))
    _split(words, toc_of={F + 4: 0x200000}.get)


def test_nothing_is_lost_over_it():
    # A call destroys r3 to r12. This is none, so a number and a pointer survive.
    words = [S.mflr(0), S.li(11, 801), NEXT, S.mflr(9), S.mtlr(0), S.lwz(5, 3, 0x14), S.SC, S.BLR]
    an = _whole(words)
    assert [s.number for s in find_syscalls(an, SyscallTable.load_default())] == [801]
    assert [a.offset for a in StructRecoverer(an.space, an).recover("s", [(F, 3)]).accesses] == [0x14]
    assert not CallSiteScanner(an.space, an).scan().sites


def test_a_patch_can_not_move_it():
    an = _analyzer([NEXT, S.mflr(9), S.addi(3, 9, 0x20), S.NOP, S.BLR])
    got = hooks.assess_patch_site(an.space, an, F, 1)
    assert got.verdict == hooks.UNSAFE and "own address" in got.stolen[0].note
    call = _analyzer([S.bl(F, G), S.BLR])
    assert hooks.assess_patch_site(call.space, call, F, 1).verdict == hooks.CARE


def test_nearby_callee_can_keep_lr_across_a_nested_call():
    for reg, call in ((31, S.bl(F + 12, G)), (30, ppc.BCTRL)):
        _split([S.bl(F, F + 8), S.BLR, S.mflr(reg), call, S.mtlr(reg), S.BLR])


def test_lr_restore_after_a_helper_distinguishes_a_call_from_inline_data():
    for copies, restore, callee in (
        ([], 30, True), ([], 0, False),
        ([S.mr(0, 30)], 0, True),
        ([S.mr(12, 30), S.li(30, 0), S.mr(0, 12)], 0, True),
        ([S.mr(0, 30), S.mr(0, 31)], 0, False),
    ):
        words = [S.mflr(0), S.stdu(1, 1, -0x70), S.std(0, 1, 0x80),
                 S.bl(F + 12, F + 20), 0x1234, S.mflr(30), S.lwz(3, 30, 0),
                 S.bl(F + 28, G), S.NOP] + copies + [S.mtlr(restore), S.BLR]
        if callee:
            words[4] = S.BLR  # the caller returns here instead of skipping data
            _split(words)
        else:
            an = _analyzer(words)
            assert an.functions[F].end == F + 44 + 4 * len(copies)
            assert F + 20 not in an.functions
            assert an.functions[F].calls == {G}
