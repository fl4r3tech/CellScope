"""Finding R2-4 of the second review: which functions take a syscall's name.

The function may put constants, moved or widened values in registers, make the
one call on every path, and return what the kernel returned."""

import synthetic as S
from test_review_syscalls import BASE, _sites

from cellscope.ps3.syscalls import annotate_functions

F = BASE + 0x600
MFLR_R0, MTLR_R0 = 0x7C0802A6, 0x7C0803A6
EXTSW_R3 = 0x7C6307B4
CLRLDI_R3_32 = 0x78630020
BGELR = 0x4C9C0020  # bclr 4, lt of cr7


def _named(words):
    an, sites = _sites({F: words}, [F])
    assert [s.number for s in sites if s.number is not None] == [141], sites
    return annotate_functions(sites, an) == 1 and an.functions[F].name == "sys_timer_usleep"


def _rlwinm(ra, rs, sh, mb, me):
    return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1)


def _ori(ra, rs, imm):
    return (24 << 26) | (rs << 21) | (ra << 16) | imm



REFUSED = {
    "writes thread data": [S.li(11, 141), S.SC, S.cmpwi(3, 0), BGELR,
                            S.stw(3, 13, -0x7000), S.BLR],
    "drops the result": [S.li(11, 141), S.SC, S.li(3, 0), S.BLR],
    "returns another register": [S.li(11, 141), S.SC, S.mr(3, 30), S.BLR],
    "changes the result": [S.li(11, 141), S.SC, S.addi(3, 3, 1), S.BLR],
    "shifts the result": [S.li(11, 141), S.SC, _rlwinm(3, 3, 27, 31, 31), S.BLR],
    "adds to an argument": [S.addi(3, 3, 100), S.li(11, 141), S.SC, S.BLR],
    "shifts an argument": [_rlwinm(3, 3, 4, 0, 27), S.li(11, 141), S.SC, S.BLR],
    "sets bits in an argument": [_ori(3, 3, 1), S.li(11, 141), S.SC, S.BLR],
    "may skip the call": [S.li(11, 141), S.cmpwi(3, 0), S.bne(F + 8, F + 16), S.SC, S.BLR],
    "may return before the call": [S.li(11, 141), S.cmpwi(3, 0), BGELR, S.SC, S.BLR],
    "calls again": [S.li(11, 141), S.SC, S.cmpwi(3, 0), S.bne(F + 12, F), S.BLR],
    "returns -1 on one path": [S.li(11, 141), S.SC, S.cmpwi(3, 0), S.bne(F + 12, F + 20),
                               S.li(3, -1), S.BLR],
    "works on registers after": [S.li(11, 141), S.SC, S.add(9, 4, 5), S.BLR],
}

KEPT = {
    "bare": [S.li(11, 141), S.SC, S.BLR],
    "widens the result": [S.li(11, 141), S.SC, EXTSW_R3, S.BLR],
    "zero extends argument and result": [CLRLDI_R3_32, S.li(11, 141), S.SC, CLRLDI_R3_32, S.BLR],
    "fixes one argument": [S.li(6, 4), S.li(11, 141), S.SC, S.BLR],
    "moves arguments": [S.mr(4, 3), S.li(11, 141), S.SC, S.BLR],
    "saves the link register": [S.li(11, 141), MFLR_R0, 0xF8010010, S.SC, 0xE8010010,
                                MTLR_R0, S.BLR],
    "checks and returns on both paths": [S.li(11, 141), S.SC, S.cmpwi(3, 0), BGELR,
                                         S.NOP, S.BLR],
}


def test_a_function_that_does_more_than_make_the_call_keeps_no_name():
    named = [why for why, words in REFUSED.items() if _named(words)]
    assert named == []


def test_a_function_that_only_makes_the_call_takes_the_name():
    missed = [why for why, words in KEPT.items() if not _named(words)]
    assert missed == []
