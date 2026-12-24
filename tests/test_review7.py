"""The seventh review: the return address in vector registers, in pieces, and in r2.

The cases are like those of test_review6.py: what stands between ``mflr r30`` with a call
behind it and the ``blr``. A copy that gets back into lr means that the ``bl`` in question
calls a function. tools/verification/check_bitflow.py compares the same code with QEMU and
with Ghidra's p-code, word by word. tests/data/qemu_results.tsv has some of QEMU's results.
"""
import importlib.util
import os
import random

import synthetic as S
from cellscope.analysis import bitflow, ppc
from test_review6 import D, LD, MTLR, SPR, STD, M, X, _reads_its_own_address

LVX, LVXL, LVEBX, LVEHX, LVEWX, LVLX, LVRX = 103, 359, 7, 39, 71, 519, 551
STVX, STVXL, STVEBX, STVEHX, STVEWX, STVLX, STVRX = 231, 487, 135, 167, 199, 647, 679
LVSL, LVSR = 6, 38


def V(d, a, b, xo, c=0):
    return (4 << 26) | (d << 21) | (a << 16) | (b << 11) | (c << 6) | xo


def at(offset, xo, v=0):
    """A vector load or store at r1 plus an offset, through r9."""
    return [S.li(9, offset), X(v, 1, 9, xo)]


IN = STD  # the address is in 48..55, its low word in 52..55
OUT = [S.ld(0, 1, 64), MTLR]  # from 64..71
LINE = [IN] + at(48, LVX)  # v0 is the line at 48: word 0 is the high one, word 1 the address


def words(v, element=1):
    """vspltw v, v0, element and the whole line to 64."""
    return [V(v, element, 0, 652)] + at(64, STVX, v) + [S.lwz(0, 1, 68), MTLR]


COPIES = {
    "the sequence of the review": [S.std(30, 1, 48), S.li(9, 48), X(0, 1, 9, LVX), S.li(9, 64),
                                   X(0, 1, 9, STVX), S.ld(0, 1, 64), S.mtlr(0)],
    "lvxl and stvxl": [IN] + at(48, LVXL) + at(64, STVXL) + OUT,
    "an address inside the line": [IN] + at(59, LVX) + at(70, STVX) + OUT,
    # A PS3 loads the whole line with these three (bitflow.py, _vector_load).
    "lvebx": [IN] + at(48, LVEBX) + at(64, STVX) + OUT,
    "lvehx": [IN] + at(50, LVEHX) + at(64, STVX) + OUT,
    "lvewx": [IN] + at(52, LVEWX) + at(64, STVX) + OUT,
    "stvewx": LINE + at(68, STVEWX) + [S.lwz(0, 1, 68), MTLR],
    "stvehx, both halves": LINE + at(68, STVEHX) + at(70, STVEHX) + [S.lwz(0, 1, 68), MTLR],
    "stvebx, all 4 bytes": LINE + sum((at(68 + k, STVEBX) for k in range(4)), []) + [S.lwz(0, 1, 68), MTLR],
    "stvewx of a splat, at an unknown place of the caller": LINE + [V(1, 1, 0, 652)] + at(68, STVEWX, 1)
    + [S.lwz(0, 1, 68), MTLR],
    "lvlx and stvlx": [IN] + at(52, LVLX) + at(66, STVLX) + [S.lwz(0, 1, 66), MTLR],
    "lvrx and stvrx": [IN] + at(56, LVRX) + at(74, STVRX) + [S.lwz(0, 1, 70), MTLR],
    "lvlx and lvrx put together": [IN] + at(45, LVLX) + at(61, LVRX, 1) + [V(2, 0, 1, 1156)]
    + at(64, STVX, 2) + [S.lwz(0, 1, 71), MTLR],
    "lvsl and vperm": [IN] + at(45, LVX) + at(60, LVX, 1) + at(45, LVSL, 3) + [V(2, 0, 1, 43, 3)]
    + at(64, STVX, 2) + [S.lwz(0, 1, 71), MTLR],
    "lvsr and vperm": [IN] + at(48, LVX) + at(35, LVSR, 3) + [V(2, 0, 0, 43, 3)] + at(64, STVX, 2)
    + [S.lwz(0, 1, 71), MTLR],
    "vmr": LINE + [V(1, 0, 0, 1156)] + at(64, STVX, 1) + OUT,
    "vor, vand and vxor with known numbers": LINE + [
        V(1, 0, 0, 780), V(2, 31, 0, 780), V(0, 0, 1, 1156), V(0, 0, 2, 1028), V(0, 0, 1, 1220),
        V(0, 0, 1, 1092)] + at(64, STVX) + OUT,
    "vnor twice": LINE + [V(1, 0, 0, 1284), V(1, 1, 1, 1284)] + at(64, STVX, 1) + OUT,
    "vsel": LINE + [V(1, 31, 0, 780), V(2, 1, 0, 42, 1)] + at(64, STVX, 2) + OUT,
    "vsel of all zeros and all ones, by the address": LINE + [V(1, 0, 0, 780), V(2, 31, 0, 780),
                                                             V(3, 1, 2, 42, 0)] + at(64, STVX, 3) + OUT,
    "vavguw with all ones, then vslw by 1": LINE + [
        V(1, 31, 0, 780), V(2, 1, 0, 908), V(3, 0, 1, 1154), V(3, 3, 2, 388)] + at(64, STVX, 3) + OUT,
    "vsldoi": LINE + [V(1, 0, 0, 44, 4)] + at(64, STVX, 1) + [S.lwz(0, 1, 64), MTLR],
    "vmrghw": LINE + [V(1, 0, 0, 140)] + at(64, STVX, 1) + [S.lwz(0, 1, 72), MTLR],
    "vmrglw": [S.stw(30, 1, 60)] + at(48, LVX) + [V(1, 0, 0, 396)] + at(64, STVX, 1) + [S.lwz(0, 1, 76), MTLR],
    "vmrghb, then vperm": LINE + [V(1, 0, 0, 12)] + at(0, LVSL, 3) + [V(3, 3, 3, 0), V(2, 1, 1, 43, 3)]
    + at(64, STVX, 2) + [S.lwz(0, 1, 68), MTLR],
    "vspltw": LINE + words(1),
    "vsplth, both halves": LINE + [V(1, 2, 0, 588), V(2, 3, 0, 588), V(3, 1, 2, 76)] + at(64, STVX, 3)
    + [S.lwz(0, 1, 68), MTLR],
    "vpkuwum for the low half": LINE + [V(1, 0, 0, 78), V(2, 2, 0, 588), V(3, 2, 1, 76)] + at(64, STVX, 3)
    + [S.lwz(0, 1, 68), MTLR],
    "vpkuhum, the low bytes": LINE + [V(1, 0, 0, 14), V(2, 0, 0, 44, 15), V(2, 2, 2, 14), V(3, 2, 1, 12)]
    + at(64, STVX, 3) + [S.lwz(0, 1, 68), MTLR],
    "vrlw by 16, twice": LINE + [V(1, 16, 0, 908), V(0, 0, 1, 132), V(0, 0, 1, 132)] + at(64, STVX) + OUT,
    "vslo and vsro": LINE + [V(1, 4, 0, 780), V(1, 1, 1, 0), V(1, 1, 1, 0), V(1, 1, 1, 0),
                             V(0, 0, 1, 1036), V(0, 0, 1, 1100)] + at(64, STVX) + [S.lwz(0, 1, 68), MTLR],
    "vadduwm of 0": LINE + [V(1, 0, 0, 908), V(0, 0, 1, 128)] + at(64, STVX) + OUT,
    "vadduwm and vsubuwm of the same": LINE + [V(1, 5, 0, 908), V(0, 0, 1, 128), V(0, 0, 1, 1152)]
    + at(64, STVX) + OUT,
    "vmaxuw and vavguw with itself": LINE + [V(0, 0, 0, 130), V(0, 0, 0, 1154)] + at(64, STVX) + OUT,
    "a vector register that a call keeps": [IN] + at(48, LVX, 20) + [S.bl(24, 400)] + at(64, STVX, 20) + OUT,
    # in pieces, without a vector register
    "byte by byte": [IN] + sum(([D(34, 9, 1, 52 + k), D(38, 9, 1, 68 + k)] for k in range(4)), [])
    + [S.lwz(0, 1, 68), MTLR],
    "in halves": [IN, D(40, 9, 1, 52), D(42, 10, 1, 54), D(44, 9, 1, 68), D(44, 10, 1, 70),
                  S.lwz(0, 1, 68), MTLR],
    "lfs and stfs": [IN, D(48, 1, 1, 52), D(52, 1, 1, 68), S.lwz(0, 1, 68), MTLR],
    "lwbrx and stwbrx": [IN, S.li(9, 52), X(10, 1, 9, 534), S.li(9, 68), X(10, 1, 9, 662),
                         S.lwz(0, 1, 68), MTLR],
    "fneg, twice": [IN, D(50, 1, 1, 48), X(1, 0, 1, 40, op=63), X(1, 0, 1, 40, op=63), D(54, 1, 1, 64), *OUT],
    "two halves with or": [M(21, 30, 9, 0, 0, 15), M(21, 30, 10, 0, 16, 31), X(9, 0, 10, 444), MTLR],
    "rotated by 16, twice": [M(21, 30, 9, 16, 0, 31), M(21, 9, 0, 16, 0, 31), MTLR],
    "rldicl by 32, twice": [M(30, 30, 9, 0, 0, 0) | 2, M(30, 9, 0, 0, 0, 0) | 2, MTLR],
    "rldicr by 32, then mulhdu by 1 << 32": [
        M(30, 30, 9, 0, 31, 0) | 6, S.li(10, 1), M(30, 10, 10, 0, 31, 0) | 6, X(0, 9, 10, 9), MTLR],
    "4 more, then 4 less": [S.addi(9, 30, 4), S.addi(0, 9, -4), MTLR],
    "addze behind an addic of 0, which carries nothing": [D(12, 9, 30, 0), X(0, 9, 0, 202), MTLR],
    "adde behind an addc of a known 0": [S.li(10, 0), X(9, 30, 10, 10), X(0, 9, 10, 138), MTLR],
    "ctr counted down by a bdnz, then 1 more": [SPR(467, 30, 9), (16 << 26) | (16 << 21) | 4,
                                                SPR(339, 9, 9), S.addi(0, 9, 1), MTLR],
    "or with a known 0": [S.li(9, 0), X(30, 0, 9, 444), MTLR],
    "nor, twice": [X(30, 9, 30, 124), X(9, 0, 9, 124), MTLR],
    "through the caller's memory": [S.std(30, 4, 0), S.ld(0, 4, 0), MTLR],
    "stswx with a known count": [S.li(9, 4), SPR(467, 9, 1), S.li(10, 68), X(30, 1, 10, 661),
                                 S.lwz(0, 1, 68), MTLR],
    # what a call leaves alone
    "r1 back through the back chain, behind a call": [STD, S.stdu(1, 1, -128), S.bl(32, 400),
                                                      S.ld(1, 1, 0), LD, MTLR],
    "a frame pointer in r31 over a call": [STD, S.stdu(1, 1, -128), S.mr(31, 1), S.bl(36, 400),
                                           S.ld(0, 31, 176), MTLR],
}

CHANGES = {
    "a vector register that a call may change": [IN] + at(48, LVX, 19) + [S.bl(24, 400)]
    + at(64, STVX, 19) + OUT,
    "v0 over a call": LINE + [S.bl(24, 400)] + at(64, STVX) + OUT,
    "vperm with an unknown control": LINE + [V(1, 0, 0, 43, 3)] + at(64, STVX, 1) + OUT,
    "vsldoi by one byte": LINE + [V(1, 0, 0, 44, 1)] + at(64, STVX, 1) + OUT,
    "the wrong element": LINE + words(1, 0),
    "stvewx of another element": LINE + at(64, STVEWX) + [S.lwz(0, 1, 64), MTLR],
    "3 of 4 bytes": LINE + sum((at(68 + k, STVEBX) for k in range(3)), []) + [S.lwz(0, 1, 68), MTLR],
    "stvewx over it": [IN] + at(52, STVEWX, 3) + [LD, MTLR],
    "stvlx over its last byte": [IN] + at(55, STVLX, 3) + [LD, MTLR],
    "stvrx over its first byte": [IN] + at(53, STVRX, 3) + [LD, MTLR],
    "vrlw by 16, once": LINE + [V(1, 16, 0, 908), V(0, 0, 1, 132)] + at(64, STVX) + OUT,
    "vadduwm of 1": LINE + [V(1, 1, 0, 908), V(0, 0, 1, 128)] + at(64, STVX) + OUT,
    "vslw by an unknown count": LINE + [V(0, 0, 3, 388)] + at(64, STVX) + OUT,
    "vmaxfp with itself, which may flush a small number to 0": LINE + [V(0, 0, 0, 1034)] + at(64, STVX) + OUT,
    "VSCR, which has 2 bits": LINE + [V(0, 0, 0, 1604), V(1, 0, 0, 1540)] + at(64, STVX, 1) + OUT,
    # REVIEW_FINDINGS.md, "Seventh review": no whole copy goes through these two
    "XER": [SPR(467, 30, 1), SPR(339, 0, 1), MTLR],
    "FPSCR": [IN, D(50, 1, 1, 48), X(0, 0, 1, 711, op=63) | (0xFF << 17), X(2, 0, 0, 583, op=63),
              D(54, 2, 1, 64), *OUT],
    "bytes in another order": [IN, S.li(9, 52), X(10, 1, 9, 534), D(36, 10, 1, 68), S.lwz(0, 1, 68), MTLR],
    "4 more, then 8 less": [S.addi(9, 30, 4), S.addi(0, 9, -8), MTLR],
    "ldux with RA 0, an invalid form that adds r0": [X(29, 0, 30, 53), MTLR],
    "addze behind an addic of 1": [S.addi(9, 30, 0), D(12, 10, 29, 1), X(0, 9, 0, 202), MTLR],
    "ctr counted down": [SPR(467, 30, 9), (16 << 26) | (16 << 21) | 4, SPR(339, 0, 9), MTLR],
    "the caller's memory over a call": [S.std(30, 4, 0), S.mr(31, 4), S.bl(20, 400), S.ld(0, 31, 0), MTLR],
    "a store through another pointer": [S.std(30, 4, 0), S.std(29, 5, 0), S.ld(0, 4, 0), MTLR],
    # r1 is only a multiple of 16, so the line of 128 bytes that has r1 - 64 may go up to r1 + 63
    "dcbz near it": [STD, S.li(9, -64), X(0, 1, 9, 1014), LD, MTLR],
    "a stack pointer that a store may have replaced, read back": [
        S.addi(3, 1, 48), S.std(3, 1, 120), STD, S.stw(29, 4, 0), S.ld(5, 1, 120), S.stw(29, 5, 4), LD, MTLR],
}


def test_the_return_address_in_a_vector_register_or_in_pieces():
    wrong = [name for name, code in sorted(COPIES.items()) if _reads_its_own_address(code)]
    assert wrong == []


def test_what_only_looks_like_a_copy():
    wrong = [name for name, code in sorted(CHANGES.items()) if not _reads_its_own_address(code)]
    assert wrong == []


def test_r2_is_lost_in_every_call():
    """Local or not: the answer does not depend on telling the two apart."""
    assert not _reads_its_own_address([S.mr(2, 30), S.mtlr(2)])
    for target in (24, 48, 400, 0x100000):
        assert _reads_its_own_address([S.mr(2, 30), S.bl(16, target), S.mtlr(2)]), hex(target)
    # Also through the pointer in ctr.
    assert _reads_its_own_address([S.mr(2, 30), ppc.BCTRL, S.mtlr(2)])


def test_the_registers_a_call_keeps():
    """64-bit PowerPC ELF ABI Supplement 1.7.1, 3.2.1, each register by itself."""
    def kept(copy, back):
        return not _reads_its_own_address(copy + [S.bl(4 * len(copy) + 8, 400)] + back)

    assert [r for r in range(32) if r not in (0, 1, 30) and kept([S.mr(r, 30)], [S.mtlr(r)])] \
        == list(range(13, 30)) + [31]
    assert [v for v in range(32) if kept([IN] + at(48, LVX, v), at(64, STVX, v) + OUT)] == list(range(20, 32))
    assert [f for f in range(32) if kept([IN, D(50, f, 1, 48)], [D(54, f, 1, 64), *OUT])] == list(range(14, 32))


def test_every_alignment_of_the_cells_own_loads_and_stores():
    """lvlx, lvrx, stvlx and stvrx are not in QEMU or in Ghidra. RPCS3's formulas are."""
    for n in range(16):
        for kind, xo in (("left", LVLX), ("right", LVRX), ("left last", 775), ("right last", 807)):
            flow = _run([S.li(9, 32 + n), X(20, 1, 9, xo)])
            here = _stack(flow, 32, 16)
            zeros = [0] * 128
            want = (here + zeros)[8 * n:8 * n + 128] if "left" in kind else (zeros + here)[8 * n:8 * n + 128]
            assert flow.vr[20] == want, (kind, n)
        for kind, xo in (("left", STVLX), ("right", STVRX), ("left last", 903), ("right last", 935)):
            flow = _run([])
            before, v = _stack(flow, 32, 16), flow.vr[20]
            around = _stack(flow, 16, 16), _stack(flow, 48, 16)
            for word in (S.li(9, 32 + n), X(20, 1, 9, xo)):
                flow.step(ppc.decode(word))
            want = before[:8 * n] + v[:128 - 8 * n] if "left" in kind else v[128 - 8 * n:] + before[8 * n:]
            assert _stack(flow, 32, 16) == want, (kind, n)
            assert (_stack(flow, 16, 16), _stack(flow, 48, 16)) == around, (kind, n)


def test_a_string_load_with_a_known_count():
    """lswx and stswx take the count from XER. The last register gets what is left, then 0."""
    for count in range(0, 14):
        flow = _run([S.li(9, count), SPR(467, 9, 1), S.li(9, 48)])
        before = [list(flow.gpr[r]) for r in range(32)]
        flow.step(ppc.decode(X(5, 1, 9, 533)))
        data = _stack(flow, 48, 16)[:8 * count] + [0] * 24
        for k in range(4):
            got = flow.gpr[5 + k]
            assert got == ([0] * 32 + data[32 * k:32 * k + 32] if 4 * k < count else before[5 + k]), (count, k)
        flow = _run([S.li(9, count), SPR(467, 9, 1), S.li(9, 48)])
        before = _stack(flow, 48, 16)
        flow.step(ppc.decode(X(5, 1, 9, 661)))
        want = (flow.gpr[5][32:] + flow.gpr[6][32:] + flow.gpr[7][32:] + flow.gpr[8][32:])[:8 * count]
        assert _stack(flow, 48, 16) == want + before[8 * count:], count


def test_packs_of_known_numbers():
    """Each pack by the manual's words: which numbers the element may be, and what it is held to."""
    values = {16: (0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFF80, 0xFF7F, 0xFFFF),
              32: (0, 1, 0x7FFF, 0x8000, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFF8000, 0xFFFF7FFF)}
    for xo, width, signed, least, most in (
            (142, 16, 0, 0, 0xFF), (206, 32, 0, 0, 0xFFFF), (270, 16, 1, 0, 0xFF), (334, 32, 1, 0, 0xFFFF),
            (398, 16, 1, -0x80, 0x7F), (462, 32, 1, -0x8000, 0x7FFF), (14, 16, 0, None, None), (78, 32, 0, None, None)):
        half = width // 2
        for n in values[width]:
            flow = bitflow.BitFlow()
            flow.vr[1] = bitflow.constant(n, width) * (128 // width)
            flow.step(ppc.decode(V(2, 1, 1, xo)))
            m = n - (1 << width) if signed and n >> width - 1 else n
            m = m if least is None else max(least, min(most, m))
            assert flow.vr[2] == bitflow.constant(m & (1 << half) - 1, half) * (128 // half), (xo, hex(n))


def test_what_a_store_may_reach():
    """A store through r1 below 112 bytes leaves what another pointer leads to alone. One that
    ends behind them does not, even by a byte."""
    for offset, kept in ((104, True), (108, True), (109, False), (110, False)):
        flow = _run([S.stw(30, 4, 0), S.stw(5, 1, offset), S.lwz(6, 4, 0)])
        assert (flow.gpr[6][32:] == flow.gpr[30][32:]) == kept, offset


def test_a_pointer_that_went_into_something_unknown():
    """mulld of an address in the frame and of a number that is not known may be used to get
    to the frame. A product of two other numbers may not."""
    for source, escaped in ((5, True), (1, True), (6, False)):
        flow = _run([S.addi(5, 1, 128), X(7, source, 8, 233)])
        assert flow.escaped == escaped, source


def test_a_pointer_to_the_frame_that_is_stored_somewhere():
    """Once an address in the frame is in memory that others can read, a store through any
    pointer may change the frame."""
    for value, kept in ((5, False), (6, True)):
        flow = _run([S.addi(5, 1, 48), IN, S.std(value, 4, 0), S.std(8, 7, 0)])
        assert (_stack(flow, 48, 8) == flow.gpr[30]) == kept, value


def test_a_string_store_with_an_unknown_count():
    """stswx writes up to 127 bytes, and lswx writes none."""
    for xo, offset, kept in ((661, 48, False), (661, 174, False), (661, 175, True), (661, 40, True),
                             (533, 48, True)):
        flow = _run([S.std(30, 1, offset)])
        before = _stack(flow, offset, 8)
        for word in (S.li(9, 48), X(5, 1, 9, xo)):
            flow.step(ppc.decode(word))
        assert (_stack(flow, offset, 8) == before) == kept, (xo, offset)


def test_the_carry_of_a_shift():
    """srawi sets CA for a negative number that loses a 1. The sign is what decides, not the
    bit next to it."""
    rlwinm = lambda mb, me: M(21, 30, 5, 0, mb, me)
    for mask, known in ((rlwinm(1, 31), True), (rlwinm(0, 0), True), (S.li(5, -1), True), (S.li(5, 7), True),
                        (rlwinm(0, 31), False), (rlwinm(2, 0), False)):
        flow = _run([mask, X(5, 6, 4, 824)])
        assert (flow.xer[2].__class__ is int) == known, hex(mask)
        if known:
            assert flow.xer[2] == (mask == S.li(5, -1)), hex(mask)


# Loads and stores by extended opcode: how many bytes, and how they are used. From Book I.
LOADS = {87: (1, ""), 119: (1, "u"), 279: (2, ""), 311: (2, "u"), 343: (2, "s"), 375: (2, "su"),
         23: (4, ""), 55: (4, "u"), 341: (4, "s"), 373: (4, "su"), 21: (8, ""), 53: (8, "u"),
         20: (4, ""), 84: (8, ""), 790: (2, "r"), 534: (4, "r"), 532: (8, "r"), 599: (8, "f"), 631: (8, "fu")}
STORES = {215: (1, ""), 247: (1, "u"), 407: (2, ""), 439: (2, "u"), 151: (4, ""), 183: (4, "u"),
          149: (8, ""), 181: (8, "u"), 918: (2, "r"), 662: (4, "r"), 660: (8, "r"), 727: (8, "f"),
          759: (8, "fu"), 983: (4, "f")}


def test_every_load_and_store_by_register():
    """What each of them takes from the 8 bytes at 48, or leaves there."""
    def turned(bits):
        return [b for k in range(len(bits) - 8, -8, -8) for b in bits[k:k + 8]]

    for xo, (size, how) in LOADS.items():
        flow = _run([IN, S.addi(5, 1, 32), S.li(6, 16), X(7, 5, 6, xo)])
        got = flow.gpr[30][:8 * size]
        got = turned(got) if "r" in how else got
        want = ([got[0]] if "s" in how else [0]) * (64 - 8 * size) + got
        assert (flow.fpr if "f" in how else flow.gpr)[7] == want, xo
        assert flow.address(flow.gpr[5]) == (((bitflow.SP, 1),), 48 if "u" in how else 32), xo
        assert not flow.escaped, xo
    for xo, (size, how) in STORES.items():
        flow = _run([IN, S.addi(5, 1, 32), S.li(6, 16), X(7, 5, 6, xo)])
        flow = _run([IN, S.std(30, 1, 56), S.addi(5, 1, 32), S.li(6, 16), X(7, 5, 6, xo)])
        assert _stack(flow, 56, 8) == flow.gpr[30], xo
        source = (flow.fpr if "f" in how else flow.gpr)[7][64 - 8 * size:]
        source = turned(source) if "r" in how else source
        assert _stack(flow, 48, 8) == source + flow.gpr[30][8 * size:], xo
        assert flow.address(flow.gpr[5]) == (((bitflow.SP, 1),), 48 if "u" in how else 32), xo
    for load, store in ((535, 663), (567, 695)):  # lfsx, stfsx and those with update
        flow = _run([S.stw(30, 1, 48), S.stw(30, 1, 60), S.addi(5, 1, 32), S.li(6, 16), X(7, 5, 6, load),
                     S.addi(5, 1, 32), S.li(6, 24), X(7, 5, 6, store)])
        assert _stack(flow, 56, 4) == flow.gpr[30][32:], load
        assert _stack(flow, 60, 4) == flow.gpr[30][32:], load


def test_a_load_from_the_frame_gives_no_pointer_away():
    """What it reads is unknown, and that is no reason to give up the frame."""
    for xo in (533, 597, 7, 39, 71, 103, 359, 519, 551, 775, 807):
        assert not _run([S.li(9, 52), X(20, 1, 9, xo)]).escaped, xo
    assert not _run([D(46, 28, 1, 48)]).escaped  # lmw


def test_the_condition_fields_a_call_keeps():
    flow = _run([])
    before = list(flow.cr)
    flow.call()
    assert [flow.cr[4 * k:4 * k + 4] == before[4 * k:4 * k + 4] for k in range(8)] == [
        False, False, True, True, True, False, False, False]
    assert len(flow.cr) == 32
    flow.step(ppc.decode(ppc.SC))
    assert all(len(row) == 64 for row in flow.gpr)


def test_dcbz_at_a_known_address_and_ecowx():
    """dcbz clears the 128 bytes of the line. ecowx may write 4 bytes."""
    flow = _run([S.std(30, 0, 120), S.std(30, 0, 256), S.std(30, 0, 376), S.std(30, 0, 384),
                 S.li(9, 300), X(0, 0, 9, 1014)])
    held = [flow.read(((), at), 8) for at in (120, 256, 376, 384)]
    assert held == [flow.gpr[30], [0] * 64, [0] * 64, flow.gpr[30]]
    # On the stack the line may start at r1 + 160, or up to 112 bytes below that.
    for offset, kept in ((175, (False, False)), (176, (True, True)), (0, (False, False))):
        flow = _run([IN, S.std(30, 1, 56), S.li(9, offset), X(0, 1, 9, 1014)])
        assert tuple(_stack(flow, k, 8) == flow.gpr[30] for k in (48, 56)) == kept, offset
    flow = _run([S.std(30, 1, 120), S.std(30, 1, 128), S.li(9, 15), X(0, 1, 9, 1014)])
    assert [_stack(flow, k, 8) == flow.gpr[30] for k in (120, 128)] == [False, True]
    flow = _run([IN, S.li(9, 44), X(5, 1, 9, 438)])
    assert _stack(flow, 48, 8) == flow.gpr[30]
    flow = _run([IN, S.li(9, 48), X(5, 1, 9, 438)])
    assert _stack(flow, 48, 8)[32:] == flow.gpr[30][32:]
    assert not set(_stack(flow, 48, 4)) & set(flow.gpr[30])


def test_a_number_put_together_from_pieces():
    # r1 rounded down to 32 is still a way to the frame.
    flow = _run([IN, M(21, 1, 5, 0, 0, 26), S.std(8, 5, 48)])
    assert not set(_stack(flow, 48, 8)) & set(flow.gpr[30])
    # A multiple of 16 plus 8 ends in 8.
    flow = _run([M(21, 30, 5, 0, 0, 27), S.addi(5, 5, 8), M(21, 5, 6, 0, 28, 31)])
    assert flow.gpr[6] == bitflow.constant(8, 64)
    # x + 4 - x is 4.
    assert _run([S.addi(5, 30, 4), X(6, 30, 5, 40)]).gpr[6] == bitflow.constant(4, 64)
    # To shift by 2 and add 4 is to add 1 and shift by 2.
    flow = _run([M(21, 30, 5, 2, 0, 29), S.addi(5, 5, 4), S.addi(6, 30, 1), M(21, 6, 6, 2, 0, 29)])
    assert flow.gpr[5][32:] == flow.gpr[6][32:]
    # The leading zeros of a word whose first bit is not known are not known.
    flow = _run([M(21, 30, 5, 0, 0, 0), X(5, 6, 0, 26)])
    assert not bitflow.known(flow.gpr[6])
    # rldimi r5,r30,0,32: only the low word is r30's, and it stays that in a sum.
    flow = _run([(30 << 26) | (30 << 21) | (5 << 16) | 1 << 5 | 3 << 2,
                 S.addi(5, 5, 4), S.addi(6, 30, 4)])
    assert flow.gpr[5][32:] == flow.gpr[6][32:]


def test_arithmetic_on_known_numbers():
    """What the integer instructions give for numbers, by Book I's description."""
    whole, low = (1 << 64) - 1, (1 << 32) - 1

    def s64(n):
        return n - (1 << 64) if n >> 63 else n

    def s32(n):
        return (n & low) - (1 << 32) if n >> 31 & 1 else n & low

    def shift(n, by, width, left, signed=False):
        by &= 2 * width - 1
        return (n << by if left else (s64(n) if width == 64 else s32(n)) >> by if signed
                else (n & (1 << width) - 1) >> by) & (whole if signed else (1 << width) - 1)

    def cut(a, b):
        return abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)

    to_rt = {  # from RA and RB
        266: lambda a, b: a + b, 40: lambda a, b: b - a, 104: lambda a, b: -a,
        10: lambda a, b: a + b, 8: lambda a, b: b - a,
        235: lambda a, b: s32(a) * s32(b), 233: lambda a, b: a * b,
        73: lambda a, b: s64(a) * s64(b) >> 64, 9: lambda a, b: a * b >> 64,
        75: lambda a, b: (s32(a) * s32(b) >> 32) & low, 11: lambda a, b: (a & low) * (b & low) >> 32,
        489: lambda a, b: cut(s64(a), s64(b)), 457: lambda a, b: a // b,
        491: lambda a, b: cut(s32(a), s32(b)) & low, 459: lambda a, b: (a & low) // (b & low)}
    to_ra = {  # from RS and RB
        28: lambda s, b: s & b, 60: lambda s, b: s & ~b, 444: lambda s, b: s | b, 412: lambda s, b: s | ~b,
        316: lambda s, b: s ^ b, 284: lambda s, b: ~(s ^ b), 476: lambda s, b: ~(s & b), 124: lambda s, b: ~(s | b),
        954: lambda s, b: (s & 0xFF ^ 0x80) - 0x80, 922: lambda s, b: (s & 0xFFFF ^ 0x8000) - 0x8000,
        986: lambda s, b: s32(s),
        26: lambda s, b: 32 - (s & low).bit_length(), 58: lambda s, b: 64 - s.bit_length(),
        24: lambda s, b: shift(s, b, 32, True), 536: lambda s, b: shift(s, b, 32, False),
        792: lambda s, b: shift(s, b, 32, False, True), 27: lambda s, b: shift(s, b, 64, True),
        539: lambda s, b: shift(s, b, 64, False), 794: lambda s, b: shift(s, b, 64, False, True)}
    numbers = (0, 1, 3, 8, 24, 40, 100, whole, whole - 2, low, 0x7FFFFFFF, 0x80000000, 1 << 63, 0x123456789ABCDEF0)
    counted, flow = 0, bitflow.BitFlow()
    for xo, f in [*to_rt.items(), *to_ra.items()]:
        for a in numbers:
            for b in numbers:
                if xo in (489, 457) and not b or xo in (491, 459) and not b & low:
                    continue  # undefined
                if xo in (489, 491) and (s64(b) if xo == 489 else s32(b)) == -1:
                    continue  # undefined for the lowest number
                flow.gpr[5], flow.gpr[6] = bitflow.constant(a, 64), bitflow.constant(b, 64)
                one = xo in (104, 954, 922, 986, 26, 58)
                flow.step(ppc.decode(X(7, 5, 0 if one else 6, xo) if xo in to_rt
                                     else X(5, 7, 0 if one else 6, xo)))
                got = flow.gpr[7]
                got = got[32:] if xo in (75, 11, 491, 459) else got  # the high word is undefined
                assert len(flow.gpr[7]) == 64
                if bitflow.known(got):
                    counted += 1
                    assert bitflow.as_int(got) == f(a, b) & (1 << len(got)) - 1, (xo, hex(a), hex(b))
                else:
                    assert xo in (489, 457, 491, 459, 73, 9), (xo, hex(a), hex(b))
    assert counted > 5000


def test_vector_compares_of_half_known_elements():
    """vcmpequw gives ones when both are the same bits, zeros when one bit is sure to differ,
    and something unknown otherwise."""
    unknown = bitflow.BitFlow().vr[0][96:]
    zero, one = [0] * 32, bitflow.constant(1, 32)
    for a, b, want in ((unknown, unknown, 1), (zero, unknown, None), (unknown, zero, None),
                       (unknown[:31] + [0], one, 0), (one, unknown[:31] + [0], 0),
                       (unknown[:31] + [1], one, None), (one, unknown[:31] + [1], None),
                       (unknown, [bitflow.flip(b) for b in unknown], 0), (zero, zero, 1)):
        flow = bitflow.BitFlow()
        flow.vr[1], flow.vr[2] = list(a) * 4, list(b) * 4
        flow.step(ppc.decode(V(3, 1, 2, 134)))
        got = flow.vr[3]
        assert got == [want] * 128 if want is not None else not bitflow.known(got[:1]), (a[-1], b[-1], want)


def _run(code):
    flow = bitflow.BitFlow()
    for word in code:
        flow.step(ppc.decode(word))
    return flow


def _stack(flow, offset, size):
    return flow.read((((bitflow.SP, 1),), offset), size)


def test_results_from_qemu():
    """A few words of every instruction form, and sequences of them. No bit that BitFlow says
    it knows is another one in QEMU, and it calls no more of them unknown than it did when
    the results were written."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location(
        "check_bitflow", os.path.join(root, "tools", "verification", "check_bitflow.py"))
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    with open(os.path.join(root, "tests", "data", "qemu_results.tsv"), encoding="utf-8") as fh:
        rows = [line.rstrip("\n").split("\t") for line in fh if not line.startswith("#")]
    forms = set()
    for seed, unknown, words, changed in rows:
        code = [int(word, 16) for word in words.split()]
        start, flow = check.recorded(int(seed), code)
        end = check.with_changes(start, [] if changed == "-" else changed.split())
        wrong, _ = check.compare(flow, start, end)
        assert not wrong, (words, wrong)
        assert flow.unknowns() <= int(unknown), words
        if len(code) == 1:
            forms.add(_form(code[0]))
    # Each form of the PPU, but for the ones QEMU or POWER7 does not have or a program may not use.
    left = {form for form in check.forms() if _form(check.word_of(random.Random(1), *form)) not in forms}
    assert left <= NOT_IN_QEMU, sorted(left - NOT_IN_QEMU)
    assert len(rows) > 2000 and sum(" " in row[2] for row in rows) > 400


def _form(word):
    op, x = word >> 26, word >> 1 & 1023
    if op == 4:
        return op, word & 63 if word & 32 else word & 2047
    if op in (59, 63) and x & 16:
        return op, x & 31
    return op, {19: x, 30: x & 15, 31: x, 58: word & 3, 59: x, 62: word & 3, 63: x}.get(op, 0)


NOT_IN_QEMU = {(31, x) for x in (
    83, 146, 178, 210, 242, 274, 306, 370, 402, 434, 498, 566, 595, 659, 851, 915,  # for the system only
    310, 438, 371, 512,  # eciwx, ecowx, mftb, and mcrxr, which the PPU does not run either
    519, 551, 775, 807, 647, 679, 903, 935)}  # the Cell's own, in the test above
