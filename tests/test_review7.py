"""The seventh review: the return address in vector registers, in pieces, and in r2.

The cases are like those of test_review6.py: what stands between ``mflr r30`` with a call
behind it and the ``blr``. A copy that gets back into lr means that the ``bl`` in question
calls a function. tools/verification/check_bitflow.py compares the same code with QEMU and
with Ghidra's p-code, word by word. tests/data/vmx_results.tsv has some of QEMU's results.
"""
import os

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
            for word in (S.li(9, 32 + n), X(20, 1, 9, xo)):
                flow.step(ppc.decode(word))
            want = before[:8 * n] + v[:128 - 8 * n] if "left" in kind else v[128 - 8 * n:] + before[8 * n:]
            assert _stack(flow, 32, 16) == want, (kind, n)


def _run(code):
    flow = bitflow.BitFlow()
    for word in code:
        flow.step(ppc.decode(word))
    return flow


def _stack(flow, offset, size):
    return flow.read((((bitflow.SP, 1),), offset), size)


# What the registers with a known number hold in check_bitflow.py.
VECTORS = {1: "00" * 16, 2: "ff" * 16, 3: "08" * 16, 4: "000102030405060708090a0b0c0d0e0f",
           5: "0008" * 8, 6: "00000008" * 4, 7: "000102031011121304050607" + "1c1d1e1f",
           8: "01" * 16, 9: "00000001" * 4}


def test_vmx_results_from_qemu():
    """Every bit BitFlow says it knows is the one QEMU gave."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "vmx_results.tsv")
    with open(path, encoding="utf-8") as fh:
        rows = [line.split() for line in fh if not line.startswith("#")]
    forms, known = set(), 0
    for word, v28, v30, v31, result in rows:
        flow = bitflow.BitFlow()
        for r, value in VECTORS.items():
            flow.vr[r] = bitflow.constant(int(value, 16), 128)
        source = {}
        for r, value in ((28, v28), (30, v30), (31, v31)):
            for bit, x in zip(flow.vr[r], bitflow.constant(int(value, 16), 128)):
                source[bit] = x
        w = int(word, 16)
        flow.step(ppc.decode(w))
        for k, (bit, x) in enumerate(zip(flow.vr[ppc.rt(w)], bitflow.constant(int(result, 16), 128))):
            if bit.__class__ is tuple:
                got = source.get(bit, 1 - source[bitflow.flip(bit)] if bitflow.flip(bit) in source else None)
            else:
                got = bit
            if got is not None:
                assert got == x, (word, k)
                known += 1
        forms.add(w & 63 if w & 32 else w & 2047)
    table = {x & 63 if x & 32 else x for x in range(2048) if ppc._what_it_writes(4 << 26 | x)}
    # A compare with the record bit is the same compare. mfvscr reads a register that is not followed.
    assert table - forms <= {1540}
    assert len(rows) > 1500 and known > 100000
