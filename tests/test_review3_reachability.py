"""Finding R3-2 of the third review: only control flow makes code reachable.

A word that a branch jumps over is data, whatever it holds. Reading it from
another function does not turn it into code.
"""

from cellscope.analysis.hooks import assess_patch_site
from cellscope.analysis.xrefs import CodeAnalyzer

import synthetic as S
import synthetic_v06 as V
from test_review_syscalls import BASE, _image, _sites

F, G, H = BASE + 0x200, BASE + 0x400, BASE + 0x600
WORD = F + 8
# A branch over two data words, the first with the value of sc.
OVER_DATA = [S.li(11, 801), S.b(F + 4, F + 16), S.SC, 0x12345678, S.BLR]


def _numbers(sites):
    return [(s.addr, s.number) for s in sites]


def _reads(op, imm=WORD & 0xFFFF):
    """A function that gets at WORD with primary opcode *op*, through r9."""
    return [S.lis(9, WORD >> 16), (op << 26) | (9 << 16) | imm, S.BLR]


def test_reading_a_word_does_not_make_it_code():
    for what, words in {
        "lfsu f0, WORD": _reads(49), "lwz r0, WORD": _reads(32), "stw r0, WORD": _reads(36),
        "addi r0, WORD": _reads(14),
        "lfsx f0": [S.lis(9, WORD >> 16), S.li(4, WORD & 0xFFFF), (31 << 26) | (9 << 16)
                    | (4 << 11) | (535 << 1), S.BLR],
    }.items():
        an, sites = _sites({F: OVER_DATA, G: words}, [F, G])
        assert [r.kind for r in an.refs if r.to == WORD], f"{what}: no reference, so no test"
        assert sites == [], what
        assert an.functions[F].syscall is None and an.functions[F].syscall_sites == {}, what


def test_a_branch_that_never_runs_does_not_make_it_code_either():
    # G jumps over a word that would be a branch into F's data.
    an, sites = _sites({F: OVER_DATA, G: [S.b(G, G + 8), S.b(G + 4, WORD), S.BLR]}, [F, G])
    assert [r.frm for r in an.refs if r.to == WORD] == [G + 4]
    assert sites == []


def test_code_reached_through_two_other_functions_keeps_its_site():
    # H jumps into G behind its return, and from there into F behind its own.
    g = [S.cmpwi(3, 0), S.bne(G + 4, G + 16), S.b(G + 8, G + 16), S.b(G + 12, F + 12), S.BLR]
    f = [S.cmpwi(3, 0), S.bne(F + 4, F + 20), S.BLR, S.li(11, 801), S.SC, S.BLR]
    _, sites = _sites({F: f, G: g, H: [S.b(H, G + 12)]}, [F, G, H])
    assert (F + 16, 801) in _numbers(sites)


def test_a_switch_case_inside_a_patch_is_a_way_in():
    table = BASE + 0x800
    words = [V.cmplwi(7, 3, 1), V.bgt(7, F + 4, F + 0x40)] + list(S.load_addr(9, table))
    words += [V.sldi(10, 3, 2), V.lwzx(0, 9, 10), V.mtctr(0), V.BCTR]
    words += [S.li(3, 1), S.li(4, 1), S.li(5, 1), S.li(6, 1)] + [S.BLR] * 6
    cases = [F + 0x24, F + 0x28]
    space = _image({F: words, table: cases})
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(F, "", "test")])
    assert an.functions[F].switches[0].targets == cases
    out = assess_patch_site(space, an, F + 0x20, 4)
    assert sorted(out.inbound) == cases


def test_branch_always_skips_syscall_data():
    for branch in (0x4280000C, 0x42BF000C):  # BO=20 or 21, BI=0 or 31
        words = OVER_DATA.copy()
        words[1] = branch
        an, sites = _sites({F: words}, [F])
        assert sites == []
        assert an.functions[F].syscall_sites == {}
    words[1] = S.bne(F + 4, F + 16)
    assert WORD in [s.addr for s in _sites({F: words}, [F])[1]]
