"""The sixth review: every way the return address can be copied, put back or
overwritten between an mflr and the mtlr that decides whether a bl is a call.

``_reads_its_own_address`` asks about ``bl 1f; blr; 1: mflr r30; bl far; <between>;
blr``. True means the bl only reads where it is (the callee is merged into the
caller), False means it is a call. Offsets are from r1 at the mflr."""
import synthetic as S
from cellscope.analysis import ppc


def _reads_its_own_address(between):
    read = dict(enumerate([S.mflr(30), S.bl(12, 200)] + between + [S.BLR]))
    return ppc.loads_own_address(ppc.decode(S.bl(0, 8)), lambda a: read.get((a - 8) // 4))


def _reads_its_own_address_with_lr(between):
    """The same, with no call between the mflr and *between*: lr still holds the address."""
    read = dict(enumerate([S.mflr(30)] + between + [S.BLR]))
    return ppc.loads_own_address(ppc.decode(S.bl(0, 8)), lambda a: read.get((a - 8) // 4))


def D(op, t, a, d):
    return (op << 26) | (t << 21) | (a << 16) | (d & 0xFFFF)


def X(t, a, b, xo, rc=0, op=31):
    return (op << 26) | (t << 21) | (a << 16) | (b << 11) | (xo << 1) | rc


def DS(op, t, a, d, xo):
    return (op << 26) | (t << 21) | (a << 16) | (d & 0xFFFC) | xo


def SPR(xo, r, spr):
    return X(r, spr & 31, spr >> 5, xo)


MTLR = S.mtlr(0)
STD = S.std(30, 1, 48)  # the address in 48..55, its low word in 52..55
LD = S.ld(0, 1, 48)


def lwa(t, a, d):
    return DS(58, t, a, d, 2)


def M(op, s, a, sh, mb, me):
    return (op << 26) | (s << 21) | (a << 16) | (sh << 11) | (mb << 6) | (me << 1)


def sradi(a, s, sh):
    return (31 << 26) | (s << 21) | (a << 16) | ((sh & 31) << 11) | (413 << 2) | ((sh >> 5) << 1)


COPIES = {
    # the one-word forms Ghidra's p-code shows to keep the low word, that the
    # patch of the sixth review did not have
    "rlwinm with a mask that wraps round": [M(21, 30, 0, 0, 1, 0), MTLR],
    "rlwinm with a mask that wraps round at 16": [M(21, 30, 0, 0, 16, 15), MTLR],
    "rlwimi with a mask that wraps round": [M(20, 30, 0, 0, 9, 8), MTLR],
    "srawi 0": [X(30, 0, 0, 824), MTLR],
    "sradi 0": [sradi(0, 30, 0), MTLR],
    # through registers that are not general registers
    "ctr": [SPR(467, 30, 9), SPR(339, 0, 9), MTLR],
    "VRSAVE": [SPR(467, 30, 256), SPR(339, 0, 256), MTLR],
    "the whole CR": [X(30, 0, 0, 144) | (0xFF << 12), X(0, 0, 0, 19), MTLR],
    "the CR field by field": [X(30, 0, 0, 144) | (1 << 20) | (1 << (19 - k))
                              for k in range(8)] + [X(0, 0, 0, 19), MTLR],
    "a nonvolatile register over a call": [S.mr(31, 30), S.bl(24, 400), S.mtlr(31)],
    # reloads
    "lwa": [S.stw(30, 1, 52), lwa(0, 1, 52), MTLR],
    "lwax": [S.li(9, 52), S.stw(30, 1, 52), X(0, 1, 9, 341), MTLR],
    "lwzx": [S.li(9, 52), STD, X(0, 1, 9, 23), MTLR],
    "ldx": [S.li(9, 48), STD, X(0, 9, 1, 21), MTLR],
    "lwarx": [S.li(9, 52), STD, X(0, 1, 9, 20), MTLR],
    "ldarx": [S.li(9, 48), STD, X(0, 1, 9, 84), MTLR],
    "lmw": [S.stw(30, 1, 60), D(46, 29, 1, 52), S.mtlr(31)],
    "lswi": [S.stw(30, 1, 52), S.addi(9, 1, 52), X(0, 9, 4, 597), MTLR],
    "stmw": [D(47, 29, 1, 40), S.lwz(0, 1, 44), MTLR],
    "stswi": [X(30, 1, 4, 725), S.lwz(0, 1, 0), MTLR],
    "stdx with a known index": [S.li(9, 48), X(30, 1, 9, 149), LD, MTLR],
    "stwcx. of the same word": [STD, S.li(9, 52), X(30, 1, 9, 150, 1), LD, MTLR],
    # through float registers
    "lfd and stfd": [STD, D(50, 1, 1, 48), D(54, 1, 1, 64), S.ld(0, 1, 64), MTLR],
    "fmr": [STD, D(50, 1, 1, 48), X(2, 0, 1, 72, op=63), D(54, 2, 1, 64), S.ld(0, 1, 64), MTLR],
    "stfiwx": [STD, D(50, 1, 1, 48), S.li(9, 72), X(1, 1, 9, 983), S.lwz(0, 1, 72), MTLR],
    # the stack pointer and its copies
    "a copy of r1": [S.mr(31, 1), S.std(30, 31, 48), LD, MTLR],
    "r1 plus an offset": [S.addi(11, 1, 48), S.std(30, 11, 0), LD, MTLR],
    "an update form with another register": [STD, S.stdu(29, 1, -112), S.ld(0, 1, 160), MTLR],
    "r1 back through the back chain": [STD, S.stdu(1, 1, -112), S.ld(1, 1, 0), LD, MTLR],
    "lwzu with r1 moved by it": [S.stw(30, 1, 52), D(33, 0, 1, 52), S.mtlr(0)],
    "r1 replaced and put back from a copy": [STD, S.mr(31, 1), S.mr(1, 11), S.mr(1, 31), LD, MTLR],
    # writes next to it, or the same bytes again
    "a byte below it": [STD, S.li(29, 0), D(38, 29, 1, 51), LD, MTLR],
    "a byte above it": [STD, S.li(29, 0), D(38, 29, 1, 56), LD, MTLR],
    "its own low byte again": [STD, D(38, 30, 1, 55), LD, MTLR],
    "an indexed byte next to it": [STD, S.li(9, 56), X(29, 1, 9, 215), LD, MTLR],
    # what a call leaves alone
    "a slot in the frame, over a call": [S.stdu(1, 1, -128), S.std(30, 1, 112), S.bl(32, 400),
                                         S.ld(0, 1, 112), MTLR],
    "the caller's parameter area, over a call": [STD, S.stdu(1, 1, -128), S.bl(32, 400),
                                                 S.ld(0, 1, 176), MTLR],
    "a store through a pointer, below 112": [STD, S.stw(9, 4, 0), LD, MTLR],
    "std over the high word only (the address is the low word)": [STD, S.li(29, 0), S.std(29, 1, 44),
                                                                   LD, MTLR],
}

CHANGES = {
    "rlwinm with a mask that misses a bit": [M(21, 30, 0, 0, 2, 0), MTLR],
    "rlwimi with a mask that misses a bit": [M(20, 30, 0, 0, 0, 30), MTLR],
    "rlwinm that rotates": [M(21, 30, 0, 8, 0, 31), MTLR],
    "srawi 1": [X(30, 0, 1, 824), MTLR],
    "sradi 32": [sradi(0, 30, 32), MTLR],
    "a byte at 52": [STD, S.li(29, 0), D(38, 29, 1, 52), LD, MTLR],
    "a byte at 53": [STD, S.li(29, 0), D(38, 29, 1, 53), LD, MTLR],
    "a byte at 54": [STD, S.li(29, 0), D(38, 29, 1, 54), LD, MTLR],
    "sth over 51 and 52": [STD, S.li(29, 0), D(44, 29, 1, 51), LD, MTLR],
    "stw over 50 to 53": [STD, S.li(29, 0), S.stw(29, 1, 50), LD, MTLR],
    "std over 49 to 56": [STD, S.li(29, 0), S.std(29, 1, 49), LD, MTLR],
    "stmw over it": [STD, D(47, 28, 1, 40), LD, MTLR],
    "stswi over it": [STD, S.addi(9, 1, 52), X(29, 9, 8, 725), S.lwz(0, 1, 52), MTLR],
    "stfd over it": [STD, D(54, 3, 1, 48), LD, MTLR],
    "stfiwx over it": [STD, S.li(9, 52), X(3, 1, 9, 983), LD, MTLR],
    "stwbrx of the address itself": [STD, S.li(9, 52), X(30, 1, 9, 662), LD, MTLR],
    "stvx over it": [STD, S.li(9, 48), X(0, 1, 9, 231), LD, MTLR],
    "dcbz over it": [STD, X(0, 1, 0, 1014), LD, MTLR],
    "stwcx. of another value": [STD, S.li(9, 52), X(29, 1, 9, 150, 1), LD, MTLR],
    "an indexed byte into it": [STD, S.li(9, 55), X(29, 1, 9, 215), LD, MTLR],
    "an indexed store with an unknown index": [STD, X(29, 1, 9, 215), LD, MTLR],
    "a store through a copy of r1": [STD, S.mr(31, 1), S.li(29, 0), D(38, 29, 31, 55), LD, MTLR],
    "r1 replaced": [STD, S.mr(1, 11), LD, MTLR],
    "a store through r1 once it is replaced": [STD, S.mr(31, 1), S.mr(1, 11), S.li(29, 0),
                                               D(38, 29, 1, 0), S.mr(1, 31), LD, MTLR],
    "r1 moved by an unknown amount": [STD, X(1, 1, 0, 181), LD, MTLR],
    "a partial reload": [STD, D(40, 0, 1, 54), MTLR],
    "byte-reversed reload": [STD, S.li(9, 52), X(0, 1, 9, 534), MTLR],
    "a partial CR": [X(30, 0, 0, 144) | (0x7F << 12), X(0, 0, 0, 19), MTLR],
    "mfocrf": [X(30, 0, 0, 144) | (0xFF << 12), X(0, 0, 0, 19) | (1 << 20) | (0x80 << 12), MTLR],
    "lfs, which converts": [STD, D(48, 1, 1, 52), D(54, 1, 1, 64), S.ld(0, 1, 64), MTLR],
    "lr after a call": [S.bl(16, 400), S.mflr(0), MTLR],
    "ctr after a call": [SPR(467, 30, 9), S.bl(20, 400), SPR(339, 0, 9), MTLR],
    "a volatile float register over a call": [STD, D(50, 1, 1, 48), S.bl(24, 400), D(54, 1, 1, 64),
                                              S.ld(0, 1, 64), MTLR],
    "the parameter area, which a callee may write": [S.stdu(1, 1, -128), S.std(30, 1, 48),
                                                     S.bl(32, 400), S.ld(0, 1, 48), MTLR],
    "the red zone over a call": [S.std(30, 1, -8), S.bl(16, 400), S.ld(0, 1, -8), MTLR],
    "a pointer into the stack given to a callee": [STD, S.stdu(1, 1, -128), S.addi(3, 1, 176),
                                                   S.bl(36, 400), S.ld(0, 1, 176), MTLR],
    "a pointer into the stack, then a store through another": [
        STD, S.addi(3, 1, 48), S.add(4, 3, 9), S.stw(29, 4, 0), LD, MTLR],
    "a store through a pointer, at 112 and above": [S.std(30, 1, 112), S.stw(9, 4, 0),
                                                    S.ld(0, 1, 112), MTLR],
    "sc with a pointer into the stack": [STD, S.addi(3, 1, 48), S.li(11, 1), S.SC, LD, MTLR],
}


def test_a_copy_keeps_the_call():
    wrong = [name for name, words in sorted(COPIES.items()) if _reads_its_own_address(words)]
    assert wrong == []


def test_a_change_is_no_copy():
    wrong = [name for name, words in sorted(CHANGES.items()) if not _reads_its_own_address(words)]
    assert wrong == []


def test_lr_still_holds_the_address_until_a_call():
    assert not _reads_its_own_address_with_lr([S.mflr(0), MTLR])
    assert _reads_its_own_address_with_lr([S.bl(4, 400), S.mflr(0), MTLR])
