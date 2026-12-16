"""What turned up next to the findings of the fifth review while they were checked."""
import synthetic as S
from cellscope.analysis import ppc


def _x(rs, ra, rb, xo, rc=0):
    return (31 << 26) | (rs << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def _md(rs, ra, sh, mb, xo):
    return ((30 << 26) | (rs << 21) | (ra << 16) | ((sh & 31) << 11) | ((mb & 31) << 6)
            | (mb & 32) | (xo << 2) | ((sh >> 5) << 1))


def _reads_its_own_address(between):
    """``bl 1f; blr; 1: mflr r30; bl far; <between>; blr``, asked about the first bl."""
    read = dict(enumerate([S.mflr(30), S.bl(12, 200)] + between + [S.BLR]))
    return ppc.loads_own_address(ppc.decode(S.bl(0, 8)), lambda a: read.get((a - 8) // 4))


def test_every_way_to_copy_the_return_address_keeps_the_call():
    lr = S.mtlr(0)
    for name, words in {
        "and": [_x(30, 0, 30, 28), lr],
        "addic": [(12 << 26) | (30 << 16), lr],
        "addic.": [(13 << 26) | (30 << 16), lr],
        "rldicl 0, 0": [_md(30, 0, 0, 0, 0), lr],
        "clrldi 32": [_md(30, 0, 0, 32, 0), lr],
        "rldicr 0, 63": [_md(30, 0, 0, 63, 1), lr],
        "extsw": [_x(30, 0, 0, 986), lr],
        "rlwinm 0, 0, 31": [(21 << 26) | (30 << 21) | (31 << 1), lr],
        "a stack slot": [S.std(30, 1, 0x30), S.ld(0, 1, 0x30), lr],
        "its low word": [S.std(30, 1, 0x30), S.lwz(0, 1, 0x34), lr],
        "a slot under a new frame": [S.std(30, 1, -8), S.stdu(1, 1, -0x70), S.ld(0, 1, 0x68), lr],
    }.items():
        assert not _reads_its_own_address(words), name


def test_a_changed_address_is_no_copy():
    lr = S.mtlr(0)
    for name, words in {
        "another register": [_x(30, 0, 29, 28), lr],
        "addic 4": [(12 << 26) | (30 << 16) | 4, lr],
        "a cut address": [_md(30, 0, 0, 33, 0), lr],
        "its upper word": [S.std(30, 1, 0x30), S.lwz(0, 1, 0x30), lr],
        "another slot": [S.std(30, 1, 0x30), S.ld(0, 1, 0x38), lr],
        "a slot with something new": [S.std(30, 1, 0x30), S.std(29, 1, 0x30),
                                      S.ld(0, 1, 0x30), lr],
    }.items():
        assert _reads_its_own_address(words), name
