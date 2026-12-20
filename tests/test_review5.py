"""Regression cases for the final review of issue 3."""
import collections
import os
import struct
import sys
from types import SimpleNamespace
from unittest.mock import patch

import synthetic as S
import synthetic_v06 as V
from cellscope.analysis import ppc
from cellscope.ps3.syscalls import annotate_functions
from test_review_syscalls import BASE, _sites
from test_review3_check_references import _tool


def test_unidentified_thread_data_stops_naming():
    for word in (S.stw(3, 13, 32), S.lwz(9, 13, 32)):
        an, sites = _sites({BASE: [S.li(11, 141), S.SC, word, S.BLR]}, [BASE])
        assert len(sites) == 1 and sites[0].number == 141
        assert annotate_functions(sites, an) == 0
    words = [S.li(11, 141), S.SC, S.mr(12, 1), S.mr(1, 13), S.stw(3, 1, 32),
             S.mr(1, 12), S.BLR]
    an, sites = _sites({BASE: words}, [BASE])
    assert [s.number for s in sites] == [141]
    assert annotate_functions(sites, an) == 0


def test_return_address_copies():
    for copy in (S.addi(0, 30, 0), S.ori(0, 30, 0), S.addi(0, 30, 4)):
        body = [S.mflr(30), S.bl(12, 200), copy, S.mtlr(0), S.BLR]
        read = dict(enumerate(body))
        call = ppc.decode(S.bl(0, 8))
        assert ppc.loads_own_address(call, lambda a: read.get((a - 8) // 4)) == (copy == S.addi(0, 30, 4))


def test_bcl_to_a_callee_clobbers_arguments():
    assert ppc.decode(0x429F0021, 100).clobbers_arguments
    assert not ppc.decode(0x429F0005, 100).clobbers_arguments
    assert ppc.decode(0x429F0007, 100).clobbers_arguments


def _function(words, switch=None, rows=()):
    code = struct.pack(">%dI" % len(words), *words)
    blob = code.ljust(64, b"\0") + struct.pack(">%dI" % len(rows), *rows)
    image = SimpleNamespace(read=lambda a, n: blob[a:a+n] if a+n <= len(blob) else None,
                            text=lambda a: False, executable=[range(len(code))])
    return image, _tool().Function(image, 0, len(code), None, [switch] if switch else [])


def test_checker_forgets_volatile_registers_at_sc():
    for reg in (3, 11, 12, 14):
        image, fn = _function([S.li(reg, 32), S.SC, S.lwz(5, reg, 4)])
        assert _tool().judge(image, fn, 8, 36, "data") == ("same" if reg == 14 else "not settled")


def test_unknown_pointee_cannot_hide_wrong_slot():
    image, fn = _function([S.li(9, 100), S.lwz(5, 9, 4)])
    judge = _tool().judge
    assert judge(image, fn, 4, 104, "data") == "same"
    assert judge(image, fn, 4, 108, "data") == "DIFFERENT"
    assert judge(image, fn, 4, 108, "indirect") == "not settled"
    image.text = lambda a: a == 104
    assert judge(image, fn, 4, 104, "string") == "not settled"


def test_guard_cannot_be_entered_below_compare():
    words = [S.li(11, 64), S.bne(4, 16), V.cmplwi(7, 3, 2), V.bgt(7, 12, 36),
             V.sldi(9, 3, 2), V.lwzx(0, 11, 9), V.mtctr(0), V.BCTR, S.BLR, S.BLR]
    switch = [0, 28, 64, [32, 36, 32], False, True]
    for target in (16, 12, 8):
        words[1] = S.bne(4, target)
        image, fn = _function(words, switch, [32, 36, 32, 36])
        assert _tool().switch_fits(image, fn, switch) == (target == 8)


def test_scaled_index_is_not_the_table():
    words = [S.li(3, 16), S.li(9, 80), V.sldi(10, 3, 2), V.lwzx(0, 9, 10),
             V.mtctr(0), V.BCTR, S.BLR, S.BLR]
    switch = [0, 20, 64, [24, 28], False, False]
    image, fn = _function(words, switch, [24, 28, 1])
    assert not _tool().switch_fits(image, fn, switch)
    switch = [0, 16, 64, [20, 28], False, False]
    for load in (V.lwzx(0, 9, 10), V.lwzx(0, 10, 9)):
        for tail in (S.BLR, S.bne(24, 8)):
            words = [S.li(9, 64), V.sldi(10, 3, 2), load, V.mtctr(0), V.BCTR,
                     S.li(10, 12), tail, S.BLR]
            image, fn = _function(words, switch, [20, 28, 1])
            assert _tool().switch_fits(image, fn, switch) == (tail == S.BLR)


def test_sleigh_cannot_lose_its_decodes_silently():
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "verification")
    with patch.object(sys, "path", [folder] + sys.path):
        import check_sleigh
        import capstone_writes
        with patch.object(check_sleigh, "sleigh", return_value=lambda word: None), \
                patch.object(capstone_writes, "every_word", return_value=[S.SC]):
            assert not check_sleigh.check("", out=lambda line: None)

        groups = {
            "read by Capstone": collections.Counter(words=24390, same=21451, different=2845),
            "not read by Capstone": collections.Counter(words=8112, same=4599, different=3409),
        }
        assert check_sleigh._coverage(groups, print)
        for counts in groups.values():
            counts["same"] -= 1
            assert not check_sleigh._coverage(groups, print)
            counts["same"] += 1
