"""Finding R2-2 of the second review: update forms that write their base register.

``lbzux r3, r11, r4`` loads a byte and also leaves ``r11 + r4`` in ``r11``. A
form whose base write is missed lets an old ``li r11, N`` number the next
``sc``. The list here comes from the PowerPC opcode map, and Capstone 6 checks
that none is left out.
"""

import pytest

from cellscope.analysis import ppc
from cellscope.analysis.callsites import CallSiteScanner
from cellscope.analysis.xrefs import CodeAnalyzer, RegisterFile
from cellscope.ps3.syscalls import SyscallTable, _writes_r11, find_syscalls_in_space

import synthetic as S
from test_review_syscalls import BASE, _allpaths, _image, _sites

# Extended opcode (primary opcode 31) -> mnemonic.
INDEXED = {
    53: "ldux", 55: "lwzux", 119: "lbzux", 311: "lhzux", 373: "lwaux", 375: "lhaux",
    567: "lfsux", 631: "lfdux",
    181: "stdux", 183: "stwux", 247: "stbux", 439: "sthux", 695: "stfsux", 759: "stfdux",
}
# Primary opcode -> mnemonic, for the forms with a 16 bit displacement.
DISPLACED = {
    33: "lwzu", 35: "lbzu", 37: "stwu", 39: "stbu", 41: "lhzu", 43: "lhau", 45: "sthu",
    49: "lfsu", 51: "lfdu", 53: "stfsu", 55: "stfdu",
}


def _indexed(xo, rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1)


def _forms(rt, ra):
    """(mnemonic, word) for every update form, with base *ra*."""
    out = [(name, _indexed(xo, rt, ra, 4)) for xo, name in INDEXED.items()]
    out += [(name, (op << 26) | (rt << 21) | (ra << 16) | 8) for op, name in DISPLACED.items()]
    out += [("ldu", (58 << 26) | (rt << 21) | (ra << 16) | 8 | 1),
            ("stdu", (62 << 26) | (rt << 21) | (ra << 16) | 8 | 1)]
    return out


def test_every_update_form_writes_its_base():
    missed = [name for name, w in _forms(3, 11)
              if ppc.decode(w).mnemonic != name or not _writes_r11(ppc.decode(w))]
    assert missed == []


def test_an_update_of_r11_before_the_sc_drops_the_old_number():
    # A displacement is a constant, so ``lwzu r3, 8(r11)`` leaves 801 + 8 in r11
    # and the walk may say so. An index register or a float form gives unknown.
    known = {name: 801 + 8 for name in list(DISPLACED.values()) + ["ldu", "stdu"]
             if "f" not in name}
    wrong = []
    for name, w in _forms(3, 11):
        f = BASE + 0x100
        an, sites = _sites({f: [S.li(11, 801), w, S.SC, S.BLR]}, [f])
        if [s.number for s in sites] != [known.get(name)]:
            wrong.append((name, [s.number for s in sites]))
    assert wrong == []


def test_an_update_of_r11_on_one_path_leaves_the_site_unknown():
    wrong = []
    for name, w in _forms(3, 11):
        f = BASE + 0x200
        words = [S.li(11, 801), S.cmpwi(3, 0), S.bne(f + 8, f + 16), w, S.SC, S.BLR]
        an, sites = _sites({f: words}, [f])
        if [s.number for s in sites] != [None]:
            wrong.append((name, [s.number for s in sites]))
    assert wrong == []


def test_an_update_of_r11_outside_every_function_gives_no_number():
    wrong = []
    for name, w in _forms(3, 11):
        space = _image({BASE + 0x100: [S.li(11, 801), w, S.SC, S.BLR]})
        numbers = [s.number for s in find_syscalls_in_space(space, SyscallTable())]
        if numbers:  # a site outside every function is listed only with a number
            wrong.append((name, numbers))
    assert wrong == []


def test_an_indexed_update_forgets_the_old_base_value():
    """Both register trackers, for the code walk and for call arguments."""
    stale = []
    space = _image({})
    for xo, name in INDEXED.items():
        ins = ppc.decode(_indexed(xo, 3, 9, 4), BASE)
        an = CodeAnalyzer(space)
        fn = an.analyze_function(BASE + 0x100)
        walk = RegisterFile({9: 0x1234})
        an._apply(ins, walk, fn)
        args = RegisterFile({9: 0x1234})
        CallSiteScanner(space, an)._step(ins, args)
        if walk.get(9) is not None or args.get(9) is not None:
            stale.append(name)
    assert stale == []


def test_an_update_of_another_register_keeps_the_number():
    for name, w in _forms(3, 9):
        f = BASE + 0x100
        an, sites = _sites({f: [S.li(11, 801), w, S.SC, S.BLR]}, [f])
        assert [s.number for s in sites] == [801], name


def test_capstone_finds_no_other_update_form():
    ap = _allpaths()
    words = [_indexed(xo, 3, 11, 4) for xo in range(1024)]
    words += [(op << 26) | (3 << 21) | (11 << 16) | 8 | low
              for op in range(32, 64) for low in range(4)]
    found = {}
    for w in words:
        got = ap.insn(w, BASE)
        if got and got[0][0] in "ls" and got[0].endswith(("u", "ux")):
            assert "r11" in got[1], got[0]
            found[got[0]] = w
    assert set(found) == {name for name, _ in _forms(3, 11)} == set(ppc.UPDATE_FORMS)
