"""Syscall findings from the outside reviews of PR #4 (docs/REVIEW_FINDINGS.md).

Each test reproduces one reported case on a small synthetic image. A site whose
number cannot be pinned to one constant on every path must stay unknown.
"""

import struct

import pytest

from cellscope.analysis import ppc
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.syscalls import SyscallTable, annotate_functions, find_syscalls

import synthetic as S

BASE = 0x00100000


def _image(words_at, size=0x1000):
    buf = bytearray(size)
    for addr, words in words_at.items():
        for i, w in enumerate(words):
            struct.pack_into(">I", buf, addr - BASE + 4 * i, w & 0xFFFFFFFF)
    return AddressSpace(bytes(buf), [
        Region(vaddr=BASE, memsz=size, offset=0, filesz=size, flags=5, name=".text")
    ])


def _sites(words_at, seeds):
    an = CodeAnalyzer(_image(words_at))
    an.analyze_from_seeds([(a, "", "test") for a in seeds])
    return an, find_syscalls(an, SyscallTable())


def _xform(rs, ra, rb, xo):
    """X-form logical op: rA = rS op rB (destination in the RA field)."""
    return (31 << 26) | (rs << 21) | (ra << 16) | (rb << 11) | (xo << 1)


def _bc_link(frm, to):
    """``bnel``: a conditional call."""
    return S.bne(frm, to) | 1


# Finding A3: a branch back to an sc after r11 changed.
def test_a_backward_branch_with_another_number_leaves_the_site_unknown():
    f = BASE + 0x100
    sc = f + 4
    words = [S.li(11, 801), S.SC, S.li(11, 802), S.cmpwi(3, 0)]
    words.append(S.bne(f + 4 * len(words), sc))
    words.append(S.BLR)
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number) for s in sites] == [(sc, None)]


def test_a_backward_branch_with_the_same_number_keeps_it():
    f = BASE + 0x100
    sc = f + 4
    words = [S.li(11, 801), S.SC, S.li(11, 801), S.cmpwi(3, 0)]
    words.append(S.bne(f + 4 * len(words), sc))
    words.append(S.BLR)
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number) for s in sites] == [(sc, 801)]


# Finding A4: logical ops write the RA field.
LOGICAL_X = {"and": 28, "andc": 60, "orc": 412, "nor": 124, "xor": 316,
             "nand": 476, "eqv": 284, "slw": 24, "srw": 536, "sraw": 792,
             "sld": 27, "srd": 539, "srad": 794}


def test_every_logical_op_into_r11_is_a_write():
    for name, xo in LOGICAL_X.items():
        ins = ppc.decode(_xform(3, 11, 4, xo))
        assert ins.rt == 11, name
        assert ins.ra == 3, name


def test_an_xor_into_r11_clears_the_number():
    f = BASE + 0x200
    words = [S.li(11, 801), _xform(3, 11, 4, 316), S.SC, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [s.number for s in sites] == [None]


def test_an_xor_into_r11_on_one_path_clears_the_number():
    # Merge first so the all-paths walk runs, then the xor on one way in.
    f = BASE + 0x200
    words = [S.li(11, 801), S.cmpwi(3, 0)]
    join = f + 4 * 4
    words.append(S.bne(f + 4 * len(words), join))
    words.append(_xform(3, 11, 4, 316))
    words += [S.SC, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [s.number for s in sites] == [None]


def test_shift_and_rotate_forms_into_r11_are_writes():
    srawi = (31 << 26) | (3 << 21) | (11 << 16) | (4 << 11) | (824 << 1)
    sradi = (31 << 26) | (3 << 21) | (11 << 16) | (4 << 11) | (413 << 2)
    cntlzw = (31 << 26) | (3 << 21) | (11 << 16) | (26 << 1)
    rlwimi = (20 << 26) | (3 << 21) | (11 << 16) | (0 << 11) | (0 << 6) | (31 << 1)
    rlwnm = (23 << 26) | (3 << 21) | (11 << 16) | (4 << 11) | (0 << 6) | (31 << 1)
    for w in (srawi, sradi, cntlzw, rlwimi, rlwnm):
        assert ppc.decode(w).rt == 11, hex(w)


# Finding A5: a conditional call may clobber r11.
def test_a_conditional_call_between_li_and_sc_leaves_the_site_unknown():
    f = BASE + 0x300
    callee = BASE + 0x500
    words = [S.li(11, 801), S.cmpwi(3, 0)]
    words.append(_bc_link(f + 4 * len(words), callee))
    join = f + 4 * (len(words) + 2)
    words.append(S.bne(f + 4 * len(words), join))  # a merge, so all-paths runs
    words.append(S.NOP)
    words += [S.SC, S.BLR]
    an, sites = _sites({f: words, callee: [S.li(11, 5), S.BLR]}, [f])
    assert [s.number for s in sites] == [None]


# Finding A6: only 0x44000002 is the LV2 sc.
def test_only_the_exact_sc_word_is_a_syscall_site():
    f = BASE + 0x400
    for word in (0x44000000, 0x44000022, 0x44000003, 0x44000012):
        an, sites = _sites({f: [S.li(11, 801), word, S.BLR]}, [f])
        assert sites == [], hex(word)
    an, sites = _sites({f: [S.li(11, 801), S.SC, S.BLR]}, [f])
    assert [s.number for s in sites] == [801]


# Finding A7: a leaf with one sc that does other work is not a wrapper.
def test_a_leaf_that_stores_through_an_argument_is_not_a_wrapper():
    f = BASE + 0x600
    words = [S.li(11, 141), S.SC, S.lwz(9, 4, 0), S.add(9, 9, 3),
             S.stw(9, 4, 0), S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [s.number for s in sites] == [141]
    assert annotate_functions(sites, an) == 0
    assert an.functions[f].name == ""


def test_sony_and_errno_shaped_wrappers_still_take_the_name():
    sony = BASE + 0x600  # li, sc, sign extend, return
    errno = BASE + 0x700  # frame, li, sc, compare, store errno through r13
    words_s = [S.li(11, 141), S.SC, 0x7C6307B4, S.BLR]
    words_e = [S.stdu(1, 1, -0x70), S.li(11, 141), S.SC, S.cmpwi(3, 0)]
    words_e.append(S.bne(errno + 4 * len(words_e), errno + 4 * (len(words_e) + 2)))
    words_e += [S.stw(3, 13, -0x7000), S.addi(1, 1, 0x70), S.BLR]
    an, sites = _sites({sony: words_s, errno: words_e}, [sony, errno])
    assert annotate_functions(sites, an) == 2
    assert an.functions[sony].name == an.functions[errno].name == "sys_timer_usleep"


# Finding A7, chunk 4b: three names the rule still gave on the retail game. The
# shapes are the ones Capstone 6 decoded there.
def test_a_leaf_that_scales_its_argument_is_not_a_wrapper():
    f = BASE + 0x600  # sleeps milliseconds: r3 * 1000, then sys_timer_usleep
    mulli = (7 << 26) | (3 << 21) | (3 << 16) | 1000
    an, sites = _sites({f: [S.li(11, 141), mulli, S.SC, S.BLR]}, [f])
    assert [s.number for s in sites] == [141]
    assert annotate_functions(sites, an) == 0
    assert an.functions[f].name == ""


def test_a_leaf_that_returns_a_value_from_the_stack_is_not_a_wrapper():
    f = BASE + 0x600  # returns the seconds, not the syscall's error code
    words = [S.addi(3, 1, -0x10), S.addi(4, 1, -8), S.li(11, 145), S.SC,
             S.lwz(3, 1, -0xC), S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [s.number for s in sites] == [145]
    assert annotate_functions(sites, an) == 0
    assert an.functions[f].name == ""


def test_a_leaf_that_only_restores_the_link_register_keeps_the_name():
    f = BASE + 0x600  # r0 saved and reloaded around the call
    words = [S.li(11, 141), 0x7C0802A6, 0xF8010010, S.SC, 0xE8010010,
             0x7C0803A6, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert annotate_functions(sites, an) == 1
    assert an.functions[f].name == "sys_timer_usleep"


# Finding A8: the old API name and analyze_code=False.
def test_the_old_function_name_still_works_and_warns():
    import warnings
    from cellscope.ps3 import syscalls as SY

    f = BASE + 0x100
    space = _image({f: [S.li(11, 141), S.SC, S.BLR]})
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        stubs = SY.find_syscall_stubs(space, SyscallTable())
    assert any(issubclass(w.category, DeprecationWarning) for w in caught)
    assert [(s.addr, s.number, s.function) for s in stubs] == [(f + 4, 141, None)]


def test_syscalls_are_reported_without_code_analysis():
    from cellscope.pipeline import Options, analyze

    data, _ = S.build()
    with_code = analyze(data)
    without = analyze(data, Options(analyze_code=False))
    assert without.syscalls, "no syscalls without code analysis"
    assert {s.addr for s in without.syscalls} <= {s.addr for s in with_code.syscalls}


# Finding A1: 13 names are the same call spelled differently, no more.
def test_rpcs3_spellings_differ_only_by_underscore_or_version():
    from cellscope.ps3.syscalls import RPCS3_SPELLINGS, SEED_SYSCALLS, spelling_key

    assert sorted(RPCS3_SPELLINGS) == [3, 41, 52, 341, 480, 481, 482, 483, 484,
                                       486, 494, 495, 496]
    for number, rpcs3 in RPCS3_SPELLINGS.items():
        assert rpcs3 != SEED_SYSCALLS[number]
        assert spelling_key(rpcs3) == spelling_key(SEED_SYSCALLS[number]), number
    assert len(SEED_SYSCALLS) - len(RPCS3_SPELLINGS) == 99


# Finding A26: the independent all paths script must catch A3 to A5 by itself.
# A missing Capstone fails these tests. A skip would pass a run in which nothing
# independent was checked.
NEED_CAPSTONE = "the independent check needs Capstone 6: pip install capstone==6.0.0a11"


def _allpaths():
    try:
        import capstone
    except ImportError:
        raise AssertionError(NEED_CAPSTONE) from None
    assert int(capstone.__version__.split(".")[0]) >= 6, NEED_CAPSTONE
    import importlib.util
    import os

    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tools", "verification", "allpaths.py")
    spec = importlib.util.spec_from_file_location("allpaths", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _words_reader(f, words):
    table = {f + 4 * i: w & 0xFFFFFFFF for i, w in enumerate(words)}
    return table.get


def test_allpaths_shares_no_code_with_cellscope():
    import os

    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tools", "verification", "allpaths.py")
    text = open(path, encoding="utf-8").read()
    assert "cellscope" not in text.lower().replace("shares no code with cellscope", "")


def test_allpaths_catches_the_reviewed_cases():
    ap = _allpaths()
    f = BASE + 0x100
    cases = {
        "backward": [S.li(11, 801), S.SC, S.li(11, 802), S.cmpwi(3, 0),
                     S.bne(f + 16, f + 4), S.BLR],
        "xor": [S.li(11, 801), _xform(3, 11, 4, 316), S.SC, S.BLR],
        "bnel": [S.li(11, 801), S.cmpwi(3, 0), _bc_link(f + 8, f + 0x200), S.SC, S.BLR],
    }
    sc_at = {"backward": f + 4, "xor": f + 8, "bnel": f + 12}
    for name, words in cases.items():
        found, bad = ap.check(_words_reader(f, words), f, f + 4 * len(words),
                              sc_at[name], False)
        assert not (len(found) == 1 and not bad), name
    good = [S.li(11, 801), S.mr(3, 30), S.SC, S.BLR]
    found, bad = ap.check(_words_reader(f, good), f, f + 16, f + 8, False)
    assert (found, bad) == ({801}, [])


# Chunk 4b: no Capstone, or an old one, fails the independent check.
def test_the_independent_check_fails_without_capstone_6():
    import sys
    import types

    real = sys.modules.get("capstone")
    try:
        for stand_in in (None, types.SimpleNamespace(__version__="5.0.6")):
            sys.modules["capstone"] = stand_in  # None makes the import fail
            with pytest.raises(AssertionError) as caught:
                _allpaths()
            assert "capstone==6.0.0a11" in str(caught.value)
    finally:
        if real is None:
            del sys.modules["capstone"]
        else:
            sys.modules["capstone"] = real


def test_ci_and_the_dev_extra_install_the_same_capstone():
    import os

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for parts in ((".github", "workflows", "tests.yml"), ("pyproject.toml",),
                  ("CONTRIBUTING.md",), ("README.md",)):
        with open(os.path.join(root, *parts), encoding="utf-8") as fh:
            assert "capstone==6.0.0a11" in fh.read(), parts
