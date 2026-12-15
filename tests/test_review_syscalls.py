"""Syscall findings from the outside reviews of PR #4 (docs/REVIEW_FINDINGS.md).

Each test reproduces one reported case on a small synthetic image. A site whose
number cannot be pinned to one constant on every path must stay unknown.
"""

import struct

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
