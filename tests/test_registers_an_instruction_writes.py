"""Which general register an instruction writes, in every part that tracks one.

``lfs f9, 0(r3)`` has 9 in its register field and leaves ``r9`` alone. The code
walk took it for a write of ``r9``, so it lost what ``r9`` held, or put the bits
of the float there when they looked like an address. Float math, vector math,
stores and cache hints did the same.
"""

import struct

from cellscope.analysis import ppc, sigs
from cellscope.analysis.callsites import CallSiteScanner
from cellscope.analysis.hooks import assess_patch_site
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region

import synthetic as S
from test_review_syscalls import _sites

CODE = 0x00100000
DATA = 0x00200000
TARGET = DATA + 0x40  # what r9 points at
FLOAT = DATA + 0x80  # a float whose bits look like an address
TRAP = DATA + 0xC0


def _x(xo, rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1)


def _fp(op, rt, ra, imm):
    return (op << 26) | (rt << 21) | (ra << 16) | imm


# Each names register 9 and leaves the general register r9 alone.
LEAVES_R9 = {
    "lfs f9, 0(r3)": _fp(48, 9, 3, 0),
    "lfd f9, 0(r3)": _fp(50, 9, 3, 0),
    "lfsu f9, 4(r3)": _fp(49, 9, 3, 4),
    "lfsx f9, r3, r4": _x(535, 9, 3, 4),
    "stfsx f9, r3, r4": _x(663, 9, 3, 4),
    "stfiwx f9, r3, r4": _x(983, 9, 3, 4),
    "fmr f9, f1": 0xFD200890,
    "fadds f9, f1, f2": 0xED21102A,
    "fcmpu cr2, f9, f0 (9 in the CR field)": 0xFD290000,
    "lvx v9, r3, r4": _x(103, 9, 3, 4),
    "stvx v9, r3, r4": _x(231, 9, 3, 4),
    "vor v9, v1, v1": 0x11210C84,
    "stwcx. r9, r3, r4": _x(150, 9, 3, 4) | 1,
    "dcbt r3, r4 (9 as the hint)": _x(278, 9, 3, 4),
    "lwsync (9 in an unused field)": _x(598, 9, 0, 0),
    "cror 9, 1, 2": (19 << 26) | (9 << 21) | (1 << 16) | (2 << 11) | (449 << 1),
    "twi 9, r3, 0": _fp(3, 9, 3, 0),
}


def _space(words):
    code = bytearray(0x400)
    for i, w in enumerate(words):
        struct.pack_into(">I", code, 4 * i, w)
    data = bytearray(0x200)
    struct.pack_into(">I", data, FLOAT - DATA, TRAP)
    return AddressSpace(bytes(code + data), [
        Region(vaddr=CODE, memsz=0x400, offset=0, filesz=0x400, flags=5, name=".text"),
        Region(vaddr=DATA, memsz=0x200, offset=0x400, filesz=0x200, flags=6, name=".data"),
    ])


def _walk(*words):
    space = _space(list(words) + [S.BLR])
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(CODE, "", "test")])
    return space, an


def _targets(an, site):
    return {r.to for r in an.refs if r.frm == site}


def test_a_reference_survives_what_leaves_its_register_alone():
    lost = []
    for what, word in LEAVES_R9.items():
        _, an = _walk(S.lis(9, DATA >> 16), word, S.lwz(5, 9, TARGET - DATA))
        if _targets(an, CODE + 8) != {TARGET}:
            lost.append(what)
    assert lost == []


def test_the_bits_of_a_float_never_become_an_address():
    # lfs f9 reads a word that looks like an address. r9 still points at DATA.
    for load in (_fp(48, 9, 9, FLOAT - DATA), _fp(49, 8, 9, FLOAT - DATA)):
        _, an = _walk(S.lis(9, DATA >> 16), load, S.lwz(5, 9, 4))
        base = DATA if load >> 26 == 48 else FLOAT  # lfsu moves r9 to the float
        assert _targets(an, CODE + 4) == {FLOAT}
        assert _targets(an, CODE + 8) == {base + 4}


def test_an_indexed_float_load_is_a_reference():
    _, an = _walk(S.lis(9, DATA >> 16), S.li(4, 0x40), _x(535, 9, 9, 4), S.lwz(5, 9, 8))
    assert _targets(an, CODE + 8) == {TARGET}
    assert _targets(an, CODE + 12) == {DATA + 8}


def test_call_arguments_survive_it_too():
    callee = CODE + 0x100
    words = [S.lis(3, DATA >> 16), _fp(48, 3, 1, 0x70), S.bl(CODE + 8, callee), S.BLR]
    words += [S.NOP] * (0x40 - len(words)) + [S.BLR]
    space = _space(words)
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(CODE, "", "test")])
    (site,) = CallSiteScanner(space, an).scan().sites_for(callee)
    assert site.args[3] == DATA


def test_mflr_replaces_an_argument_the_walk_knew():
    # The other way around: mflr r3 is a write, and the argument walk missed it.
    callee = CODE + 0x100
    words = [S.lis(3, DATA >> 16), S.mflr(3), S.bl(CODE + 8, callee), S.BLR]
    words += [S.NOP] * (0x40 - len(words)) + [S.BLR]
    space = _space(words)
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(CODE, "", "test")])
    (site,) = CallSiteScanner(space, an).scan().sites_for(callee)
    assert 3 not in site.args


def test_a_syscall_number_survives_it_too():
    f = CODE + 0x100
    for word in (_fp(48, 11, 3, 0), 0xFD600890, _x(103, 11, 3, 4)):  # lfs f11, fmr f11, lvx v11
        _, sites = _sites({f: [S.li(11, 801), word, S.SC, S.BLR]}, [f])
        assert [s.number for s in sites] == [801], hex(word)


def test_a_signature_still_hides_the_low_half_of_an_address():
    # The low half moves between builds, so a signature that keeps it stops matching.
    words = [S.lis(9, DATA >> 16), _fp(48, 9, 3, 0), S.addi(9, 9, 0x40), S.BLR]
    data = b"".join(struct.pack(">I", w) for w in words)
    assert sigs.classify_instructions(ppc.decode_stream(data, CODE)) == [False, True, False, True]


def test_a_hook_on_a_float_load_does_not_claim_r12():
    space, an = _walk(_fp(48, 12, 3, 0), S.NOP, S.NOP, S.NOP, S.li(3, 0))
    assert not [r for r in assess_patch_site(space, an, CODE, 4).reasons if "r12" in r]
    space, an = _walk(S.li(12, 1), S.NOP, S.NOP, S.NOP, S.li(3, 0))
    assert [r for r in assess_patch_site(space, an, CODE, 4).reasons if "r12" in r]


def test_capstone_agrees_on_every_opcode():
    """Every write Capstone sees is one here. Only instructions from ISA 3.0 and
    3.1, years newer than the PS3's processor, may differ."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
    md.detail = True
    words = [(op << 26) | (9 << 21) | (10 << 16) | (12 << 11) | low
             for op in (4, 19, 31, 59, 63) for low in range(2048)]
    words += [(op << 26) | (9 << 21) | (10 << 16) | 0xC10 | low
              for op in range(64) for low in range(4)]
    missed = set()
    for w in words:
        ins = ppc.decode(w, CODE)
        for i in md.disasm(w.to_bytes(4, "big"), CODE):
            written = {i.reg_name(o.reg) for o in i.operands if o.type == 1 and o.access & 2}
            if f"r{ins.rt}" in written and not ppc.writes_rt(ins):
                missed.add(i.mnemonic)
    newer = {m for m in missed if m == "addpcis" or m.startswith(("madd", "vext", "vcntmb"))}
    assert missed - newer == set()
