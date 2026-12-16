"""Findings R3-1, R3-3, R3-6 and R3-7 of the third review: one table says which
registers an instruction writes, and every part that tracks registers goes by it.

``lfsu f1, 4(r3)`` moves ``r3``, ``lmw r10, 0(r3)`` loads ``r10`` to ``r31``. A
part that misses one of those writes keeps a value the register no longer has.
"""

import os
import struct

from cellscope.analysis import ppc, sigs
from cellscope.analysis.callsites import CallSiteScanner
from cellscope.analysis.hooks import assess_patch_site
from cellscope.analysis.structs import StructRecoverer
from cellscope.analysis.xrefs import CodeAnalyzer, RegisterFile
from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.syscalls import _writes_r11

import capstone_writes
import synthetic as S
import synthetic_v06 as V
from test_review_syscalls import BASE, _allpaths, _sites

CODE, DATA = 0x00100000, 0x00200000
TABLE = DATA + 0x100
CASES = 4


def _d(op, rt, ra, imm):
    return (op << 26) | (rt << 21) | (ra << 16) | (imm & 0xFFFF)


def _x(xo, rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1)


LMW = _d(46, 10, 3, 0)  # lmw r10, 0(r3)
LSWI = _x(597, 10, 3, 8)  # lswi r10, r3, 8: r10 and r11
LSWX = _x(533, 10, 3, 4)  # lswx r10, r3, r4: as many as XER says


def _space(words):
    code = b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words).ljust(0x400, b"\0")
    data = bytearray(0x400)
    for i in range(2 * CASES):  # good entries on both sides of the bound
        struct.pack_into(">I", data, TABLE - DATA + 4 * i, CODE + 0x40 + 8 * (i % CASES))
    return AddressSpace(code + bytes(data), [
        Region(vaddr=CODE, memsz=0x400, offset=0, filesz=0x400, flags=5, name=".text"),
        Region(vaddr=DATA, memsz=0x400, offset=0x400, filesz=0x400, flags=6, name=".data"),
    ])


def _walk(words):
    space = _space(words)
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(CODE, "", "test")])
    return space, an


def _targets(an, site):
    return {r.to for r in an.refs if r.frm == site}


def _switch(between, after=S.NOP):
    """``r3 <= 1`` is checked, *between* runs, then r3 picks one of four cases."""
    words = [V.cmplwi(7, 3, 1), between, V.bgt(7, CODE + 8, CODE + 0x60)]
    words += list(S.load_addr(9, TABLE)) + [V.sldi(10, 3, 2), V.lwzx(0, 9, 10), V.mtctr(0), V.BCTR]
    if after != S.NOP:
        words.insert(3, after)
    words += [S.NOP] * (16 - len(words))
    words += [S.li(3, 1), S.BLR] * CASES + [S.BLR]
    _, an = _walk(words)
    (sw,) = an.functions[CODE].switches
    return sw


# R3-1
def test_syscall_result_loses_pending_and_established_bounds():
    assert _switch(S.NOP).bounded
    assert not _switch(S.SC).bounded
    assert not _switch(S.NOP, after=S.SC).bounded


def test_an_update_of_the_index_after_the_compare_ends_its_bound():
    assert _switch(S.NOP).bounded and len(_switch(S.NOP).targets) == 2  # the check itself
    for what, word in {
        "lfsu f1, 4(r3)": _d(49, 1, 3, 4), "stfsu f1, 4(r3)": _d(53, 1, 3, 4),
        "lwzu r5, 4(r3)": _d(33, 5, 3, 4), "stwu r5, 4(r3)": _d(37, 5, 3, 4),
        "lfsux f1, r3, r4": _x(567, 1, 3, 4), "stdux r5, r3, r4": _x(181, 5, 3, 4),
        "lmw r3, 0(r4)": _d(46, 3, 4, 0), "lmw r2, 0(r4)": _d(46, 2, 4, 0),
        "lswi r31, r4, 24": _x(597, 31, 4, 24), "lswx r30, r4, r5": _x(533, 30, 4, 5),
    }.items():
        assert not _switch(word).bounded, what


def test_another_write_of_the_condition_field_ends_the_bound_too():
    for what, word in {
        "fcmpu cr7, f1, f2": 0xFF811000, "mcrf cr7, cr0": 0x4F800000,
        "crxor 29, 29, 29": (19 << 26) | (29 << 21) | (29 << 16) | (29 << 11) | (193 << 1),
        "mtcrf 1, r5": _x(144, 5, 0, 2), "cmpw cr7, r5, r6": _x(0, 28, 5, 6),
    }.items():
        assert not _switch(word).bounded, what
        assert 7 in ppc.writes(ppc.decode(word)).cr, what
    # fcmpu cr6 and a record form, which writes cr0, leave cr7 alone.
    assert _switch(0xFF011000).bounded and _switch(S.add(5, 5, 6) | 1).bounded


# R3-3
def test_a_load_of_several_registers_drops_the_syscall_number():
    f = BASE + 0x100
    for word in (LMW, LSWI, LSWX):
        _, sites = _sites({f: [S.li(11, 801), word, S.SC, S.BLR]}, [f])
        assert [s.number for s in sites] == [None], hex(word)
    # lswi r10, r3, 4 fills r10 only, and lmw r12 starts after r11.
    for word in (_x(597, 10, 3, 4), _d(46, 12, 3, 0)):
        _, sites = _sites({f: [S.li(11, 801), word, S.SC, S.BLR]}, [f])
        assert [s.number for s in sites] == [801], hex(word)


def test_a_load_of_several_registers_ends_what_they_pointed_at():
    for word in (LMW, LSWI, LSWX):
        _, an = _walk([S.lis(11, DATA >> 16), word, S.lwz(5, 11, 0x40), S.BLR])
        assert _targets(an, CODE + 8) == set(), hex(word)


def test_the_second_check_sees_every_register_of_a_multiple_load():
    insn = _allpaths().insn
    assert insn(LMW, CODE)[1] == {f"r{n}" for n in range(10, 32)}
    assert insn(LSWI, CODE)[1] == {"r10", "r11"}
    assert insn(LSWX, CODE) is None  # Capstone can't read it, which fails the path


# R3-6
def test_an_indexed_store_is_a_reference_and_moves_its_base():
    for xo, then in ((663, 0), (695, 0x40), (727, 0), (759, 0x40), (983, 0),  # float
                     (151, 0), (183, 0x40), (149, 0), (181, 0x40)):
        _, an = _walk([S.lis(9, DATA >> 16), S.li(4, 0x40), _x(xo, 1, 9, 4), S.lwz(5, 9, 8), S.BLR])
        assert _targets(an, CODE + 8) == {DATA + 0x40}, xo
        assert _targets(an, CODE + 12) == {DATA + then + 8}, xo


# R3-7
def _names(w):
    return ({f"r{n}" for n in w.gpr} | {f"f{n}" for n in w.fpr} | {f"v{n}" for n in w.vr}
            | {f"cr{n}" for n in w.cr} | set(w.special))


# What Capstone cannot decode, with the registers the manuals give: the PPU's unaligned
# vector loads and stores, string forms, eciwx and ecowx, tlbiel with its L bit, dssall
# with a stream number and the record forms of mtfsb0 and mtfsb1. docs/REVIEW_FINDINGS.md
# has the pages. "v" and "r" stand for the register in bits 6 to 10.
SILENT = {(31, 519): {"v"}, (31, 551): {"v"}, (31, 775): {"v"}, (31, 807): {"v"},
          (31, 647): set(), (31, 679): set(), (31, 903): set(), (31, 935): set(),
          (31, 533): {f"r{n}" for n in range(32)}, (31, 661): set(),
          (31, 310): {"r"}, (31, 438): set(), (31, 274): set(), (31, 822): set(),
          (63, 70): {"cr1"}, (63, 38): {"cr1"}}


def _key(word):
    """Primary and extended opcode, as the manuals' opcode maps have them."""
    op, low = word >> 26, word >> 1 & 0x3FF
    if op == 4:
        return op, word & (0x3F if word & 0x20 else 0x7FF)
    if op in (59, 63) and low & 31 >= 18:
        return op, low & 31
    return op, low if op in (19, 31, 63) else 0


def _reserved():
    """{opcodes: the bits the processor ignores}, from tests/data/reserved_fields.tsv"""
    out = {}
    with open(os.path.join(os.path.dirname(__file__), "data", "reserved_fields.tsv"),
              encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#"):
                continue
            op, xo, name, bits, manual, page = line.rstrip("\n").split("\t")
            assert manual and int(page) and (int(op), int(xo)) not in out, line
            mask = 0
            for part in bits.split():
                first, _, last = part.partition("-")
                for bit in range(int(first), int(last or first) + 1):
                    mask |= 1 << (31 - bit)
            key = int(op), int(xo)
            word = key[0] << 26 | key[1] << (key[0] != 4)
            assert _key(word) == _key(word | mask) == key, line  # no opcode bit among them
            out[key] = mask
    return out


def _by_manual(word):
    """What the manual says a word Capstone cannot read writes, or None."""
    names = SILENT.get(_key(word))
    if names is None or _key(word)[0] == 63 and not word & 1:
        return None
    return {n + str(word >> 21 & 31) if n in ("v", "r") else n for n in names}


def _not_on_the_ppu():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "data", "not_on_the_ppu.txt"), encoding="utf-8") as fh:
        return {name for line in fh if not line.startswith("#") for name in line.split()}


def _coverage(words):
    """Keep the full encoding even when two words have the same opcode."""
    checked, undecoded, unknown = set(), set(), set()
    for word in set(words):
        known = ppc._what_it_writes(word) is not None
        got = capstone_writes.writes(word)
        if got is None:
            if known:
                undecoded.add(word)
        elif not known:
            unknown.add(got[0].rstrip("."))
        else:
            assert _names(ppc.writes(ppc.decode(word))) == got[1], (hex(word), got[0])
            checked.add(word)
    return checked, undecoded, unknown


def test_undecodable_words_stay_uncovered_beside_a_decoded_sibling():
    for word in (0x44000002, 0x7C000000):
        checked, undecoded, _ = _coverage([word, word, word | 1])
        assert checked == {word}
        assert undecoded == {word | 1}


def _settle(word, reserved):
    """(how, registers) for a word Capstone cannot read. A reserved field is cleared
    first, then Capstone or the manual says what the instruction writes."""
    plain = word & ~reserved.get(_key(word), 0)
    got = capstone_writes.writes(plain)
    if got is not None and plain != word:
        return "reserved fields", got[1]
    names = _by_manual(plain)
    return (None, None) if names is None else ("manual", names)


def test_the_table_has_exactly_the_registers_capstone_finds():
    """No word is left over. Capstone reads it, or reads it without its reserved
    fields, or the manual has what it writes."""
    words = set(capstone_writes.every_word())
    checked, undecoded, unknown = _coverage(words)
    assert unknown == _not_on_the_ppu()
    reserved, how, unverified = _reserved(), {"reserved fields": set(), "manual": set()}, {}
    for word in sorted(undecoded):
        way, names = _settle(word, reserved)
        if way is None:
            unverified[hex(word)] = ppc.decode(word).mnemonic
        else:
            assert _names(ppc.writes(ppc.decode(word))) == names, (hex(word), way)
            how[way].add(word)
    assert unverified == {}
    assert (len(words), len(checked)) == (101588, COUNTS[0])
    assert (len(how["reserved fields"]), len(how["manual"])) == COUNTS[1:]
    assert checked | undecoded == {w for w in words if ppc._what_it_writes(w) is not None}
    assert {_key(w) for w in undecoded} >= reserved.keys()  # no row that checks nothing


# Read by Capstone, read without the reserved fields, taken from the manual.
COUNTS = (24390, 7896, 216)


def test_an_update_form_with_ra_0_leaves_r0_unknown():
    """An invalid form, but Book I (page 37) and Ghidra's p-code both write RA in it."""
    for word in (_d(33, 5, 0, 4), _d(37, 5, 0, 4), _d(49, 1, 0, 4), _x(55, 5, 0, 12), _x(183, 5, 0, 12)):
        assert 0 in ppc.writes(ppc.decode(word)).gpr, hex(word)
        _, an = _walk([S.lis(0, DATA >> 16), word, S.mr(9, 0), S.lwz(6, 9, 0x40), S.BLR])
        assert _targets(an, CODE + 12) == set(), hex(word)


def test_a_fixed_one_bit_is_part_of_the_instruction():
    """Book II, page 25: bit 31 of stwcx. and stdcx. is a 1, and Book I, page 26: bit 30
    of sc is. With a 0 there the PPU has no such instruction."""
    for word in (_x(150, 9, 10, 12), _x(214, 9, 10, 12)):
        assert ppc.on_the_ppu(ppc.decode(word | 1)) and not ppc.on_the_ppu(ppc.decode(word))
        assert _names(ppc.writes(ppc.decode(word | 1))) == {"cr0"}
        assert {9, 10} <= ppc.writes(ppc.decode(word)).gpr  # unknown, so nothing is kept
    for word in (0x44000000, 0x44000001):
        assert not ppc.on_the_ppu(ppc.decode(word))
    assert ppc.on_the_ppu(ppc.decode(S.SC)) and ppc.writes(ppc.decode(S.SC)) == ppc.Writes()


def test_an_instruction_the_table_does_not_have_counts_as_a_write():
    w = ppc.writes(ppc.decode(_x(15, 9, 10, 12)))  # isel, years newer
    assert {9, 10} <= w.gpr and w.cr == set(range(8)) and "ctr" in w.special


# -- every part that tracks registers, on every instruction of the table -------

# No two registers hold the same value, and none points at mapped memory.
POISON = {r: 0x70000000 + 0x01234567 * r for r in range(32)}


def _table_words():
    """Every word of the PPU's that is no branch, with the general registers that
    Capstone says it writes. Asks nothing of CellScope."""
    newer = _not_on_the_ppu()
    for word in capstone_writes.every_word():
        if word >> 26 in (16, 18) or (word >> 26 == 19 and (word >> 1) & 1023 in (16, 528)):
            continue
        got = capstone_writes.writes(word)
        if got is not None and got[0].rstrip(".") not in newer:
            yield word, {int(n[1:]) for n in got[1] if n[0] == "r"}


def test_both_register_walks_change_those_registers_and_no_other():
    space, an = _walk([S.BLR])
    fn, calls = an.functions[CODE], CallSiteScanner(space, an)
    an._cur_toc = calls._cur_toc = None
    wrong = {}
    for word, written in _table_words():
        ins = ppc.decode(word, CODE)
        for who, step in (("code walk", lambda r: an._apply(ins, r, fn)),
                          ("call arguments", lambda r: calls._step(ins, r))):
            regs = RegisterFile(POISON)
            step(regs)
            changed = {r for r in range(32) if regs.get(r) != POISON[r]}
            if word == ppc.SC:
                written = ppc.flow_writes(ins).gpr
                assert changed == written == {0, *range(3, 13)}, who
            if changed - written:
                wrong[who, "extra", ins.mnemonic] = hex(word)
            # One that was written may hold the same value again (mr r9, r9, or a
            # displacement of 0), so a kept one is only wrong if it cannot.
            same = {ins.ra} if ins.imm == 0 else set()
            if written - changed - same - {ins.rt if ins.rt == ins.ra else None}:
                wrong[who, "missed", ins.mnemonic] = hex(word)
    assert wrong == {}


def test_the_syscall_search_and_the_hook_check_go_by_it_too():
    space = _space([S.BLR])
    wrong = {}
    for word, _ in _table_words():
        # The same instruction with each field that could name a register at 11, then 12.
        for reg in (11, 12):
            for shift in (21, 16):
                w = word & ~(31 << shift) | reg << shift
                got = capstone_writes.writes(w)
                if got is None or w >> 26 == 31 and (w >> 1) & 0x3FF in (339, 467, 144, 371):
                    continue
                truth = f"r{reg}" in got[1]
                if reg == 11 and _writes_r11(ppc.decode(w)) != truth:
                    wrong["r11", got[0]] = hex(w)
    assert wrong == {}
    for word, hit in ((_d(46, 10, 3, 0), True), (_d(49, 1, 12, 4), True), (_d(46, 13, 3, 0), False)):
        space, an = _walk([word, S.NOP, S.NOP, S.NOP, S.li(3, 0), S.BLR])
        reasons = assess_patch_site(space, an, CODE, 4).reasons
        assert any("r12" in r for r in reasons) == hit, hex(word)


def test_a_hook_over_a_word_that_is_no_instruction_says_so():
    space, an = _walk([V.cmplwi(7, 3, 1), 0x14, S.NOP, S.NOP, S.li(3, 0), S.BLR])
    out = assess_patch_site(space, an, CODE, 4)
    assert out.verdict == "needs-care"
    assert [r for r in out.reasons if r.startswith("+")] == ["+4: not a PPU instruction, so it may be data"]


def test_struct_offsets_and_signatures_end_with_a_multiple_load():
    for word in (_d(46, 31, 4, 0), _d(46, 29, 4, 0), _x(597, 30, 4, 8)):
        space, an = _walk([S.mr(31, 3), word, S.lwz(5, 31, 0x10), S.BLR])
        got = StructRecoverer(space, an).recover("s", [(CODE, 3)])
        assert [a.offset for a in got.accesses] == [], hex(word)
        words = [S.lis(31, DATA >> 16), word, S.addi(31, 31, 0x40), S.BLR]
        code = b"".join(struct.pack(">I", w) for w in words)
        assert sigs.classify_instructions(ppc.decode_stream(code, CODE)) == [False, True, True, True]


def test_code_walk_reads_r11_before_sc():
    for update, number in ((S.NOP, 801), (_d(33, 3, 11, 8), 809)):
        an = CodeAnalyzer(_space([S.li(11, 801), update, S.SC, S.BLR]))
        fn = an.analyze_function(CODE)
        assert fn.syscall_sites == {CODE + 8: number}
        assert fn.syscall == number


def test_two_syscalls_cannot_share_one_load_of_r11():
    from cellscope.ps3.syscalls import find_syscalls

    words = [S.li(11, 801), S.SC, S.NOP, S.SC, S.BLR]
    an = CodeAnalyzer(_space(words))
    fn = an.analyze_function(CODE, source="test")
    expected = {CODE + 4: 801, CODE + 12: None}
    assert fn.syscall_sites == expected
    assert _writes_r11(ppc.decode(S.SC))
    assert {s.addr: s.number for s in find_syscalls(an)} == expected


def test_losing_one_encoding_fails_even_if_its_opcode_still_decodes():
    from unittest.mock import patch

    import pytest

    lost = _d(14, 9, 10, 12 << 11)
    decode = capstone_writes.writes

    def missing(word):
        return None if word == lost else decode(word)

    with patch.object(capstone_writes, "writes", missing):
        with pytest.raises(AssertionError):
            test_the_table_has_exactly_the_registers_capstone_finds()
