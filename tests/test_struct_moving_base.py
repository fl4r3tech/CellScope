"""``struct`` after a load or store that also moves its base register.

``lwzu r0, 4(r3)`` reads ``r3 + 4`` and leaves that address in ``r3``. The walk
kept the old offset, so every field read through ``r3`` from there on was given
4 bytes too low.
"""

import struct as pystruct

from cellscope.analysis.structs import StructRecoverer
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region

import synthetic as S

F = 0x00100000


def _op(op, rt, ra, imm):
    return (op << 26) | (rt << 21) | (ra << 16) | (imm & 0xFFFF)


def _x(xo, rt, ra, rb):
    return (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1)


def _recover(words, reg=3, via=None):
    data = b"".join(pystruct.pack(">I", w & 0xFFFFFFFF) for w in list(words) + [S.BLR])
    data = data.ljust(0x400, b"\0")
    space = AddressSpace(data, [
        Region(vaddr=F, memsz=len(data), offset=0, filesz=len(data), flags=5, name=".text")])
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(F, "", "test")])
    assert F in an.functions
    return StructRecoverer(space, an).recover("s", [(F, reg)], via_field=via)


def _offsets(words, **kw):
    return [a.offset for a in _recover(words, **kw).accesses]


LWZU, STWU, LFSU = 33, 37, 49


def test_the_base_moves_with_every_update_form():
    # Each reads or writes +8 and then +0xC of the struct.
    then = S.lwz(5, 3, 4)
    assert _offsets([_op(LWZU, 0, 3, 8), then]) == [8, 0xC]
    assert _offsets([_op(STWU, 0, 3, 8), then]) == [8, 0xC]
    assert _offsets([_op(LFSU, 3, 3, 8), then]) == [8, 0xC]  # f3, not r3
    assert _offsets([S.ld(0, 3, 8) | 1, then]) == [8, 0xC]  # ldu
    assert _offsets([S.std(0, 3, 8) | 1, then]) == [8, 0xC]  # stdu


def test_a_base_moved_by_an_unknown_amount_is_dropped():
    # lwzux r0, r3, r4 and stfsux f0, r3, r4: nothing after them has an offset.
    for xo in (55, 695):
        assert _offsets([S.lwz(6, 3, 0x10), _x(xo, 0, 3, 4), S.lwz(5, 3, 4)]) == [0x10]


def test_a_store_does_not_write_the_register_it_stores():
    # stwx r3, r5, r6 stores the pointer. r3 still holds it.
    assert _offsets([_x(151, 3, 5, 6), S.lwz(5, 3, 4)]) == [4]


def test_the_copy_of_a_moved_base_has_its_offset():
    words = [_op(LWZU, 0, 3, 8), S.mr(9, 3), S.addi(10, 3, 0x20), S.lwz(5, 9, 0), S.lwz(5, 10, 0)]
    assert _offsets(words) == [8, 8, 0x28]


def test_a_saved_register_moved_in_a_loop_has_no_offset_after_it():
    # for (...) p++; p->x: how far p went depends on the count.
    for step in (_op(LWZU, 0, 31, 4), S.addi(31, 31, 4)):
        loop = F + 4
        words = [S.mr(31, 3), step, S.cmpwi(0, 0)]
        words += [S.bne(F + 4 * len(words), loop), S.lwz(5, 31, 0x10)]
        assert 0x14 not in _offsets(words) and 0x10 not in _offsets(words)


def test_a_saved_register_moved_on_one_path_only_has_no_offset_where_they_meet():
    words = [S.mr(31, 3), S.cmpwi(4, 0), S.bne(F + 8, F + 16), _op(LWZU, 0, 31, 4),
             S.lwz(5, 31, 0x10)]
    assert _offsets(words) == [4]


def test_the_first_round_of_a_loop_still_counts():
    # The fields of the first element are real fields.
    words = [S.mr(31, 3), S.lwz(5, 31, 8), S.lwz(6, 31, 0xC), S.addi(31, 31, 0x20), S.cmpwi(5, 0)]
    words.append(S.bne(F + 4 * len(words), F + 4))
    assert _offsets(words) == [8, 0xC]


def test_a_pointer_field_is_followed_from_the_moved_base():
    # The pointer is at +0xC: lwzu leaves r3 at +8, then it is read at 4(r3).
    words = [_op(LWZU, 0, 3, 8), S.lwz(9, 3, 4), S.lwz(5, 9, 0x30)]
    assert _offsets(words, via=0xC) == [0x30]
    assert _offsets(words, via=4) == []
    # lfs f9 at that offset loads a float. r9 is no pointer to anything.
    assert _offsets([_op(48, 9, 3, 0xC), S.lwz(5, 9, 0x30)], via=0xC) == []
    # lwz r3, 0xC(r3) replaces the parent, so 0xC(r3) is the child's field now.
    assert _offsets([S.lwz(3, 3, 0xC), S.lwz(5, 3, 0xC), S.lwz(6, 5, 0)], via=0xC) == [0xC]
