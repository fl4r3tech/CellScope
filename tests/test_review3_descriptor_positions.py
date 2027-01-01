"""The entry point's descriptor outside the table (R3-10), and anywhere in a table
that has no section to mark it (R3-11)."""

import struct

from test_entry_descriptor import (
    CODES as FIVE, OPD, OTHER, START, TOC, _elf as _five, _entry_slot, _slot,
    _without_sections)
from test_toc_past_the_end import (
    CODES, DATA, ENTRY_AT, TEXT, _analyze, _elf, _psl1ght, _text)


def _read(elf):
    return _analyze(elf), _analyze(_without_sections(elf))


# -- R3-10: {code, r2} at e_entry, away from the table


def _with_entry(first, second, sections=True):
    good = struct.pack(">II", CODES[0], CODES[0]) + bytes(16)
    data, toc = _psl1ght(sections=sections)
    assert data.count(good) == 1
    return data.replace(good, struct.pack(">II", first, second or toc) + bytes(16)), toc


def test_an_entry_descriptor_with_the_r2_of_the_table_is_believed():
    for sections in (True, False):
        data, toc = _with_entry(CODES[3], None, sections)
        pm = _analyze(data)
        assert pm.entry_point == CODES[3]
        assert pm.toc_base == toc and len(pm.opd) == len(CODES)


def _two_tocs(entry_toc, codes=CODES, sections=True):
    """8-byte descriptors, 12 with one r2 and the rest with another, and an entry
    descriptor of its own for the last function, which has none in the table."""
    first, second = DATA + 0x8000, DATA + 0x8400
    opd = b"".join(struct.pack(">II", c, first if i < 12 else second)
                   for i, c in enumerate(codes[:-1]))
    data = opd.ljust(0x400, b"\0") + bytes(0x9000)
    entry = struct.pack(">II", codes[-1], {1: first, 2: second}.get(entry_toc, entry_toc))
    names = [(".opd", DATA, len(opd))] if sections else []
    return _elf([(TEXT, _text(), 5), (DATA, data, 6), (ENTRY_AT, entry + bytes(16), 6)],
                names, ENTRY_AT), {1: first, 2: second}.get(entry_toc)


def test_the_entry_function_gets_the_r2_its_own_descriptor_gives():
    for sections in (True, False):
        for group in (1, 2):
            data, toc = _two_tocs(group, sections=sections)
            pm = _analyze(data)
            start = pm.analyzer.functions[CODES[-1]]
            assert pm.entry_point == CODES[-1]
            assert (start.toc, start.toc_from) == (toc, "descriptor"), (sections, group)
            assert pm.toc_base == DATA + 0x8000


def test_an_r2_that_no_descriptor_uses_is_still_refused():
    for bad in (DATA, DATA + 0x8200, TEXT + 0x8000, 0x00F00000):
        pm = _analyze(_two_tocs(bad)[0])
        assert pm.entry_point == ENTRY_AT, hex(bad)


# -- R3-11: the same table with and without sections


def _table(at, slot=None):
    """Five descriptors, the entry point's own at position *at*."""
    slots = [_slot(c) for c in FIVE[:4]]
    slots.insert(at, slot or _entry_slot())
    return _five(*slots, entry=OPD + 24 * at)


def test_the_entry_descriptor_can_be_anywhere_without_a_section_table():
    for at in range(5):
        for pm in _read(_table(at)):
            assert (pm.opd.start, pm.opd.end) == (OPD, OPD + 24 * 5), at
            assert sorted(e.code for e in pm.opd.entries) == FIVE, at
            assert pm.entry_point == START and pm.toc_base == TOC
            assert {s.number: s.function for s in pm.syscalls} == {
                801 + i: c for i, c in enumerate(FIVE)}
            assert not [w for w in pm.warnings if "failed validation" in w]


def test_a_bad_entry_descriptor_costs_no_other_descriptor():
    for at in range(5):
        for pm in _read(_table(at, _entry_slot(toc=OTHER))):
            assert sorted(e.code for e in pm.opd.entries) == FIVE[:4], at
            assert pm.entry_point == OPD + 24 * at
            assert len([w for w in pm.warnings if "failed validation" in w]) == 1


def test_another_slot_that_is_no_descriptor_does_not_end_the_table():
    good = [_slot(c) for c in FIVE[:4]]
    for what, odd, warned in (("padding", bytes(24), 0), ("bad", _slot(0x00F00000), 1)):
        slots = good[:2] + [odd] + good[2:]
        for entry in (OPD, OPD + 24 * 4):
            for pm in _read(_five(*slots, entry=entry)):
                assert [e.code for e in pm.opd.entries] == FIVE[:4], what
                assert len([w for w in pm.warnings if "failed validation" in w]) == warned


def test_the_table_still_ends_where_the_descriptors_end():
    # Behind the table: two odd slots, then a pair that names an r2 nobody uses.
    slots = [_slot(c) for c in FIVE[:4]]
    for tail in ([bytes(24)] * 2 + [_slot(START)], [bytes(24), _slot(START, OTHER)]):
        pm = _analyze(_without_sections(_five(*slots, *tail, entry=OPD)))
        assert pm.opd.end == OPD + 24 * 4 and len(pm.opd) == 4


def test_a_table_found_by_the_scan_is_read_to_both_ends():
    # The entry point is elsewhere, and one bad slot cuts the table into 3 and 17.
    data, toc = _psl1ght(sections=False)
    third = struct.pack(">QQII", CODES[3], toc, CODES[3], toc)
    assert data.count(third) == 1
    pm = _analyze(data.replace(third, struct.pack(">QQII", 0x00F00000, toc, 0, toc)))
    assert [e.code for e in pm.opd.entries] == CODES[:3] + CODES[4:]
