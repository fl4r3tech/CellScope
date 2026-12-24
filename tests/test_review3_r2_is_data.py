"""An r2 is the address of data, never of code (R3-9).

A small program's r2 is past the end of everything mapped, so the address 0x8000
before it is looked at instead. Anything mapped there was good enough, code
included.
"""

import struct

from cellscope.elf.elffile import ElfFile
from cellscope.ps3.opd import OpdTable, entry_code_outside_table, resolve_toc_base

from test_toc_past_the_end import (
    DATA, TEXT, _analyze, _corpus_program, _elf, _psl1ght, _sections, _sony, _text, _toc)


def _with_r2(value, sections=True):
    """The PSL1GHT program, with *value* in place of every r2."""
    good, toc = _psl1ght(sections=sections)
    return good.replace(struct.pack(">Q", toc), struct.pack(">Q", value)).replace(
        struct.pack(">I", toc), struct.pack(">I", value))


def test_descriptors_whose_toc_would_start_in_code_are_rejected():
    for sections in (True, False):
        for r2 in (TEXT + 0x8000, TEXT + 0x8100):  # the review's case, and inside a function
            pm = _analyze(_with_r2(r2, sections))
            assert len(pm.opd) == 0 and r2 not in (pm.toc_base, pm.opd.toc_base)


def test_descriptors_whose_r2_is_in_code_are_rejected():
    for sections in (True, False):
        for r2 in (TEXT, TEXT + 0x40):
            pm = _analyze(_with_r2(r2, sections))
            assert len(pm.opd) == 0 and r2 not in (pm.toc_base, pm.opd.toc_base)


def test_no_other_source_of_r2_may_name_code_either():
    data, toc = _sony(sections=False)
    elf = ElfFile(data)
    for bad in (TEXT, TEXT + 0x8000):
        # The module information, for a PRX.
        assert resolve_toc_base(elf, OpdTable(), bad)[0] == toc
        # The entry point's own descriptor, with no table.
        one = _elf([(TEXT, _text(), 5), (DATA, struct.pack(">II", TEXT, bad) + bytes(64), 6)],
                   [], DATA)
        assert _toc(one) == (None, "no evidence", 0.0)
        if bad != TEXT:  # the code address twice is PSL1GHT's form, and names no r2
            assert entry_code_outside_table(ElfFile(one).address_space, DATA) is None
    # A section called .toc that is in the code.
    named = _elf([(TEXT, _text(), 5), (DATA, bytes(64), 6)], [(".toc", TEXT, 0x100)], 0)
    assert _toc(named) == (None, "no evidence", 0.0)


def test_an_entry_descriptor_with_an_r2_past_the_end_is_still_believed():
    one = _elf([(TEXT, _text(), 5), (DATA, struct.pack(">II", TEXT, DATA + 0x8000) + bytes(64), 6)],
               [], DATA)
    assert _toc(one)[0] == DATA + 0x8000


def test_a_section_flag_does_not_make_data_executable():
    # GNU ld marks .opd executable, in a data segment. This r2 less 0x8000 is in .opd.
    data = _corpus_program("psl1ght-sys-threadtest")
    opd_at, _, opd_size = _sections(data)[".opd"]
    space = ElfFile(data).address_space
    assert opd_at < 0x4AA00 - 0x8000 < opd_at + opd_size
    assert space.region_for(opd_at).name == ".opd" and not space.is_executable(opd_at)
    # In a code segment a section can still say that a part is data.
    assert space.is_executable(0x10230) and not space.is_executable(0x2D738)
