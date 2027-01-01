"""The entry point of a program whose entry descriptor is not in ``.opd``.

PSL1GHT keeps it in ``.rodata``. CellScope only looked in the descriptor table,
so it gave the address of the descriptor, which is data, as the entry point.
"""

import json
import struct

from cellscope.report.exporters import program_to_dict

from test_toc_past_the_end import CODES, DATA, ENTRY_AT, TEXT, _analyze, _elf, _psl1ght, _text
from test_symbols_on_descriptors import _corpus_path


def test_a_real_psl1ght_program_starts_at_its_start_code():
    pm = _analyze(_corpus_path("psl1ght-sys-threadtest"))
    # ``._start`` is the linker's own name for the code, ``_start`` its descriptor.
    where = {s.name: s.value for s in pm.symbols.symbols if s.name in ("_start", "._start")}
    assert pm.elf.header.e_entry == where["_start"]
    assert pm.entry_point == where["._start"] == 0x103F4
    assert pm.analyzer.functions[0x103F4].start == 0x103F4
    assert "0x000103F4  (descriptor 0x10000000)" in pm.report()
    doc = json.loads(json.dumps(program_to_dict(pm)))["file"]
    assert (doc["entry_code"], doc["entry_descriptor"]) == ("0x000103F4", "0x10000000")


def test_it_is_found_without_a_section_table_too():
    for sections in (True, False):
        pm = _analyze(_psl1ght(sections=sections)[0])
        assert pm.entry_point == CODES[0]


def _entry(first, second):
    """The PSL1GHT program with other words at e_entry."""
    good = struct.pack(">II", CODES[0], CODES[0]) + bytes(16)
    data, _ = _psl1ght()
    assert data.count(good) == 1
    return _analyze(data.replace(good, struct.pack(">II", first, second) + bytes(16)))


def test_no_code_address_is_made_up():
    for what, (first, second) in {
        "both words in data": (DATA, DATA),
        "both words nowhere": (0x00F00000, 0x00F00000),
        "not aligned": (CODES[0] + 2, CODES[0] + 2),
        "zero": (0, 0),
        "two code addresses that differ": (CODES[0], CODES[1]),
        "an r2 that no descriptor in the table vouches for": (CODES[0], DATA),
    }.items():
        assert _entry(first, second).entry_point == ENTRY_AT, what


def test_a_program_with_too_few_descriptors_for_a_table_still_has_an_entry_point():
    # One function, no section table: {code, r2} at e_entry is all there is.
    for second, want in ((DATA, TEXT), (0x00F00000, DATA + 0x10)):
        data = bytes(0x10) + struct.pack(">II", TEXT, second) + bytes(0x40)
        pm = _analyze(_elf([(TEXT, _text(), 5), (DATA, data, 6)], [], DATA + 0x10))
        assert len(pm.opd) == 0 and pm.entry_point == want
