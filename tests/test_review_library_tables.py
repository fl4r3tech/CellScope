"""Review findings for PR #4, chunk 2: library tables and entry sizes.

Each test here reproduced a review finding on the branch head before the fix
(see docs/REVIEW_FINDINGS.md) and stays as its regression test.
"""

import struct

from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.libraries import parse_libraries

BASE = 0x10000
SIZE = 0x1000
NAME = BASE + 0x800
TABLES = BASE + 0x900


def _words(*ws):
    return b"".join(struct.pack(">I", w) for w in ws)


def _libent(size, attr, nfunc, nvar, name, nids, addrs, ntls=0):
    head = struct.pack(">BBHHHHHBBBB", size, 0, 1, attr, nfunc, nvar, ntls, 0, 0, 0, 0)
    return head + struct.pack(">III", name, nids, addrs) + bytes(size - 0x1C)


def _space(blobs, regions=None):
    """One file-backed region at BASE unless *regions* says otherwise.

    *regions* is a list of ``(vaddr, memsz, filesz)``; each region's bytes sit
    at file offset ``vaddr - BASE`` of one buffer.
    """
    regions = regions or [(BASE, SIZE, SIZE)]
    top = max(v + m for v, m, _ in regions)
    buf = bytearray(top - BASE)
    for addr, data in blobs.items():
        buf[addr - BASE: addr - BASE + len(data)] = data
    return AddressSpace(bytes(buf), [
        Region(vaddr=v, memsz=m, offset=v - BASE, filesz=f, flags=4 | 2, name=f".r{i}")
        for i, (v, m, f) in enumerate(regions)
    ])


# Finding A9: a table must be readable at every word, not only at its ends.

def test_a9_an_export_table_over_an_unmapped_gap_is_rejected():
    # Two regions with a gap of 0x10 bytes. The NID table starts 8 bytes before
    # the gap and its last word lands in the second region: both ends mapped.
    gap = BASE + 0xA00
    nids = gap - 8
    ent = BASE + 0x100
    regions = [(BASE, 0xA00, 0xA00), (gap + 0x10, 0x5F0, 0x5F0)]
    space = _space({
        ent: _libent(0x1C, 0x0001, 7, 0, NAME, nids, TABLES),
        NAME: b"myLib\0",
        nids: _words(1, 2),
        gap + 0x10: _words(3, 4, 5),
        TABLES: _words(*[BASE + 0x400 + 4 * i for i in range(7)]),
    }, regions)
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert t.exported_symbols == []
    assert any("export nid table" in w and "unreadable" in w for w in t.warnings)


def test_a9_an_export_table_into_zero_filled_memory_is_rejected():
    # One region whose last 0x100 bytes are memory only (past filesz, like .bss).
    ent = BASE + 0x100
    addrs = BASE + 0xEF8  # two words in the file, the rest past filesz
    space = _space({
        ent: _libent(0x1C, 0x0001, 4, 0, NAME, TABLES, addrs),
        NAME: b"myLib\0",
        TABLES: _words(1, 2, 3, 4),
        addrs: _words(BASE + 0x400, BASE + 0x404),
    }, [(BASE, SIZE, 0xF00)])
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert t.exported_symbols == []
    assert any("export addr table" in w and "unreadable" in w for w in t.warnings)


def test_a9_a_whole_readable_table_still_passes():
    ent = BASE + 0x100
    space = _space({
        ent: _libent(0x1C, 0x0001, 2, 0, NAME, TABLES, TABLES + 0x10),
        NAME: b"myLib\0",
        TABLES: _words(1, 2),
        TABLES + 0x10: _words(BASE + 0x400, BASE + 0x404),
    })
    t = parse_libraries(space, (0, 0), (ent, ent + 0x1C))
    assert [s.nid for s in t.exported_symbols] == [1, 2]
    assert not t.warnings
