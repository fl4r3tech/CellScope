"""Finding R2-8 of the second review: the table walk stops after a fixed number
of steps, and has to say what it did not read."""

from test_review_library_tables import BASE, _libent, _space, _words

from cellscope.ps3.libraries import parse_libraries

STEPS = 8192  # libraries.MAX_WALK_STEPS, written out so a change here is noticed
FAR = BASE + 0x100
SIZE = 0x20000


def _walk_exports(filler, gap):
    """Exports of a table with *gap* bytes of *filler* and then one good entry."""
    name, tables = BASE + 0x10, BASE + 0x40
    good = _libent(0x1C, 1, 1, 0, name, tables, tables + 8)
    end = FAR + gap + len(good)
    space = _space({
        name: b"myLib\0",
        tables: _words(0x11111111), tables + 8: _words(BASE + 0x80),
        FAR: (filler * (gap // len(filler)))[:gap],
        FAR + gap: good,
    }, [(BASE, SIZE, SIZE)])
    return parse_libraries(space, (0, 0), (FAR, end)), end


def test_a_walk_that_hits_its_limit_reports_what_it_did_not_read():
    for filler in (b"\x01\x02\x03\x04", b"\0\0\0\0"):
        found, end = _walk_exports(filler, 4 * STEPS + 0x40)
        assert found.exports == []
        stop = FAR + 4 * STEPS
        last = found.warnings[-1]
        assert "not read" in last and f"0x{stop:X}" in last and f"0x{end:X}" in last, found.warnings


def test_a_walk_that_just_fits_reads_the_last_entry_and_reports_no_limit():
    found, _ = _walk_exports(b"\x01\x02\x03\x04", 4 * (STEPS - 1))
    assert [h.name for h in found.exports] == ["myLib"]
    assert not any("not read" in w for w in found.warnings)
