"""Finding R2-9 of the second review: ``compare_imports.py`` matches entries one
by one, not by NID, and fails on anything CellScope leaves out, adds or describes
differently."""

from test_review_nid_checks import _run_compare

COPY = "import copy; "


def _fails(change, key):
    code, result, _ = _run_compare(change=change)
    assert code == 1, result
    assert result["names that do not hash"] == [], result
    return result[key]


def test_a_missing_entry_and_a_duplicate_with_its_nid_do_not_cancel():
    # Entry 1 is gone. In its place stands a second entry 0 with entry 1's NID.
    change = COPY + ("gone = syms.pop(1); twin = copy.copy(syms[0]); "
                     "twin.nid, twin.name = gone.nid, gone.name; syms.append(twin)")
    code, result, _ = _run_compare(change=change)
    assert code == 1, result
    assert len(result["left out by CellScope"]) == 1
    assert len(result["with no entry of their own"]) == 1


def test_an_entry_listed_twice_is_reported():
    assert len(_fails(COPY + "syms.append(copy.copy(syms[0]))", "with no entry of their own")) == 1


def test_the_name_of_an_extra_entry_is_hashed_too():
    change = COPY + ("extra = copy.copy(syms[0]); extra.name = 'notTheName'; "
                     "extra.table_addr = 0; syms.insert(0, extra)")
    code, result, _ = _run_compare(change=change)
    assert code == 1
    # With a list by NID the good name was the one taken, and this one went unread.
    assert [b[2] for b in result["names that do not hash"]] == ["notTheName"]


def test_a_wrong_library_or_kind_is_reported():
    for change in ("syms[0].library = 'otherLib'", "syms[0].kind = 'var'"):
        assert len(_fails(change, "described differently")) == 1, change


def test_an_import_listed_as_an_export_is_reported():
    change = "s = next(x for x in syms if x.is_import); s.is_import = False"
    assert len(_fails(change, "left out by CellScope")) == 1


def test_an_unchanged_list_passes():
    code, result, total = _run_compare()
    assert code == 0 and result["entries"] == total
    for key in ("left out by CellScope", "described differently", "with no entry of their own"):
        assert result[key] == []
