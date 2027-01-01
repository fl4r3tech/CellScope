"""What turned up next to the findings of the fifth review while they were checked,
and the findings about the text."""
import os
import re

import synthetic as S
from cellscope.analysis import ppc


def _x(rs, ra, rb, xo, rc=0):
    return (31 << 26) | (rs << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def _md(rs, ra, sh, mb, xo):
    return ((30 << 26) | (rs << 21) | (ra << 16) | ((sh & 31) << 11) | ((mb & 31) << 6)
            | (mb & 32) | (xo << 2) | ((sh >> 5) << 1))


def _reads_its_own_address(between):
    """``bl 1f; blr; 1: mflr r30; bl far; <between>; blr``, asked about the first bl."""
    read = dict(enumerate([S.mflr(30), S.bl(12, 200)] + between + [S.BLR]))
    return ppc.loads_own_address(ppc.decode(S.bl(0, 8)), lambda a: read.get((a - 8) // 4))


def test_every_way_to_copy_the_return_address_keeps_the_call():
    lr = S.mtlr(0)
    for name, words in {
        "mulli 1": [(7 << 26) | (30 << 16) | 1, lr],
        "rldic": [_md(30, 0, 0, 32, 2), lr],
        "rldimi": [_md(30, 0, 0, 32, 3), lr],
        "rlwimi": [(20 << 26) | (30 << 21) | 62, lr],
        "signed word": [S.stw(30, 1, 48), (58 << 26) | (1 << 16) | 50, lr],
        "update store": [S.stdu(30, 1, -112), S.ld(0, 1, 0), lr],
        "and": [_x(30, 0, 30, 28), lr],
        "addic": [(12 << 26) | (30 << 16), lr],
        "addic.": [(13 << 26) | (30 << 16), lr],
        "rldicl 0, 0": [_md(30, 0, 0, 0, 0), lr],
        "clrldi 32": [_md(30, 0, 0, 32, 0), lr],
        "rldicr 0, 63": [_md(30, 0, 0, 63, 1), lr],
        "extsw": [_x(30, 0, 0, 986), lr],
        "rlwinm 0, 0, 31": [(21 << 26) | (30 << 21) | (31 << 1), lr],
        "a stack slot": [S.std(30, 1, 0x30), S.ld(0, 1, 0x30), lr],
        "its low word": [S.std(30, 1, 0x30), S.lwz(0, 1, 0x34), lr],
        "a slot under a new frame": [S.std(30, 1, -8), S.stdu(1, 1, -0x70), S.ld(0, 1, 0x68), lr],
    }.items():
        assert not _reads_its_own_address(words), name


def test_a_changed_address_is_no_copy():
    lr = S.mtlr(0)
    for name, words in {
        "byte overwrite": [S.std(30, 1, 48), S.li(29, 0), (38 << 26) | (29 << 21) | (1 << 16) | 55,
                           S.ld(0, 1, 48), lr],
        "moved SP": [S.std(30, 1, 48), S.stdu(29, 1, -112), S.ld(0, 1, 48), lr],
        "volatile": [S.mr(0, 30), S.bl(20, 200), lr],
        "partial insert": [_md(30, 0, 0, 33, 3), lr],
        "another register": [_x(30, 0, 29, 28), lr],
        "addic 4": [(12 << 26) | (30 << 16) | 4, lr],
        "a cut address": [_md(30, 0, 0, 33, 0), lr],
        "its upper word": [S.std(30, 1, 0x30), S.lwz(0, 1, 0x30), lr],
        "another slot": [S.std(30, 1, 0x30), S.ld(0, 1, 0x38), lr],
        "a slot with something new": [S.std(30, 1, 0x30), S.std(29, 1, 0x30),
                                      S.ld(0, 1, 0x30), lr],
    }.items():
        assert _reads_its_own_address(words), name


# The findings about the text: R5-2, R5-10 and R5-11.

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_roadmap_does_not_promise_what_v06_has():
    shipped, later = _read("ROADMAP.md").split("\n## Later\n")
    assert "## v0.6" in shipped and "**C++ class recovery.**" in later
    assert not re.search(r"\bwill\b|what comes next", shipped)
    assert not re.search(r"Next up are", _read("README.md"))


def test_the_text_says_where_capstone_is_corrected_and_that_addresses_are_worked_out():
    changelog = " ".join(_read("CHANGELOG.md").split())
    for text in (changelog, _read("docs", "VERIFICATION_v0.6.2.md")):
        assert "`tests/capstone_writes.py`" in text
    assert "another path loads or works out the address" in changelog


def test_the_totals_of_the_24_programs_are_the_same_in_every_text():
    verification = _read("docs", "VERIFICATION_v0.6.2.md")
    table = verification[verification.index("The 24 programs, measured again"):]
    rows = re.findall(r"(?m)^\| ([^|]+) \| ([\d,]+) \| (\d+) \| (\d+) \| (\d+) \| (.+) \|$", table)[:4]
    same, one, open_, wrong = (sum(int(r[k].replace(",", "")) for r in rows) for k in (1, 2, 3, 4))
    read = [tuple(map(int, r[5].split(" of "))) for r in rows if " of " in r[5]]
    tables = sum(n for _, n in read)
    unread = tables - sum(n for n, _ in read)
    assert (len(rows), same, one, open_, wrong, tables, unread) == (4, 163562, 253, 57, 0, 393, 59)
    findings = _read("docs", "REVIEW_FINDINGS.md").split("## Fifth review:")[1]
    assert f"{one} \"one path\", {open_} \"not settled\"" in findings
    assert f"{unread} tables unverified" in findings
    assert f"| Switch tables | {tables} |" in findings
    listed = table[table.index("| Program | Unverified tables |"):].split("\n\n")[0]
    assert sum(map(int, re.findall(r"\| (\d+) of \d+ \|", listed))) == unread
    assert f"The {open_} that are not settled and the {unread} tables" in verification
    changelog = " ".join(_read("CHANGELOG.md").split())
    assert f"{same:,} of {same + one + open_:,} references" in changelog
    assert f"{one} have more than one known address" in changelog
    assert f"For {open_} another path" in changelog
    assert f"{unread} of the {tables} switch tables" in changelog
    assert f"can't read {unread} of their switch tables" in _read("tools", "verification", "README.md")
