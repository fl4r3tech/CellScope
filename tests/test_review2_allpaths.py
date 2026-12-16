"""Findings R2-5 and R2-6 of the second review: what ``allpaths.py`` may say
about a path it cannot read, and what its agreement with CellScope shows."""
import ast
import os
import struct
import subprocess
import sys
import tempfile

import synthetic as S
from test_review_syscalls import BASE, _allpaths, _words_reader

F = BASE + 0x100
DATA = 0x00000000  # Capstone decodes no instruction here
SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "tools", "verification", "allpaths.py")


def _check(words, at, reader=None):
    ap = _allpaths()
    return ap.check(reader or _words_reader(F, words), F, F + 4 * len(words), F + 4 * at, False)


def _settled(result):
    found, bad = result
    return len(found) == 1 and not bad


# li; cmpwi; bne to the sc; a word that falls into the sc; sc; blr
def _two_ways_in(word):
    return [S.li(11, 801), S.cmpwi(3, 0), S.bne(F + 8, F + 16), word, S.SC, S.BLR]


# R2-5: a way in that cannot be decoded is reported, not left out.
def test_an_undecodable_word_before_the_sc_is_a_failed_path():
    assert _allpaths().insn(DATA, F) is None
    found, bad = _check(_two_ways_in(DATA), 4)
    assert found == {801} and any("undecodable" in b and hex(F + 12) in b for b in bad)
    assert _settled(_check(_two_ways_in(S.NOP), 4))


def test_a_word_missing_from_the_file_is_a_failed_path():
    words = _two_ways_in(S.NOP)
    table = {F + 4 * i: w for i, w in enumerate(words) if i != 3}
    found, bad = _check(words, 4, table.get)
    assert any("no word" in b and hex(F + 12) in b for b in bad)


def test_an_undecodable_word_further_back_is_a_failed_path():
    words = [S.li(11, 801), S.cmpwi(3, 0), S.bne(F + 8, F + 16), DATA, S.NOP, S.SC, S.BLR]
    assert not _settled(_check(words, 5))


# R2-5: the address has to hold an sc.
def test_an_address_that_is_not_an_sc_gets_no_verdict():
    for word in (S.NOP, 0x44000022, DATA):
        found, bad = _check([S.li(11, 801), word, S.BLR], 1)
        assert found == set() and "not an sc" in bad[0], hex(word)


# Seen while checking R2-5: Capstone does not mark ba and bca as relative
# branches, and the script then had no target for them.
def test_an_absolute_branch_into_the_sc_is_a_way_in():
    f = 0x10100  # an absolute target has to fit the branch
    for branch in (S._u32((18 << 26) | (f + 4) | 2),                         # ba
                   S._u32((16 << 26) | (4 << 21) | (2 << 16) | 0x104 | 2)):  # bca
        base = f if branch >> 26 == 18 else 0x100
        words = [S.li(11, 801), S.SC, S.li(11, 802), branch, S.BLR]
        found, bad = _allpaths().check(_words_reader(base, words), base, base + 20, base + 4, False)
        assert found == {801, 802}, hex(branch)


def test_every_direct_branch_form_decodes_and_has_its_target():
    ap = _allpaths()
    forms = [(16 << 26) | (bo << 21) | (bi << 16) for bo in range(32) for bi in range(32)]
    for word in forms + [18 << 26]:
        for aa in (0, 2):
            for link in (0, 1):
                for disp in (0x100, -0x100):
                    field = disp & (0xFFFC if word >> 26 == 16 else 0x3FFFFFC)
                    got = ap.insn(S._u32(word | field | aa | link), F)
                    assert got is not None and got[2] == ((disp if aa else F + disp) & 0xFFFFFFFF)
                    assert got[3] == bool(link)


def _run(words, addresses):
    """The script as a user runs it, with CellScope not importable (-I, a bare folder)."""
    off = 0x1000
    head = b"\x7fELF" + bytes([2, 2, 1, 0]) + bytes(8)
    head += struct.pack(">HHIQQQIHHHHHH", 2, 21, 1, F, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    code = b"".join(struct.pack(">I", w) for w in words)
    head += struct.pack(">IIQQQQQQ", 1, 5, off, F, F, len(code), len(code), 0x1000)
    with tempfile.TemporaryDirectory() as tmp:
        elf, state = os.path.join(tmp, "a.elf"), os.path.join(tmp, "state.tsv")
        with open(elf, "wb") as fh:
            fh.write(head.ljust(off, b"\0") + code)
        with open(state, "w") as fh:
            fh.write("fn\t%x\n" % F)
        got = subprocess.run([sys.executable, "-I", SCRIPT, elf, state] + addresses,
                             cwd=tmp, capture_output=True, text=True)
    return got.returncode, got.stdout + got.stderr


def test_the_command_fails_on_an_address_that_is_not_an_sc():
    words = [S.li(11, 801), S.SC, S.BLR]
    code, out = _run(words, [hex(F + 4)])
    assert code == 0 and out.count("r11 = 801 on every path") == 2, out
    for bad in (F, F + 6, F - 4, F + 0x8000):
        code, out = _run(words, [hex(bad)])
        assert code == 1 and "not an sc" in out and "every path" not in out, out


# R2-6: what the script has of its own, and what it does not.
def test_the_script_imports_nothing_but_capstone_and_the_standard_library():
    with open(SCRIPT, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module.split(".")[0] if not node.level else ".")
        elif isinstance(node, ast.Name):
            assert node.id not in ("__import__", "exec", "eval"), node.id
    assert names == {"bisect", "struct", "sys", "capstone"}


def test_a_computed_jump_in_the_function_is_named_in_the_verdict():
    # The bctr could land on the sc with another r11. Neither tool follows it.
    words = [S.li(11, 801), S.SC, S.BLR, S.li(11, 802), 0x4E800420]
    code, out = _run(words, [hex(F + 4)])
    assert code == 0 and "1 computed jump" in out and hex(F + 16) in out, out
    code, out = _run(words[:3], [hex(F + 4)])
    assert "computed jump" not in out, out
