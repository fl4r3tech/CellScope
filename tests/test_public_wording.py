"""Words that this project's own text does not use.

The list is kept as hashes, because this file is checked like every other one. A word
of four letters or more is also found inside a longer one, and a hyphen between two
letters does not hide it. File names are checked too.
"""

import hashlib
import os
import re
import subprocess

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# (length, start of the SHA-256 of the word in lower case)
WORDS = {
    (2, "32e83e92d45d71f6"),
    (3, "053ea4804ef1bb33"),
    (3, "487b91042c7cf27a"),
    (4, "add92b9cde2bdbf3"),
    (5, "9372c470eeadd5ec"),
    (6, "5d72436256ada538"),
    (6, "7d3194f79e645c42"),
    (6, "c857d09db23e6822"),
    (7, "3ea125d0bff386e6"),
    (7, "60965168ce762e94"),
    (9, "a39a7ffad4a3013f"),
    (9, "c70eca6b0f88f44d"),
    (9, "e0cb800a5ccda4cb"),
    (10, "6d92475719b10e26"),
}

# Names that other software chose, taken out of a line before it is checked.
ALLOWED_NAMES = (
    "ghidra.program.model",  # a Java package of Ghidra, which the scripts have to import
    "gemInit",  # a function of PSL1GHT's libgem, in the table of prototypes
    "precachemodel", "setmodel",  # script functions of a game engine, strings of synthetic.py
)
# Notices that have to be reproduced as they are: the license texts of other projects.
ALLOWED_FOLDER = "tests/corpus/licenses/"


def _hits(text, words, seen):
    """The words of ``text`` that are in ``words``. ``seen`` remembers the answers."""
    out = []
    text = text.lower()
    joined = re.sub(r"(?<=[a-z])-(?=[a-z])", "", text)
    for token in dict.fromkeys(re.findall("[a-z]+", text + " " + joined)):
        if token not in seen:
            seen[token] = any(
                (n, hashlib.sha256(token[k:k + n].encode()).hexdigest()[:16]) in words
                for n in {n for n, _ in words if n == len(token) or 4 <= n < len(token)}
                for k in range(len(token) - n + 1))
        if seen[token]:
            out.append(token)
    return out


def _tracked():
    got = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True)
    assert got.returncode == 0, "this test needs a git checkout: " + got.stderr.decode()
    return [p for p in got.stdout.decode("utf-8").split("\0") if p]


def _check(path, text, words, seen):
    out = [f"{path}: file name: {w}" for w in _hits(path, words, seen)]
    for n, line in enumerate(text.splitlines(), 1):
        for name in ALLOWED_NAMES:
            line = line.replace(name, "")
        out += [f"{path}:{n}: {w}" for w in _hits(line, words, seen)]
    return out


def test_no_tracked_file_uses_one_of_the_words():
    found, seen, read = [], {}, 0
    for path in _tracked():
        if path.startswith(ALLOWED_FOLDER) or not os.path.isfile(os.path.join(ROOT, path)):
            continue
        with open(os.path.join(ROOT, path), "rb") as fh:
            data = fh.read()
        if b"\0" in data:  # the two test programs: other people's code, held to a checksum
            data = b""
        found += _check(path, data.decode("utf-8"), WORDS, seen)
        read += bool(data)
    assert read > 100
    assert found == []


def test_the_check_finds_a_word_however_it_is_written():
    words = {(n, hashlib.sha256(w.encode()).hexdigest()[:16])
             for n, w in ((2, "qx"), (5, "zebra"))}
    bad = "A Zebra.\nzebras_too\nze-bra\nby QX, and\nqxy is another word\n"
    assert _check("docs/a.md", bad, words, {}) == [
        "docs/a.md:1: zebra", "docs/a.md:2: zebras", "docs/a.md:3: zebra", "docs/a.md:4: qx"]
    assert _check("docs/zebra.md", "", words, {}) == ["docs/zebra.md: file name: zebra"]
    # An allowed name is taken out, and nothing else on its line.
    line = ALLOWED_NAMES[0] + " and a zebra"
    assert _check("a.py", line, words, {}) == ["a.py:1: zebra"]
