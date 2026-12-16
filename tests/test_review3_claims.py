"""Finding R3-16 of the third review: the release text says what was measured.

"Every" and "all" were disproved by one counterexample each, twice. A count and the
number of programs it comes from can be checked. This covers what the text says
CellScope does: the v0.6.2 changelog, the feature list in the README, and the
reply drafted for issue #3.
"""

import os
import re

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def _part(path, start, end):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as fh:
        text = fh.read()
    at = text.index(start)
    return text[at:text.index(end, at + len(start))]


def test_the_release_text_claims_no_more_than_was_counted():
    parts = {
        "changelog": _part(("CHANGELOG.md",), "## v0.6.2 ", "\n## "),
        "readme": _part(("README.md",), "## What it does", "\n## "),
        "reply": _part(("docs", "REVIEW_PACKET_issue3.md"), "## 6. The reply", "\n## "),
    }
    with open(os.path.join(ROOT, "docs", "REVIEW_FINDINGS.md"), encoding="utf-8") as fh:
        findings = fh.read()
    missing = _unsupported_numbers(parts["changelog"], findings)
    assert not missing, missing
    said = [(name, line.strip()) for name, text in parts.items() for line in text.splitlines()
            if re.search(r"\b(all|every)\b", line, re.I)]
    assert said == []
    for name in parts:  # and it says what the syscall counts were measured on
        assert re.search(r"\b24\s+(programs|binaries)\b", parts[name]), name
        assert "1,442" in parts[name] and "1,440" in parts[name], name


_NUMBER = re.compile(r"(?<!\w)(?:0x[0-9a-f]+|\d{1,3}(?:,\d{3})+|\d+)(?!\w)", re.I)


def _unsupported_numbers(text, findings):
    """Keep locations for each occurrence. Commas are optional in decimal counts."""
    def key(token):
        return token.lower().replace(",", "")

    evidence = {key(m.group()) for m in _NUMBER.finditer(findings)}
    return [(line_no, m.group(), line.strip())
            for line_no, line in enumerate(text.splitlines(), 1)
            for m in _NUMBER.finditer(line) if key(m.group()) not in evidence]


def test_number_check_rejects_unrelated_digits_and_substrings():
    evidence = "1,440 sites, 0x1C bytes, 13 functions, 0x284 and 29,227. See r12."
    assert not _unsupported_numbers("1440 sites and 0x1c bytes", evidence)
    bad = "1,441 sites and 0x28 bytes\n12 functions and 227 sites"
    assert [(n, t) for n, t, _ in _unsupported_numbers(bad, evidence)] == [
        (1, "1,441"), (1, "0x28"), (2, "12"), (2, "227")]


def test_release_check_rejects_an_unrecorded_count():
    from unittest.mock import patch

    import pytest

    original = _part

    def altered(path, start, end):
        text = original(path, start, end)
        if path == ("CHANGELOG.md",):
            text += "\nMeasured 9,876,543 accesses."
        return text

    with patch.dict(globals(), {"_part": altered}):
        with pytest.raises(AssertionError):
            test_the_release_text_claims_no_more_than_was_counted()
