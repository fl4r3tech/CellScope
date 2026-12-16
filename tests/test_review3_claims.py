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
    said = [(name, line.strip()) for name, text in parts.items() for line in text.splitlines()
            if re.search(r"\b(all|every)\b", line, re.I)]
    assert said == []
    for name in parts:  # and it says what the syscall counts were measured on
        assert re.search(r"\b24\s+(programs|binaries)\b", parts[name]), name
        assert "1,442" in parts[name] and "1,440" in parts[name], name
