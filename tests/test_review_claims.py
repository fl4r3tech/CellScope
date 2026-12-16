"""Regression tests for the outside review findings about what CellScope says.

The findings are listed in docs/REVIEW_FINDINGS.md. A claim about
Ps3GhidraScripts' history is held to tests/data/ps3ghidrascripts_history.tsv,
which tools/verification/history_audit.py writes from a clone of it.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PINNED = "ea29835"


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _flat(*parts):
    """A file as one line, so a sentence is found wherever it wraps."""
    return " ".join(_read(*parts).split())


def _claims():
    return _flat("docs", "PS3GHIDRASCRIPTS_CLAIMS.md")


def _history(kind):
    rows = [line.split("\t") for line in
            _read("tests", "data", "ps3ghidrascripts_history.tsv").splitlines()]
    return [r[1:] for r in rows if r[0] == kind]


# Finding A15: the NID file did change once, and the pinned commit has two dates.

def test_a15_the_claims_give_the_data_files_real_history():
    commits = _history("commit")
    nids = {c[3] for c in commits if c[3] != "none"}
    assert {n.split(":")[0] for n in nids} == {"9072", "9100"}
    claims = _claims()
    assert "are the same in every commit checked" not in claims
    first = next(c for c in commits if c[3].startswith("9100:"))
    assert first[0] == "54ab5e9" and "`54ab5e9`" in claims
    assert "9,072" in claims and "9,100" in claims


def test_a15_the_pinned_commit_is_given_both_dates():
    _, author, committed = next(c for c in _history("commit") if c[0] == PINNED)[:3]
    assert (author, committed) == ("2026-11-07", "2026-11-15")
    assert "written Nov 7, 2026, committed Nov 15, 2026" in _claims()


def _row(number, table):
    """Row *number* of the statements table or the tracker table."""
    text = _read("docs", "PS3GHIDRASCRIPTS_CLAIMS.md")
    start = {"statements": "## Statements about Ps3GhidraScripts",
             "tracker": "## The tracker, row by row"}[table]
    for line in text[text.index(start):].splitlines():
        if line.startswith(f"| {number} |"):
            return line
    raise AssertionError(f"no row {number} in {table}")


# Finding A16: issue titles cannot show how often something is the cause.

def test_a16_the_most_common_report_claim_is_unproven():
    verdict = _row(17, "statements").split(" | ")[3]
    assert verdict.strip() == "unproven"
    for table in ("statements", "tracker"):
        row = _row(17, table)
        assert "by issue titles" not in row and "by title count" not in row


# Finding A17: r2 comes from the first descriptor in an executable and from the
# module information in a PRX, and the tracker does hold TOC reports.

def test_a17_the_r2_row_separates_executables_from_prxs():
    note = _claims().split("Note on row 5:")[1].split("## Statements about CellScope")[0]
    assert "In an executable" in note and "In a PRX" in note
    assert "gp_value" in note and "setR2FromModuleInfo" in note
    assert "does not handle PRX files" in note


def test_a17_the_tracker_row_says_there_were_toc_reports():
    row = _row(5, "tracker")
    assert "Nothing that changes it" not in row
    assert "/issues/5)" in row and "/issues/41)" in row
    assert "Both were read" in row and "reviewer" not in row
    assert "some functions got no `r2` at all" in row


# Finding A18: the script never went on without nids.txt, it asked for the file.

def test_a18_no_speculation_about_a_version_without_names():
    for number in (12, 14):
        row = _row(number, "tracker")
        assert "went on without names" not in row
        assert "point the script at" not in row
    row = _row(14, "tracker")
    assert "`askFile`" in row and "`0eb1987`" in row
    assert "0eb1987" in {c[0] for c in _history("commit")}


# Finding A19: issues 22 and 24 show no API break and no failure on a program
# loaded the way the README says.

def test_a19_issues_22_and_24_are_not_used_as_evidence_of_failures():
    assert "/issues/24)" not in _row(3, "tracker")
    row = _row(16, "tracker")
    assert "has support" not in row
    assert "not evidence" in row
    assert "/issues/22)" in row and "/issues/24)" in row
    assert "BIG endian" in row        # what its README says about 22's cause


# Finding A20: every absolute statement about the history has a published row.

def test_a20_the_counts_match_the_published_inventory():
    claims = _claims()
    assert "tests/data/ps3ghidrascripts_history.tsv" in claims
    assert "history_audit.py" in claims
    commits, pulls = _history("commit"), _history("pull")
    assert f"All {len(commits)} commits" in claims
    assert f"All {len(pulls)} pull requests" in claims
    out = [p[0] for p in pulls if p[2] == "no match"]
    assert f"{len(pulls) - len(out)} landed" in claims
    listed = re.search(r"and (\d+) did not \(([\d, ]+)\)", claims)
    assert listed, "the claims file does not list the pull requests left out"
    assert int(listed.group(1)) == len(out)
    assert listed.group(2).split(", ") == out


def test_a20_the_searches_behind_the_absences_are_in_the_inventory():
    found = {row[0]: row[1] for row in _history("search")}
    assert found["MakePpcSig"] == "none"
    for term in ("EBOOT", "relocation", "checkCanceled"):
        # the first commit, and the copy of it inside the .zip that 0eb1987 added
        assert found[term] == "0eb1987 221f86d", term


# Finding R2-12: each absence is backed by the list of every file, or by a search.

def test_r2_12_the_absences_rest_on_the_list_of_files():
    found = {row[0]: row[1] for row in _history("search")}
    assert found["word SELF"] == found["FidDb"] == "none"
    assert found["signature"] == "0eb1987 221f86d"
    paths = [row[0] for row in _history("path")]
    assert any(".zip!" in p for p in paths)        # archives are opened
    names = {re.split("[/!]", p)[-1].lower() for p in paths}
    assert not [n for n in names if re.search("licen[sc]e|copying|notice|makeppcsig|sig[.]", n)]
    assert {n for n in names if n.endswith(".py")} == {"findps3jumptabletargets.py"}


def test_r2_12_the_claims_say_what_a_search_cannot_show():
    claims = _flat("docs", "PS3GHIDRASCRIPTS_CLAIMS.md")
    assert "a search finds a word and not what code does" in claims
    assert "and no signature script, is in any of its" not in claims


# Finding A21: the README says plainly which tool does not replace which.

def test_a21_the_readme_says_cellscope_does_not_replace_ps3ghidrascripts():
    readme = _flat("README.md")
    assert "which does not replace it" not in readme
    assert "CellScope does not replace `Ps3GhidraScripts`" in readme
    assert "CellScope was inspired by clienthax's `Ps3GhidraScripts`." in readme
    assert "and replaces" not in readme


# Finding A25: how the new tests were run against v0.6.1 is written down.

def test_a25_the_baseline_run_is_documented_and_counted_right():
    text = _flat("docs", "VERIFICATION_v0.6.2.md")
    section = text.split("## 2. CellScope's own tests")[1].split("## 3. Syscalls")[0]
    assert "tools/verification/baseline_tests.py" in section
    assert "cannot be collected" in section
    assert "23 new tests" in section and "18 of them fail" in section
    script = _read("tools", "verification", "baseline_tests.py")
    for name in re.findall(r'"(test_\w+\.py)"', script):
        assert os.path.exists(os.path.join(ROOT, "tests", name)), name


# Finding C5: both docs say the same about which issues were read.

def test_c5_the_docs_agree_on_which_issues_were_read():
    verification = _flat("docs", "VERIFICATION_v0.6.2.md")
    assert "Only the titles of Ps3GhidraScripts' issues were read" not in verification
    assert "The text of 17 of Ps3GhidraScripts' 24 issues was not read" in verification
    assert "The text of seven of them, 1, 5, 10, 19, 22, 24 and 41, was read" in _claims()
    assert "Issues 1, 5, 10, 19, 22, 24 and 41 were read" in verification
    # the only readings that are not CellScope's own are about issue 4
    for number in range(1, 17):
        assert "eviewer" not in _row(number, "tracker"), number
    assert "eviewer" in _row(17, "tracker")


# Chunk 4b: the public texts agree with each other and with the findings table.
def _packet_builder():
    import importlib.util

    path = os.path.join(ROOT, "tools", "verification", "build_packet.py")
    spec = importlib.util.spec_from_file_location("build_packet", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_packet_copies_match_their_sources():
    builder = _packet_builder()
    packet = _read("docs", "REVIEW_PACKET_issue3.md")
    assert builder.build(packet) == packet, "run tools/verification/build_packet.py"


def test_the_public_texts_give_the_numbers_of_the_findings_table():
    rows = _packet_builder().finding_rows()
    fixed = sum("confirmed" in r[4] for r in rows)
    assert len(rows) == 44 and fixed == 29
    findings = _flat("docs", "REVIEW_FINDINGS.md")
    assert "29 confirmed and fixed, 15 rejected" in findings
    changelog = _flat("CHANGELOG.md")
    assert "44 findings: 29 confirmed and fixed, 15 rejected" in changelog
    packet = _flat("docs", "REVIEW_PACKET_issue3.md")
    assert "44 findings: 29 were confirmed and fixed, 15 were rejected" in packet
    for text in (changelog, packet):
        assert "0x28 export" in text and "_start" in text and "0x103F4" in text
        assert "10 fail there, not 11" in text and "pull request 38 did land" in text
        assert "The earlier review kept 5." in text
        assert "5 are named now" not in text
    assert "0x1C and 0x28 for exports" not in packet


def test_every_statement_listed_as_current_is_still_in_its_file():
    text = _read("docs", "PS3GHIDRASCRIPTS_CLAIMS.md")
    packet = _flat("docs", "REVIEW_PACKET_issue3.md")
    reply = packet[packet.index("## 6. "):packet.index("## 7. ")]
    rows = re.findall(r'(?m)^\| N\d+ \| (\S+) \| "(.*?)" \| confirmed', text)
    assert len(rows) == len(re.findall(r"(?m)^\| N\d+ \|", text)) >= 16
    for where, quote in rows:
        body = reply if where == "reply" else _flat(*where.split("/"))
        assert quote in body, (where, quote)


def test_public_files_that_name_ps3ghidrascripts_are_all_covered():
    """A new file that talks about it needs rows in the claims file first."""
    known = {"README.md", "CHANGELOG.md", "CONTRIBUTING.md",
             "docs/PS3GHIDRASCRIPTS_CLAIMS.md", "docs/REVIEW_FINDINGS.md",
             "docs/REVIEW_PACKET_issue3.md", "docs/VERIFICATION_v0.6.2.md"}
    found = set()
    for top in (".", "docs", "src", "ghidra_scripts", "examples", ".github"):
        for folder, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = [] if top == "." else [d for d in dirs if d != "__pycache__"]
            for name in files:
                if not name.endswith((".md", ".py", ".yml", ".toml", ".txt")):
                    continue
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as fh:
                    if re.search(r"ps3ghidrascripts|old toolkit|old script", fh.read(), re.I):
                        found.add(os.path.relpath(path, ROOT).replace(os.sep, "/"))
    assert found <= known, sorted(found - known)


# Finding R2-13: Ps3GhidraScripts finds .opd by address, not by name.

def test_r2_13_the_opd_search_is_described_by_address():
    for doc in ("PS3GHIDRASCRIPTS_CLAIMS.md", "VERIFICATION_v0.6.2.md"):
        text = _flat("docs", doc)
        assert "lines 51 to 62" in text, doc
        assert "looks for `.opd` by" not in text, doc


# The second review: every row is settled, and the packet says what can't be rerun.

def test_every_row_of_the_second_review_is_marked():
    rows = [line.split(" | ") for line in _read("docs", "REVIEW_FINDINGS.md").splitlines()
            if re.match(r"\| R2-\d+ \|", line)]
    assert [r[0] for r in rows] == [f"| R2-{i}" for i in range(1, 19)]
    assert all(r[4] == "**confirmed**" and len(r[5]) > 100 for r in rows)


def test_r2_18_the_packet_says_what_outsiders_cannot_reproduce():
    packet = _flat("docs", "REVIEW_PACKET_issue3.md")
    note = packet[packet.index("## 8. What outsiders can't reproduce"):]
    for text in ("retail game", "SDK-built PRX", "can't be shared", "baseline_tests.py"):
        assert text in note, text
