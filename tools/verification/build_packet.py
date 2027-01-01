"""Rebuild the copied sections of docs/REVIEW_PACKET_issue3.md from their sources.

The packet holds copies of the claims file, the verification, the v0.6.2
CHANGELOG section and the list of review findings, so a reviewer can read one
file. Copies made by hand fell behind the originals. This writes them.

Usage: python3 tools/verification/build_packet.py [--check]

With --check nothing is written and the exit code is 1 when the packet is stale.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACKET = os.path.join(ROOT, "docs", "REVIEW_PACKET_issue3.md")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def deeper(text, levels):
    """Push markdown headings down, leaving fenced code blocks alone."""
    out, fenced = [], False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        if not fenced and re.match(r"#+ ", line):
            line = "#" * levels + line
        out.append(line)
    return "\n".join(out).strip()


def changelog_section(version="v0.6.2"):
    text = read("CHANGELOG.md")
    start = text.index(f"## {version} ")
    return text[start:text.index("\n## ", start + 1)]


def finding_rows():
    """(id, area, finding, severity, status) for every row, in file order."""
    rows = []
    for line in read("docs", "REVIEW_FINDINGS.md").splitlines():
        if re.match(r"\| [ABC]\d+ \|", line):
            rows.append([c.strip() for c in re.split(r"(?<!\\)\|", line)][1:6])
    return rows


def findings_table():
    out = ["| ID | Area | Finding | Severity given | Result |", "|---|---|---|---|---|"]
    for ident, area, finding, severity, status in finding_rows():
        result = "confirmed, fixed" if "confirmed" in status else "rejected"
        out.append(f"| {ident} | {area} | {finding} | {severity} | {result} |")
    return "\n".join(out)


def build(packet):
    bodies = {
        "## 3. ": deeper(read("docs", "PS3GHIDRASCRIPTS_CLAIMS.md"), 2),
        "## 4. ": deeper(read("docs", "VERIFICATION_v0.6.2.md"), 2),
        "## 5. ": deeper(changelog_section(), 2),
    }
    parts = re.split(r"(?m)^(?=## \d+\. )", packet)
    for i, part in enumerate(parts):
        for prefix, body in bodies.items():
            if part.startswith(prefix):
                parts[i] = part.split("\n", 1)[0] + "\n\n" + body + "\n\n"
    text = "".join(parts)
    return re.sub(r"(?ms)^\| ID \| Area \| Finding \| Severity given \| Result \|\n.*?(?=\n\n|\n?\Z)",
                  lambda m: findings_table(), text)


def main(argv):
    with open(PACKET, encoding="utf-8") as fh:
        old = fh.read()
    new = build(old)
    if "--check" in argv:
        print("packet is up to date" if new == old else "packet is stale")
        return 0 if new == old else 1
    with open(PACKET, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(new)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
