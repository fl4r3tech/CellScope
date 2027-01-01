#!/usr/bin/env python3
r"""Pre-release check. Run before every tag; it must exit 0.

    python tools/release_check.py --private-terms ../release_private_terms.txt
    python tools/release_check.py          # contributors: generic checks only

It does all of the following, and fails on any of them:

1. **Runs the test suite** (run_tests.py).
2. **Refuses binaries.** Game executables, signed modules, fastfiles, archives
   and the like have no business in this repo. Users bring their own dumps.
3. **Scans every text file** for things that must never ship: absolute paths
   (drive letters, UNC shares, home and VM directories; only the two example
   folders the docs use, src and tools on drive C, are allowed), Windows host names,
   e-mail addresses, console title IDs, and every term in the private-terms file.
   One exception: a third-party license notice that tests/corpus/MANIFEST.json
   lists for a corpus binary keeps its authors' e-mail addresses, because a
   copyright notice has to be reproduced as it is. Every other check, the
   private terms included, still runs on it.
4. **Checks docs/CLI.md is current**, regenerating it from the real parser.
5. **Scans the git history too**: author and committer names and e-mails,
   commit messages and tag messages. Those never appear in any file, so a file
   scan alone would miss a leaked machine name or real e-mail address.
6. **Compiles every .py file with warnings switched on.** Newer Pythons warn
   about things older ones accepted without a word (an invalid escape like a backslash
   before a bracket in a normal string), and users would see that on every run.
7. **Checks every data file in the package will really ship.** A file under
   src/cellscope that is not Python must match a `package-data` pattern in
   pyproject.toml, or a normal `pip install` silently leaves it out (an editable
   install reads the source folder, so it would never notice).

The private-terms file lives OUTSIDE the repo, so the list of things you do not
want to publish is not itself published. One term per line, case-insensitive,
`#` starts a comment. A line wrapped in slashes is a regular expression:

    myusername
    My Real Name
    /0x0BADF00D/

A term that is ALSO your public author credit (an alias shared with a machine
name, say) can be allowed in exactly that form with a negative lookahead:

    /myalias(?! \(My Real Name\)|@example\.invalid)/
"""
import argparse
import os
import re
import subprocess
import sys
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "build", "dist", ".venv"}
SKIP_SUFFIX = (".pyc",)
BINARY_SUFFIX = (
    ".elf", ".self", ".sprx", ".prx", ".bin", ".ff", ".zip", ".7z", ".rar",
    ".tar", ".gz", ".pkg", ".rap", ".edat", ".sdat", ".iso", ".exe", ".dll",
)
GENERIC = [
    # Any drive path, except the two neutral example locations the docs use.
    (re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\(?!(src|tools)\\)[A-Za-z0-9_.$ -]", re.I),
     "absolute Windows path"),
    (re.compile(r"\\\\[A-Za-z0-9_.-]+\\"), "UNC network path"),
    (re.compile(r"/(home|Users|sessions)/[A-Za-z0-9_.-]+/"), "home/VM directory path"),
    (re.compile(r"/mnt/(user-data|c|d)/", re.I), "mounted-drive path"),
    (re.compile(r"\b(DESKTOP|LAPTOP|WIN)-[A-Z0-9]{6,}\b", re.I), "Windows host name"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "e-mail address"),
    (re.compile(r"\b(BL|BC|NP)[UEJAK][SBMD]\d{5}\b"), "console title ID"),
    # The project writes US English. Common British spellings, so they can't creep back in.
    # (Each word is spelled with a [x] class so this list never matches itself.)
    (re.compile(r"\b(licen[c]e|behavio[u]rs?|colo[u]rs?|favo[u]rites?|organi[s](e|ed|es|ing|ation)"
                r"|recogni[s](e|ed|es|ing|able)|analy[s](e|ed|ing)|normali[s](e|ed|es|ing)"
                r"|initiali[s](e|ed|es|ing|ation)|materiali[s](e|ed|es|ing|ation)|hono[u]r(ed|ing|s)?|optimi[s](e|ed|es|ing|ation)|summari[s](e|ed|es|ing)"
                r"|prioriti[s](e|ed|es|ing)|customi[s](e|ed|es|ing)|cent[r]e|catalog[u]e|artef[a]cts?)\b",
                re.I), "British spelling (use US)"),
    # The author's own voice: no em or en dashes anywhere, in code comments or
    # strings as much as in the docs.
    (re.compile("[\u2013\u2014]"), "dash (use a comma, a colon, or a new sentence)"),
    # Stock phrasing the author does not use. Same [x] trick as above.
    (re.compile(r"\b(quietl[y]|load-bearin[g]|delv(e|es|ed|ing)|leverag(e|es|ed|ing)"
                r"|seamles[s]|seamlessl[y]|robus[t]|robustl[y]|streamlin(e|es|ed|ing)"
                r"|game-change[r]|it's worth notin[g]|it is worth notin[g])\b", re.I),
     "stock phrasing (say it plainly)"),
]
# E-mail addresses that may appear: a GitHub noreply address identifies no
# mailbox. Anything else is treated as a real address and fails the check.
EMAIL_ALLOW_RX = re.compile(
    r"^([0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com"
    r"|[A-Za-z0-9-]+@users\.noreply\.github\.com)$",
    re.I,
)


def load_private(path):
    out = []
    for raw in open(path, encoding="utf-8"):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if len(line) > 2 and line.startswith("/") and line.endswith("/"):
            out.append((re.compile(line[1:-1], re.I), "private term"))
        else:
            out.append((re.compile(re.escape(line), re.I), "private term"))
    return out


def corpus_binaries():
    """``{path: sha256}`` for the test corpus binaries. These are the only
    binaries allowed to ship: open source PS3 programs, each listed in
    tests/corpus/MANIFEST.json with its checksum. Anything else with a binary
    suffix still fails."""
    import json

    manifest = os.path.join(ROOT, "tests", "corpus", "MANIFEST.json")
    if not os.path.isfile(manifest):
        return {}
    with open(manifest, encoding="utf-8") as fh:
        listed = json.load(fh)
    entries = listed.get("binaries", []) + listed.get("libraries", [])
    return {os.path.normpath(os.path.join(ROOT, "tests", "corpus", e["file"])): e["sha256"]
            for e in entries}


def corpus_notices():
    """The third-party license notices tests/corpus/MANIFEST.json lists under
    "contains" for its binaries and libraries, as normalized paths. Only these
    files may keep e-mail addresses: they are other people's copyright notices,
    which ship as they are. Listing a file here is the only way in."""
    import json

    manifest = os.path.join(ROOT, "tests", "corpus", "MANIFEST.json")
    if not os.path.isfile(manifest):
        return set()
    with open(manifest, encoding="utf-8") as fh:
        listed = json.load(fh)
    out = set()
    for entry in listed.get("binaries", []) + listed.get("libraries", []):
        for part in entry.get("contains") or []:
            for rel in part.get("notices") or []:
                out.add(os.path.normpath(os.path.join(ROOT, "tests", "corpus", rel)))
    return out


def patterns_for(path, patterns, notices):
    """The patterns one file is checked against: all of them, except that a
    listed third-party notice is not checked for e-mail addresses."""
    if os.path.normpath(path) in notices:
        return [(rx, what) for rx, what in patterns if what != "e-mail address"]
    return patterns


def check_corpus_binary(path, rel, want_sha, private, problems):
    """A listed corpus binary must match its checksum and contain no private
    term (the generic path checks are skipped: a build path such as the CI
    runner's home directory inside a panic message is not private)."""
    import hashlib

    data = open(path, "rb").read()
    if hashlib.sha256(data).hexdigest() != want_sha:
        problems.append(f"{rel}: corpus binary does not match its MANIFEST.json checksum")
        return
    text = data.decode("latin-1")
    for rx, what in private:
        m = rx.search(text)
        if m:
            problems.append(f"{rel}: {what} inside the binary: {m.group(0)!r}")


def scan_line(text, patterns, where, problems):
    for rx, what in patterns:
        for m in rx.finditer(text):
            if what == "e-mail address" and EMAIL_ALLOW_RX.match(m.group(0)):
                continue
            problems.append(f"{where}: {what}: {m.group(0)!r}")


def prose_style(text):
    """House style for the docs: no em dashes or semicolons in prose.

    Code blocks and `inline code` are skipped, since code uses both legitimately.
    """
    in_fence = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        prose = re.sub(r"`[^`]*`", "", line)
        if "\u2014" in prose:
            yield n, "style: em dash in prose (use a comma, colon, or new sentence)"
        if ";" in prose:
            yield n, "style: semicolon in prose (split into two sentences)"


def git_metadata():
    """Every author/committer/tagger identity and message in the repo's history."""
    if not os.path.isdir(os.path.join(ROOT, ".git")):
        return []
    out = []
    cmds = [
        ["log", "--all", "--format=%H%x00%an <%ae>%x00%cn <%ce>%x00%B%x01"],
        ["for-each-ref", "refs/tags",
         "--format=%(refname:short)%00%(taggername) %(taggeremail)%00%(contents)%01"],
    ]
    for cmd in cmds:
        r = subprocess.run(["git", "-C", ROOT] + cmd, capture_output=True, text=True)
        if r.returncode != 0:
            out.append(("git " + cmd[0], f"<git failed: {r.stderr.strip()}>"))
            continue
        for rec in r.stdout.split("\x01"):
            fields = rec.strip("\n").split("\x00")
            if len(fields) < 2:
                continue
            ref = fields[0][:12]
            for text in fields[1:]:
                for line in text.splitlines():
                    out.append((f"git {cmd[0]} {ref}", line.replace("<>", "")))
    return out


def compile_warnings(text, rel):
    """Compile a .py file and report every warning the compiler raises."""
    out = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            compile(text, rel, "exec")
        except SyntaxError as e:
            out.append(f"{rel}:{e.lineno}: does not compile: {e.msg}")
    for w in caught:
        out.append(f"{rel}:{w.lineno}: {w.category.__name__}: {w.message}")
    return out


def unpackaged_data_files():
    """Non-Python files in the package that pyproject.toml's package-data misses."""
    import fnmatch

    pkg = os.path.join(ROOT, "src", "cellscope")
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    m = re.search(r"^\[tool\.setuptools\.package-data\]\s*\ncellscope\s*=\s*\[([^\]]*)\]", text, re.M)
    patterns = re.findall(r'"([^"]+)"', m.group(1)) if m else []
    missing = []
    for d, dirs, files in os.walk(pkg):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            if f.endswith((".py", ".pyc")):
                continue
            rel = os.path.relpath(os.path.join(d, f), pkg).replace(os.sep, "/")
            if not any(fnmatch.fnmatch(rel, p) for p in patterns):
                missing.append(f"src/cellscope/{rel}: not in pyproject.toml package-data, "
                               "so a normal pip install leaves it out")
    return missing


def walk():
    for d, dirs, files in os.walk(ROOT):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.endswith(".egg-info")]
        for f in files:
            if not f.endswith(SKIP_SUFFIX):
                yield os.path.join(d, f)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--private-terms",
                    help="file of terms that must not appear (kept outside the repo); "
                         "maintainers always pass it, contributors can leave it out")
    ap.add_argument("--no-tests", action="store_true")
    args = ap.parse_args(argv)

    patterns = list(GENERIC)
    private = []
    if args.private_terms:
        if os.path.commonpath([os.path.abspath(args.private_terms), ROOT]) == ROOT:
            print("FAIL  the private-terms file is inside the repo; move it out")
            return 1
        private = load_private(args.private_terms)
        patterns += private
    else:
        print("note: no --private-terms file given; running the generic checks only")
    problems = []
    corpus = corpus_binaries()
    notices = corpus_notices()

    for path in walk():
        rel = os.path.relpath(path, ROOT)
        if os.path.normpath(path) in corpus:
            check_corpus_binary(path, rel, corpus[os.path.normpath(path)], private, problems)
            continue
        if path.lower().endswith(BINARY_SUFFIX):
            problems.append(f"{rel}: binary/archive file must not ship")
            continue
        try:
            text = open(path, encoding="utf-8").read()
        except UnicodeDecodeError:
            problems.append(f"{rel}: not UTF-8 text (binary?)")
            continue
        here = patterns_for(path, patterns, notices)
        for n, line in enumerate(text.splitlines(), 1):
            scan_line(line, here, f"{rel}:{n}", problems)
        if path.endswith(".md"):
            problems.extend(f"{rel}:{n}: {what}" for n, what in prose_style(text))
        if path.endswith(".py"):
            problems.extend(compile_warnings(text, rel))

    problems.extend(unpackaged_data_files())

    for where, line in git_metadata():
        if line.startswith("<git failed"):
            problems.append(f"{where}: {line}")
        else:
            scan_line(line, patterns, where, problems)

    for p in problems:
        print("FAIL ", p)
    print(f"scan: {len(problems)} problem(s) across the tree")

    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_cli_docs.py"), "--check"],
                       capture_output=True, text=True)
    print("cli docs:", (r.stdout.strip() or r.stderr.strip()).splitlines()[-1])
    if r.returncode != 0:
        problems.append("docs/CLI.md is out of date: run python tools/gen_cli_docs.py")

    rc = 1 if problems else 0
    if not args.no_tests:
        print("tests: running run_tests.py ...")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "run_tests.py")],
                           capture_output=True, text=True)
        last = (r.stdout.strip().splitlines() or ["(no output)"])[-1]
        print("tests:", last)
        # Trust the exit code. run_tests.py hands off to pytest when it is
        # installed, and pytest's summary line ("125 passed in 8.4s") has no
        # "0 failed" in it, so matching the text failed every pytest run.
        if r.returncode != 0:
            print("tests: run_tests.py exited with code", r.returncode)
            rc = 1
    print("RELEASE CHECK:", "PASS" if rc == 0 else "FAIL")
    return rc


if __name__ == "__main__":
    sys.exit(main())
