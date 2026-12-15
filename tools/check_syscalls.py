"""Check CellScope's built-in syscall names against RPCS3's syscall table.

Usage: python tools/check_syscalls.py PATH/TO/rpcs3/Emu/Cell/lv2/lv2.cpp
       python tools/check_syscalls.py PATH/TO/lv2.cpp --write-snapshot RPCS3_COMMIT

Get lv2.cpp from https://github.com/RPCS3/rpcs3 (any recent commit). Every
number in SEED_SYSCALLS must be the call RPCS3 binds at that number, under the
same name or the spelling listed in RPCS3_SPELLINGS, and a spelling may
only add a leading underscore or a version number. Exits 1 on any difference.
With --write-snapshot (and no difference) it also saves RPCS3's names to
tests/data/rpcs3_syscalls.tsv, which tests/test_syscall_table.py checks every
entry against, so a change to any entry fails the tests. Run it before a release, and whenever the table changes.
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from cellscope.ps3.syscalls import RPCS3_SPELLINGS, SEED_SYSCALLS, spelling_key  # noqa: E402

SNAPSHOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "data",
                        "rpcs3_syscalls.tsv")

_ENTRY = re.compile(r"(?:BIND_SYSC\((\w+)\)|NULL_FUNC\((\w+)\)|null_func|uns_func)"
                    r"[^\n]*?//\s*(\d+)")


def rpcs3_table(text):
    """``{number: name or None}`` from the text of RPCS3's lv2.cpp."""
    return {int(m.group(3)): m.group(1) or m.group(2) for m in _ENTRY.finditer(text)}


def differences(table):
    """Lines naming every SEED_SYSCALLS entry RPCS3 does not agree with."""
    out = []
    for number, name in sorted(SEED_SYSCALLS.items()):
        want = RPCS3_SPELLINGS.get(number, name)
        got = table.get(number)
        if got != want:
            out.append("%4d: CellScope %s, RPCS3 %s" % (number, name, got or "nothing"))
        elif spelling_key(want) != spelling_key(name):
            # A spelling may add an underscore or a version number, nothing else.
            out.append("%4d: CellScope %s, RPCS3 %s: not the same call" % (number, name, got))
    for number in sorted(set(RPCS3_SPELLINGS) - set(SEED_SYSCALLS)):
        out.append("%4d: spelling listed for a number not in the table" % number)
    return out


def write_snapshot(table, commit, digest, path=SNAPSHOT):
    """Save RPCS3's names for the table's numbers, for the tests to check against."""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# RPCS3 rpcs3/Emu/Cell/lv2/lv2.cpp at %s, sha256 %s\n" % (commit, digest))
        fh.write("# Written by tools/check_syscalls.py --write-snapshot. Do not edit by hand.\n")
        for number in sorted(SEED_SYSCALLS):
            fh.write("%d\t%s\n" % (number, table.get(number) or ""))


def read_snapshot(path=SNAPSHOT):
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#") or not line.strip():
                continue
            number, name = line.rstrip("\n").split("\t")
            out[int(number)] = name or None
    return out


def main(argv):
    commit = None
    if len(argv) == 4 and argv[2] == "--write-snapshot":
        commit = argv[3]
    elif len(argv) != 2:
        print(__doc__.strip())
        return 2
    with open(argv[1], "rb") as fh:
        raw = fh.read()
    table = rpcs3_table(raw.decode("utf-8", errors="replace"))
    if len(table) < 500:
        print("only %d syscalls read from %s: is it RPCS3's lv2.cpp?" % (len(table), argv[1]))
        return 2
    bad = differences(table)
    if commit and not bad:
        import hashlib

        write_snapshot(table, commit, hashlib.sha256(raw).hexdigest())
        print("snapshot written: %s" % os.path.normpath(SNAPSHOT))
    for line in bad:
        print(line)
    print("syscall table: %d of %d agree with RPCS3%s"
          % (len(SEED_SYSCALLS) - len(bad), len(SEED_SYSCALLS), "" if not bad else " - FIX"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
