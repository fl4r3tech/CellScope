"""Check CellScope's built-in syscall names against RPCS3's syscall table.

Usage: python tools/check_syscalls.py PATH/TO/rpcs3/Emu/Cell/lv2/lv2.cpp

Get lv2.cpp from https://github.com/RPCS3/rpcs3 (any recent commit). Every
number in SEED_SYSCALLS must be the call RPCS3 binds at that number, under the
same name or the spelling listed in RPCS3_SPELLINGS. Exits 1 on any
difference. Run it before a release, and whenever the table changes.
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from cellscope.ps3.syscalls import RPCS3_SPELLINGS, SEED_SYSCALLS  # noqa: E402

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
    return out


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip())
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as fh:
        table = rpcs3_table(fh.read())
    if len(table) < 500:
        print("only %d syscalls read from %s: is it RPCS3's lv2.cpp?" % (len(table), argv[1]))
        return 2
    bad = differences(table)
    for line in bad:
        print(line)
    print("syscall table: %d of %d agree with RPCS3%s"
          % (len(SEED_SYSCALLS) - len(bad), len(SEED_SYSCALLS), "" if not bad else " - FIX"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
