"""Run the tests added for v0.6.2 against the v0.6.1 code.

Usage (in a clone with the v0.6.1 tag): python3 baseline_tests.py [TESTS_COMMIT]

tests/test_syscall_sites.py imports `find_syscalls`, which v0.6.1 does not have,
so as committed it cannot even be collected there. This script checks out
TESTS_COMMIT (default: HEAD) in a temporary worktree, puts v0.6.1's `src` in it,
and adds the adapter below: `find_syscalls` calls v0.6.1's own
`find_syscall_stubs` and reports each result the new way (the address of the `sc`,
which is the word after the `li`, and the function that holds it). So a test that
fails does so because of what v0.6.1 finds, not because a name is missing.

Only the files that came with the issue #3 fixes are run. Needs pytest.
"""
import os
import subprocess
import sys
import tempfile

OLD = "v0.6.1"
FILES = ("test_syscall_sites.py", "test_syscall_table.py",
         "test_library_tables.py", "test_nidharvest.py")
ADAPTER = '''
import types

import cellscope.ps3.syscalls as new


def find_syscalls(analyzer, table=None):
    out = []
    for stub in new.find_syscall_stubs(analyzer.space, table):
        at = stub.addr + 4
        held = [f for f in analyzer.functions.values() if f.start <= at < f.end]
        out.append(types.SimpleNamespace(
            addr=at, number=stub.number, name=stub.name,
            display_name=stub.name or f"syscall_{stub.number}",
            function=held[0].start if held else None))
    return out


if not hasattr(new, "find_syscalls"):
    new.find_syscalls = find_syscalls
'''


def main(argv):
    commit = argv[0] if argv else "HEAD"
    repo = subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True, text=True,
                          cwd=os.path.dirname(os.path.abspath(__file__)),
                          capture_output=True).stdout.strip()
    with tempfile.TemporaryDirectory() as d:
        tree = os.path.join(d, "tree")
        subprocess.run(["git", "-C", repo, "worktree", "add", "-q", "--detach", tree, commit],
                       check=True)
        try:
            subprocess.run(["git", "-C", tree, "rm", "-rq", "src"], check=True)
            subprocess.run(["git", "-C", tree, "checkout", "-q", OLD, "--", "src"], check=True)
            with open(os.path.join(tree, "baseline_adapter.py"), "w", encoding="utf-8") as f:
                f.write(ADAPTER)
            path = os.pathsep.join([os.path.join(tree, "src"), tree])
            return subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "--tb=line", "-p", "baseline_adapter",
                 *(os.path.join("tests", name) for name in FILES)],
                cwd=tree, env=dict(os.environ, PYTHONPATH=path)).returncode
        finally:
            subprocess.run(["git", "-C", repo, "worktree", "remove", "--force", tree])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
