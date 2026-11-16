"""The command line must answer a bad path with one plain line, not a traceback.

Found on the first Windows test run: `cellscope analyze` on a file that did not
exist printed a full Python traceback ending in FileNotFoundError.
"""

import contextlib
import io
import os
import tempfile

from cellscope import cli

# Every subcommand whose first positional argument is a file to read.
FILE_COMMANDS = ["analyze", "strings", "relocs", "symbols", "spu"]


def _run(argv):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, err.getvalue()


def test_missing_file_is_one_line_not_a_traceback():
    missing = os.path.join(tempfile.gettempdir(), "cellscope-no-such-dir", "nope.elf")
    for cmd in FILE_COMMANDS:
        rc, err = _run([cmd, missing])
        assert rc == 2, (cmd, rc, err)
        assert err.strip() == f"error: file not found: {missing}", (cmd, err)
        assert "Traceback" not in err


def test_a_folder_instead_of_a_file_says_so():
    with tempfile.TemporaryDirectory() as d:
        rc, err = _run(["analyze", d])
    assert rc == 2, (rc, err)
    assert err.strip() == f"error: expected a file but got a folder: {d}", err


def test_output_never_crashes_on_a_narrow_code_page():
    """Windows writes redirected output in cp1252; a name outside it must not crash."""
    import sys

    raw = io.BytesIO()
    narrow = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    saved = sys.stdout
    sys.stdout = narrow
    try:
        cli._never_crash_on_output()
        print("imp_\ufffd_\u2194_name")
        narrow.flush()
    finally:
        sys.stdout = saved
    assert raw.getvalue().strip() == rb"imp_\ufffd_\u2194_name"
