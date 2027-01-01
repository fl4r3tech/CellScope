"""Every error of the operating system ends a command with exit code 2 (R3-13).

``main`` knew four kinds. A full disk that named its file was none of them, so it
left ``ghidra-import`` as a traceback with exit code 1, which says "finished".
"""

import contextlib
import errno
import io
import os
import subprocess
import sys

from cellscope import cli

import synthetic
from test_ghidra_import_exit import _run

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ERRORS = [
    OSError(errno.ENOSPC, "No space left on device", "sample.relocated.elf"),  # the review's case
    OSError(errno.ENOSPC, "No space left on device"),
    OSError(errno.EROFS, "Read-only file system", "p.gpr"),
    OSError(errno.ENAMETOOLONG, "File name too long", "x" * 300),
    OSError(errno.EIO, "Input/output error", "a.elf"),
    OSError(errno.EXDEV, "Invalid cross-device link", "a", None, "b"),
    FileExistsError(errno.EEXIST, "File exists", "p.rep"),
    NotADirectoryError(errno.ENOTDIR, "Not a directory", "a.elf/p"),
    FileNotFoundError(errno.ENOENT, "No such file or directory", "a.elf"),
    PermissionError(errno.EACCES, "Permission denied", "a.elf"),
    PermissionError("no name and no number"),
    BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable"),
    TimeoutError("timed out"),
    ConnectionResetError(errno.ECONNRESET, "Connection reset by peer"),
    OSError(),
]


def test_ghidra_import_gives_2_for_every_kind():
    for error in ERRORS:
        for more in ([], ["--allow-errors"]):
            code, _, err = _run(["a.elf"] + more, error=error)
            assert code == 2, repr(error)
            assert err.startswith("error: ") and "Traceback" not in err and "None" not in err
            if error.filename:
                assert error.filename in err


def test_the_other_commands_do_too():
    real = cli._cmd_strings
    for error in ERRORS:
        def fails(args, error=error):
            raise error
        cli._cmd_strings = fails
        err = io.StringIO()
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                assert cli.main(["strings", "a.elf"]) == 2, repr(error)
        finally:
            cli._cmd_strings = real
        assert err.getvalue().startswith("error: ")


class _Full(io.StringIO):
    """A redirected stdout on a full disk: the error comes when the buffer is written."""

    def flush(self):
        raise OSError(errno.ENOSPC, "No space left on device")


def test_output_that_can_not_be_written_is_an_error(tmp_path):
    path = os.path.join(str(tmp_path), "a.elf")
    with open(path, "wb") as fh:
        fh.write(synthetic.build()[0])
    err = io.StringIO()
    with contextlib.redirect_stdout(_Full()), contextlib.redirect_stderr(err):
        assert cli.main(["strings", path]) == 2
    assert "No space left on device" in err.getvalue()


def test_a_pipe_that_closes_early_gives_2_and_no_traceback(tmp_path):
    # cellscope strings a.elf | head -1
    path = os.path.join(str(tmp_path), "a.elf")
    with open(path, "wb") as fh:
        fh.write(synthetic.build()[0])
    code = ("import sys; sys.path.insert(0, %r); from cellscope.cli import main; "
            "sys.exit(main(['strings', %r]))" % (os.path.join(ROOT, "src"), path))
    reader, writer = os.pipe()
    os.close(reader)
    try:
        done = subprocess.run([sys.executable, "-c", code], stdout=writer,
                              stderr=subprocess.PIPE, timeout=60)
    finally:
        os.close(writer)
    assert done.returncode == 2
    assert b"Traceback" not in done.stderr and b"Exception ignored" not in done.stderr
