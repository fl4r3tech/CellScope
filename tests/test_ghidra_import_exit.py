"""ghidra-import's exit codes, checked without Ghidra (issue #3, chunk 7c).

0: all of it worked. 1: finished, but parts failed. 2: not done. The import itself
is replaced here; tools/ghidra_smoke.py runs the real one.
"""

import contextlib
import io
import os

from cellscope import cli
from cellscope.errors import CellScopeError
from cellscope.ghidra import importer
from cellscope.ghidra.apply import ApplyReport
from cellscope.ghidra.compat import GhidraFacade

SWITCH = "switch 0x00001000: no instruction or no function there"
BODY = "body 0x00002000: it overlaps another function"


class _Analysis:
    def __init__(self, failures=()):
        self.failures = list(failures)


def _report(*errors):
    rep = ApplyReport()
    rep.errors.extend(errors)
    return rep


def _run(argv, failures=(), error=None):
    """(exit code, stdout, stderr) with ghidra_import answering as told."""
    def fake(path, **kwargs):
        if error is not None:
            raise error
        return importer.ImportResult(
            project_dir="p", project_name="n", program_path="/a.elf", imported_file=path,
            analysis=None, apply_report="", auto_analyzed=True, failures=list(failures))

    real, importer.ghidra_import = importer.ghidra_import, fake
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["ghidra-import"] + argv)
            except SystemExit as exc:  # argparse
                code = exc.code
    finally:
        importer.ghidra_import = real
    return code, out.getvalue(), err.getvalue()


def test_exit_0_when_everything_worked():
    code, out, _ = _run(["a.elf"])
    assert code == 0
    assert "done: /a.elf" in out and "failed" not in out


def test_exit_1_and_a_summary_when_parts_failed():
    code, out, _ = _run(["a.elf"], failures=[SWITCH, BODY])
    assert code == 1
    assert "done: /a.elf" in out
    assert "failed: 2 parts of the import" in out
    assert SWITCH in out and BODY in out


def test_allow_errors_keeps_exit_0_and_the_summary():
    code, out, _ = _run(["a.elf", "--allow-errors"], failures=[SWITCH, BODY])
    assert code == 0
    assert "failed: 2 parts of the import" in out
    assert SWITCH in out and BODY in out


def test_exit_2_for_bad_arguments():
    assert _run([])[0] == 2
    assert _run(["a.elf", "--no-such-option"])[0] == 2


def test_exit_2_for_a_missing_file(tmp_path):
    assert cli.main(["ghidra-import", os.path.join(str(tmp_path), "missing.elf")]) == 2


def test_exit_2_when_it_cannot_run():
    code, _, err = _run(["a.elf"], error=CellScopeError("tell me where Ghidra is"))
    assert code == 2
    assert "tell me where Ghidra is" in err


def test_exit_2_when_it_stops_half_way():
    code, out, err = _run(["a.elf"], error=RuntimeError("the project is locked"))
    assert code == 2
    assert "the project is locked" in err and "done:" not in out


def test_allow_errors_does_not_hide_an_import_that_was_not_done():
    assert _run(["a.elf", "--allow-errors"], error=CellScopeError("no Ghidra"))[0] == 2


def test_exit_2_for_an_extension_that_cannot_be_loaded():
    code, _, err = _run(["a.elf", "--ext", "no_such_file.py:thing"])
    assert code == 2
    assert "no_such_file.py" in err


def test_a_switch_is_judged_by_the_last_attempt():
    # Before auto-analysis Ghidra may have no code there yet.
    assert importer.what_failed(_Analysis(), _report(SWITCH, BODY), _report()) == [BODY]
    assert importer.what_failed(_Analysis(), _report(BODY), _report(SWITCH)) == [BODY, SWITCH]
    # With --no-analysis there is no second attempt.
    assert importer.what_failed(_Analysis(), _report(SWITCH)) == [SWITCH]


def test_failures_outside_ghidra_count_too():
    failed = importer.what_failed(_Analysis(["extension x: boom"]), _report(), _report(), "it ran out of memory")
    assert failed == ["extension x: boom", "auto-analysis: it ran out of memory"]


def test_an_extension_that_fails_is_a_failure(elf_bytes):
    from cellscope.pipeline import Options, analyze

    class Broken:
        name = "broken"

        def run(self, pm, options):
            raise ValueError("boom")

    assert analyze(elf_bytes, Options(extensions=[Broken()])).failures == [
        "extension broken: ValueError: boom"]


def test_a_relocation_that_is_not_applied_is_a_failure():
    import struct

    import synthetic_prx_symbols

    from cellscope.pipeline import analyze

    data = synthetic_prx_symbols.build()[0]
    assert analyze(data).failures == []
    table = struct.unpack_from(">Q", data, 64 + 2 * 56 + 8)[0]  # p_offset of the third segment
    broken = bytearray(data)
    struct.pack_into(">I", broken, table + 12, 99)  # r_type, one that does not exist
    failures = analyze(bytes(broken)).failures
    assert len(failures) == 1 and failures[0].startswith("relocations: 1/2 applied")


def test_a_function_ghidra_does_not_create_is_an_error():
    class Anything:
        def __getattr__(self, name):
            return lambda *args: None if name in ("getFunctionAt", "createFunction") else self

    facade = GhidraFacade(Anything(), Anything(), Anything())
    assert facade.create_function(0x1000) is False
    assert facade.errors == ["function 0x00001000 : Ghidra did not create it"]
