"""CLI additions in v0.6: --version and ghidra-import's checks before Ghidra starts."""

import io
import os
import sys

import pytest

from cellscope import __version__, cli
from cellscope.errors import CellScopeError


def test_version_flag():
    out = io.StringIO()
    old = sys.stdout
    sys.stdout = out
    try:
        try:
            cli.main(["--version"])
        except SystemExit as exc:
            assert exc.code == 0
    finally:
        sys.stdout = old
    assert out.getvalue().strip() == "cellscope " + __version__


def test_ghidra_import_fails_early_and_writes_nothing(tmp_path, image):
    """Without PyGhidra, or with a Ghidra folder that is not there, it stops
    before analyzing and before writing the relocated copy."""
    from cellscope.ghidra.importer import ghidra_import

    target = str(tmp_path / "prog.elf")
    with open(target, "wb") as fh:
        fh.write(image[0])
    before = set(os.listdir(str(tmp_path)))
    with pytest.raises(CellScopeError):
        ghidra_import(target, ghidra_dir=str(tmp_path / "no_ghidra_here"), log=lambda *_: None)
    assert set(os.listdir(str(tmp_path))) == before


def test_ghidra_import_missing_file_is_file_not_found(tmp_path):
    assert cli.main(["ghidra-import", str(tmp_path / "missing.elf")]) == 2


def test_default_project_sits_next_to_the_file(tmp_path):
    from cellscope.ghidra.importer import default_project

    folder, name = default_project(os.path.join(str(tmp_path), "EBOOT.ELF"))
    assert os.path.samefile(folder, str(tmp_path))
    assert name == "EBOOT_cellscope"
