"""ghidra-import's language. The 64-bit-address PowerPC languages made a retail
game take all night in Ghidra (about 75 instructions a second); the
32-bit-address ones take seconds. These pin the choice and the warning."""

import ast
import pathlib

from cellscope.ghidra.compat import PPU_LANGUAGE, language_warning

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_ppu_language_has_32_bit_addresses():
    assert PPU_LANGUAGE == "PowerPC:BE:64:64-32addr"


def test_importer_uses_the_same_language():
    from cellscope.ghidra import importer

    assert importer.PPU_LANGUAGE == PPU_LANGUAGE


def test_smoke_test_uses_the_same_language():
    tree = ast.parse((ROOT / "tools" / "ghidra_smoke.py").read_text(encoding="utf-8"))
    langs = [n.value.value for n in tree.body if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == "LANG" for t in n.targets)]
    assert langs == [PPU_LANGUAGE]


def test_warning_only_for_64_bit_addresses():
    for slow in ("PowerPC:BE:64:default", "PowerPC:BE:64:A2ALT"):
        w = language_warning(slow)
        assert w and slow in w and PPU_LANGUAGE in w
    for fine in (PPU_LANGUAGE, "PowerPC:BE:64:A2ALT-32addr", "x86:LE:64:default", "PowerPC:BE:32:default"):
        assert language_warning(fine) is None
