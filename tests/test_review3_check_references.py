"""tools/verification/check_references.py, the second check of data references (R3-5).

Needs Capstone 6. Without it these tests fail, they do not skip.
"""

import ast
import os
import sys

from test_symbols_on_descriptors import _corpus_path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "verification", "check_references.py")
SRC = os.path.join(ROOT, "src")


def _tool():
    sys.path.insert(0, os.path.dirname(TOOL))
    try:
        import check_references
    finally:
        sys.path.pop(0)
    return check_references


def test_only_the_embedded_exporter_imports_cellscope():
    def imports(tree):
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module or "")
        return {name.split(".")[0] for name in names}

    with open(TOOL, encoding="utf-8") as fh:
        outer = imports(ast.parse(fh.read()))
    tool = _tool()
    embedded = ast.parse(tool._ASK_CELLSCOPE)
    assert "exporter imports CellScope in a subprocess" in tool.__doc__
    assert "capstone" in outer and "cellscope" not in outer
    assert imports(embedded) == {"json", "sys", "cellscope"}
    assert [(n.module, [a.name for a in n.names]) for n in ast.walk(embedded)
            if isinstance(n, ast.ImportFrom)] == [("cellscope", ["Options", "analyze"])]


def test_checker_scope_is_disclosed():
    for path in ("CHANGELOG.md", "README.md", "tools/verification/README.md",
                 "docs/VERIFICATION_v0.6.2.md", "docs/REVIEW_PACKET_issue3.md"):
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            text = " ".join(fh.read().split())
        assert "decodes and propagates independently, using CellScope's function boundaries and TOCs" in text, path
        assert "`check_references.py`, which run without CellScope" not in text, path


def test_the_two_open_programs_agree():
    for name, total, same, one_path, unknown in (
            ("rust-hello-world-release", 161, 161, 0, 0),
            ("psl1ght-sys-threadtest", 1673, 1661, 9, 3)):
        lines = []
        assert _tool().check(SRC, _corpus_path(name), out=lines.append), lines
        assert lines[0].endswith(f": {total} data references")
        (counts,) = [line.split() for line in lines if line.startswith("  all")]
        assert counts == ["all", str(same), "same", str(one_path), "one", "path",
                          str(unknown), "not", "settled", "0", "DIFFERENT"]


def test_unknown_is_not_a_second_address():
    from types import SimpleNamespace

    tool = _tool()
    image = SimpleNamespace(text=lambda _: False)
    fn = SimpleNamespace(word=lambda _: 0x38630004)
    for values, verdict in (({104, None}, "not settled"), ({None}, "not settled"),
                            ({104, 208, None}, "one path"), ({104}, "same")):
        fn.found = {0: [(values, "data")]}
        assert tool.judge(image, fn, 0, 104, "data") == verdict


def test_a_wrong_reference_is_seen():
    tool = _tool()
    told, image = tool.ask_cellscope(SRC, _corpus_path("rust-hello-world-release"))
    functions = {f[0]: tool.Function(image, f[0], f[1], f[2], []) for f in told["functions"]}
    refs = [r for r in told["refs"] if r[2] in tool.DATA_KINDS]
    assert len(refs) == 161
    seen = 0
    for frm, to, kind, func in refs:
        assert tool.judge(image, functions[func], frm, to, kind) == "same"
        moved = tool.judge(image, functions[func], frm, to + 0x10000, kind)
        assert moved in ("DIFFERENT", "not settled")
        seen += moved == "DIFFERENT"
        wrong = {"toc": "data", "data": "toc", "indirect": "string", "string": "indirect"}[kind]
        assert tool.judge(image, functions[func], frm, to, wrong) != "same"
    assert seen >= 150
    # An r2 that is in no descriptor.
    start, end, r2, source = told["functions"][0]
    assert tool.r2_in_file(image, [[start, end, r2 + 8, source]])[2] == [(start, r2 + 8)]


def test_unguarded_switch_needs_the_full_run_of_valid_targets():
    import struct
    from types import SimpleNamespace

    import synthetic as S
    import synthetic_v06 as V

    tool = _tool()
    words = [S.li(9, 64), V.sldi(10, 3, 2), V.lwzx(0, 9, 10), V.mtctr(0), V.BCTR]
    blob = struct.pack(">5I", *words).ljust(64, b"\0") + struct.pack(">4I", 20, 24, 28, 1)
    image = SimpleNamespace(read=lambda a, n: blob[a:a+n], executable=[range(32)])
    switch = [0, 16, 64, [20, 24, 28], False, False]
    fn = tool.Function(image, 0, 32, None, [switch])
    assert tool.switch_fits(image, fn, switch)
    assert not tool.switch_fits(image, fn, switch[:3] + [[20, 24], False, False])
    assert not tool.switch_fits(image, fn, switch[:5] + [True])


def test_a_guarded_switch_with_the_index_first_and_a_sign_extended_row():
    """lwzx r0, index, table and extsw r0, r0 in front of the add, as Sony's compilers
    write it. The rows are the same numbers, and a table cut short is still seen."""
    import struct
    from types import SimpleNamespace

    import synthetic as S
    import synthetic_v06 as V

    tool = _tool()
    for load, extend in ((V.lwzx(0, 9, 11), True), (V.lwzx(0, 11, 9), True), (V.lwzx(0, 9, 11), False)):
        words = [V.cmplwi(7, 3, 2), V.bgt(7, 4, 40), S.li(11, 64), V.rldic(9, 3, 2, 30), load,
                 V.extsw(0, 0) if extend else S.NOP, S.add(0, 0, 11), V.mtctr(0), V.BCTR, S.BLR, S.BLR]
        blob = struct.pack(">%dI" % len(words), *words).ljust(64, b"\0")
        blob += struct.pack(">4i", 36 - 64, 40 - 64, 36 - 64, 40 - 64)
        image = SimpleNamespace(read=lambda a, n: blob[a:a + n], executable=[range(44)])
        switch = [0, 32, 64, [36, 40, 36], True, True]
        fn = tool.Function(image, 0, 44, None, [switch])
        assert tool.switch_fits(image, fn, switch)
        for rows in ([36, 40], [36, 40, 36, 40], [36, 36, 36]):
            assert not tool.switch_fits(image, fn, switch[:3] + [rows, True, True])


def test_a_wrong_switch_table_is_seen():
    tool = _tool()
    told, image = tool.ask_cellscope(SRC, _corpus_path("psl1ght-sys-threadtest"))
    ends = {f[0]: (f[1], f[2]) for f in told["functions"]}
    assert len(told["switches"]) == 12
    for s in told["switches"]:
        function = tool.Function(image, s[0], *ends[s[0]], [s])
        assert tool.switch_fits(image, function, s)
        truncated = s[:3] + [s[3][:-1]] + s[4:]
        assert not tool.switch_fits(image, function, truncated)
        assert not tool.switch_fits(image, function, s[:5] + [not s[5]])
        moved = s[:2] + [s[2] + 4] + s[3:]
        assert not tool.switch_fits(image, function, moved)
        assert not tool.switch_fits(image, function, s[:3] + [s[3][::-1] + [s[0]]] + s[4:])


def test_merged_registers_stay_on_their_own_path():
    import struct
    from types import SimpleNamespace

    import synthetic as S
    import synthetic_v06 as V

    tool = _tool()
    for tail in ([V.lwzx(3, 9, 10)], [S.add(8, 9, 10), S.lwz(3, 8, 0)]):
        words = [S.bne(0, 16), S.li(9, 100), S.li(10, 4), S.b(12, 24),
                 S.li(9, 200), S.li(10, 8)] + tail
        code = struct.pack(">%dI" % len(words), *words)
        memory = code.ljust(256, b"\0")
        image = SimpleNamespace(read=lambda a, n: memory[a:a + n] if 0 <= a <= len(memory) - n else None)
        fn = tool.Function(image, 0, len(code), None, [])
        at = len(code) - 4
        assert fn.found[at] == [({104, 208}, "data"), ({0}, "pointer")]
        for possible in (104, 208):
            assert tool.judge(image, fn, at, possible, "data") == "one path"
        for impossible in (108, 204):
            assert tool.judge(image, fn, at, impossible, "data") == "DIFFERENT"
