"""Generic engine pieces: the table scanner, pointer arrays, struct recovery,
and the extension hook."""

from cellscope import Options, analyze
from cellscope.analysis.structs import StructRecoverer, parse_seed_spec
from cellscope.analysis.tables import (
    KIND_CODE,
    KIND_IDENT,
    Field,
    TableScanner,
    TableSpec,
    find_pointer_arrays,
)

import synthetic


# ---------------------------------------------------------------------------
# generic table scanner
# ---------------------------------------------------------------------------


def test_table_scanner_finds_a_known_table(program, truth):
    scanner = TableScanner(program.elf.address_space, program.opd)
    spec = TableSpec(
        name="test",
        fields=(Field(KIND_IDENT, "name"), Field(KIND_CODE, "handler")),
        min_rows=6,
    )
    tables = scanner.scan(spec)
    starts = {t.start for t in tables}
    assert truth["cmd_table"] in starts


def test_table_scanner_rejects_a_wrong_shape(program):
    """A spec that does not describe anything in the image must find nothing."""
    scanner = TableScanner(program.elf.address_space, program.opd)
    spec = TableSpec(
        name="impossible",
        fields=(Field(KIND_CODE, "a"), Field(KIND_CODE, "b"), Field(KIND_CODE, "c"),
                Field(KIND_CODE, "d"), Field(KIND_CODE, "e"), Field(KIND_CODE, "f")),
        min_rows=40,
    )
    assert scanner.scan(spec) == []


def test_pointer_array_detection(program, truth):
    arrays = find_pointer_arrays(program.elf.address_space, min_count=8, opd=program.opd)
    assert arrays
    assert all(a.count >= 8 for a in arrays)
    by_start = {a.start: a for a in arrays}
    assert truth["vm_dispatch"] in by_start
    assert by_start[truth["vm_dispatch"]].count == truth["vm_opcode_count"]


# ---------------------------------------------------------------------------
# struct recovery (seeded by hand -- no engine knowledge involved)
# ---------------------------------------------------------------------------


def _entity_layout(program, truth, depth=2):
    rec = StructRecoverer(program.elf.address_space, program.analyzer, max_depth=depth)
    # Two independent functions that take the struct in r3 -- multi-seed
    # recovery merges what each one touches.
    return rec, rec.recover("entity_s", [(truth["free_entity"], 3), (truth["loop_body"], 3)])


def test_seeded_fields_match_exactly(program, truth):
    _, layout = _entity_layout(program, truth)
    found = {(f.offset, f.size) for f in layout.fields}
    expected = {(o, s) for o, s, _ in truth["gentity_accesses"]}
    expected.add((truth["client_ptr_offset"], 4))  # the nested pointer itself
    assert expected <= found, f"missing {expected - found}"
    assert found <= expected, f"invented fields {found - expected}"


def test_read_write_direction_recorded(program, truth):
    _, layout = _entity_layout(program, truth)
    for offset, size, mode in truth["gentity_accesses"]:
        f = layout.field_at(offset)
        assert f is not None
        if mode == "w":
            assert f.writes >= 1, f"+0x{offset:X} should be written"
        else:
            assert f.reads >= 1, f"+0x{offset:X} should be read"


def test_cross_function_propagation(program, truth):
    """Fields only touched by a callee must still land in the layout."""
    _, layout = _entity_layout(program, truth)
    assert {0x40, 0x44} <= {f.offset for f in layout.fields}
    assert truth["entity_helper"] in layout.functions


def test_nested_pointer_followed(program, truth):
    rec, _ = _entity_layout(program, truth)
    inner = rec.recover("client_s", [(truth["free_entity"], 3)],
                        via_field=truth["client_ptr_offset"])
    found = {(f.offset, f.size) for f in inner.fields}
    expected = {(o, s) for o, s, _ in truth["gclient_accesses"]}
    assert found == expected


def test_struct_c_header_is_well_formed(program, truth):
    _, layout = _entity_layout(program, truth)
    text = layout.to_c()
    assert text.startswith("/*")
    assert "typedef struct entity_s {" in text
    assert "pad_0" in text  # every gap is explicit padding, so offsets stay honest


def test_single_function_seed(program, truth):
    rec = StructRecoverer(program.elf.address_space, program.analyzer)
    layout = rec.recover("myStruct", [(truth["entity_helper"], 3)])
    assert {f.offset for f in layout.fields} == {0x40, 0x44}


def test_seed_spec_parsing():
    name, seeds = parse_seed_spec("player_s=0x1234:r3,0x5678")
    assert name == "player_s"
    assert seeds == [(0x1234, 3), (0x5678, 3)]


def test_recoverer_ignores_stack_relative_accesses(program, truth):
    """r1 is the stack pointer; accesses through it are never struct fields."""
    rec = StructRecoverer(program.elf.address_space, program.analyzer)
    layout = rec.recover("probe", [(truth["free_entity"], 1)])
    assert not layout.fields, "seeding on r1 must not manufacture a struct"


# ---------------------------------------------------------------------------
# extensions
# ---------------------------------------------------------------------------


class _Result:
    warnings = ["ext warning"]

    def __init__(self, n):
        self.n = n

    def report_lines(self):
        return [f"{self.n} things"]

    def to_dict(self):
        return {"n": self.n}

    def markdown_lines(self):
        return [f"found {self.n}"]

    def suggested_names(self):
        return {0x1234: "Ext_Named"}


class _Ext:
    name = "demo"

    def run(self, pm, options):
        assert pm.analyzer is not None and pm.call_sites is not None
        return _Result(len(pm.analyzer.functions))


def test_extension_results_flow_everywhere(elf_bytes, tmp_path):
    from cellscope.report.exporters import program_to_dict, write_markdown

    pm = analyze(elf_bytes, Options(extensions=[_Ext()]))
    assert pm.extensions["demo"].n == len(pm.analyzer.functions)
    assert "[demo]" in pm.report()
    assert "ext warning" in pm.warnings
    assert pm.function_names()[0x1234] == "Ext_Named"
    assert program_to_dict(pm)["extensions"]["demo"]["n"] == pm.extensions["demo"].n
    md = tmp_path / "m.md"
    write_markdown(pm, str(md))
    assert "## demo" in open(str(md), encoding="utf-8").read()


def test_load_extension_from_spec():
    from cellscope.extensions import load_extension

    ext = load_extension("test_engine:_Ext")
    assert ext.name == "demo"
