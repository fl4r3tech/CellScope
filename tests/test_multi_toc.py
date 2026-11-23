"""Programs with more than one TOC (synthetic.build_two_toc).

One test per point of the checklist: each function's r2 from its own
descriptor, stubs that move r2 between TOCs, r2 restored to the caller's own
TOC, every TOC group in the report, and the same r2 reaching Ghidra.
"""

import synthetic
from cellscope.analysis.xrefs import REF_TOC_SLOT, CodeAnalyzer
from cellscope.elf.elffile import ElfFile
from cellscope.ghidra.apply import apply_program_map
from cellscope.ps3.opd import find_opd_table

# Fixtures (conftest.py): two_toc_image is (bytes, truth), two_toc_program the analysis.


def _slot_refs(pm, frm):
    return [r.to for r in pm.analyzer.refs if r.frm == frm and r.kind == REF_TOC_SLOT]


def test_each_function_gets_its_own_r2(two_toc_program, two_toc_image):
    truth = two_toc_image[1]
    for name, want in truth["expected_toc"].items():
        fn = two_toc_program.analyzer.functions[truth["functions"][name]]
        assert fn.toc == want, "%s: r2 0x%08X, want 0x%08X" % (name, fn.toc or 0, want)


def test_r2_comes_from_the_descriptor_not_the_majority(two_toc_program, two_toc_image):
    truth = two_toc_image[1]
    an = two_toc_program.analyzer
    for name in ("high_leaf", "high_calls_helper", "high_caller"):
        fn = an.functions[truth["functions"][name]]
        assert (fn.toc, fn.toc_from) == (truth["toc_high"], "descriptor"), name
    # and the loads in those functions reach the HIGH TOC's slots
    reads = truth["slot_reads"]
    assert _slot_refs(two_toc_program, reads["high_leaf"]) == [truth["slots"][("high", 0x100)]]
    assert _slot_refs(two_toc_program, reads["base_leaf"]) == [truth["slots"][("base", 0x100)]]


def test_function_without_descriptor_inherits_its_callers_r2(two_toc_program, two_toc_image):
    truth = two_toc_image[1]
    fn = two_toc_program.analyzer.functions[truth["functions"]["high_helper"]]
    assert (fn.toc, fn.toc_from) == (truth["toc_high"], "caller")
    assert _slot_refs(two_toc_program, truth["slot_reads"]["high_helper"]) == [
        truth["slots"][("high", 0x108)]
    ]


def test_toc_stubs_move_r2_by_their_delta(two_toc_program, two_toc_image):
    truth = two_toc_image[1]
    f, an = truth["functions"], two_toc_program.analyzer
    up, down = an.functions[f["stub_up"]], an.functions[f["stub_down"]]
    assert up.toc_stub == (0xFFB0, f["high_target"])
    assert down.toc_stub == (-0xFFB0, f["base_target"])
    # callee r2 = caller r2 + the stub's delta
    assert an.functions[f["high_target"]].toc == up.toc + 0xFFB0 == truth["toc_high"]
    assert an.functions[f["base_target"]].toc == down.toc - 0xFFB0 == truth["toc_base"]
    assert _slot_refs(two_toc_program, truth["slot_reads"]["high_target"]) == [
        truth["slots"][("high", 0x108)]
    ]
    assert _slot_refs(two_toc_program, truth["slot_reads"]["base_target"]) == [
        truth["slots"][("base", 0x118)]
    ]


def test_stub_does_not_swallow_the_code_after_it(two_toc_program, two_toc_image):
    """A stub's b lands within the internal-branch window. It is still a jump
    out, so the stub ends at its own b."""
    f = two_toc_image[1]["functions"]
    up = two_toc_program.analyzer.functions[f["stub_up"]]
    assert up.end == f["stub_up"] + 16
    assert f["high_target"] in up.calls


def test_r2_restored_to_the_callers_own_toc(two_toc_program, two_toc_image):
    truth = two_toc_image[1]
    after = truth["after_restore"]
    assert _slot_refs(two_toc_program, after["base_caller"]) == [truth["slots"][("base", 0x110)]]
    assert _slot_refs(two_toc_program, after["high_caller"]) == [truth["slots"][("high", 0x110)]]


def test_report_lists_every_toc_group(two_toc_program, two_toc_image):
    truth = two_toc_image[1]
    text = two_toc_program.report()
    assert "TOC groups (r2) : 2" in text
    for toc in (truth["toc_base"], truth["toc_high"]):
        line = [l for l in text.splitlines() if l.strip().startswith("0x%08X" % toc)]
        tag = "base" if toc == truth["toc_base"] else "high"
        assert line and "%d descriptors" % truth["descriptors"][tag] in line[0], toc
    assert "confidence" not in text.split("TOC groups")[1].split("\n")[0]
    rows = {t: (d, n) for t, d, n in two_toc_program.toc_groups()}
    for tag, toc in (("base", truth["toc_base"]), ("high", truth["toc_high"])):
        functions = sum(1 for v in truth["expected_toc"].values() if v == toc)
        assert rows[toc] == (truth["descriptors"][tag], functions), tag


def test_single_toc_report_is_unchanged(program):
    text = program.report()
    assert "TOC base (r2)   : 0x%08X" % synthetic.TOC_BASE in text
    assert "TOC groups" not in text


def test_second_toc_is_not_low_confidence(two_toc_program):
    """Two real groups are not disagreement, so nothing warns or refuses."""
    assert two_toc_program.toc_confidence >= 0.9
    assert not [w for w in two_toc_program.warnings if "low confidence" in w]


def test_settle_fixes_a_function_reached_before_its_caller(two_toc_image):
    data, truth = two_toc_image
    elf = ElfFile(data)
    opd = find_opd_table(elf)
    an = CodeAnalyzer(elf.address_space, toc_base=truth["toc_base"], toc_of=opd.toc_for_code)
    helper = truth["functions"]["high_helper"]
    first = an.analyze_function(helper, source="sweep")  # no caller known yet
    assert first.toc == truth["toc_base"]
    an.analyze_function(truth["functions"]["high_calls_helper"])
    assert an.settle_tocs() == 1
    fn = an.functions[helper]
    assert fn.toc == truth["toc_high"]
    at = truth["slot_reads"]["high_helper"]
    slot_reads = [r.to for r in an.refs if r.frm == at and r.kind == REF_TOC_SLOT]
    assert slot_reads == [truth["slots"][("high", 0x108)]]
    stale = truth["slots"][("base", 0x108)]
    assert not [r for r in an.refs if r.to == stale], "the BASE-r2 refs must be gone"
    assert not an.refs_to.get(stale)


def test_callers_that_disagree_are_reported_not_guessed(two_toc_image):
    data, truth = two_toc_image
    elf = ElfFile(data)
    an = CodeAnalyzer(elf.address_space, toc_base=truth["toc_base"])
    helper = truth["functions"]["high_helper"]
    an.analyze_function(helper)
    a = an.analyze_function(truth["functions"]["base_leaf"])
    c = an.analyze_function(truth["functions"]["high_leaf"])
    a.call_tocs[helper] = truth["toc_base"]
    c.call_tocs[helper] = truth["toc_high"]
    an.settle_tocs()
    assert an.functions[helper].toc == truth["toc_base"]
    assert any("more than one r2" in w for w in an.warnings)
    # The warning says what was kept, truthfully, and names the functions.
    assert any("first analyzed with" in w for w in an.warnings)
    assert an.toc_conflicts == [helper]


class _Rec:
    def __init__(self):
        self.calls, self.errors = [], []

    def __getattr__(self, name):
        def record(*args, **kwargs):
            self.calls.append((name, args))
            return True
        return record


def test_ghidra_gets_each_functions_r2(two_toc_program, two_toc_image):
    """Every function in another TOC group lies inside an r2 range with its own
    TOC, and no main-TOC function lies inside one. Neighbors share a range."""
    truth = two_toc_image[1]
    facade = _Rec()
    rep = apply_program_map(facade, two_toc_program)
    everywhere = [a for n, a in facade.calls if n == "set_register_everywhere"]
    assert everywhere == [("r2", truth["toc_base"])]
    ranges = [a for n, a in facade.calls if n == "set_register_range"]
    an = two_toc_program.analyzer

    def covering(addr):
        return [value for _, lo, hi, value in ranges if lo <= addr <= hi]

    for name, want in truth["expected_toc"].items():
        fn = an.functions[truth["functions"][name]]
        if want == truth["toc_base"]:
            assert covering(fn.start) == [], name
        else:
            assert covering(fn.start) == [want], name
            assert covering(fn.end - 4) == [want], name
    high = sum(1 for v in truth["expected_toc"].values() if v == truth["toc_high"])
    assert rep.counts["functions given another TOC's r2"] == high
    assert rep.counts["r2 ranges set"] == len(ranges) <= high
    labels = [a for n, a in facade.calls if n == "create_label"]
    assert (truth["toc_high"], "TOC_BASE_%08X" % truth["toc_high"]) in labels


def test_toc_ranges_merge_only_across_padding(two_toc_program):
    """Neighbors in one TOC group merge when only zero words or nops lie
    between them; anything else between them keeps the ranges apart."""
    from cellscope.ghidra.apply import toc_ranges

    pm = two_toc_program
    ranges = toc_ranges(pm)
    covered = sum(n for _, _, _, n in ranges)
    others = [f for f in pm.analyzer.functions.values()
              if f.toc is not None and f.toc != pm.toc_base and f.end > f.start]
    assert covered == len(others)
    space = pm.elf.address_space
    for start, end, toc, _ in ranges:
        inside = [f for f in pm.analyzer.functions.values() if start <= f.start < end]
        assert all(f.toc == toc for f in inside), "a range never covers another TOC's function"
        gaps = sorted((f.start, f.end) for f in inside)
        for (_, a_end), (b_start, _) in zip(gaps, gaps[1:]):
            raw = space.try_read(a_end, b_start - a_end) or b""
            assert all(raw[i:i + 4] in (b"\0\0\0\0", b"\x60\0\0\0")
                       for i in range(0, len(raw), 4)), "only padding between merged neighbors"


def test_apply_reports_each_step(two_toc_program):
    """ghidra-import shows progress: one line as each step starts and ends."""
    lines = []
    apply_program_map(_Rec(), two_toc_program, log=lines.append)
    starts = [l for l in lines if l.startswith("cellscope: applying ")]
    ends = [l for l in lines if l.endswith("s") and " done in " in l]
    assert len(starts) == len(ends) >= 10
    assert starts[0] == "cellscope: applying r2 (TOC) context ..."


def test_symbol_export_carries_each_toc_range(two_toc_program, two_toc_image, program, tmp_path):
    from cellscope.report.exporters import write_symbols

    truth = two_toc_image[1]
    path = str(tmp_path / "two.txt")
    write_symbols(two_toc_program, path)
    with open(path, encoding="utf-8") as fh:
        ranges = [l.split() for l in fh if l.startswith("# TOC_RANGE")]
    assert len(ranges) == sum(1 for v in truth["expected_toc"].values() if v == truth["toc_high"])
    assert all(int(r[4], 16) == truth["toc_high"] for r in ranges)
    single = str(tmp_path / "one.txt")
    write_symbols(program, single)
    with open(single, encoding="utf-8") as fh:
        assert "TOC_RANGE" not in fh.read()


def test_json_export_carries_each_functions_r2(two_toc_program, two_toc_image):
    """Tools outside the package read a function's r2
    from the JSON, so it has to be there, with where it came from."""
    from cellscope.report.exporters import program_to_dict

    truth = two_toc_image[1]
    rows = {int(f["addr"], 16): f for f in program_to_dict(two_toc_program)["functions"]}
    for name, want in truth["expected_toc"].items():
        row = rows[truth["functions"][name]]
        assert int(row["toc"], 16) == want, name
    assert rows[truth["functions"]["high_leaf"]]["toc_from"] == "descriptor"
    assert rows[truth["functions"]["high_helper"]]["toc_from"] == "caller"


def test_settle_walks_what_the_right_r2_reaches(two_toc_image):
    """A function re-walked with its callers' r2 can reach code the first walk
    could not. That code has to be analyzed too, with the r2 passed to it."""
    data, truth = two_toc_image
    f = truth["functions"]
    elf = ElfFile(data)
    opd = find_opd_table(elf)
    an = CodeAnalyzer(elf.address_space, toc_base=truth["toc_base"], toc_of=opd.toc_for_code)
    first = an.analyze_function(f["high_dispatch"], source="sweep")  # no caller known yet
    assert first.toc == truth["toc_base"] and first.indirect_calls == {}
    an.analyze_function(f["high_calls_dispatch"])
    assert f["dyn_target"] not in an.functions
    an.settle_tocs()
    assert an.functions[f["high_dispatch"]].indirect_calls == {truth["dispatch_site"]: f["dyn_target"]}
    target = an.functions.get(f["dyn_target"])
    assert target is not None, "reachable only through the corrected r2"
    assert (target.toc, target.toc_from) == (truth["toc_high"], "caller")
    assert an.settled_new == 1


def test_pointer_call_passes_the_descriptors_r2(two_toc_program, two_toc_image):
    """dyn_target has no .opd entry. Its r2 is the one the caller loaded out of
    the function pointer's descriptor, not the main TOC."""
    truth = two_toc_image[1]
    fn = two_toc_program.analyzer.functions[truth["functions"]["dyn_target"]]
    assert (fn.toc, fn.toc_from) == (truth["toc_high"], "caller")



def test_toc_ranges_rules_one_at_a_time():
    """Each merge rule on its own: data between same-TOC neighbors keeps them
    apart, padding joins them, a main-TOC function between them always splits,
    even when its own bytes look like padding, and a gap past the limit splits."""
    from types import SimpleNamespace as NS
    from cellscope.ghidra.apply import toc_ranges

    MAIN, HIGH = 0x8000, 0x9000
    NOP, ZERO, DATA = b"\x60\0\0\0", b"\0\0\0\0", b"\x12\x34\x56\x78"
    mem = {}

    def fill(lo, hi, word):
        for a in range(lo, hi, 4):
            mem[a] = word

    fns = []

    def fn(lo, hi, toc):
        fill(lo, hi, b"\x4e\x80\x00\x20")
        fns.append(NS(start=lo, end=hi, toc=toc))

    fn(0x100, 0x110, HIGH); fill(0x110, 0x120, DATA)   # data gap: split
    fn(0x120, 0x130, HIGH); fill(0x130, 0x140, NOP)    # nop gap: join
    fn(0x140, 0x150, HIGH); fill(0x150, 0x158, ZERO)   # zero gap: join
    fn(0x158, 0x160, HIGH)
    fn(0x160, 0x170, MAIN); fill(0x160, 0x170, NOP)    # main-TOC fn of nops: split
    fn(0x170, 0x180, HIGH); fill(0x180, 0x400, ZERO)   # gap past the limit: split
    fn(0x400, 0x410, HIGH)

    class Space:
        def try_read(self, a, n):
            out = b"".join(mem.get(x, b"") for x in range(a, a + n, 4))
            return out if len(out) == n else None

    pm = NS(toc_base=MAIN, elf=NS(address_space=Space()),
            analyzer=NS(functions={f.start: f for f in fns}))
    got = [(a, b, n) for a, b, _, n in toc_ranges(pm)]
    assert got == [(0x100, 0x110, 1), (0x120, 0x160, 3),
                   (0x170, 0x180, 1), (0x400, 0x410, 1)], [tuple(map(hex, g)) for g in got]


def test_ghidra_gets_function_bodies_not_a_trace(two_toc_program):
    """Ghidra disassembles every body in one pass, before any function is made,
    and each function is made with CellScope's end. Letting Ghidra trace each
    descriptor's code itself took 27 minutes on a retail game."""
    pm = two_toc_program
    calls = []

    class Fake(_Rec):
        def disassemble_bodies(self, bodies):
            calls.append(("disassemble_bodies", list(bodies)))
            return True

        def create_function(self, address, name="", end=None):
            calls.append(("create_function", address, end))
            return True

    apply_program_map(Fake(), pm)
    kinds = [c[0] for c in calls]
    assert kinds.count("disassemble_bodies") == 1
    assert kinds.index("disassemble_bodies") < kinds.index("create_function")
    want = {a: f.end for a, f in pm.analyzer.functions.items() if f.end > f.start}
    assert sorted(calls[kinds.index("disassemble_bodies")][1]) == sorted(want.items())
    made = [c for c in calls if c[0] == "create_function"]
    assert made and all(end == want[a] for _, a, end in made if a in want)
    assert all(end is not None for _, a, end in made if a in want)
