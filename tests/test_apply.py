"""What apply_program_map asks Ghidra to do, checked without Ghidra.

A recording facade stands in for cellscope.ghidra.compat.GhidraFacade. The real
calls into Ghidra are checked by tools/ghidra_smoke.py inside a real Ghidra.
"""

from cellscope.analysis import ppc
from cellscope.ghidra.apply import apply_program_map


class _RecordingFacade:
    def __init__(self):
        self.calls = []
        self.errors = []

    def __getattr__(self, name):
        def record(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            return True
        return record

    def named(self, name):
        return [c for c in self.calls if c[0] == name]


def test_signatures_go_on_library_functions(program):
    facade = _RecordingFacade()
    rep = apply_program_map(facade, program)
    sigs = {args[0]: args[1] for _, args, _ in facade.named("apply_signature")}
    typed = [s for s in program.libraries.symbols if s.prototype and s.code_addr]
    assert len(sigs) == len(typed) == rep.counts["library functions typed"]
    for s in typed:
        assert sigs[s.code_addr] == s.prototype.c_declaration(s.label)
        assert sigs[s.code_addr].split("(")[0].endswith(s.label)


def test_switches_and_pointer_calls_are_applied(v06_program, v06_image):
    facade = _RecordingFacade()
    rep = apply_program_map(facade, v06_program)
    truth = v06_image[1]

    switches = {args[0]: list(args[1]) for _, args, _ in facade.named("set_switch_targets")}
    for kind in ("abs", "rel", "unbounded"):
        t = truth["switches"][kind]
        cases = []
        for x in t["targets"]:
            if x not in cases:
                cases.append(x)
        assert switches[t["bctr"]] == cases
    assert truth["switches"]["bad"]["bctr"] not in switches
    assert rep.counts["switch tables recovered"] == 3

    calls = {args[0]: (args[1], kwargs.get("tail")) for _, args, kwargs in facade.named("set_call_target")}
    for kind in ("toc", "stub", "vtable"):
        _, site, target = truth["calls"][kind]
        assert calls[site] == (target, False)
    _, site, target = truth["calls"]["tail"]
    assert calls[site] == (target, True), "a bctr is a tail call, not an override"
    assert rep.counts["pointer calls resolved"] == 4


def test_the_list_of_cellscopes_own_references_is_the_one_that_is_applied(program, v06_program):
    names = {"read": "READ", "data": "DATA"}
    seen = set()
    for pm in (program, v06_program):
        facade = _RecordingFacade()
        apply_program_map(facade, pm)
        made = {(a[0], a[1], names[a[2]]) for _, a, _ in facade.named("add_reference")}
        for _, (site, cases), _ in facade.named("set_switch_targets"):
            made |= {(site, case, "COMPUTED_JUMP") for case in cases}
        for _, (site, target), how in facade.named("set_call_target"):
            made.add((site, target, "COMPUTED_CALL" if how["tail"] else "CALL_OVERRIDE_UNCONDITIONAL"))
        assert made == pm.ghidra_references()
        seen |= {kind for _, _, kind in made}
    assert seen == {"READ", "COMPUTED_JUMP", "COMPUTED_CALL", "CALL_OVERRIDE_UNCONDITIONAL"}


def test_each_part_can_be_switched_off(v06_program):
    facade = _RecordingFacade()
    apply_program_map(facade, v06_program, apply_signatures=False,
                      apply_switches=False, apply_pointer_calls=False)
    assert not facade.named("apply_signature")
    assert not facade.named("set_switch_targets")
    assert not facade.named("set_call_target")


def test_rebase_moves_every_new_address(v06_program, v06_image):
    facade = _RecordingFacade()
    apply_program_map(facade, v06_program, rebase_delta=0x1000)
    t = v06_image[1]["switches"]["abs"]
    switches = {args[0]: args[1] for _, args, _ in facade.named("set_switch_targets")}
    assert t["bctr"] + 0x1000 in switches
    assert switches[t["bctr"] + 0x1000][0] == t["targets"][0] + 0x1000


def test_bctr_constant_matches_the_decoder():
    assert ppc.decode(ppc.BCTR).mnemonic == "bctr"


# ---------------------------------------------------------------- load address


class _MemoryFacade:
    """Ghidra's memory as a fake: the file's bytes at their addresses + *shift*.

    *bytes_at(file_offset, n)* supplies the bytes, so a test can hand Ghidra the
    original file while CellScope analyzed the relocated one.
    """

    def __init__(self, pm, shift, image_base, bytes_at=None):
        self.pm, self.shift, self._image_base = pm, shift, image_base
        self.bytes_at = bytes_at or (lambda off, n: pm.elf.data[off:off + n])
        self.errors = []

    def image_base(self):
        return self._image_base

    def loaded_block_starts(self):
        return [r.vaddr + self.shift for r in self.pm.elf.address_space.regions if r.filesz]

    def read_bytes(self, address, length):
        a = address - self.shift
        for r in self.pm.elf.address_space.regions:
            if r.vaddr <= a and a + length <= r.vaddr + r.filesz:
                return bytes(self.bytes_at(r.offset + (a - r.vaddr), length))
        return None


def _gap_program():
    import synthetic
    from cellscope.pipeline import Options, analyze

    data, truth = synthetic.build(empty_loads=3)
    return analyze(data, Options()), truth


def test_empty_segments_do_not_change_the_analysis(program):
    """Three empty PT_LOAD entries at address 0, as retail games have: the
    analysis sees the same program as without them."""
    pm, _ = _gap_program()
    assert sorted(pm.analyzer.functions) == sorted(program.analyzer.functions)
    assert min(r.vaddr for r in pm.elf.address_space.regions if r.filesz) == 0x10000


def test_image_base_zero_does_not_shift_anything():
    """Ghidra says image base 0 (the empty segments), but the code is where the
    file says. Trusting the image base would move everything 0x10000 down."""
    from cellscope.ghidra.apply import find_load_delta

    pm, _ = _gap_program()
    facade = _MemoryFacade(pm, shift=0, image_base=0)
    old_formula = facade.image_base() - min(r.vaddr for r in pm.elf.address_space.regions)
    assert old_formula == -0x10000
    assert find_load_delta(facade, pm) == 0


def test_a_real_move_is_found():
    from cellscope.ghidra.apply import find_load_delta

    pm, _ = _gap_program()
    facade = _MemoryFacade(pm, shift=0x100000, image_base=0x110000)
    assert find_load_delta(facade, pm) == 0x100000


def test_no_match_stops_before_anything_is_applied():
    import pytest

    from cellscope.errors import CellScopeError
    from cellscope.ghidra.apply import find_load_delta

    pm, _ = _gap_program()
    facade = _MemoryFacade(pm, shift=0, image_base=0, bytes_at=lambda off, n: b"\x5a" * n)
    with pytest.raises(CellScopeError):
        find_load_delta(facade, pm)


def test_unrelocated_prx_in_ghidra():
    """PS3_Analyze on a PRX Ghidra did not relocate: Ghidra holds the original
    bytes, CellScope analyzed the relocated ones. Only bytes relocation left
    alone are compared, so the shift is still found."""
    import synthetic_prx
    from cellscope.ghidra.apply import find_load_delta
    from cellscope.pipeline import Options, analyze

    original = synthetic_prx.build_prx(with_symbols=True)[0]
    pm = analyze(original, Options())
    assert pm.relocations.changed
    facade = _MemoryFacade(pm, shift=0, image_base=0x10000,
                           bytes_at=lambda off, n: original[off:off + n])
    assert find_load_delta(facade, pm, original=original) == 0

