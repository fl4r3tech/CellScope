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
