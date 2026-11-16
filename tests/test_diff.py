"""Cross-version matching, exercised against a simulated rebuild."""

from cellscope import Options, analyze
from cellscope.analysis.diff import diff, port_names

import synthetic


def _analyze(data):
    return analyze(data, Options())


def test_identical_builds_match_completely(elf_bytes):
    a = _analyze(elf_bytes)
    b = _analyze(elf_bytes)
    result = diff(a.elf.address_space, a.analyzer, b.elf.address_space, b.analyzer)
    assert not result.removed, f"unmatched in old: {[hex(x) for x in result.removed]}"
    assert not result.added, f"unmatched in new: {[hex(x) for x in result.added]}"
    assert len(result.matches) == len(a.analyzer.functions)
    assert all(not m.changed for m in result.matches)


def test_rebuilt_binary_still_matches(elf_bytes):
    """Same code, moved. Addresses are useless; behavior is not."""
    rebuilt, _ = synthetic.build(code_shift=0x400, string_shift=0x80)
    a = _analyze(elf_bytes)
    b = _analyze(rebuilt)

    result = diff(a.elf.address_space, a.analyzer, b.elf.address_space, b.analyzer)
    coverage = len(result.matches) / max(1, len(a.analyzer.functions))
    assert coverage >= 0.85, f"{result.summary()} (coverage {coverage:.0%})"
    # Everything moved, so no match should have a zero delta by accident.
    assert all(m.delta != 0 for m in result.matches if m.method != "fuzzy-shape")


def test_names_port_forward(elf_bytes, truth):
    rebuilt, rebuilt_truth = synthetic.build(code_shift=0x400, string_shift=0x80)
    a = _analyze(elf_bytes)
    b = _analyze(rebuilt)

    # Pretend we spent a week naming things in the old build.
    for name in ("FS_ReadFile", "Dvar_RegisterBool", "Cmd_AddCommand", "main"):
        fn = a.analyzer.functions.get(truth["functions"][name])
        if fn is not None:
            fn.name = name

    result = diff(a.elf.address_space, a.analyzer, b.elf.address_space, b.analyzer)
    ported = port_names(result, b.analyzer)
    assert ported >= 2, result.summary()

    mapping = result.name_map()
    for new_addr, name in mapping.items():
        expected = rebuilt_truth["functions"].get(name)
        if expected is not None:
            assert new_addr == expected, (
                f"{name} ported to 0x{new_addr:08X}, should be 0x{expected:08X}"
            )


def test_changed_body_is_reported(elf_bytes):
    """A function whose code actually changed must be flagged, not silently matched."""
    import struct

    a = _analyze(elf_bytes)
    mutated = bytearray(elf_bytes)
    # Flip a kept (non-address) instruction inside FS_ReadFile's prologue region.
    target = None
    for fn in a.analyzer.functions.values():
        if any("Couldn't open" in s for _, s in fn.string_refs):
            target = fn
            break
    assert target is not None
    region = a.elf.address_space.region_for(target.start)
    off = region.offset + (target.start - region.vaddr) + 12
    struct.pack_into(">I", mutated, off, 0x7C0802A6)  # replace with mflr r0

    b = _analyze(bytes(mutated))
    result = diff(a.elf.address_space, a.analyzer, b.elf.address_space, b.analyzer)
    changed = {m.old for m in result.changed}
    assert target.start in changed or target.start in set(result.removed)
