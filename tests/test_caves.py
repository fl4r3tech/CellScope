"""Code-cave discovery, and the two ways it lies to you.

Both cases here were found by running the scanner on a retail PS3 game executable and
looking at what it offered. Neither is visible from the bytes: a run of zeros in
an executable segment looks identical whether it is slack between functions or
slack inside the program-header table. The first is a stub site. The second
bricks the boot.
"""

import dataclasses

from cellscope.analysis.caves import (
    KIND_CODE,
    KIND_DATA,
    KIND_HEADER,
    KIND_UNKNOWN,
    Cave,
    _classify,
    best_cave_for,
    find_caves,
    reserved_ranges,
)
from cellscope.elf.elffile import AddressSpace, ElfFile, Region

PF_X = 1
PF_R = 4


@dataclasses.dataclass
class FakeSection:
    """The four attributes ``_classify`` reads from a section header."""

    index: int
    name: str
    sh_addr: int
    sh_size: int
    executable: bool


def _space(base=0x10000, size=0x2000, flags=PF_X | PF_R):
    return AddressSpace(
        bytes(size),
        [Region(vaddr=base, memsz=size, offset=0, filesz=size, flags=flags, name="seg0")],
    )


# ---------------------------------------------------------------------------
# The trap that costs you a console: padding inside the load metadata
# ---------------------------------------------------------------------------


def test_padding_that_overlaps_the_program_header_table_is_hazardous():
    """A PS3 PT_LOAD maps from file offset 0, so the phdr table is in memory.

    On a real retail executable the scanner offered three 36-byte "caves" at
    0x000100C0, 0x000100F8 and 0x00010130, all alignment zeros *inside* the
    program-header table. They are outside every function, they are executable,
    and they are perfect padding. Writing a stub there corrupts what the loader
    reads before the first instruction runs, and the failure has no relationship
    to the hook.
    """
    cave = Cave(0x000100C0, 36, "zero")
    reserved = [(0x00010040, 0x00010200, "program header table")]
    _classify(cave, [], reserved, _space())

    assert cave.kind == KIND_HEADER
    assert not cave.usable
    assert any("program header table" in h for h in cave.hazards)


def test_the_header_trap_is_caught_without_being_handed_an_elf():
    """Forgetting ``elf=`` must not silently disable the check that matters.

    The extent is read out of the mapped image: a PS3 PT_LOAD maps from file
    offset 0, so the magic, ``e_phoff`` and ``e_phnum`` are all right there. A
    safety check that depends on the caller remembering an optional argument is
    not a safety check.
    """
    # A 64-bit big-endian header claiming 7 program headers of 0x38 at 0x40,
    # then zeros: exactly the real layout, and the zeros scan as a cave.
    head = bytearray(0x2000)
    head[0:6] = b"\x7fELF\x02\x02"
    head[52:54] = (0x40).to_bytes(2, "big")   # e_ehsize
    head[32:40] = (0x40).to_bytes(8, "big")   # e_phoff
    head[54:56] = (0x38).to_bytes(2, "big")   # e_phentsize
    head[56:58] = (7).to_bytes(2, "big")      # e_phnum
    space = AddressSpace(
        bytes(head),
        [Region(vaddr=0x10000, memsz=0x2000, offset=0, filesz=0x2000,
                flags=PF_X | PF_R, name="seg0")],
    )

    every = find_caves(space, None, min_size=0x40, include_hazardous=True)
    covering = [c for c in every if c.start <= 0x10100 < c.end]
    assert covering, "the zeros inside the phdr table should still be *found*"
    assert all(c.kind == KIND_HEADER and not c.usable for c in covering)

    # And excluded from what a caller gets by default.
    assert not any(c.start <= 0x10100 < c.end
                   for c in find_caves(space, None, min_size=0x40))


def test_padding_with_nothing_to_classify_it_is_unknown_and_not_trusted():
    space = _space()
    assert find_caves(space, None, min_size=0x40) == []
    plain = find_caves(space, None, min_size=0x40, include_hazardous=True)
    assert len(plain) == 1
    assert plain[0].kind == KIND_UNKNOWN
    assert not plain[0].usable
    assert any("pass elf=" in h for h in plain[0].hazards)


def test_best_cave_for_never_returns_a_hazardous_cave():
    """The picker is the last line of defence: callers pass whatever list they have."""
    good = Cave(0x00200000, 0x80, "zero", kind=KIND_CODE)
    bad = Cave(0x00100100, 0x800, "zero", kind=KIND_HEADER, hazards=["overlaps the ELF header"])

    # `bad` is larger and nearer, so it wins on every metric except safety.
    assert best_cave_for([bad, good], 0x00100000, need=0x40) is good
    assert best_cave_for([bad], 0x00100000, need=0x40) is None


def test_reserved_ranges_are_reported_for_every_segment_that_maps_them():
    """One file range can be mapped twice; both copies are fatal to overwrite."""

    class FakePh:
        def __init__(self, off, va, filesz):
            self.p_offset, self.p_vaddr, self.p_filesz = off, va, filesz

    class FakeElf:
        program_headers = [FakePh(0, 0x10000, 0x1000), FakePh(0, 0x90000, 0x1000)]

        class header:
            e_ehsize = 0x40
            e_phoff = 0x40
            e_phentsize = 0x38
            e_phnum = 2
            e_shoff = 0
            e_shentsize = 0
            e_shnum = 0

    got = reserved_ranges(FakeElf())
    starts = {a for a, _, _ in got}
    assert 0x10000 in starts and 0x90000 in starts, "both mappings must be reported"


# ---------------------------------------------------------------------------
# Classification: code padding vs data padding
# ---------------------------------------------------------------------------


def test_padding_after_an_executable_section_is_code_padding():
    text = FakeSection(1, ".text", 0x10000, 0x400, executable=True)
    rodata = FakeSection(2, ".rodata", 0x10500, 0x100, executable=False)
    cave = Cave(0x10400, 0x100, "nop")
    _classify(cave, [text, rodata], [], _space())

    assert cave.kind == KIND_CODE
    assert cave.usable
    assert cave.after == ".text" and cave.before == ".rodata"


def test_alignment_slack_between_data_sections_is_not_usable():
    """Data-area padding is classified, and refused, even inside an r-x segment.

    Measured on retail hardware: the program header said r-x, yet a stub placed
    in data-area padding never ran -- while the same stub split across alignment
    gaps inside the SHF_EXECINSTR sections did. Section flags, not segment
    flags, predict what executes.
    """
    ro = FakeSection(1, ".rodata", 0x10000, 0x400, executable=False)
    nxt = FakeSection(2, ".data", 0x10500, 0x100, executable=False)
    cave = Cave(0x10400, 0x100, "zero")
    _classify(cave, [ro, nxt], [], _space())

    assert cave.kind == KIND_DATA
    assert not cave.usable
    assert any("SHF_EXECINSTR" in h for h in cave.hazards)


def test_data_padding_in_a_non_executable_region_is_rejected():
    ro = FakeSection(1, ".rodata", 0x10000, 0x400, executable=False)
    cave = Cave(0x10400, 0x100, "zero")
    _classify(cave, [ro], [], _space(flags=PF_R))

    assert cave.kind == KIND_DATA
    assert not cave.usable


def test_a_binary_without_section_headers_yields_no_usable_cave():
    cave = Cave(0x10400, 0x100, "zero")
    _classify(cave, [], [], _space())
    assert not cave.usable
    assert any("no section headers" in h for h in cave.hazards)


def test_padding_inside_an_executable_section_is_code_padding():
    text = FakeSection(1, ".text", 0x10000, 0x1000, executable=True)
    cave = Cave(0x10800, 0x80, "nop")
    _classify(cave, [text], [], _space())

    assert cave.kind == KIND_CODE


def test_a_header_verdict_is_not_overwritten_by_section_classification():
    """Hazard first: a cave that is both header slack and data-adjacent is unusable."""
    ro = FakeSection(1, ".rodata", 0x10000, 0x400, executable=False)
    cave = Cave(0x10400, 0x40, "zero")
    _classify(cave, [ro], [(0x10400, 0x10440, "ELF header")], _space())

    assert cave.kind == KIND_HEADER
    assert not cave.usable


# ---------------------------------------------------------------------------
# Integration, on the synthetic image
# ---------------------------------------------------------------------------


def test_find_caves_accepts_an_elf_and_stays_consistent(elf_bytes, program):
    """Passing the ELF must not change which runs are found, only what we know."""
    elf = ElfFile(elf_bytes)
    space, an = program.elf.address_space, program.analyzer

    without = find_caves(space, an, min_size=0x40, include_hazardous=True)
    with_elf = find_caves(space, an, min_size=0x40, elf=elf, include_hazardous=True)

    assert {(c.start, c.size) for c in without} == {(c.start, c.size) for c in with_elf}


def test_a_cave_never_overlaps_a_discovered_function(program, elf_bytes):
    elf = ElfFile(elf_bytes)
    caves = find_caves(program.elf.address_space, program.analyzer, min_size=0x40, elf=elf,
                       include_hazardous=True)
    for c in caves:
        for fn in program.analyzer.functions.values():
            assert not (c.start < fn.end and c.end > fn.start), (
                f"cave 0x{c.start:08X}+{c.size} overlaps function 0x{fn.start:08X}"
            )


def test_reachability_is_the_ppc_branch_limit():
    c = Cave(0x02100000, 0x80, "zero", kind=KIND_CODE)
    assert c.reachable_from(0x00100001)          # just inside +/-32 MiB
    assert not c.reachable_from(0x00000000)      # 33 MiB away
    assert best_cave_for([c], 0x00000000, need=0x40) is None
