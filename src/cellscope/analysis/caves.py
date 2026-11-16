"""Code cave discovery.

A trampoline hook needs somewhere to put its stub, and on PPC a plain ``b``
reaches only ±32 MiB. So the question is never "is there free space" but "is
there free space *near this function*".

A cave is a run of bytes inside an executable region that no analyzed function
covers and that looks like padding: all zero, or all ``nop``. Both appear in
quantity between functions and at the end of ``.text``. We require the run to be
outside every discovered function body, because "unreferenced" is not the same
as "unused" and overwriting a real function is not a recoverable mistake.

**Not all padding in an executable segment is usable, and the difference is not
visible from the bytes.** Two traps, both found on a real retail PS3
executable:

*The ELF header area is padding too.* A PS3 ``PT_LOAD`` starts at the very top
of the image, so the ELF header and the program-header table are mapped.
followed by alignment zeros before the first code section. Those zeros scan as a
perfect cave. Overwriting them corrupts the metadata the loader reads, and the
title stops booting with nothing to point at.

*Data-area padding is NOT executable, even inside an ``r-x`` segment.* PS3
links ``.rodata`` and friends into the same ``r-x`` ``PT_LOAD`` as the code, so
the program headers say those gaps are executable. On retail hardware they are
not: a stub placed in data-area padding inside the ``r-x`` segment (with a clean
relative-branch tail, and with section flags hand-edited to ``X``) failed every
time, while the identical stub split across alignment gaps *inside* the
``SHF_EXECINSTR`` sections ran. Treat only code-section padding as usable, and
treat a binary with no section headers as unverifiable.

So each cave carries its provenance: which sections it falls between, whether
those are code or data, and whether anything reserved overlaps it. Callers get
``usable`` caves by default and can ask for the rest.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import AddressSpace, ElfFile
from . import ppc
from .xrefs import CodeAnalyzer

PAD_WORDS = (0x00000000, ppc.NOP)

# Cave classification.
KIND_CODE = "code-padding"        # between (or at the end of) executable sections
KIND_DATA = "data-padding"        # data-area slack in an r-x segment: NOT executable
KIND_HEADER = "header-padding"    # inside or adjacent to ELF/program-header metadata
KIND_UNKNOWN = "unclassified"     # no section headers to reason with


@dataclasses.dataclass
class Cave:
    start: int
    size: int
    fill: str
    kind: str = KIND_UNKNOWN
    hazards: List[str] = dataclasses.field(default_factory=list)
    after: str = ""   # section that ends where this cave begins
    before: str = ""  # section that begins where this cave ends

    @property
    def end(self) -> int:
        return self.start + self.size

    @property
    def usable(self) -> bool:
        """No known reason this cannot hold a stub."""
        return not self.hazards

    def distance_to(self, addr: int) -> int:
        if self.start <= addr < self.end:
            return 0
        return min(abs(addr - self.start), abs(addr - self.end))

    def reachable_from(self, addr: int, limit: int = 0x02000000) -> bool:
        """Whether a ``b`` at *addr* can reach this cave (±32 MiB)."""
        return self.distance_to(addr) < limit

    def describe(self) -> str:
        parts = [f"0x{self.start:08X}  {self.size} bytes  {self.fill}  {self.kind}"]
        if self.after or self.before:
            parts.append(f"between {self.after or '?'} and {self.before or '?'}")
        if self.hazards:
            parts.append("HAZARD: " + "; ".join(self.hazards))
        return "  |  ".join(parts)

    def to_dict(self) -> Dict:
        return {
            "start": f"0x{self.start:08X}",
            "size": self.size,
            "fill": self.fill,
            "kind": self.kind,
            "usable": self.usable,
            "hazards": list(self.hazards),
            "after": self.after,
            "before": self.before,
        }


def reserved_ranges_from_space(space: AddressSpace) -> List[Tuple[int, int, str]]:
    """Load metadata found by reading the mapped image, with no ``ElfFile``.

    A PS3 ``PT_LOAD`` almost always maps from file offset 0, which puts the ELF
    header and the program-header table at the bottom of the segment. You can
    read the magic straight out of the address space. Deriving the reserved
    extent from the bytes rather than from a caller-supplied ``ElfFile`` means
    the header trap is caught even when the caller forgets to pass one, which is
    the only way a safety check of this kind survives contact with real use.
    """
    out: List[Tuple[int, int, str]] = []
    for region in space.regions:
        head = space.try_read(region.vaddr, 64)
        if not head or len(head) < 64 or head[:4] != b"\x7fELF":
            continue
        is64 = head[4] == 2
        big = head[5] == 2
        order = "big" if big else "little"

        def u(off: int, size: int) -> int:
            return int.from_bytes(head[off : off + size], order)

        if is64:
            e_ehsize, e_phoff = u(52, 2), u(32, 8)
            e_phentsize, e_phnum = u(54, 2), u(56, 2)
        else:
            e_ehsize, e_phoff = u(40, 2), u(28, 4)
            e_phentsize, e_phnum = u(42, 2), u(44, 2)

        out.append((region.vaddr, region.vaddr + (e_ehsize or 64), "ELF header"))
        table = e_phentsize * e_phnum
        if table and e_phoff < region.filesz:
            start = region.vaddr + e_phoff
            out.append((start, start + table, "program header table"))
    return out


def reserved_ranges(elf: ElfFile) -> List[Tuple[int, int, str]]:
    """Virtual ranges that hold load metadata rather than program content.

    Only ranges that are actually mapped are returned. An unmapped section
    header table cannot be overwritten by a runtime patch, so it is not a
    hazard.
    """
    out: List[Tuple[int, int, str]] = []

    def add(offset: int, size: int, what: str) -> None:
        if size <= 0:
            return
        # A file range can be mapped by more than one segment; every mapped copy
        # is equally fatal to overwrite, so record them all.
        for ph in elf.program_headers:
            if ph.p_filesz and ph.p_offset <= offset < ph.p_offset + ph.p_filesz:
                va = ph.p_vaddr + (offset - ph.p_offset)
                out.append((va, va + size, what))

    h = elf.header
    add(0, h.e_ehsize or 64, "ELF header")
    add(h.e_phoff, h.e_phentsize * h.e_phnum, "program header table")
    add(h.e_shoff, h.e_shentsize * h.e_shnum, "section header table")
    return out


def _classify(
    cave: Cave,
    sections: Sequence,
    reserved: Sequence[Tuple[int, int, str]],
    space: AddressSpace,
    sections_supplied: bool = True,
) -> None:
    for start, end, what in reserved:
        if cave.start < end and cave.end > start:
            cave.kind = KIND_HEADER
            cave.hazards.append(f"overlaps the {what}")

    if not sections:
        if cave.kind != KIND_HEADER:
            cave.hazards.append(
                "no section headers: cannot confirm this lies in an executable section"
                if sections_supplied
                else "section headers not supplied (pass elf=): cannot confirm this "
                "lies in an executable section"
            )
        return

    before = [s for s in sections if s.sh_addr >= cave.end]
    after = [s for s in sections if s.sh_addr + s.sh_size <= cave.start]
    prev = max(after, key=lambda s: s.sh_addr + s.sh_size) if after else None
    nxt = min(before, key=lambda s: s.sh_addr) if before else None
    inside = [
        s for s in sections
        if s.sh_addr <= cave.start and s.sh_addr + s.sh_size >= cave.end
    ]

    cave.after = (prev.name or f"sec{prev.index}") if prev else ""
    cave.before = (nxt.name or f"sec{nxt.index}") if nxt else ""

    if cave.kind == KIND_HEADER:
        return

    if inside:
        cave.kind = KIND_CODE if any(s.executable for s in inside) else KIND_DATA
    elif prev is not None and prev.executable:
        cave.kind = KIND_CODE
    elif prev is not None or nxt is not None:
        cave.kind = KIND_DATA
    else:
        cave.kind = KIND_UNKNOWN

    if cave.kind == KIND_DATA:
        cave.hazards.append(
            "outside every executable (SHF_EXECINSTR) section: the segment says r-x, "
            "but code here did not run on retail hardware"
        )
    elif cave.kind == KIND_UNKNOWN:
        cave.hazards.append(
            "no section headers: cannot confirm this lies in an executable section"
        )


def find_caves(
    space: AddressSpace,
    analyzer: Optional[CodeAnalyzer] = None,
    min_size: int = 0x40,
    elf: Optional[ElfFile] = None,
    include_hazardous: bool = False,
) -> List[Cave]:
    """Runs of padding in executable memory that no function occupies.

    Load-metadata hazards are detected either way. The ELF header extent is read
    out of the mapped image. Pass *elf* so each cave can be classified as code
    padding or data padding from the section headers; without it nothing can be
    confirmed executable and every cave comes back hazardous.
    """
    covered: Set[int] = set()
    if analyzer is not None:
        for fn in analyzer.functions.values():
            covered.update(range(fn.start, max(fn.end, fn.start + 4), 4))

    out: List[Cave] = []
    for region in space.executable_regions:
        data = space.try_read(region.vaddr, region.filesz)
        if not data:
            continue
        run_start = None
        run_word = None
        for off in range(0, len(data) - 3, 4):
            addr = region.vaddr + off
            word = int.from_bytes(data[off : off + 4], "big")
            is_pad = word in PAD_WORDS and addr not in covered
            if is_pad and (run_word is None or word == run_word):
                if run_start is None:
                    run_start, run_word = addr, word
                continue
            if run_start is not None and addr - run_start >= min_size:
                out.append(
                    Cave(run_start, addr - run_start, "zero" if run_word == 0 else "nop")
                )
            run_start = addr if is_pad else None
            run_word = word if is_pad else None
        if run_start is not None:
            end = region.vaddr + (len(data) & ~3)
            if end - run_start >= min_size:
                out.append(Cave(run_start, end - run_start, "zero" if run_word == 0 else "nop"))

    sections = []
    reserved: List[Tuple[int, int, str]] = reserved_ranges_from_space(space)
    if elf is not None:
        sections = [s for s in elf.sections if s.allocated and s.sh_addr and s.sh_size]
        seen = set(reserved)
        reserved += [r for r in reserved_ranges(elf) if r not in seen]
    for cave in out:
        _classify(cave, sections, reserved, space, sections_supplied=elf is not None)

    if not include_hazardous:
        out = [c for c in out if c.usable]
    out.sort(key=lambda c: c.size, reverse=True)
    return out


def best_cave_for(
    caves: Sequence[Cave], addr: int, need: int, limit: int = 0x02000000
) -> Optional[Cave]:
    """The nearest usable cave of at least *need* bytes that a branch reaches."""
    usable = [
        c for c in caves
        if c.size >= need and c.usable and c.reachable_from(addr, limit)
    ]
    if not usable:
        return None
    return min(usable, key=lambda c: c.distance_to(addr))
