"""``.opd`` (official procedure descriptor) table and TOC base resolution.

PowerPC64 ELFv1 background, briefly
-----------------------------------
On this ABI a "function pointer" does not point at code. It points at a small
descriptor (on PS3 PPU images typically ``{u32 code_address, u32 toc}``), and
the caller loads *both*: it jumps to ``code_address`` with ``r2`` set to ``toc``.

Two consequences drive everything below:

1. Every address in an export table, a vtable, or a callback field is a
   *descriptor* address, not a code address. If you hook it as if it were code,
   you patch a data table. Resolving descriptors to code is therefore step one
   of any real analysis.
2. ``r2`` (the TOC pointer) is effectively a constant for the whole module. Once
   you know it, every ``ld rX, offset(r2)`` becomes a resolvable data reference,
   which is exactly the class of cross-reference Ghidra silently drops when it
   fails to infer r2, and exactly why string xrefs go missing.

We derive the TOC base from the *distribution* of toc values across the whole
descriptor table, not from a single descriptor. If 4,000 descriptors agree on
one value, that value is right; if they don't, something is off and you get told
rather than getting a silently wrong r2 applied to the whole program.
"""

from __future__ import annotations

import collections
import dataclasses
from typing import Dict, List, Optional, Tuple

from ..elf import constants as C
from ..elf.elffile import AddressSpace, ElfFile, Region


@dataclasses.dataclass(frozen=True)
class OpdEntry:
    descriptor: int  # address of the descriptor itself
    code: int  # real function entry point
    toc: int  # r2 value to use
    env: int = 0  # ELFv1 third field; 0 on PS3


@dataclasses.dataclass
class OpdTable:
    entries: List[OpdEntry] = dataclasses.field(default_factory=list)
    entry_size: int = C.SIZEOF_OPD_ENTRY
    start: int = 0
    end: int = 0
    source: str = ""
    toc_base: Optional[int] = None
    toc_confidence: float = 0.0
    warnings: List[str] = dataclasses.field(default_factory=list)

    def __post_init__(self) -> None:
        self._by_descriptor: Dict[int, OpdEntry] = {e.descriptor: e for e in self.entries}
        self._by_code: Dict[int, OpdEntry] = {}
        for e in self.entries:
            self._by_code.setdefault(e.code, e)

    def rebuild_index(self) -> None:
        self._by_descriptor = {e.descriptor: e for e in self.entries}
        self._by_code = {}
        for e in self.entries:
            self._by_code.setdefault(e.code, e)

    def lookup(self, descriptor_addr: int) -> Optional[OpdEntry]:
        return self._by_descriptor.get(descriptor_addr)

    def code_for(self, descriptor_addr: int) -> Optional[int]:
        e = self.lookup(descriptor_addr)
        return e.code if e else None

    def descriptor_for(self, code_addr: int) -> Optional[int]:
        e = self._by_code.get(code_addr)
        return e.descriptor if e else None

    def toc_for_code(self, code_addr: int) -> Optional[int]:
        """The r2 this function's own descriptor gives it, if it has one."""
        e = self._by_code.get(code_addr)
        return e.toc if e else None

    @property
    def toc_groups(self) -> List[Tuple[int, int]]:
        """``[(toc, descriptor count)]``, largest group first.

        A large PS3 program can have more than one TOC: the linker starts a new
        one when the first fills up, and every descriptor carries the r2 its
        function expects. So one module can hold two (or more) legitimate r2
        values, each shared by a block of functions.
        """
        counts = collections.Counter(e.toc for e in self.entries)
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))

    @property
    def code_addresses(self) -> List[int]:
        return [e.code for e in self.entries]

    def __len__(self) -> int:
        return len(self.entries)


# r2 points this far past the start of the TOC, so that signed 16-bit offsets
# reach both ways. When the TOC and all that follows it are smaller than this,
# r2 is past the end of the mapped data (a PSL1GHT sample: TOC at 0x42AC8, data
# ends at 0x43278, r2 0x4AA00).
TOC_BIAS = 0x8000


def plausible_r2(space: AddressSpace, value: Optional[int]) -> bool:
    """Whether *value* can be an r2: a TOC is data, never code.

    When something is mapped at the address itself, that has to be data. When
    nothing is, the start of the TOC, ``TOC_BIAS`` before it, has to be.
    Everything that believes an r2 found in the file asks this first.
    """
    if not value:
        return False
    at = value if space.is_mapped(value) else value - TOC_BIAS
    return at > 0 and space.is_mapped(at) and not space.is_executable(at)


def _plausible_descriptor_pair(space: AddressSpace, code: int, toc: int) -> bool:
    return (
        code != 0
        and space.is_executable(code)
        and code % 4 == 0
        and plausible_r2(space, toc)
    )


def _read_table(
    space: AddressSpace, start: int, end: int, entry_size: int
) -> Tuple[List[OpdEntry], int]:
    """Read descriptors in ``[start, end)``. Returns (entries, bad_count)."""
    entries: List[OpdEntry] = []
    bad = 0
    addr = start
    while addr + entry_size <= end:
        if entry_size == C.SIZEOF_OPD_ENTRY:
            code = space.try_u32(addr)
            toc = space.try_u32(addr + 4)
            env = 0
        else:
            try:
                code = space.u64(addr)
                toc = space.u64(addr + 8)
                env = space.u64(addr + 16)
            except Exception:
                code = toc = None
                env = 0
        if code is None or toc is None:
            bad += 1
        elif _plausible_descriptor_pair(space, code, toc):
            entries.append(OpdEntry(addr, code, toc, env))
        elif code == 0 and toc == 0:
            pass  # padding, not an error
        else:
            bad += 1
        addr += entry_size
    return entries, bad


def _entry_in_32bit_form(
    space: AddressSpace, entry: int, start: int, end: int, entries: List[OpdEntry]
) -> Optional[OpdEntry]:
    """The entry point's descriptor when a 64-bit table holds it in the 32-bit form.

    rust-ps3's linker step writes ``{u32 code, u32 toc}`` over the first
    doubleword of the slot ``e_entry`` points at and leaves every other slot
    ``{u64 code, u64 toc, ...}``. The 64-bit reading of that one slot is not an
    address. Only that slot is tried, and the pair must pass the usual check and
    name an r2 that the table's other descriptors use, so a bad entry descriptor
    stays rejected.
    """
    size = C.SIZEOF_OPD_ENTRY64
    if not start <= entry <= end - size or (entry - start) % size:
        return None
    code, toc = space.try_u32(entry), space.try_u32(entry + 4)
    if code is None or toc is None or not _plausible_descriptor_pair(space, code, toc):
        return None
    if all(e.toc != toc for e in entries):
        return None
    return OpdEntry(entry, code, toc)


def entry_descriptor_outside_table(
    space: AddressSpace, entry: int, table: Optional[OpdTable] = None
) -> Optional[OpdEntry]:
    """The entry point's descriptor when it is in no table.

    The kernel reads ``{u32 code, u32 r2}`` at ``e_entry``, wherever that is.
    PSL1GHT puts the pair in ``.rodata``, away from ``.opd``, and writes the
    code address twice, because its ``_start`` loads ``r2`` itself: ``toc`` is 0
    then. A real ``r2`` in the second word is believed when the table has a
    descriptor that uses it too, or when the file has no table to ask.
    """
    if not entry or space.is_executable(entry):
        return None
    if table and table.start <= entry < table.end:
        return None  # a slot the table rejected: no code address is made up
    code, second = space.try_u32(entry), space.try_u32(entry + 4)
    if not code or second is None or code % 4 or not space.is_executable(code):
        return None
    if second == code:
        return OpdEntry(entry, code, 0)
    if not _plausible_descriptor_pair(space, code, second):
        return None
    if table and all(e.toc != second for e in table.entries):
        return None
    return OpdEntry(entry, code, second)


def entry_code_outside_table(
    space: AddressSpace, entry: int, table: Optional[OpdTable] = None
) -> Optional[int]:
    """The code address in that descriptor."""
    found = entry_descriptor_outside_table(space, entry, table)
    return found.code if found else None


def _detect_entry_size(space: AddressSpace, start: int, end: int) -> int:
    """Choose between the 8-byte PPU32 form and the 24-byte true ELFv1 form."""
    scores = {}
    for size in (C.SIZEOF_OPD_ENTRY, C.SIZEOF_OPD_ENTRY64):
        probe_end = min(end, start + size * 32)
        entries, bad = _read_table(space, start, probe_end, size)
        scores[size] = len(entries) - bad * 2
    return max(scores, key=lambda k: scores[k])


def _derive_toc(entries: List[OpdEntry]) -> Tuple[Optional[int], float]:
    """Main TOC = the largest group's toc value.

    Confidence is the share of descriptors whose toc is shared by at least one
    other descriptor. A second TOC group is not disagreement: on a big program
    it is the linker's second TOC, and each function still gets its own r2
    from its descriptor. A toc that appears on a single descriptor is what
    looks like noise, so only those count against it.
    """
    if not entries:
        return None, 0.0
    counts = collections.Counter(e.toc for e in entries)
    value, hits = counts.most_common(1)[0]
    if len(entries) == 1:
        return value, 1.0
    grouped = sum(n for n in counts.values() if n > 1)
    return value, grouped / len(entries)


def _grow(
    space: AddressSpace, region: Region, lo: int, hi: int, size: int, entry: int
) -> OpdTable:
    """The table around ``[lo, hi)``, with no section to say where it ends.

    It ends where the descriptors do. One slot that is not a descriptor does not
    end it when the one behind it is, and names an r2 the table already uses:
    with a section table such a slot is counted and the rest is read, and the
    entry point's own slot can look like that (:func:`_entry_in_32bit_form`).
    """
    limit = region.vaddr + region.filesz

    def good(addr: int) -> Optional[OpdEntry]:
        if not region.vaddr <= addr <= limit - size:
            return None
        return next(iter(_read_table(space, addr, addr + size, size)[0]), None)

    entries = _read_table(space, lo, hi, size)[0]
    seen = {e.toc for e in entries}
    for step in (-size, size):
        at = lo - size if step < 0 else hi
        while True:
            e = good(at)
            if e is None:
                e = good(at + step)
                if e is None or (seen and e.toc not in seen):
                    break
                at += step
            entries.append(e)
            seen.add(e.toc)
            at += step
            if step < 0:
                lo = e.descriptor
            else:
                hi = e.descriptor + size
    entries.sort(key=lambda e: e.descriptor)

    # The entry point's slot can also be the first or the last one.
    start, end = min(lo, entry), max(hi, entry + size)
    if (size == C.SIZEOF_OPD_ENTRY64 and (entry - lo) % size == 0
            and lo - start <= size and end - hi <= size):
        if all(e.descriptor != entry for e in entries):
            found = _entry_in_32bit_form(space, entry, start, end, entries)
            if found is not None:
                entries = sorted(entries + [found], key=lambda e: e.descriptor)
                lo, hi = start, end
    warnings: List[str] = []
    bad = _read_table(space, lo, hi, size)[1] - sum(
        1 for e in entries if e.descriptor == entry and not _read_table(
            space, entry, entry + size, size)[0])
    if len(entries) >= 4:
        if lo <= entry < hi and all(e.descriptor != entry for e in entries):
            warnings.append(f"the entry point's descriptor at 0x{entry:08X} failed validation")
            bad -= 1
        if bad > 0:
            warnings.append(f"descriptor table: {bad} entries failed validation")
    toc, conf = _derive_toc(entries)
    return OpdTable(entries, size, lo, hi, "", toc, conf, warnings)


def find_opd_table(
    elf: ElfFile, entry_point_hint: Optional[int] = None
) -> OpdTable:
    """Locate and parse the descriptor table.

    Strategies, in order of trust:

    1. A ``.opd`` section, when the section table survived.
    2. The segment/region containing the ELF entry point. On a main executable
       ``e_entry`` *is* a descriptor address, so whatever region holds it is the
       descriptor table. This is the strategy that works on stripped binaries.
    3. A scan for the longest run of valid ``{executable code, mapped toc}``
       pairs in read-only data.
    """
    space = elf.address_space
    entry = entry_point_hint if entry_point_hint is not None else elf.header.e_entry
    warnings: List[str] = []

    # -- strategy 1: named section
    sec = elf.section(*C.SECTION_OPD)
    if sec is not None and sec.sh_addr and sec.sh_size:
        size = _detect_entry_size(space, sec.sh_addr, sec.sh_addr + sec.sh_size)
        entries, bad = _read_table(space, sec.sh_addr, sec.sh_addr + sec.sh_size, size)
        if bad and size == C.SIZEOF_OPD_ENTRY64 and all(e.descriptor != entry for e in entries):
            found = _entry_in_32bit_form(
                space, entry, sec.sh_addr, sec.sh_addr + sec.sh_size, entries)
            if found is not None:
                entries = sorted(entries + [found], key=lambda e: e.descriptor)
                bad -= 1
        if entries:
            toc, conf = _derive_toc(entries)
            tbl = OpdTable(
                entries, size, sec.sh_addr, sec.sh_addr + sec.sh_size, f"section {sec.name}",
                toc, conf, warnings,
            )
            if bad:
                warnings.append(f".opd: {bad} entries failed validation")
            return tbl

    # -- strategy 2: region containing the entry point
    region = space.region_for(entry) if entry else None
    if region is not None and not region.executable:
        # The slot the entry point is in belongs to the table whatever it looks
        # like, so the table is grown from there with both slot sizes, and the
        # one that finds more wins. 8 is the PS3's own form.
        grown = [
            _grow(space, region, entry, entry + size, size, entry)
            for size in (C.SIZEOF_OPD_ENTRY, C.SIZEOF_OPD_ENTRY64)
        ]
        best_grown = max(grown, key=lambda t: len(t.entries))
        if len(best_grown.entries) >= 4:
            best_grown.source = "entry-point region growth"
            best_grown.warnings = warnings + best_grown.warnings
            return best_grown

    # -- strategy 3: longest valid run in read-only data
    best: Optional[OpdTable] = None
    for r in space.regions:
        if r.executable or r.filesz < 64:
            continue
        for size in (C.SIZEOF_OPD_ENTRY, C.SIZEOF_OPD_ENTRY64):
            run_start = None
            run: List[OpdEntry] = []
            addr = r.vaddr
            limit = r.vaddr + r.filesz - size
            while addr <= limit:
                one, _ = _read_table(space, addr, addr + size, size)
                if one:
                    if run_start is None:
                        run_start = addr
                    run.extend(one)
                else:
                    if len(run) >= 16 and (best is None or len(run) > len(best)):
                        best = _grow(space, r, run_start, addr, size, entry)
                        best.source = f"scan of {r.name}"
                    run_start = None
                    run = []
                # Outside a run, try every 8-byte boundary: a 24-byte table need
                # not start a multiple of 24 bytes into its segment.
                addr += size if one else 8
            if len(run) >= 16 and (best is None or len(run) > len(best)):
                best = _grow(space, r, run_start, addr, size, entry)
                best.source = f"scan of {r.name}"
    if best is not None:
        best.warnings = warnings + best.warnings + [
            "no .opd section and entry point did not land in a descriptor table; "
            "used the longest valid descriptor run found in read-only data"
        ]
        return best

    return OpdTable([], C.SIZEOF_OPD_ENTRY, 0, 0, "not found", None, 0.0,
                    warnings + ["no descriptor table located"])


def resolve_toc_base(
    elf: ElfFile,
    opd: Optional[OpdTable] = None,
    module_info_toc: Optional[int] = None,
) -> Tuple[Optional[int], str, float]:
    """Best-effort TOC (``r2``) base for the module.

    Returns ``(value, how_we_got_it, confidence_0_to_1)``. Callers should refuse
    to apply an r2 with low confidence rather than poison the whole program's
    decompilation: a wrong r2 is worse than no r2, because every TOC-relative
    reference then points somewhere plausible but false.
    """
    space = elf.address_space
    votes: List[Tuple[int, str, float]] = []

    if module_info_toc and plausible_r2(space, module_info_toc):
        votes.append((module_info_toc, "sceModuleInfo.toc / gp_value", 0.9))

    if opd is not None and opd.toc_base:
        groups = [g for g in opd.toc_groups if g[1] > 1]
        if len(groups) > 1:
            how = f"largest of {len(groups)} .opd toc groups"
        else:
            how = f"modal .opd toc ({opd.toc_confidence:.0%} agreement)"
        votes.append((opd.toc_base, how, opd.toc_confidence))

    # Entry-point descriptor: authoritative for a main executable.
    entry = elf.header.e_entry
    if entry and not space.is_executable(entry):
        toc = space.try_u32(entry + 4)
        # A PSL1GHT program's entry descriptor holds the code address twice and
        # _start loads r2 itself. An address in code is never r2.
        if plausible_r2(space, toc):
            votes.append((toc, "entry point descriptor +4", 0.85))

    # A .toc / .got section start is a weak but useful tiebreak.
    sec = elf.section(*C.SECTION_TOC)
    if sec is not None and sec.sh_addr and plausible_r2(space, sec.sh_addr + TOC_BIAS):
        # r2 conventionally points 0x8000 into the TOC so signed 16-bit offsets
        # can reach both directions.
        votes.append((sec.sh_addr + TOC_BIAS, f"section {sec.name} + 0x8000", 0.5))

    if not votes:
        return None, "no evidence", 0.0

    # Agreement across independent strategies raises confidence sharply.
    tally: Dict[int, List[Tuple[str, float]]] = collections.defaultdict(list)
    for value, how, conf in votes:
        tally[value].append((how, conf))
    best_value = max(tally, key=lambda v: (len(tally[v]), max(c for _, c in tally[v])))
    sources = tally[best_value]
    confidence = min(1.0, max(c for _, c in sources) + 0.1 * (len(sources) - 1))
    how = " + ".join(s for s, _ in sources)
    return best_value, how, confidence
