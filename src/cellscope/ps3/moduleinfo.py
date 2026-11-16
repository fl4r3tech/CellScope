"""PS3 process/module metadata: PROC_PARAM, PROC_PRX, sceModuleInfo.

Why this file is written the way it is
--------------------------------------
The old toolkit located these structures by trusting one thing: a segment type,
or a fixed arithmetic trick on program header 0. When a binary deviated even
slightly (different SDK, stripped sections, an unusual segment order) the whole
run failed, usually with an unhelpful exception several layers down.

Here, every structure is found by *several* independent strategies, and each
candidate is scored by a validator that asks "does this actually look like the
thing?": magic numbers, size fields, pointer ranges that land in mapped memory,
name fields that are printable ASCII. The highest-scoring candidate wins, and
the losing candidates are kept in ``.diagnostics`` so that when something *is*
wrong you can see exactly what was tried and why each attempt was rejected.

That is the single biggest reason this rewrite should survive future builds.
"""

from __future__ import annotations

import dataclasses
from typing import List, Optional, Sequence

from ..elf import constants as C
from ..elf.elffile import KIND_EXEC, KIND_PRX, AddressSpace, ElfFile


@dataclasses.dataclass
class Candidate:
    """A possible location for a structure, with the evidence for and against."""

    addr: int
    strategy: str
    score: int
    notes: List[str] = dataclasses.field(default_factory=list)
    payload: object = None

    def __str__(self) -> str:  # pragma: no cover - human output
        return f"0x{self.addr:08X} via {self.strategy} score={self.score} :: " + "; ".join(
            self.notes
        )


@dataclasses.dataclass
class ProcParam:
    """``sys_process_param``: process scheduling/heap configuration."""

    addr: int
    size: int
    magic: int
    version: int
    sdk_version: int
    primary_prio: int
    primary_stacksize: int
    malloc_pagesize: int
    ppc_seg: int
    crash_dump_param_addr: int

    @property
    def sdk_version_string(self) -> str:
        v = self.sdk_version
        return f"{(v >> 16) & 0xFF:X}.{(v >> 8) & 0xFF:02X}.{v & 0xFF:02X}"


@dataclasses.dataclass
class ProcPrx:
    """``sys_process_prx_info``: where the import/export tables live."""

    addr: int
    size: int
    magic: int
    version: int
    libent_start: int
    libent_end: int
    libstub_start: int
    libstub_end: int

    @property
    def libent_size(self) -> int:
        return max(0, self.libent_end - self.libent_start)

    @property
    def libstub_size(self) -> int:
        return max(0, self.libstub_end - self.libstub_start)


@dataclasses.dataclass
class ModuleInfo:
    """``sceModuleInfo_ppu32``: the PRX equivalent of ProcPrx, plus a name/TOC."""

    addr: int
    attributes: int
    version_minor: int
    version_major: int
    name: str
    toc: int
    libent_start: int
    libent_end: int
    libstub_start: int
    libstub_end: int

    @property
    def version_string(self) -> str:
        return f"{self.version_major}.{self.version_minor}"


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------


def _plausible_pointer(space: AddressSpace, value: int, allow_zero: bool = True) -> bool:
    if value == 0:
        return allow_zero
    return space.is_mapped(value)


def _score_range(space: AddressSpace, start: int, end: int, notes: List[str], label: str) -> int:
    """Score an ordered [start, end) table range that should live in mapped memory."""
    if start == 0 and end == 0:
        notes.append(f"{label}: empty (0,0), allowed")
        return 1
    score = 0
    if end >= start:
        score += 2
    else:
        notes.append(f"{label}: end < start (0x{end:X} < 0x{start:X})")
        return -4
    if end - start > 0x100000:
        notes.append(f"{label}: implausibly large ({end - start:#x} bytes)")
        return -4
    if space.is_mapped(start):
        score += 2
    else:
        notes.append(f"{label}: start 0x{start:X} not mapped")
        score -= 4
    if end == start or space.is_mapped(end - 1):
        score += 2
    else:
        notes.append(f"{label}: end 0x{end:X} not mapped")
        score -= 4
    return score


# ---------------------------------------------------------------------------
# PROC_PARAM
# ---------------------------------------------------------------------------


def _read_proc_param(space: AddressSpace, addr: int) -> Optional[Candidate]:
    notes: List[str] = []
    try:
        size = space.u32(addr)
        magic = space.u32(addr + 4)
    except Exception:
        return None
    score = 0
    if magic == C.PROC_PARAM_MAGIC:
        score += 10
        notes.append("magic OK (0x13BCC5F6)")
    else:
        notes.append(f"magic mismatch (0x{magic:08X})")
        return Candidate(addr, "", -10, notes)
    if 0x10 <= size <= 0x100:
        score += 2
    else:
        notes.append(f"suspicious size 0x{size:X}")
        score -= 2

    def w(off: int) -> int:
        try:
            return space.u32(addr + off)
        except Exception:
            return 0

    pp = ProcParam(
        addr=addr,
        size=size,
        magic=magic,
        version=w(0x08),
        sdk_version=w(0x0C),
        primary_prio=w(0x10),
        primary_stacksize=w(0x14),
        malloc_pagesize=w(0x18),
        ppc_seg=w(0x1C),
        crash_dump_param_addr=w(0x20) if size > 0x20 else 0,
    )
    if 0 <= pp.primary_prio <= 0xFFF:
        score += 1
    if 0 < pp.primary_stacksize <= 0x1000000:
        score += 1
    return Candidate(addr, "", score, notes, pp)


def find_proc_param(elf: ElfFile) -> Optional[ProcParam]:
    """Locate ``sys_process_param``. Segment first, magic scan as a backstop."""
    space = elf.address_space
    best: Optional[Candidate] = None
    for ph in elf.segments_of_type(C.PT_PROC_PARAM):
        cand = _read_proc_param(space, ph.p_vaddr)
        if cand and cand.score > 0:
            cand.strategy = f"PT_PROC_PARAM segment #{ph.index}"
            if best is None or cand.score > best.score:
                best = cand
    if best is None:
        for addr in _scan_for_magic(space, C.PROC_PARAM_MAGIC, word_offset=4):
            cand = _read_proc_param(space, addr)
            if cand and cand.score > 0:
                cand.strategy = "magic scan"
                if best is None or cand.score > best.score:
                    best = cand
                break
    return best.payload if best else None  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# PROC_PRX
# ---------------------------------------------------------------------------


def _read_proc_prx(space: AddressSpace, addr: int) -> Optional[Candidate]:
    notes: List[str] = []
    try:
        size = space.u32(addr)
        magic = space.u32(addr + 4)
        version = space.u32(addr + 8)
        libent_start = space.u32(addr + 0x10)
        libent_end = space.u32(addr + 0x14)
        libstub_start = space.u32(addr + 0x18)
        libstub_end = space.u32(addr + 0x1C)
    except Exception:
        return None

    score = 0
    if magic == C.PROC_PRX_MAGIC:
        score += 10
        notes.append("magic OK (0x1B434CEC)")
    else:
        notes.append(f"magic mismatch (0x{magic:08X})")
        return Candidate(addr, "", -10, notes)
    if 0x10 <= size <= 0x100:
        score += 2
    score += _score_range(space, libent_start, libent_end, notes, "libent")
    score += _score_range(space, libstub_start, libstub_end, notes, "libstub")

    payload = ProcPrx(
        addr=addr,
        size=size,
        magic=magic,
        version=version,
        libent_start=libent_start,
        libent_end=libent_end,
        libstub_start=libstub_start,
        libstub_end=libstub_end,
    )
    return Candidate(addr, "", score, notes, payload)


def find_proc_prx(elf: ElfFile, diagnostics: Optional[List[Candidate]] = None) -> Optional[ProcPrx]:
    """Locate ``sys_process_prx_info`` in a main executable."""
    space = elf.address_space
    cands: List[Candidate] = []

    # Strategy 1: the segment that exists for exactly this purpose.
    for ph in elf.segments_of_type(C.PT_PROC_PRX):
        c = _read_proc_prx(space, ph.p_vaddr)
        if c:
            c.strategy = f"PT_PROC_PRX segment #{ph.index}"
            cands.append(c)

    # Strategy 2: some SDKs point PROC_PARAM's tail at the prx info.
    pp_seg = elf.segments_of_type(C.PT_PROC_PARAM)
    for ph in pp_seg:
        for delta in (0x20, 0x30, 0x40):
            c = _read_proc_prx(space, ph.p_vaddr + delta)
            if c and c.score > 0:
                c.strategy = f"adjacent to PT_PROC_PARAM +0x{delta:X}"
                cands.append(c)

    # Strategy 3: named section.
    sec = elf.section(".sys_proc_prx_param", ".sceProcPrx")
    if sec is not None and sec.sh_addr:
        c = _read_proc_prx(space, sec.sh_addr)
        if c:
            c.strategy = f"section {sec.name}"
            cands.append(c)

    # Strategy 4: brute scan for the magic. Slow-ish but bounded, and it is the
    # thing that keeps working when Sony moves the metadata around again.
    if not any(c.score > 0 for c in cands):
        for addr in _scan_for_magic(space, C.PROC_PRX_MAGIC, word_offset=4):
            c = _read_proc_prx(space, addr)
            if c:
                c.strategy = "magic scan"
                cands.append(c)
                if c.score > 10:
                    break

    if diagnostics is not None:
        diagnostics.extend(cands)
    good = [c for c in cands if c.score > 0]
    if not good:
        return None
    return max(good, key=lambda c: c.score).payload  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# sceModuleInfo (PRX)
# ---------------------------------------------------------------------------


def _read_module_info(space: AddressSpace, addr: int) -> Optional[Candidate]:
    notes: List[str] = []
    try:
        attributes = space.u16(addr + 0x00)
        vmin = space.u8(addr + 0x02)
        vmaj = space.u8(addr + 0x03)
        raw_name = space.read(addr + 0x04, 28)
        toc = space.u32(addr + 0x20)
        libent_start = space.u32(addr + 0x24)
        libent_end = space.u32(addr + 0x28)
        libstub_start = space.u32(addr + 0x2C)
        libstub_end = space.u32(addr + 0x30)
    except Exception:
        return None

    score = 0
    name = raw_name.split(b"\x00")[0].decode("ascii", errors="replace")
    if name and all(32 <= b < 127 for b in raw_name.split(b"\x00")[0]):
        score += 4
        notes.append(f"name={name!r}")
    else:
        notes.append("name field is not printable ASCII")
        score -= 6
    # The 28-byte name field must be NUL-padded after the string.
    nul_pos = raw_name.find(b"\x00")
    if nul_pos >= 0 and set(raw_name[nul_pos:]) == {0}:
        score += 2
    else:
        notes.append("name field not NUL-padded")
        score -= 2

    if attributes <= 0xFFFF and vmaj <= 9 and vmin <= 99:
        score += 1

    if _plausible_pointer(space, toc, allow_zero=True):
        score += 3
        notes.append(f"toc=0x{toc:X}")
    else:
        notes.append(f"toc 0x{toc:X} not mapped")
        score -= 4

    score += _score_range(space, libent_start, libent_end, notes, "libent")
    score += _score_range(space, libstub_start, libstub_end, notes, "libstub")

    payload = ModuleInfo(
        addr=addr,
        attributes=attributes,
        version_minor=vmin,
        version_major=vmaj,
        name=name,
        toc=toc,
        libent_start=libent_start,
        libent_end=libent_end,
        libstub_start=libstub_start,
        libstub_end=libstub_end,
    )
    return Candidate(addr, "", score, notes, payload)


def find_module_info(
    elf: ElfFile, diagnostics: Optional[List[Candidate]] = None
) -> Optional[ModuleInfo]:
    """Locate ``sceModuleInfo_ppu32`` in a PRX/SPRX."""
    space = elf.address_space
    cands: List[Candidate] = []

    # Strategy 1: a named section, when the section table survived.
    sec = elf.section(*C.SECTION_MODULE_INFO)
    if sec is not None and sec.sh_addr:
        c = _read_module_info(space, sec.sh_addr)
        if c:
            c.strategy = f"section {sec.name}"
            cands.append(c)

    # Strategy 2/3: the classic program-header-0 conventions. Both forms are in
    # the wild depending on SDK, so we try both instead of betting on one.
    loads = [p for p in elf.program_headers if p.p_type == C.PT_LOAD]
    if loads:
        ph0 = loads[0]
        for label, addr in (
            ("phdr0.p_paddr as vaddr", ph0.p_paddr),
            ("phdr0.p_vaddr + (p_paddr - p_offset)", ph0.p_vaddr + (ph0.p_paddr - ph0.p_offset)),
            ("phdr0.p_paddr - p_offset", ph0.p_paddr - ph0.p_offset),
        ):
            if addr <= 0:
                continue
            c = _read_module_info(space, addr)
            if c:
                c.strategy = label
                cands.append(c)

    # Strategy 4: the module info is always inside the first read-only segment
    # and 4-aligned; walk it looking for a valid structure. Bounded and reliable.
    if not any(c.score > 6 for c in cands):
        for r in space.regions:
            if r.writable or r.filesz == 0:
                continue
            limit = min(r.filesz, 0x40000)  # module info sits near the start
            for off in range(0, limit, 4):
                c = _read_module_info(space, r.vaddr + off)
                if c and c.score > 12:
                    c.strategy = f"scan of {r.name}"
                    cands.append(c)
                    break
            if any(c.score > 12 for c in cands):
                break

    if diagnostics is not None:
        diagnostics.extend(cands)
    good = [c for c in cands if c.score > 0]
    if not good:
        return None
    return max(good, key=lambda c: c.score).payload  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _scan_for_magic(space: AddressSpace, magic: int, word_offset: int = 0, limit: int = 1 << 22):
    """Yield candidate structure addresses whose word at *word_offset* is *magic*."""
    needle = magic.to_bytes(4, "big" if space.big_endian else "little")
    scanned = 0
    for r in space.regions:
        if r.filesz == 0 or r.executable:
            continue
        data = space.read(r.vaddr, r.filesz, f"scan {r.name}")
        start = 0
        while True:
            hit = data.find(needle, start)
            if hit < 0:
                break
            start = hit + 4
            if hit % 4 == 0 and hit >= word_offset:
                yield r.vaddr + hit - word_offset
        scanned += r.filesz
        if scanned > limit * 8:
            return


@dataclasses.dataclass
class MetadataResult:
    """Everything the metadata layer found, plus why."""

    kind: str
    proc_param: Optional[ProcParam] = None
    proc_prx: Optional[ProcPrx] = None
    module_info: Optional[ModuleInfo] = None
    diagnostics: List[Candidate] = dataclasses.field(default_factory=list)

    @property
    def libent_range(self) -> tuple:
        if self.proc_prx:
            return (self.proc_prx.libent_start, self.proc_prx.libent_end)
        if self.module_info:
            return (self.module_info.libent_start, self.module_info.libent_end)
        return (0, 0)

    @property
    def libstub_range(self) -> tuple:
        if self.proc_prx:
            return (self.proc_prx.libstub_start, self.proc_prx.libstub_end)
        if self.module_info:
            return (self.module_info.libstub_start, self.module_info.libstub_end)
        return (0, 0)

    @property
    def module_name(self) -> str:
        return self.module_info.name if self.module_info else ""


def parse_metadata(elf: ElfFile) -> MetadataResult:
    """Parse whichever metadata this image kind carries."""
    kind = elf.classify()
    diag: List[Candidate] = []
    res = MetadataResult(kind=kind, diagnostics=diag)

    if kind == KIND_EXEC:
        res.proc_param = find_proc_param(elf)
        res.proc_prx = find_proc_prx(elf, diag)
        # A main EBOOT can also carry a module info (statically linked PRXs).
        res.module_info = find_module_info(elf, diag)
    elif kind == KIND_PRX:
        res.module_info = find_module_info(elf, diag)
        res.proc_prx = find_proc_prx(elf, diag)
    else:
        # Unknown kind: try everything, take what validates.
        res.proc_param = find_proc_param(elf)
        res.proc_prx = find_proc_prx(elf, diag)
        res.module_info = find_module_info(elf, diag)
    return res
