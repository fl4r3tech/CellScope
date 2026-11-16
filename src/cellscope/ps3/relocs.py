"""Relocation support for PS3 PRX/SPRX modules.

Why a PRX is unanalyzable without this
--------------------------------------
A ``.sprx`` is position-independent. Its ``.opd`` descriptors, its libstub and
libent tables, its vtables and its ``lis``/``ori`` address pairs are all written
with *unrelocated* values: usually segment-relative offsets from zero. Read them
as-is and every pointer lands outside mapped memory, so descriptor detection
fails, the TOC base fails, imports fail, and the reference engine finds nothing.
That is why the original toolkit's "relocations are not currently supported" line
is not a footnote: it is the reason PRX analysis does not work there.

Applying relocations turns the file into what the loader would have in memory,
and every downstream stage then behaves exactly as it does on a main executable.

Two formats
-----------
**SCE PPU relocations** (``PT_SCE_PPURELA``, 0x700000A4): Sony's own 24-byte
entry, which is segment-indexed rather than symbol-indexed::

    struct ppu_prx_relocation_info {   // 0x18 bytes, big-endian
        u64 offset;        // 0x00  offset within segment[index_addr]
        u16 unk0;          // 0x08
        u8  index_value;   // 0x0A  segment supplying the base value (0xFF = zero)
        u8  index_addr;    // 0x0B  segment the patch is written into
        u32 type;          // 0x0C  R_PPC64_* relocation type
        u64 ptr;           // 0x10  addend, relative to segment[index_value]
    };

    patch_at = segment[index_addr].vaddr + offset
    data     = (index_value == 0xFF ? 0 : segment[index_value].vaddr) + ptr

**Standard ELF RELA**: ``SHT_RELA`` sections / ``DT_RELA``, for objects that
carry the normal form. Same relocation types, symbol-indexed addends.

Relocation types implemented are the set PS3 modules actually use; anything else
is counted and reported rather than silently ignored, so an unusual module tells
you what it needed instead of producing a subtly wrong image.
"""

from __future__ import annotations

import dataclasses
import struct
from typing import Dict, List, Optional, Sequence, Tuple

from ..elf import constants as C
from ..elf.elffile import ElfFile, Region
from ..errors import ReadError

# PowerPC relocation types (the PPC64 numbering; PPC32 shares the low ones).
R_PPC64_ADDR32 = 1
R_PPC64_ADDR24 = 2
R_PPC64_ADDR16 = 3
R_PPC64_ADDR16_LO = 4
R_PPC64_ADDR16_HI = 5
R_PPC64_ADDR16_HA = 6
R_PPC64_ADDR14 = 7
R_PPC64_REL24 = 10
R_PPC64_REL14 = 11
R_PPC64_ADDR64 = 38
R_PPC64_REL64 = 44
R_PPC64_TOC = 51
R_PPC64_ADDR16_LO_DS = 57

TYPE_NAMES = {
    R_PPC64_ADDR32: "ADDR32",
    R_PPC64_ADDR24: "ADDR24",
    R_PPC64_ADDR16: "ADDR16",
    R_PPC64_ADDR16_LO: "ADDR16_LO",
    R_PPC64_ADDR16_HI: "ADDR16_HI",
    R_PPC64_ADDR16_HA: "ADDR16_HA",
    R_PPC64_ADDR14: "ADDR14",
    R_PPC64_REL24: "REL24",
    R_PPC64_REL14: "REL14",
    R_PPC64_ADDR64: "ADDR64",
    R_PPC64_REL64: "REL64",
    R_PPC64_TOC: "TOC",
    R_PPC64_ADDR16_LO_DS: "ADDR16_LO_DS",
}

SIZEOF_SCE_RELA = 0x18
NO_SEGMENT = 0xFF


@dataclasses.dataclass(frozen=True)
class Relocation:
    where: int  # virtual address being patched
    value: int  # fully resolved value to encode
    rtype: int
    source: str = ""

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.rtype, f"type{self.rtype}")


@dataclasses.dataclass
class RelocationResult:
    data: bytes  # the relocated image
    applied: int = 0
    skipped: int = 0
    failed: int = 0
    total: int = 0
    by_type: Dict[str, int] = dataclasses.field(default_factory=dict)
    unsupported: Dict[int, int] = dataclasses.field(default_factory=dict)
    sources: List[str] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.applied > 0

    @property
    def coverage(self) -> float:
        return self.applied / self.total if self.total else 0.0

    def summary(self) -> str:
        if not self.total:
            return "no relocations found (already-linked image or a main executable)"
        parts = [
            f"{self.applied}/{self.total} applied ({self.coverage:.0%})",
            "types: " + ", ".join(f"{k}x{v}" for k, v in sorted(self.by_type.items())),
        ]
        if self.unsupported:
            parts.append(
                "UNSUPPORTED: "
                + ", ".join(f"type{t}x{n}" for t, n in sorted(self.unsupported.items()))
            )
        if self.failed:
            parts.append(f"{self.failed} failed (target outside the file)")
        return "; ".join(parts)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _loadable_segments(elf: ElfFile) -> List:
    """Segments in program-header order: the array SCE relocation indices use."""
    return [p for p in elf.program_headers if p.p_type == C.PT_LOAD]


def parse_sce_relocations(elf: ElfFile) -> List[Relocation]:
    """Parse every ``PT_SCE_PPURELA`` segment."""
    segs = _loadable_segments(elf)
    out: List[Relocation] = []
    r = elf.reader
    for ph in elf.program_headers:
        if ph.p_type != C.PT_SCE_PPURELA or ph.p_filesz == 0:
            continue
        count = ph.p_filesz // SIZEOF_SCE_RELA
        for i in range(count):
            base = ph.p_offset + i * SIZEOF_SCE_RELA
            try:
                offset = r.u64_at(base + 0x00, "rela.offset")
                index_value = r.u8_at(base + 0x0A, "rela.index_value")
                index_addr = r.u8_at(base + 0x0B, "rela.index_addr")
                rtype = r.u32_at(base + 0x0C, "rela.type")
                ptr = r.u64_at(base + 0x10, "rela.ptr")
            except ReadError:
                break
            if index_addr >= len(segs):
                continue
            where = segs[index_addr].p_vaddr + offset
            if index_value == NO_SEGMENT:
                value = ptr
            elif index_value < len(segs):
                value = segs[index_value].p_vaddr + ptr
            else:
                continue
            out.append(Relocation(where, value & 0xFFFFFFFFFFFFFFFF, rtype, "PT_SCE_PPURELA"))
    return out


def parse_elf_relocations(elf: ElfFile, symbol_values: Optional[Dict[int, int]] = None
                          ) -> List[Relocation]:
    """Parse standard ``SHT_RELA`` sections.

    PS3 modules mostly use the SCE form, but hand-built objects and some SDK
    output carry the normal one. Symbol-relative addends need the symbol table;
    when it is absent we still handle the section-relative (``STN_UNDEF``) cases,
    which is the majority in a self-contained module.
    """
    out: List[Relocation] = []
    r = elf.reader
    entsize = 24 if elf.is64 else 12
    for sec in elf.sections:
        if sec.sh_type != C.SHT_RELA or sec.sh_size == 0:
            continue
        step = sec.sh_entsize or entsize
        for i in range(sec.sh_size // step):
            base = sec.sh_offset + i * step
            try:
                if elf.is64:
                    r_offset = r.u64_at(base, "r_offset")
                    r_info = r.u64_at(base + 8, "r_info")
                    r_addend = r.u64_at(base + 16, "r_addend")
                    rtype = r_info & 0xFFFFFFFF
                    sym_index = r_info >> 32
                else:
                    r_offset = r.u32_at(base, "r_offset")
                    r_info = r.u32_at(base + 4, "r_info")
                    r_addend = r.u32_at(base + 8, "r_addend")
                    rtype = r_info & 0xFF
                    sym_index = r_info >> 8
            except ReadError:
                break
            sym_value = (symbol_values or {}).get(sym_index, 0)
            out.append(
                Relocation(r_offset, (sym_value + r_addend) & 0xFFFFFFFFFFFFFFFF, rtype,
                           sec.name or ".rela")
            )
    return out


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------


def _encode(buf: bytearray, off: int, rtype: int, where: int, value: int) -> bool:
    """Write one relocation. Returns False for an unsupported type."""
    if rtype == R_PPC64_ADDR64:
        struct.pack_into(">Q", buf, off, value & 0xFFFFFFFFFFFFFFFF)
        return True
    if rtype == R_PPC64_ADDR32:
        struct.pack_into(">I", buf, off, value & 0xFFFFFFFF)
        return True
    if rtype == R_PPC64_REL64:
        struct.pack_into(">q", buf, off, _signed((value - where) & 0xFFFFFFFFFFFFFFFF, 64))
        return True
    if rtype in (R_PPC64_ADDR16, R_PPC64_ADDR16_LO):
        struct.pack_into(">H", buf, off, value & 0xFFFF)
        return True
    if rtype == R_PPC64_ADDR16_HI:
        struct.pack_into(">H", buf, off, (value >> 16) & 0xFFFF)
        return True
    if rtype == R_PPC64_ADDR16_HA:
        # The `@ha` adjustment: `addi` sign-extends its immediate, so when the
        # low half has bit 15 set the high half must be pre-incremented.
        hi = ((value >> 16) + (1 if value & 0x8000 else 0)) & 0xFFFF
        struct.pack_into(">H", buf, off, hi)
        return True
    if rtype == R_PPC64_ADDR16_LO_DS:
        # DS-form: the low two bits belong to the opcode, not the displacement.
        orig = struct.unpack_from(">H", buf, off)[0]
        struct.pack_into(">H", buf, off, (value & 0xFFFC) | (orig & 0x3))
        return True
    if rtype in (R_PPC64_ADDR24, R_PPC64_REL24):
        word = struct.unpack_from(">I", buf, off)[0]
        target = value if rtype == R_PPC64_ADDR24 else (value - where)
        struct.pack_into(">I", buf, off, (word & 0xFC000003) | (target & 0x03FFFFFC))
        return True
    if rtype in (R_PPC64_ADDR14, R_PPC64_REL14):
        word = struct.unpack_from(">I", buf, off)[0]
        target = value if rtype == R_PPC64_ADDR14 else (value - where)
        struct.pack_into(">I", buf, off, (word & 0xFFFF0003) | (target & 0x0000FFFC))
        return True
    return False


def _signed(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def apply_relocations(
    elf: ElfFile, relocations: Optional[Sequence[Relocation]] = None
) -> RelocationResult:
    """Return a relocated copy of the image.

    The original bytes are never modified; a new buffer is produced so you can
    keep both and diff them, which is the fastest way to sanity-check that
    relocation did what you expected.
    """
    if relocations is None:
        relocations = parse_sce_relocations(elf) or parse_elf_relocations(elf)

    buf = bytearray(elf.data)
    result = RelocationResult(data=bytes(buf), total=len(relocations))
    if not relocations:
        return result

    space = elf.address_space
    seen_sources = set()
    for rel in relocations:
        seen_sources.add(rel.source)
        off = space.to_offset(rel.where)
        if off is None:
            result.failed += 1
            continue
        width = 8 if rel.rtype in (R_PPC64_ADDR64, R_PPC64_REL64) else 4
        if off + width > len(buf):
            result.failed += 1
            continue
        if _encode(buf, off, rel.rtype, rel.where, rel.value):
            result.applied += 1
            result.by_type[rel.type_name] = result.by_type.get(rel.type_name, 0) + 1
        else:
            result.skipped += 1
            result.unsupported[rel.rtype] = result.unsupported.get(rel.rtype, 0) + 1

    result.data = bytes(buf)
    result.sources = sorted(s for s in seen_sources if s)
    if result.unsupported:
        result.warnings.append(
            "unsupported relocation types encountered: "
            + ", ".join(f"{t} (x{n})" for t, n in sorted(result.unsupported.items()))
            + ": those locations were left unpatched, so pointers there will be wrong"
        )
    return result


def relocate_file(elf: ElfFile) -> Tuple[ElfFile, RelocationResult]:
    """Convenience: relocate and hand back a fresh :class:`ElfFile`."""
    result = apply_relocations(elf)
    if not result.changed:
        return elf, result
    return ElfFile(result.data, path=elf.path), result


def needs_relocation(elf: ElfFile) -> bool:
    """Whether this image looks like it must be relocated before analysis.

    A PRX with relocation segments always does. A main executable never does.
    We check for the segments rather than trusting ``e_type`` alone, because
    some modules are marked ``ET_EXEC`` and still ship SCE relocations.
    """
    if any(p.p_type == C.PT_SCE_PPURELA and p.p_filesz for p in elf.program_headers):
        return True
    return any(
        s.sh_type == C.SHT_RELA and s.sh_size and s.allocated for s in elf.sections
    )
