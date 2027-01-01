"""ELF container parsing for PS3 PPU (PPC64 BE) and SPU images.

This layer knows nothing about PS3 metadata. It only turns bytes into headers,
segments, sections, and an address<->offset mapping. Everything PS3-specific
lives in ``cellscope.ps3``.

Two things here matter to the rest of the toolkit:

``AddressSpace``
    Maps virtual addresses to file offsets using the *program headers*, not the
    section headers. Stripped or hand-rolled PS3 binaries frequently have
    garbage/absent section tables; the program headers are what the loader
    actually uses, so they are what we trust.

``ElfFile.classify()``
    Decides EXEC vs PRX vs SPU vs "this is still encrypted" up front, so callers
    branch on a single well-defined value instead of re-sniffing the file.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ..errors import (
    EncryptedFileError,
    NotAnElfError,
    ReadError,
    UnsupportedElfError,
)
from ..io.reader import BIG, LITTLE, BinaryReader
from . import constants as C


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ElfHeader:
    is64: bool
    big_endian: bool
    e_type: int
    e_machine: int
    e_version: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_flags: int
    e_ehsize: int
    e_phentsize: int
    e_phnum: int
    e_shentsize: int
    e_shnum: int
    e_shstrndx: int

    @property
    def type_name(self) -> str:
        return C.ET_NAMES.get(self.e_type, f"0x{self.e_type:X}")

    @property
    def machine_name(self) -> str:
        return C.EM_NAMES.get(self.e_machine, f"0x{self.e_machine:X}")


@dataclasses.dataclass(frozen=True)
class ProgramHeader:
    index: int
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int

    @property
    def type_name(self) -> str:
        return C.PT_NAMES.get(self.p_type, f"0x{self.p_type:08X}")

    @property
    def executable(self) -> bool:
        return bool(self.p_flags & C.PF_X)

    @property
    def writable(self) -> bool:
        return bool(self.p_flags & C.PF_W)

    @property
    def flag_string(self) -> str:
        return "".join(
            ch if self.p_flags & bit else "-"
            for bit, ch in ((C.PF_R, "r"), (C.PF_W, "w"), (C.PF_X, "x"))
        )

    def contains_vaddr(self, addr: int) -> bool:
        return self.p_memsz > 0 and self.p_vaddr <= addr < self.p_vaddr + self.p_memsz


@dataclasses.dataclass(frozen=True)
class SectionHeader:
    index: int
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int

    @property
    def type_name(self) -> str:
        return C.SHT_NAMES.get(self.sh_type, f"0x{self.sh_type:X}")

    @property
    def executable(self) -> bool:
        return bool(self.sh_flags & C.SHF_EXECINSTR)

    @property
    def allocated(self) -> bool:
        return bool(self.sh_flags & C.SHF_ALLOC)


# ---------------------------------------------------------------------------
# Address space
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Region:
    """One mapped range: virtual address <-> file offset."""

    vaddr: int
    memsz: int
    offset: int
    filesz: int
    flags: int
    name: str

    @property
    def end(self) -> int:
        return self.vaddr + self.memsz

    @property
    def executable(self) -> bool:
        return bool(self.flags & C.PF_X)

    @property
    def writable(self) -> bool:
        return bool(self.flags & C.PF_W)

    def contains(self, addr: int) -> bool:
        return self.vaddr <= addr < self.vaddr + self.memsz


class AddressSpace:
    """Virtual-address view of a loaded image.

    Reads go through here so that the analysis layer can work purely in virtual
    addresses (which is what a signature, an xref, and a runtime hook all speak)
    without ever handling a file offset.
    """

    def __init__(self, data: bytes, regions: Sequence[Region], big_endian: bool = True) -> None:
        self._data = data
        self._regions = sorted(regions, key=lambda r: r.vaddr)
        self._reader = BinaryReader(data, BIG if big_endian else LITTLE)
        self.big_endian = big_endian

    @property
    def regions(self) -> List[Region]:
        return list(self._regions)

    @property
    def executable_regions(self) -> List[Region]:
        return [r for r in self._regions if r.executable and r.filesz > 0]

    @property
    def min_addr(self) -> int:
        return self._regions[0].vaddr if self._regions else 0

    @property
    def max_addr(self) -> int:
        return max((r.end for r in self._regions), default=0)

    def region_for(self, addr: int) -> Optional[Region]:
        # Linear scan is fine: PS3 images have a handful of segments.
        for r in self._regions:
            if r.contains(addr):
                return r
        return None

    def is_mapped(self, addr: int) -> bool:
        return self.region_for(addr) is not None

    def is_executable(self, addr: int) -> bool:
        r = self.region_for(addr)
        return bool(r and r.executable)

    def to_offset(self, addr: int) -> Optional[int]:
        """File offset backing *addr*, or ``None`` for .bss-style memory."""
        r = self.region_for(addr)
        if r is None:
            return None
        delta = addr - r.vaddr
        if delta >= r.filesz:
            return None  # inside memsz but past filesz -> zero-filled, no bytes
        return r.offset + delta

    def read(self, addr: int, size: int, what: str = "read") -> bytes:
        off = self.to_offset(addr)
        if off is None:
            raise ReadError(addr, size, self.max_addr, f"{what} (unmapped va 0x{addr:X})")
        return self._reader.bytes_at(off, size, what)

    def try_read(self, addr: int, size: int) -> Optional[bytes]:
        try:
            return self.read(addr, size)
        except ReadError:
            return None

    def u8(self, addr: int) -> int:
        return self.read(addr, 1, "u8")[0]

    def u16(self, addr: int) -> int:
        b = self.read(addr, 2, "u16")
        return int.from_bytes(b, "big" if self.big_endian else "little")

    def u32(self, addr: int) -> int:
        b = self.read(addr, 4, "u32")
        return int.from_bytes(b, "big" if self.big_endian else "little")

    def u64(self, addr: int) -> int:
        b = self.read(addr, 8, "u64")
        return int.from_bytes(b, "big" if self.big_endian else "little")

    def try_u32(self, addr: int) -> Optional[int]:
        b = self.try_read(addr, 4)
        if b is None:
            return None
        return int.from_bytes(b, "big" if self.big_endian else "little")

    def cstring(self, addr: int, max_len: int = 4096) -> Optional[str]:
        """Read a NUL-terminated string at *addr*, or ``None`` if not readable."""
        off = self.to_offset(addr)
        if off is None:
            return None
        # The 0 has to be behind the text in memory too. The file goes on after a
        # segment with something that is somewhere else, or nowhere. Two regions
        # of one segment do follow each other.
        region = self.region_for(addr)
        stop = region.offset + region.filesz
        while stop < off + max_len and region.filesz == region.memsz:
            region = self.region_for(region.end)
            if region is None or region.offset != stop or not region.filesz:
                break
            stop = region.offset + region.filesz
        end = self._data.find(b"\x00", off, min(off + max_len, stop, len(self._data)))
        if end < 0:
            return None
        return self._data[off:end].decode("utf-8", errors="replace")

    def printable_cstring(self, addr: int, max_len: int = 512, min_len: int = 1) -> Optional[str]:
        """Like :meth:`cstring` but rejects anything that isn't plausible text.

        Used everywhere a pointer *claims* to be a name. Validating it is how
        we tell a real table from a coincidence.
        """
        s = self.cstring(addr, max_len)
        if s is None or len(s) < min_len:
            return None
        if not all(32 <= ord(c) < 127 or c in "\t" for c in s):
            return None
        return s

    def iter_words(self, start: int, end: int, step: int = 4):
        """Yield ``(addr, u32)`` across ``[start, end)``, skipping unmapped holes."""
        addr = start
        while addr < end:
            v = self.try_u32(addr)
            if v is not None:
                yield addr, v
            addr += step


# ---------------------------------------------------------------------------
# ElfFile
# ---------------------------------------------------------------------------

KIND_EXEC = "exec"
KIND_PRX = "prx"
KIND_SPU = "spu"
KIND_REL = "rel"
KIND_UNKNOWN = "unknown"


class ElfFile:
    """A parsed (decrypted) ELF."""

    def __init__(self, data: bytes, path: Optional[str] = None) -> None:
        self.data = data
        self.path = path
        detect_encrypted(data)  # raises EncryptedFileError with a useful message

        if len(data) < 16 or data[:4] != C.ELF_MAGIC:
            raise NotAnElfError(
                "file does not start with the ELF magic 7F 45 4C 46. "
                "If this came off a disc or PKG it is probably still a signed SELF."
            )

        ei_class = data[C.EI_CLASS]
        ei_data = data[C.EI_DATA]
        if ei_class not in (C.ELFCLASS32, C.ELFCLASS64):
            raise UnsupportedElfError(f"unknown EI_CLASS {ei_class}")
        if ei_data not in (C.ELFDATA2LSB, C.ELFDATA2MSB):
            raise UnsupportedElfError(f"unknown EI_DATA {ei_data}")

        self.is64 = ei_class == C.ELFCLASS64
        self.big_endian = ei_data == C.ELFDATA2MSB
        self.reader = BinaryReader(data, BIG if self.big_endian else LITTLE)

        self.header = self._parse_header()
        self.program_headers = self._parse_program_headers()
        self.sections = self._parse_sections()
        self._section_by_name: Dict[str, SectionHeader] = {
            s.name: s for s in self.sections if s.name
        }
        self.address_space = self._build_address_space()

    # -- construction -------------------------------------------------------

    @classmethod
    def from_path(cls, path: str) -> "ElfFile":
        with open(path, "rb") as fh:
            return cls(fh.read(), path=path)

    def _parse_header(self) -> ElfHeader:
        r = self.reader.at(16)  # skip e_ident
        e_type = r.u16("e_type")
        e_machine = r.u16("e_machine")
        e_version = r.u32("e_version")
        if self.is64:
            e_entry = r.u64("e_entry")
            e_phoff = r.u64("e_phoff")
            e_shoff = r.u64("e_shoff")
        else:
            e_entry = r.u32("e_entry")
            e_phoff = r.u32("e_phoff")
            e_shoff = r.u32("e_shoff")
        e_flags = r.u32("e_flags")
        e_ehsize = r.u16("e_ehsize")
        e_phentsize = r.u16("e_phentsize")
        e_phnum = r.u16("e_phnum")
        e_shentsize = r.u16("e_shentsize")
        e_shnum = r.u16("e_shnum")
        e_shstrndx = r.u16("e_shstrndx")
        return ElfHeader(
            self.is64,
            self.big_endian,
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        )

    def _parse_program_headers(self) -> List[ProgramHeader]:
        h = self.header
        out: List[ProgramHeader] = []
        if h.e_phoff == 0 or h.e_phnum == 0:
            return out
        entsize = h.e_phentsize or (56 if self.is64 else 32)
        for i in range(h.e_phnum):
            off = h.e_phoff + i * entsize
            r = self.reader.at(off)
            if self.is64:
                p_type = r.u32("p_type")
                p_flags = r.u32("p_flags")
                p_offset = r.u64("p_offset")
                p_vaddr = r.u64("p_vaddr")
                p_paddr = r.u64("p_paddr")
                p_filesz = r.u64("p_filesz")
                p_memsz = r.u64("p_memsz")
                p_align = r.u64("p_align")
            else:
                p_type = r.u32("p_type")
                p_offset = r.u32("p_offset")
                p_vaddr = r.u32("p_vaddr")
                p_paddr = r.u32("p_paddr")
                p_filesz = r.u32("p_filesz")
                p_memsz = r.u32("p_memsz")
                p_flags = r.u32("p_flags")
                p_align = r.u32("p_align")
            out.append(
                ProgramHeader(
                    i, p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align
                )
            )
        return out

    def _parse_sections(self) -> List[SectionHeader]:
        h = self.header
        out: List[SectionHeader] = []
        if h.e_shoff == 0 or h.e_shnum == 0:
            return out
        entsize = h.e_shentsize or (64 if self.is64 else 40)
        # Section headers are optional and frequently mangled in shipped PS3
        # binaries. A bad table must degrade to "no sections", never to a crash.
        try:
            raw: List[Tuple[int, ...]] = []
            for i in range(h.e_shnum):
                r = self.reader.at(h.e_shoff + i * entsize)
                if self.is64:
                    vals = (
                        r.u32("sh_name"),
                        r.u32("sh_type"),
                        r.u64("sh_flags"),
                        r.u64("sh_addr"),
                        r.u64("sh_offset"),
                        r.u64("sh_size"),
                        r.u32("sh_link"),
                        r.u32("sh_info"),
                        r.u64("sh_addralign"),
                        r.u64("sh_entsize"),
                    )
                else:
                    vals = (
                        r.u32("sh_name"),
                        r.u32("sh_type"),
                        r.u32("sh_flags"),
                        r.u32("sh_addr"),
                        r.u32("sh_offset"),
                        r.u32("sh_size"),
                        r.u32("sh_link"),
                        r.u32("sh_info"),
                        r.u32("sh_addralign"),
                        r.u32("sh_entsize"),
                    )
                raw.append(vals)

            strtab_off = strtab_size = 0
            if 0 <= h.e_shstrndx < len(raw):
                strtab_off = raw[h.e_shstrndx][4]
                strtab_size = raw[h.e_shstrndx][5]

            for i, v in enumerate(raw):
                name = ""
                if strtab_size:
                    name = self.reader.try_cstring_at(strtab_off + v[0], 256) or ""
                out.append(
                    SectionHeader(
                        i, name, v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9]
                    )
                )
        except ReadError:
            return []
        return out

    def _build_address_space(self) -> AddressSpace:
        regions: List[Region] = []
        for ph in self.program_headers:
            if ph.p_type != C.PT_LOAD or ph.p_memsz == 0:
                continue
            regions.append(
                Region(
                    vaddr=ph.p_vaddr,
                    memsz=ph.p_memsz,
                    offset=ph.p_offset,
                    filesz=min(ph.p_filesz, max(0, len(self.data) - ph.p_offset)),
                    flags=ph.p_flags,
                    name=f"seg{ph.index}",
                )
            )
        if not regions:
            # No PT_LOAD (relocatable object, or a stripped-to-sections file):
            # fall back to allocated sections so we still have *an* address space.
            for s in self.sections:
                if s.allocated and s.sh_size and s.sh_type != C.SHT_NOBITS:
                    flags = C.PF_R
                    if s.sh_flags & C.SHF_WRITE:
                        flags |= C.PF_W
                    if s.sh_flags & C.SHF_EXECINSTR:
                        flags |= C.PF_X
                    regions.append(
                        Region(s.sh_addr, s.sh_size, s.sh_offset, s.sh_size, flags, s.name)
                    )
        else:
            regions = self._refine_with_sections(regions)
        return AddressSpace(self.data, regions, self.big_endian)

    def _refine_with_sections(self, regions: List[Region]) -> List[Region]:
        """Split segment regions at section boundaries.

        Real PS3 executables put their constant data (strings, jump tables,
        ``.opd``, the import stubs) *inside* the ``r-x`` ``PT_LOAD``. A
        segment-only view therefore marks all of it executable, and every
        data-oriented scan (string extraction, table discovery, structure magic)
        skips it entirely. On a retail EBOOT that is the difference between
        finding one string and finding all of them.

        Section headers know the real boundaries, so when they survive we use
        them to refine the flags. When they do not, nothing changes and the
        segment view stands.
        """
        allocated = [
            s for s in self.sections if s.allocated and s.sh_addr and s.sh_size
        ]
        if not allocated:
            return regions

        out: List[Region] = []
        for r in regions:
            overlapping = sorted(
                (
                    s
                    for s in allocated
                    if s.sh_addr < r.end and s.sh_addr + s.sh_size > r.vaddr
                ),
                key=lambda s: s.sh_addr,
            )
            # Only worth splitting a segment whose sections disagree about exec.
            if not overlapping or len({s.executable for s in overlapping}) < 2:
                out.append(r)
                continue

            def sub(start: int, end: int, flags: int, name: str) -> Optional[Region]:
                if end <= start:
                    return None
                delta = start - r.vaddr
                filesz = max(0, min(end, r.vaddr + r.filesz) - start)
                return Region(start, end - start, r.offset + delta, filesz, flags, name)

            cursor = r.vaddr
            for s in overlapping:
                start = max(s.sh_addr, r.vaddr)
                end = min(s.sh_addr + s.sh_size, r.end)
                if end <= start:
                    continue
                gap = sub(cursor, start, r.flags, f"{r.name}.gap")
                if gap is not None:
                    out.append(gap)
                flags = C.PF_R
                if s.sh_flags & C.SHF_WRITE:
                    flags |= C.PF_W
                # GNU ld marks .opd executable though it sits in a data segment.
                # The loader goes by the segment, so a section can only say that
                # part of a code segment is data, not the other way round.
                if s.executable and r.executable:
                    flags |= C.PF_X
                piece = sub(
                    start, end,
                    flags,
                    s.name or f"{r.name}.sec{s.index}",
                )
                if piece is not None:
                    out.append(piece)
                cursor = max(cursor, end)
            tail = sub(cursor, r.end, r.flags, f"{r.name}.tail")
            if tail is not None:
                out.append(tail)
        return out

    # -- accessors ----------------------------------------------------------

    def section(self, *names: str) -> Optional[SectionHeader]:
        for n in names:
            s = self._section_by_name.get(n)
            if s is not None:
                return s
        return None

    def segments_of_type(self, p_type: int) -> List[ProgramHeader]:
        return [p for p in self.program_headers if p.p_type == p_type]

    def classify(self) -> str:
        h = self.header
        if h.e_machine == C.EM_SPU:
            return KIND_SPU
        if h.e_type in (C.ET_SCE_PPURELEXEC, C.ET_SCE_PPUREL, C.ET_DYN):
            return KIND_PRX
        if h.e_type == C.ET_EXEC:
            return KIND_EXEC
        if h.e_type == C.ET_REL:
            return KIND_REL
        return KIND_UNKNOWN

    @property
    def is_ppu(self) -> bool:
        return self.header.e_machine in (C.EM_PPC, C.EM_PPC64)

    def describe(self) -> str:
        h = self.header
        lines = [
            f"class      : ELF{'64' if self.is64 else '32'} "
            f"{'big' if self.big_endian else 'little'}-endian",
            f"e_type     : {h.type_name} (0x{h.e_type:X})  -> kind={self.classify()}",
            f"e_machine  : {h.machine_name} (0x{h.e_machine:X})",
            f"e_entry    : 0x{h.e_entry:X}",
            f"segments   : {len(self.program_headers)}   sections: {len(self.sections)}",
        ]
        for ph in self.program_headers:
            lines.append(
                f"  [{ph.index:2d}] {ph.type_name:<16} {ph.flag_string} "
                f"va=0x{ph.p_vaddr:010X} memsz=0x{ph.p_memsz:X} "
                f"off=0x{ph.p_offset:X} filesz=0x{ph.p_filesz:X}"
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Encrypted-container detection
# ---------------------------------------------------------------------------


def detect_encrypted(data: bytes) -> None:
    """Raise :class:`EncryptedFileError` if *data* is a signed SCE container.

    A retail ``EBOOT.BIN`` is a fSELF: an ELF wrapped in a signed, encrypted SCE
    container. Detecting it explicitly turns a baffling parse error into one
    sentence that tells you what to do.
    """
    if len(data) < 8:
        return
    if data[:4] == C.SCE_MAGIC:
        # SCE header: magic, version(u32), key_revision(u16), header_type(u16)
        htype = int.from_bytes(data[10:12], "big") if len(data) >= 12 else 0
        name = C.SCE_TYPE_NAMES.get(htype, f"SCE container type {htype}")
        raise EncryptedFileError(
            name,
            "For an EBOOT.BIN this is the normal on-disc form. Get the decrypted "
            "PPU ELF underneath it (scetool, or dump the running module on CFW).",
        )
    if data[:4] == C.NPDRM_MAGIC:
        raise EncryptedFileError("NPDRM container")
    if data[:6] == C.PUP_MAGIC:
        raise EncryptedFileError("PUP firmware update package")


def find_embedded_spu_elfs(data: bytes, min_size: int = 0x400) -> List[Tuple[int, int]]:
    """Locate SPU ELF images embedded inside a PPU binary.

    Returns a list of ``(file_offset, size)``. Games commonly staple SPU job
    binaries into a data segment of the PPU executable; each is a complete
    ELF32 big-endian image with ``e_machine == EM_SPU (23)``.

    Size is derived from the SPU ELF's own headers (max of section/segment
    extents) rather than "distance to the next magic", so back-to-back images
    and trailing padding both come out right.
    """
    out: List[Tuple[int, int]] = []
    pos = 0
    n = len(data)
    while True:
        hit = data.find(C.ELF_MAGIC, pos)
        if hit < 0 or hit + 0x34 > n:
            break
        pos = hit + 4
        if data[hit + C.EI_CLASS] != C.ELFCLASS32 or data[hit + C.EI_DATA] != C.ELFDATA2MSB:
            continue
        machine = int.from_bytes(data[hit + 18 : hit + 20], "big")
        if machine != C.EM_SPU:
            continue
        size = _elf32_extent(data, hit)
        if size >= min_size:
            out.append((hit, size))
    return out


def _elf32_extent(data: bytes, base: int) -> int:
    """Total byte length of the ELF32 image starting at *base*."""
    try:
        r = BinaryReader(data, BIG).at(base + 28)
        e_phoff = r.u32()
        e_shoff = r.u32()
        r.u32()  # e_flags
        r.u16()  # e_ehsize
        e_phentsize = r.u16()
        e_phnum = r.u16()
        e_shentsize = r.u16()
        e_shnum = r.u16()
        end = 0x34
        for i in range(e_phnum):
            p = BinaryReader(data, BIG).at(base + e_phoff + i * e_phentsize)
            p.u32()  # p_type
            p_offset = p.u32()
            p.u32()  # p_vaddr
            p.u32()  # p_paddr
            p_filesz = p.u32()
            end = max(end, p_offset + p_filesz)
        for i in range(e_shnum):
            s = BinaryReader(data, BIG).at(base + e_shoff + i * e_shentsize)
            s.u32()  # sh_name
            sh_type = s.u32()
            s.u32()  # sh_flags
            s.u32()  # sh_addr
            sh_offset = s.u32()
            sh_size = s.u32()
            if sh_type != C.SHT_NOBITS:
                end = max(end, sh_offset + sh_size)
        if e_shoff:
            end = max(end, e_shoff + e_shnum * e_shentsize)
        if e_phoff:
            end = max(end, e_phoff + e_phnum * e_phentsize)
        return min(end, len(data) - base)
    except ReadError:
        return 0
