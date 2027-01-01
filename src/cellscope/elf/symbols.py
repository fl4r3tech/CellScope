"""ELF symbol table parsing.

Why this earns its place in a toolkit for stripped binaries: shipped PS3 modules
are *usually* stripped, but not always, and "not always" is enough. A single
retained `.symtab` in any module of the same SDK generation gives you exact
name↔address pairs, and joined against that module's NID tables, exact
name↔NID pairs. Those are ground truth, not guesses, and they are what makes
:mod:`cellscope.ps3.nidharvest`'s other methods verifiable.

Two discovery paths, because a file can have one without the other:

* **Section-based**: ``SHT_SYMTAB`` / ``SHT_DYNSYM``, with ``sh_link`` naming
  the string table. Needs a surviving section header table.
* **Dynamic-based**: ``PT_DYNAMIC`` gives ``DT_SYMTAB``/``DT_STRTAB`` as
  *virtual addresses*, so it works on a file whose section headers are gone.
  Entry count is recovered from ``DT_HASH``'s ``nchain`` field, or by walking
  until the entries stop being plausible.
"""

from __future__ import annotations

import bisect
import dataclasses
import struct
from typing import Dict, Iterable, List, Optional, Tuple

from ..errors import ReadError
from . import constants as C
from .elffile import ElfFile

# st_info type field (low nibble)
STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3
STT_FILE = 4
STT_COMMON = 5
STT_TLS = 6

# st_info bind field (high nibble)
STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

TYPE_NAMES = {
    STT_NOTYPE: "NOTYPE",
    STT_OBJECT: "OBJECT",
    STT_FUNC: "FUNC",
    STT_SECTION: "SECTION",
    STT_FILE: "FILE",
    STT_COMMON: "COMMON",
    STT_TLS: "TLS",
}
BIND_NAMES = {STB_LOCAL: "LOCAL", STB_GLOBAL: "GLOBAL", STB_WEAK: "WEAK"}

# Dynamic tags we care about.
DT_NULL = 0
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11


@dataclasses.dataclass(frozen=True)
class ElfSymbol:
    name: str
    value: int
    size: int
    info: int
    other: int
    shndx: int
    source: str = ""

    @property
    def sym_type(self) -> int:
        return self.info & 0xF

    @property
    def bind(self) -> int:
        return self.info >> 4

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.sym_type, str(self.sym_type))

    @property
    def bind_name(self) -> str:
        return BIND_NAMES.get(self.bind, str(self.bind))

    @property
    def is_function(self) -> bool:
        return self.sym_type == STT_FUNC

    @property
    def is_object(self) -> bool:
        return self.sym_type == STT_OBJECT

    @property
    def is_tls(self) -> bool:
        """A thread-local variable. Its value is an offset into ``PT_TLS``, not an address."""
        return self.sym_type == STT_TLS

    @property
    def is_defined(self) -> bool:
        """Whether the file has what this symbol names. A function in a section can
        be at address 0: the code of a PRX starts there."""
        if self.shndx == 0:
            return False
        return self.value != 0 or (self.is_function and self.shndx < C.SHN_LORESERVE)


@dataclasses.dataclass
class SymbolTable:
    symbols: List[ElfSymbol] = dataclasses.field(default_factory=list)
    sources: List[str] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)
    #: Address of the TLS template (``PT_TLS``), or None when the file has none.
    tls_base: Optional[int] = None
    #: The file stores its symbol values as offsets into their sections. The
    #: values in :attr:`symbols` are already addresses.
    section_relative: bool = False

    def __len__(self) -> int:
        return len(self.symbols)

    @property
    def functions(self) -> List[ElfSymbol]:
        return [s for s in self.symbols if s.is_function and s.is_defined]

    def by_address(self) -> Dict[int, ElfSymbol]:
        """Address -> symbol, preferring FUNC/GLOBAL over anything else."""
        out: Dict[int, ElfSymbol] = {}
        for s in self.symbols:
            if not s.is_defined or not s.name:
                continue
            prior = out.get(s.value)
            if prior is None or _rank(s) > _rank(prior):
                out[s.value] = s
        return out

    def by_name(self) -> Dict[str, ElfSymbol]:
        return {s.name: s for s in self.symbols if s.name}

    def names(self) -> List[str]:
        return [s.name for s in self.symbols if s.name]


def _rank(s: ElfSymbol) -> int:
    return (2 if s.is_function else 0) + (1 if s.bind == STB_GLOBAL else 0)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _read_symbols(
    elf: ElfFile, table_off: int, count: int, strtab_off: int, strtab_size: int, source: str
) -> List[ElfSymbol]:
    out: List[ElfSymbol] = []
    entsize = 24 if elf.is64 else 16
    r = elf.reader
    for i in range(count):
        base = table_off + i * entsize
        try:
            if elf.is64:
                st_name = r.u32_at(base + 0, "st_name")
                info = r.u8_at(base + 4, "st_info")
                other = r.u8_at(base + 5, "st_other")
                shndx = r.u16_at(base + 6, "st_shndx")
                value = r.u64_at(base + 8, "st_value")
                size = r.u64_at(base + 16, "st_size")
            else:
                st_name = r.u32_at(base + 0, "st_name")
                value = r.u32_at(base + 4, "st_value")
                size = r.u32_at(base + 8, "st_size")
                info = r.u8_at(base + 12, "st_info")
                other = r.u8_at(base + 13, "st_other")
                shndx = r.u16_at(base + 14, "st_shndx")
        except ReadError:
            break
        name = ""
        if st_name and (strtab_size == 0 or st_name < strtab_size):
            name = r.try_cstring_at(strtab_off + st_name, 512) or ""
        out.append(ElfSymbol(name, value, size, info, other, shndx, source))
    return out


def _section_base(elf: ElfFile, sym: ElfSymbol) -> int:
    """What to add to a section-relative value to get an address. 0 for a symbol
    with no loaded section (absolute, undefined) and for a thread-local one,
    whose value is an offset into ``PT_TLS`` in every kind of file."""
    if sym.is_tls or not 0 < sym.shndx < len(elf.sections):
        return 0
    sec = elf.sections[sym.shndx]
    return sec.sh_addr if sec.allocated else 0


def _is_section_relative(elf: ElfFile, syms: Iterable[ElfSymbol]) -> bool:
    """Whether the values in this table are offsets into their sections.

    A linked file stores addresses, and an object file stores offsets. A PRX
    is a linked file, but Sony's linker keeps the offsets: in the SDK-built PRX
    tested, 1,446 of the 1,447 symbols that can tell the two apart fit only as
    offsets. Other tools that make a PRX may not do the same, so each table is
    read for what it holds: a symbol votes when its value and size fit inside
    its section in one reading and not in the other.
    """
    if elf.header.e_type != C.ET_SCE_PPURELEXEC:
        return False
    offsets = addresses = 0
    for s in syms:
        base = _section_base(elf, s)
        if not base or s.sym_type in (STT_SECTION, STT_FILE):
            continue
        size = elf.sections[s.shndx].sh_size
        as_offset = s.value + s.size <= size
        as_address = base <= s.value and s.value + s.size <= base + size
        if as_offset != as_address:
            offsets += as_offset
            addresses += as_address
    return offsets > addresses


def with_absolute_symbols(elf: ElfFile) -> Optional[bytes]:
    """The file with every section-relative symbol value turned into an address,
    or ``None`` when no table needs it.

    Ghidra's ELF loader takes a symbol's value as an address unless the file is
    an object file. On a PRX with section-relative symbols it puts every symbol
    outside ``.text`` at the wrong place: data over code, functions where there
    are none. This is the copy to load instead.
    """
    out = None
    order = ">" if elf.big_endian else "<"
    for sec in elf.sections:
        if sec.sh_type not in (C.SHT_SYMTAB, C.SHT_DYNSYM) or sec.sh_size == 0:
            continue
        entsize = sec.sh_entsize or (24 if elf.is64 else 16)
        syms = _read_symbols(elf, sec.sh_offset, sec.sh_size // entsize, 0, 0, "")
        if not _is_section_relative(elf, syms):
            continue
        if out is None:
            out = bytearray(elf.data)
        for i, s in enumerate(syms):
            base = _section_base(elf, s)
            if not base:
                continue
            at = sec.sh_offset + i * entsize
            if elf.is64:
                struct.pack_into(order + "Q", out, at + 8, s.value + base)
            else:
                struct.pack_into(order + "I", out, at + 4, s.value + base)
    return None if out is None else bytes(out)


@dataclasses.dataclass(frozen=True)
class MisplacedSymbol:
    """A named symbol that a loader which takes every value for an address puts
    at ``was`` instead of ``address``."""

    name: str
    was: int
    address: int
    size: int
    is_object: bool
    is_global: bool
    #: Another symbol of this name really is at ``was``.
    name_belongs_there: bool
    #: Some global symbol really is at ``was``.
    global_belongs_there: bool


def misplaced_symbols(elf: ElfFile) -> List[MisplacedSymbol]:
    """What Ghidra's ELF loader put at the wrong address in this file.

    Empty for a file whose symbols are addresses. *elf* has to be the file as
    Ghidra imported it: the copy that :func:`with_absolute_symbols` makes has
    nothing left to move.
    """
    out: List[MisplacedSymbol] = []
    for sec in elf.sections:
        if sec.sh_type not in (C.SHT_SYMTAB, C.SHT_DYNSYM) or sec.sh_size == 0:
            continue
        if not 0 <= sec.sh_link < len(elf.sections):
            continue
        names = elf.sections[sec.sh_link]
        entsize = sec.sh_entsize or (24 if elf.is64 else 16)
        syms = _read_symbols(elf, sec.sh_offset, sec.sh_size // entsize,
                             names.sh_offset, names.sh_size, "")
        if not _is_section_relative(elf, syms):
            continue
        # Only what is in a loaded section has an address at all.
        placed = [(s, s.value + _section_base(elf, s)) for s in syms
                  if s.name and not s.is_tls and s.sym_type not in (STT_SECTION, STT_FILE)
                  and 0 < s.shndx < len(elf.sections) and elf.sections[s.shndx].allocated]
        right = {(address, s.name) for s, address in placed}
        right_global = {address for s, address in placed if s.bind != STB_LOCAL}
        out.extend(
            MisplacedSymbol(s.name, s.value, address, s.size, s.is_object, s.bind != STB_LOCAL,
                            (s.value, s.name) in right, s.value in right_global)
            for s, address in placed if address != s.value)
    return out


@dataclasses.dataclass(frozen=True)
class InnerLabel:
    """A global label inside a function, not at its start."""

    name: str
    address: int
    start: int  # of the function it is in
    end: int


def inner_labels(elf: ElfFile, symbols: SymbolTable, functions: Dict[int, int]) -> List[InnerLabel]:
    """The global labels inside ``functions`` (start -> end) that the file does not
    call functions, as code written in assembly has them.

    Ghidra's loader marks every global symbol as an entry point, and its analyzer
    "Disassemble Entry Points" makes a function at each one that is in no function
    yet. It makes none at a local label.
    """
    starts = sorted(functions)
    out = set()
    for s in symbols.symbols:
        if (not s.name or s.sym_type != STT_NOTYPE or s.bind == STB_LOCAL
                or not 0 < s.shndx < len(elf.sections) or not elf.sections[s.shndx].allocated):
            continue
        i = bisect.bisect_right(starts, s.value) - 1
        if i >= 0 and starts[i] < s.value < functions[starts[i]]:
            out.add(InnerLabel(s.name, s.value, starts[i], functions[starts[i]]))
    return sorted(out, key=lambda x: (x.address, x.name))


def parse_symbols(elf: ElfFile) -> SymbolTable:
    """All symbols this file still carries, from every table we can find."""
    table = SymbolTable()
    tls = elf.segments_of_type(C.PT_TLS)
    if tls:
        table.tls_base = tls[0].p_vaddr

    # -- section-based ------------------------------------------------------
    for sec in elf.sections:
        if sec.sh_type not in (C.SHT_SYMTAB, C.SHT_DYNSYM) or sec.sh_size == 0:
            continue
        entsize = sec.sh_entsize or (24 if elf.is64 else 16)
        count = sec.sh_size // entsize if entsize else 0
        strtab_off = strtab_size = 0
        if 0 <= sec.sh_link < len(elf.sections):
            link = elf.sections[sec.sh_link]
            strtab_off, strtab_size = link.sh_offset, link.sh_size
        syms = _read_symbols(
            elf, sec.sh_offset, count, strtab_off, strtab_size, sec.name or "symtab"
        )
        if syms:
            if _is_section_relative(elf, syms):
                table.section_relative = True
                syms = [dataclasses.replace(s, value=s.value + _section_base(elf, s)) for s in syms]
            table.symbols.extend(syms)
            table.sources.append(f"{sec.name or sec.type_name} ({len(syms)})")

    if table.symbols:
        return table

    # -- dynamic-based ------------------------------------------------------
    dyn = _parse_dynamic(elf)
    if not dyn:
        return table
    symtab_va = dyn.get(DT_SYMTAB)
    strtab_va = dyn.get(DT_STRTAB)
    if not symtab_va or not strtab_va:
        return table

    space = elf.address_space
    symtab_off = space.to_offset(symtab_va)
    strtab_off = space.to_offset(strtab_va)
    if symtab_off is None or strtab_off is None:
        table.warnings.append(
            "PT_DYNAMIC names a symbol table at 0x%X that is not in a loaded segment" % symtab_va
        )
        return table

    entsize = dyn.get(DT_SYMENT) or (24 if elf.is64 else 16)
    count = _symbol_count_from_hash(elf, dyn)
    if not count:
        # No DT_HASH: walk until entries stop looking like symbols.
        count = _probe_symbol_count(elf, symtab_off, entsize, strtab_off, dyn.get(DT_STRSZ, 0))
    syms = _read_symbols(
        elf, symtab_off, count, strtab_off, dyn.get(DT_STRSZ, 0), "PT_DYNAMIC"
    )
    if syms:
        table.symbols.extend(syms)
        table.sources.append(f"PT_DYNAMIC ({len(syms)})")
    return table


def _parse_dynamic(elf: ElfFile) -> Dict[int, int]:
    seg = elf.segments_of_type(C.PT_DYNAMIC)
    if not seg:
        return {}
    ph = seg[0]
    out: Dict[int, int] = {}
    step = 16 if elf.is64 else 8
    r = elf.reader
    for i in range(0, ph.p_filesz, step):
        try:
            if elf.is64:
                tag = r.u64_at(ph.p_offset + i, "d_tag")
                val = r.u64_at(ph.p_offset + i + 8, "d_val")
            else:
                tag = r.u32_at(ph.p_offset + i, "d_tag")
                val = r.u32_at(ph.p_offset + i + 4, "d_val")
        except ReadError:
            break
        if tag == DT_NULL:
            break
        out.setdefault(tag, val)
    return out


def _symbol_count_from_hash(elf: ElfFile, dyn: Dict[int, int]) -> int:
    """``DT_HASH``'s second word is ``nchain``, which equals the symbol count."""
    hash_va = dyn.get(DT_HASH)
    if not hash_va:
        return 0
    off = elf.address_space.to_offset(hash_va)
    if off is None:
        return 0
    try:
        return elf.reader.u32_at(off + 4, "nchain")
    except ReadError:
        return 0


def _probe_symbol_count(
    elf: ElfFile, table_off: int, entsize: int, strtab_off: int, strsz: int, limit: int = 65536
) -> int:
    """Walk forward while entries stay plausible; stop at the first that isn't."""
    space = elf.address_space
    count = 0
    r = elf.reader
    while count < limit:
        base = table_off + count * entsize
        try:
            st_name = r.u32_at(base, "st_name")
            if elf.is64:
                value = r.u64_at(base + 8, "st_value")
            else:
                value = r.u32_at(base + 4, "st_value")
        except ReadError:
            break
        if strsz and st_name >= strsz:
            break
        if value and not space.is_mapped(value):
            break
        count += 1
    return count


# ---------------------------------------------------------------------------
# Joining symbols to analysis results
# ---------------------------------------------------------------------------


def apply_to_analyzer(table: SymbolTable, analyzer, opd=None) -> int:
    """Name analyzed functions from retained symbols. Returns how many landed.

    On ELFv1 a ``FUNC`` symbol may point at the descriptor rather than the code,
    so each address is tried both ways.
    """
    applied = 0
    for sym in table.functions:
        targets = [sym.value]
        if opd is not None:
            code = opd.code_for(sym.value)
            if code:
                targets.append(code)
        for addr in targets:
            fn = analyzer.functions.get(addr)
            if fn is not None and not fn.name:
                fn.name = sym.name
                applied += 1
                break
    return applied
