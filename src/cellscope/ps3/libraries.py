"""Import (``libstub``) and export (``libent``) table parsing.

These two tables are what turn an anonymous blob of PPC into "this call goes to
``cellFsOpen``". Each entry is a small header pointing at three parallel arrays:
a library name, a table of NIDs (hashed function names), and a table of
addresses. Walk them in lockstep and you get name<->address for every function
the module imports or exports.

Robustness notes
----------------
* Entry size is read from the structure's own first byte, not assumed. Sony
  shipped 0x1C, 0x20 and 0x2C variants; hardcoding one is why the old scripts
  desynced and produced garbage on unusual modules.
* Every entry is validated (name printable, counts sane, tables mapped) before
  it is trusted. A bad entry is skipped with a recorded reason and the walk
  continues from the next size-aligned position instead of aborting the run.
"""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..elf.elffile import AddressSpace
from .opd import OpdTable

# Attribute bits seen on PS3 library headers.
ATTR_AUTO_EXPORT = 0x0001
ATTR_WEAK_EXPORT = 0x0002
ATTR_NOLINK_EXPORT = 0x0004
ATTR_WEAK_IMPORT = 0x0008
ATTR_SYSCALL = 0x4000
ATTR_MAIN_MODULE = 0x8000


@dataclasses.dataclass
class LibraryHeader:
    """Common shape of both a libstub and a libent entry."""

    addr: int
    struct_size: int
    version: int
    attributes: int
    num_func: int
    num_var: int
    num_tls: int
    name_addr: int
    name: str
    nid_table: int
    addr_table: int
    var_nid_table: int = 0
    var_addr_table: int = 0
    tls_nid_table: int = 0
    tls_addr_table: int = 0

    @property
    def is_syscall_library(self) -> bool:
        return bool(self.attributes & ATTR_SYSCALL)

    @property
    def attribute_names(self) -> List[str]:
        out = []
        for bit, nm in (
            (ATTR_AUTO_EXPORT, "AUTO_EXPORT"),
            (ATTR_WEAK_EXPORT, "WEAK_EXPORT"),
            (ATTR_NOLINK_EXPORT, "NOLINK_EXPORT"),
            (ATTR_WEAK_IMPORT, "WEAK_IMPORT"),
            (ATTR_SYSCALL, "SYSCALL"),
            (ATTR_MAIN_MODULE, "MAIN_MODULE"),
        ):
            if self.attributes & bit:
                out.append(nm)
        return out


@dataclasses.dataclass
class Symbol:
    """One resolved import or export."""

    library: str
    nid: int
    name: Optional[str]
    kind: str  # "func" | "var" | "tls"
    table_addr: int  # where the address slot lives
    target: int  # the value in that slot (usually an OPD descriptor)
    code_addr: Optional[int] = None  # real code entry, after OPD resolution
    toc: Optional[int] = None
    is_import: bool = True
    resolved_from: str = ""  # "database" | "brute" | "" (unresolved)
    prototype: Optional[Any] = None  # cellscope.ps3.prototypes.Prototype, if known

    @property
    def display_name(self) -> str:
        if self.name:
            return self.name
        return f"{self.library}_{self.nid:08X}" if self.library else f"FNID_{self.nid:08X}"

    @property
    def label(self) -> str:
        prefix = "imp" if self.is_import else "exp"
        return f"{prefix}_{self.display_name}"


@dataclasses.dataclass
class LibraryTables:
    imports: List[LibraryHeader] = dataclasses.field(default_factory=list)
    exports: List[LibraryHeader] = dataclasses.field(default_factory=list)
    symbols: List[Symbol] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)

    @property
    def imported_symbols(self) -> List[Symbol]:
        return [s for s in self.symbols if s.is_import]

    @property
    def exported_symbols(self) -> List[Symbol]:
        return [s for s in self.symbols if not s.is_import]

    @property
    def libraries(self) -> List[str]:
        seen = []
        for h in self.imports + self.exports:
            if h.name and h.name not in seen:
                seen.append(h.name)
        return seen

    def by_address(self) -> Dict[int, Symbol]:
        """Map code address -> symbol, for naming functions later."""
        out: Dict[int, Symbol] = {}
        for s in self.symbols:
            if s.code_addr:
                out.setdefault(s.code_addr, s)
        return out


# ---------------------------------------------------------------------------
# Header decoding
# ---------------------------------------------------------------------------


def _read_common(space: AddressSpace, addr: int) -> Optional[Tuple[int, int, int, int, int, int]]:
    """Read the fixed 0x10-byte prefix shared by libstub and libent."""
    try:
        struct_size = space.u8(addr + 0x00)
        version = space.u16(addr + 0x02)
        attributes = space.u16(addr + 0x04)
        num_func = space.u16(addr + 0x06)
        num_var = space.u16(addr + 0x08)
        num_tls = space.u16(addr + 0x0A)
    except Exception:
        return None
    return struct_size, version, attributes, num_func, num_var, num_tls


def _decode_libent(space: AddressSpace, addr: int) -> Optional[LibraryHeader]:
    common = _read_common(space, addr)
    if common is None:
        return None
    struct_size, version, attributes, num_func, num_var, num_tls = common
    if struct_size not in (0x1C, 0x20, 0x28):
        return None
    try:
        name_addr = space.u32(addr + 0x10)
        nid_table = space.u32(addr + 0x14)
        addr_table = space.u32(addr + 0x18)
    except Exception:
        return None
    # name_addr == 0 is legal and common: the module's own "NONAME" library.
    name = ""
    if name_addr:
        name = space.printable_cstring(name_addr, 128) or ""
        if not name:
            return None
    return LibraryHeader(
        addr=addr,
        struct_size=struct_size,
        version=version,
        attributes=attributes,
        num_func=num_func,
        num_var=num_var,
        num_tls=num_tls,
        name_addr=name_addr,
        name=name or "<NONAME>",
        nid_table=nid_table,
        addr_table=addr_table,
    )


def _decode_libstub(space: AddressSpace, addr: int) -> Optional[LibraryHeader]:
    common = _read_common(space, addr)
    if common is None:
        return None
    struct_size, version, attributes, num_func, num_var, num_tls = common
    if struct_size not in (0x2C, 0x30, 0x1C):
        return None
    try:
        name_addr = space.u32(addr + 0x10)
        nid_table = space.u32(addr + 0x14)
        addr_table = space.u32(addr + 0x18)
        var_nid = space.u32(addr + 0x1C) if struct_size >= 0x24 else 0
        var_addr = space.u32(addr + 0x20) if struct_size >= 0x24 else 0
        tls_nid = space.u32(addr + 0x24) if struct_size >= 0x2C else 0
        tls_addr = space.u32(addr + 0x28) if struct_size >= 0x2C else 0
    except Exception:
        return None
    name = space.printable_cstring(name_addr, 128) if name_addr else None
    if not name:
        return None
    return LibraryHeader(
        addr=addr,
        struct_size=struct_size,
        version=version,
        attributes=attributes,
        num_func=num_func,
        num_var=num_var,
        num_tls=num_tls,
        name_addr=name_addr,
        name=name,
        nid_table=nid_table,
        addr_table=addr_table,
        var_nid_table=var_nid,
        var_addr_table=var_addr,
        tls_nid_table=tls_nid,
        tls_addr_table=tls_addr,
    )


def _header_is_sane(space: AddressSpace, h: LibraryHeader) -> Optional[str]:
    """Return a rejection reason, or ``None`` if the header looks real."""
    if h.num_func > 4096 or h.num_var > 4096 or h.num_tls > 1024:
        return f"implausible counts f={h.num_func} v={h.num_var} t={h.num_tls}"
    if h.num_func:
        if not space.is_mapped(h.nid_table):
            return f"nid table 0x{h.nid_table:X} unmapped"
        if not space.is_mapped(h.addr_table):
            return f"addr table 0x{h.addr_table:X} unmapped"
        if not space.is_mapped(h.nid_table + h.num_func * 4 - 1):
            return "nid table runs off the end of memory"
        if not space.is_mapped(h.addr_table + h.num_func * 4 - 1):
            return "addr table runs off the end of memory"
    return None


# ---------------------------------------------------------------------------
# Table walking
# ---------------------------------------------------------------------------


def _walk(
    space: AddressSpace, start: int, end: int, decoder, warnings: List[str], what: str
) -> Iterator[LibraryHeader]:
    """Walk a [start, end) table of variable-size headers.

    The step comes from each entry's own ``struct_size``. If an entry fails to
    decode we advance by 4 and retry rather than giving up. A single corrupt or
    unexpected entry must not cost you the other forty.
    """
    if start == 0 or end <= start:
        return
    addr = start
    guard = 0
    while addr < end and guard < 8192:
        guard += 1
        h = decoder(space, addr)
        if h is None:
            addr += 4
            continue
        reason = _header_is_sane(space, h)
        if reason:
            warnings.append(f"{what} entry at 0x{addr:X} rejected: {reason}")
            addr += 4
            continue
        yield h
        addr += h.struct_size if h.struct_size >= 4 else 4


def _read_nid_addr_pairs(
    space: AddressSpace, nid_table: int, addr_table: int, count: int
) -> List[Tuple[int, int, int]]:
    """Return ``(nid, slot_addr, slot_value)`` triples."""
    out = []
    for i in range(count):
        nid = space.try_u32(nid_table + i * 4)
        slot = addr_table + i * 4
        value = space.try_u32(slot)
        if nid is None or value is None:
            break
        out.append((nid, slot, value))
    return out


def parse_libraries(
    space: AddressSpace,
    libstub_range: Tuple[int, int],
    libent_range: Tuple[int, int],
    opd: Optional[OpdTable] = None,
    nid_resolver=None,
) -> LibraryTables:
    """Parse both tables into resolved :class:`Symbol` objects.

    ``nid_resolver`` is a callable ``(library_name, nid) -> Optional[str]``; pass
    :meth:`cellscope.ps3.nid.NidDatabase.resolve`. It is injected rather than
    imported so the parser stays testable with no data files present.
    """
    tables = LibraryTables()

    def resolve(lib: str, nid: int) -> Tuple[Optional[str], str]:
        if nid_resolver is None:
            return None, ""
        name = nid_resolver(lib, nid)
        return (name, "database") if name else (None, "")

    def code_and_toc(target: int) -> Tuple[Optional[int], Optional[int]]:
        """Turn a table slot value into a real code address."""
        if not target:
            return None, None
        if opd is not None:
            entry = opd.lookup(target)
            if entry is not None:
                return entry.code, entry.toc
        # Not a known OPD entry: it may already be code, or an unlisted
        # descriptor. Probe for a {code, toc} pair before giving up.
        if space.is_executable(target):
            return target, None
        pair = space.try_u32(target)
        if pair is not None and space.is_executable(pair):
            return pair, space.try_u32(target + 4)
        return None, None

    # ---- imports ----
    for h in _walk(space, libstub_range[0], libstub_range[1], _decode_libstub, tables.warnings, "libstub"):
        tables.imports.append(h)
        for kind, nid_tbl, addr_tbl, count in (
            ("func", h.nid_table, h.addr_table, h.num_func),
            ("var", h.var_nid_table, h.var_addr_table, h.num_var),
            ("tls", h.tls_nid_table, h.tls_addr_table, h.num_tls),
        ):
            if not count or not nid_tbl or not addr_tbl:
                continue
            for nid, slot, value in _read_nid_addr_pairs(space, nid_tbl, addr_tbl, count):
                name, src = resolve(h.name, nid)
                code, toc = code_and_toc(value) if kind == "func" else (None, None)
                tables.symbols.append(
                    Symbol(
                        library=h.name,
                        nid=nid,
                        name=name,
                        kind=kind,
                        table_addr=slot,
                        target=value,
                        code_addr=code,
                        toc=toc,
                        is_import=True,
                        resolved_from=src,
                    )
                )

    # ---- exports ----
    for h in _walk(space, libent_range[0], libent_range[1], _decode_libent, tables.warnings, "libent"):
        tables.exports.append(h)
        if not h.num_func or not h.nid_table or not h.addr_table:
            continue
        total = h.num_func + h.num_var + h.num_tls
        for i, (nid, slot, value) in enumerate(
            _read_nid_addr_pairs(space, h.nid_table, h.addr_table, total)
        ):
            kind = "func" if i < h.num_func else ("var" if i < h.num_func + h.num_var else "tls")
            name, src = resolve(h.name, nid)
            code, toc = code_and_toc(value) if kind == "func" else (None, None)
            tables.symbols.append(
                Symbol(
                    library=h.name,
                    nid=nid,
                    name=name,
                    kind=kind,
                    table_addr=slot,
                    target=value,
                    code_addr=code,
                    toc=toc,
                    is_import=False,
                    resolved_from=src,
                )
            )

    return tables
