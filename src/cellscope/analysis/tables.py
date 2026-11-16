"""Structured-array discovery in read-only data.

A surprising amount of an engine's structure is not in its code at all. It is in
static tables the code merely indexes::

    { "getEntArray",   Scr_GetEntArray,  0 },     // GSC builtin table
    { "give",          Cmd_Give_f          },     // console command table
    { "sv_cheats",     &sv_cheats_dvar     },     // dvar pointer table

Each of those is an array of records with a very distinctive shape: a pointer to
a printable identifier, a pointer to executable code, maybe a small integer. That
shape is rare enough in read-only data to find by scanning, and finding one table
gives you dozens or hundreds of named functions in a single step, with no call
site to analyze and no signature to write.

This module is the generic engine. An extension (see :mod:`cellscope.extensions`)
looking for, say, a script-builtin or console-command table just describes the
shape it expects and reads the rows back. That separation is deliberate: the next table you want to find is a
five-line ``TableSpec``, not a new scanner.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from ..elf.elffile import AddressSpace, Region
from ..ps3.opd import OpdTable

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:.\-]*$")

KIND_STRING = "string_ptr"
KIND_IDENT = "ident_ptr"  # a string that also looks like an identifier
KIND_CODE = "code_ptr"
KIND_DATA = "data_ptr"
KIND_SMALL_INT = "small_int"
KIND_INT = "int"
KIND_ZERO = "zero"
KIND_ANY = "any"


@dataclasses.dataclass(frozen=True)
class Field:
    kind: str
    name: str = ""
    optional_zero: bool = False  # a zero here is acceptable (unused slot)
    min_len: int = 2  # for string/ident kinds
    max_value: int = 0xFFFF  # for small_int


@dataclasses.dataclass(frozen=True)
class TableSpec:
    name: str
    fields: Sequence[Field]
    min_rows: int = 6
    require_terminator: bool = False  # a final all-zero row

    @property
    def stride(self) -> int:
        return len(self.fields) * 4


@dataclasses.dataclass
class Row:
    addr: int
    raw: Tuple[int, ...]
    values: Dict[str, object] = dataclasses.field(default_factory=dict)

    def get(self, name: str, default=None):
        return self.values.get(name, default)


@dataclasses.dataclass
class Table:
    spec: TableSpec
    start: int
    rows: List[Row] = dataclasses.field(default_factory=list)
    region: str = ""

    @property
    def end(self) -> int:
        return self.start + len(self.rows) * self.spec.stride

    def __len__(self) -> int:
        return len(self.rows)

    def column(self, name: str) -> List[object]:
        return [r.get(name) for r in self.rows]

    def to_dict(self) -> Dict:
        return {
            "spec": self.spec.name,
            "start": f"0x{self.start:08X}",
            "end": f"0x{self.end:08X}",
            "rows": len(self.rows),
            "region": self.region,
        }


class TableScanner:
    """Scans read-only data for arrays matching a :class:`TableSpec`."""

    def __init__(self, space: AddressSpace, opd: Optional[OpdTable] = None) -> None:
        self.space = space
        self.opd = opd
        self._string_cache: Dict[int, Optional[str]] = {}

    # -- field validators ---------------------------------------------------

    def _string(self, addr: int, min_len: int) -> Optional[str]:
        if addr in self._string_cache:
            s = self._string_cache[addr]
        else:
            s = self.space.printable_cstring(addr, 128, min_len=1)
            self._string_cache[addr] = s
        if s is None or len(s) < min_len:
            return None
        return s

    def _code(self, value: int) -> Optional[int]:
        """Resolve a slot to a code address, through ``.opd`` when needed."""
        if not value:
            return None
        if self.opd is not None:
            code = self.opd.code_for(value)
            if code:
                return code
        if self.space.is_executable(value):
            return value
        # An unlisted descriptor: {code, toc} pair in read-only data.
        if self.space.is_mapped(value):
            first = self.space.try_u32(value)
            if first and self.space.is_executable(first):
                return first
        return None

    def _check(self, field: Field, value: int) -> Tuple[bool, object]:
        if field.optional_zero and value == 0:
            return True, None
        if field.kind == KIND_ANY:
            return True, value
        if field.kind == KIND_ZERO:
            return value == 0, 0
        if field.kind == KIND_SMALL_INT:
            return 0 <= value <= field.max_value, value
        if field.kind == KIND_INT:
            return True, value
        if field.kind == KIND_DATA:
            return self.space.is_mapped(value), value
        if field.kind == KIND_CODE:
            code = self._code(value)
            return code is not None, code
        if field.kind in (KIND_STRING, KIND_IDENT):
            s = self._string(value, field.min_len)
            if s is None:
                return False, None
            if field.kind == KIND_IDENT and not IDENT_RE.match(s):
                return False, None
            return True, s
        return False, None

    def _match_row(self, spec: TableSpec, addr: int) -> Optional[Row]:
        raw: List[int] = []
        values: Dict[str, object] = {}
        for i, field in enumerate(spec.fields):
            v = self.space.try_u32(addr + i * 4)
            if v is None:
                return None
            ok, decoded = self._check(field, v)
            if not ok:
                return None
            raw.append(v)
            values[field.name or f"f{i}"] = decoded
        return Row(addr, tuple(raw), values)

    # -- scanning -----------------------------------------------------------

    def scan(
        self,
        spec: TableSpec,
        regions: Optional[Sequence[Region]] = None,
        max_tables: int = 64,
    ) -> List[Table]:
        """Every run of at least ``spec.min_rows`` consecutive matching records."""
        out: List[Table] = []
        stride = spec.stride
        for region in regions if regions is not None else self.space.regions:
            if region.executable or region.filesz < stride * spec.min_rows:
                continue
            addr = region.vaddr
            limit = region.vaddr + region.filesz - stride
            while addr <= limit:
                row = self._match_row(spec, addr)
                if row is None:
                    addr += 4
                    continue
                rows = [row]
                cursor = addr + stride
                while cursor <= limit:
                    nxt = self._match_row(spec, cursor)
                    if nxt is None:
                        break
                    rows.append(nxt)
                    cursor += stride
                if len(rows) >= spec.min_rows:
                    if spec.require_terminator:
                        tail = [self.space.try_u32(cursor + i * 4) for i in range(len(spec.fields))]
                        if any(v for v in tail if v is not None):
                            addr = cursor
                            continue
                    out.append(Table(spec, addr, rows, region.name))
                    if len(out) >= max_tables:
                        return out
                    addr = cursor
                else:
                    # Skip past the run we rejected, not just one word. Otherwise
                    # a long near-miss costs O(n * rows) re-checks.
                    addr = max(addr + 4, cursor - stride + 4)
        return out

    def best(self, spec: TableSpec, **kwargs) -> Optional[Table]:
        tables = self.scan(spec, **kwargs)
        return max(tables, key=len) if tables else None


# ---------------------------------------------------------------------------
# Pointer-array (jump table) detection
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class PointerArray:
    start: int
    count: int
    targets: List[int]
    executable: bool
    span: int  # address range covered by the targets

    @property
    def end(self) -> int:
        return self.start + self.count * 4

    @property
    def unique_targets(self) -> int:
        return len(set(self.targets))

    @property
    def density(self) -> float:
        """How tightly the targets cluster. A dispatch table scores near 1."""
        if self.span == 0 or self.count == 0:
            return 1.0
        return min(1.0, (self.count * 64) / self.span)


def find_pointer_arrays(
    space: AddressSpace,
    min_count: int = 16,
    executable_targets: bool = True,
    opd: Optional[OpdTable] = None,
    max_span: int = 0x40000,
) -> List[PointerArray]:
    """Runs of consecutive pointers, used to find opcode/jump dispatch tables.

    A VM's opcode dispatch is a long array of addresses that all land inside one
    fairly small stretch of code: the handlers were emitted together. Requiring
    both *length* and *clustering* is what separates a real dispatch table from an
    incidental run of pointers in a data blob.
    """
    out: List[PointerArray] = []

    def resolve(v: int) -> Optional[int]:
        if not v:
            return None
        if opd is not None:
            code = opd.code_for(v)
            if code:
                return code
        if executable_targets:
            return v if space.is_executable(v) else None
        return v if space.is_mapped(v) else None

    for region in space.regions:
        if region.filesz < min_count * 4:
            continue
        addr = region.vaddr
        limit = region.vaddr + region.filesz - 4
        while addr <= limit:
            first = space.try_u32(addr)
            target = resolve(first) if first is not None else None
            if target is None:
                addr += 4
                continue
            targets = [target]
            cursor = addr + 4
            while cursor <= limit:
                v = space.try_u32(cursor)
                t = resolve(v) if v is not None else None
                if t is None:
                    break
                targets.append(t)
                cursor += 4
            if len(targets) >= min_count:
                span = max(targets) - min(targets)
                if span <= max_span:
                    out.append(
                        PointerArray(addr, len(targets), targets, executable_targets, span)
                    )
            addr = max(addr + 4, cursor)
    out.sort(key=lambda p: (p.count, p.density), reverse=True)
    return out
