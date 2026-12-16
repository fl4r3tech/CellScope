"""Automatic struct layout reconstruction from access patterns.

The idea
--------
You cannot see ``gentity_s`` in a stripped binary. What you *can* see is that
some function takes a pointer in ``r3`` and then does::

    lwz   r9,  0x18(r3)      ->  a 4-byte field at +0x18, read
    stw   r10, 0x1C(r3)      ->  a 4-byte field at +0x1C, written
    lbz   r11, 0x158(r3)     ->  a 1-byte field at +0x158, read
    addi  r4,  r3, 0x1B4     ->  a substructure starting at +0x1B4
    bl    SomeCallee         ->  ...whose layout you now also learn, from r4

Collect those across every function that touches the same pointer and you have
the struct: which offsets exist, how wide each is, whether it is read or written,
and which code touches it. That is most of what a field definition is: the name
is the only part a machine cannot recover, and by the time you have the access
map the name is usually obvious from context.

How the tracking works
----------------------
A *taint* is "this register currently holds ``struct_base + offset``". Taint is
seeded at a function entry (say ``r3``), then propagated:

* ``mr rD, rS``: copy the taint
* ``addi rD, rA, imm``: copy with ``offset + imm`` (this is how substructures
                           and array elements appear)
* load/store with a tainted base: **record a field access**, then untaint the
  destination register
* ``bl`` with tainted registers in ``r3..r10``: propagate into the callee as new
  seeds, carrying the offset, so a helper called with ``&ent->client`` teaches you
  about the client struct

Anything else that writes a tainted register clears it. That conservatism is
deliberate: a wrong field is far more damaging than a missing one, because it
silently corrupts the layout you build everything else on.

At control-flow merge points the taint is dropped for volatile registers
(r0 to r13) and kept for the callee-saved ones (r14 to r31). That matches how compilers
actually allocate a pointer that stays live across a whole function, and avoids
inventing fields from a register that was reloaded on the other path.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import AddressSpace
from . import ppc
from .xrefs import CodeAnalyzer, Function

ARG_REGS = tuple(range(3, 11))
CALLEE_SAVED = set(range(14, 32))
MAX_STRUCT_SIZE = 0x20000
MAX_SANE_OFFSET = 0x10000


@dataclasses.dataclass(frozen=True)
class Access:
    offset: int
    size: int
    is_write: bool
    signed: bool
    is_float: bool
    site: int  # instruction address
    func: int  # containing function
    depth: int  # how many calls from the seed


@dataclasses.dataclass
class StructField:
    offset: int
    size: int
    reads: int = 0
    writes: int = 0
    float_hits: int = 0
    signed_hits: int = 0
    pointer_like: bool = False
    sub_accesses: Set[int] = dataclasses.field(default_factory=set)  # other widths seen
    touched_by: Set[int] = dataclasses.field(default_factory=set)
    name: str = ""

    @property
    def total(self) -> int:
        return self.reads + self.writes

    @property
    def is_float(self) -> bool:
        """Float only if floating-point access *dominates*.

        A field aggregated over hundreds of functions will pick up one stray
        ``lfs`` somewhere; OR-ing that in typed ``gentity_s``'s entity number as
        a float on the first real binary. Majority, not presence.
        """
        return self.float_hits * 2 > self.total

    @property
    def signed(self) -> bool:
        return self.signed_hits * 2 > self.total

    @property
    def end(self) -> int:
        return self.offset + self.size

    @property
    def display_name(self) -> str:
        return self.name or f"field_{self.offset:X}"

    def c_type(self) -> str:
        if self.is_float:
            return "float" if self.size == 4 else "double"
        if self.pointer_like:
            return "void *"
        return {
            1: "int8_t" if self.signed else "uint8_t",
            2: "int16_t" if self.signed else "uint16_t",
            4: "int32_t" if self.signed else "uint32_t",
            8: "int64_t" if self.signed else "uint64_t",
        }.get(self.size, f"uint8_t /*{self.size}*/")


@dataclasses.dataclass
class StructLayout:
    name: str
    fields: List[StructField] = dataclasses.field(default_factory=list)
    accesses: List[Access] = dataclasses.field(default_factory=list)
    seeds: List[Tuple[int, int]] = dataclasses.field(default_factory=list)
    size_hints: Dict[int, int] = dataclasses.field(default_factory=dict)  # size -> votes
    functions: Set[int] = dataclasses.field(default_factory=set)
    pointer_offsets: Set[int] = dataclasses.field(default_factory=set)
    out_of_range: List[StructField] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)

    def trim_to_size(self, size: int) -> int:
        """Move fields past *size* out of the layout. Returns how many moved.

        A field at +0x1388 in a 624-byte struct is not a field of that struct.
        it is contamination from a seed that also reaches something else. Leaving
        it in makes the emitted header silently wrong, which is worse than a
        header that admits it dropped something.
        """
        keep, drop = [], []
        for f in self.fields:
            (keep if f.end <= size else drop).append(f)
        if drop:
            self.fields = keep
            self.out_of_range.extend(drop)
            lo = min(f.offset for f in drop)
            hi = max(f.end for f in drop)
            self.warnings.append(
                f"{len(drop)} field(s) between +0x{lo:X} and +0x{hi:X} lie past the "
                f"0x{size:X}-byte size hint and were excluded. One of the seeds also "
                "reaches a different struct. They are kept in `out_of_range`."
            )
        return len(drop)

    @property
    def max_offset(self) -> int:
        return max((f.end for f in self.fields), default=0)

    @property
    def best_size(self) -> Optional[int]:
        """Most-voted stride, if any code multiplied an index by it."""
        if not self.size_hints:
            return None
        return max(self.size_hints, key=lambda k: self.size_hints[k])

    @property
    def coverage(self) -> float:
        """Fraction of the struct's byte range actually accounted for by fields."""
        span = self.best_size or self.max_offset
        if not span:
            return 0.0
        return sum(f.size for f in self.fields) / span

    def field_at(self, offset: int) -> Optional[StructField]:
        for f in self.fields:
            if f.offset <= offset < f.end:
                return f
        return None

    def rename(self, offset: int, name: str) -> bool:
        f = self.field_at(offset)
        if f is None:
            return False
        f.name = name
        return True

    def to_c(self, include_stats: bool = True) -> str:
        """A C declaration with explicit padding for the gaps."""
        lines = [f"/* {self.name}: recovered by cellscope from {len(self.accesses)} accesses"]
        lines.append(f" * across {len(self.functions)} function(s); "
                     f"{len(self.fields)} distinct fields, coverage {self.coverage:.0%}.")
        if self.best_size:
            votes = self.size_hints[self.best_size]
            lines.append(f" * sizeof hint: 0x{self.best_size:X} ({self.best_size}) "
                         f"from {votes} index multiplication(s).")
        lines.append(" * Gaps are padding placeholders, not evidence of absence. They are")
        lines.append(" * simply bytes no analyzed code touched. */")
        lines.append(f"typedef struct {self.name} {{")

        cursor = 0
        pad_index = 0
        for f in sorted(self.fields, key=lambda x: x.offset):
            if f.offset < cursor:
                lines.append(
                    f"    /* overlap at +0x{f.offset:X}: {f.c_type()} "
                    f"{f.display_name} (see notes) */"
                )
                continue
            if f.offset > cursor:
                gap = f.offset - cursor
                lines.append(f"    uint8_t pad_{pad_index}[0x{gap:X}];"
                             f"{'':<4}/* +0x{cursor:X} */")
                pad_index += 1
            stats = ""
            if include_stats:
                widths = (
                    f" widths={sorted(f.sub_accesses | {f.size})}" if f.sub_accesses else ""
                )
                stats = f"  /* +0x{f.offset:X}  r={f.reads} w={f.writes}{widths} */"
            lines.append(f"    {f.c_type()} {f.display_name};{stats}")
            cursor = f.end

        total = self.best_size or cursor
        if total > cursor:
            lines.append(f"    uint8_t pad_{pad_index}[0x{total - cursor:X}];"
                         f"{'':<4}/* +0x{cursor:X} .. end */")
        lines.append(f"}} {self.name};")
        if self.best_size:
            lines.append(f"/* static_assert(sizeof({self.name}) == 0x{self.best_size:X}); */")
        return "\n".join(lines)

    def to_dict(self) -> Dict:
        return {
            "name": self.name,
            "seeds": [{"func": f"0x{a:08X}", "reg": f"r{r}"} for a, r in self.seeds],
            "size_hint": self.best_size,
            "size_hint_votes": self.size_hints,
            "max_offset": self.max_offset,
            "coverage": round(self.coverage, 3),
            "functions": len(self.functions),
            "accesses": len(self.accesses),
            "fields": [
                {
                    "offset": f"0x{f.offset:X}",
                    "size": f.size,
                    "type": f.c_type(),
                    "name": f.display_name,
                    "reads": f.reads,
                    "writes": f.writes,
                    "pointer_like": f.pointer_like,
                    "other_widths": sorted(f.sub_accesses),
                    "touched_by": [f"0x{a:08X}" for a in sorted(f.touched_by)][:12],
                }
                for f in sorted(self.fields, key=lambda x: x.offset)
            ],
            "warnings": self.warnings,
        }


# ---------------------------------------------------------------------------
# Recovery
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class _Taint:
    offset: int
    depth: int


class StructRecoverer:
    """Recovers one struct layout from a set of ``(function, register)`` seeds."""

    def __init__(
        self,
        space: AddressSpace,
        analyzer: CodeAnalyzer,
        max_depth: int = 2,
        max_functions: int = 300,
    ) -> None:
        self.space = space
        self.analyzer = analyzer
        self.max_depth = max_depth
        self.max_functions = max_functions

    def recover(
        self,
        name: str,
        seeds: Sequence[Tuple[int, int]],
        max_depth: Optional[int] = None,
        via_field: Optional[int] = None,
    ) -> StructLayout:
        """Recover a layout from ``(function, register)`` seeds.

        ``via_field`` recovers the struct *pointed to* by a field instead: the
        seeds still describe a pointer to the parent, but only values loaded out
        of ``parent + via_field`` are tracked. That is how you get from
        ``gentity_s`` to ``gclient_s`` without knowing anything about either.
        you follow a pointer field you have already observed.
        """
        layout = StructLayout(name=name, seeds=list(seeds))
        depth_limit = self.max_depth if max_depth is None else max_depth

        queue: List[Tuple[int, int, int, int]] = [
            (addr, reg, 0, 0) for addr, reg in seeds
        ]  # (func, reg, base_offset, depth)
        visited: Set[Tuple[int, int, int]] = set()

        while queue and len(layout.functions) < self.max_functions:
            func_addr, reg, base, depth = queue.pop(0)
            key = (func_addr, reg, base)
            if key in visited:
                continue
            visited.add(key)
            fn = self.analyzer.functions.get(func_addr)
            if fn is None or fn.size <= 0:
                continue
            layout.functions.add(func_addr)
            self._walk(fn, reg, base, depth, layout, queue, depth_limit, via_field)

        self._aggregate(layout)
        return layout

    def recover_returns(
        self,
        name: str,
        callee: int,
        max_depth: Optional[int] = None,
        arg_filter=None,
        call_sites=None,
    ) -> StructLayout:
        """Recover the layout of whatever a factory function *returns*.

        Seeds on ``r3`` immediately after each ``bl`` to *callee*, which is where
        the return value lives on this ABI. That is how you get at a struct you
        never see a pointer to in an argument. An asset-lookup function hands back
        a ``ScriptFile *``, and the only way to learn its layout is to watch what
        its callers do with the result.

        ``arg_filter`` is called with the :class:`CallSite` and may return False
        to skip it, so you can restrict to (say) the calls that pass the
        ScriptFile asset-type constant and avoid mixing every asset type's header
        into one layout.
        """
        layout = StructLayout(name=name)
        depth_limit = self.max_depth if max_depth is None else max_depth

        sites = []
        if call_sites is not None:
            sites = [s for s in call_sites.sites_for(callee) if not arg_filter or arg_filter(s)]
        if not sites:
            layout.warnings.append(
                f"no call sites to 0x{callee:08X} survived the filter; nothing to seed"
            )
            return layout

        for site in sites:
            fn = self.analyzer.functions.get(site.caller)
            if fn is None or fn.size <= 0:
                continue
            layout.functions.add(fn.start)
            layout.seeds.append((site.addr, 3))
            self._walk_from(fn, site.addr, 3, layout, depth_limit)

        self._aggregate(layout)
        return layout

    def _walk_from(
        self, fn: Function, start_addr: int, reg: int, layout: StructLayout, depth_limit: int
    ) -> None:
        """Walk *fn* from ``start_addr + 4`` with *reg* tainted (a call result)."""
        data = self.space.try_read(fn.start, min(fn.size, 0x8000))
        if not data:
            return
        insns = [i for i in ppc.decode_stream(data, fn.start) if i.addr > start_addr]
        if not insns:
            return
        # Reuse the normal walker over the tail of the function. Queue entries
        # generated here are followed exactly like any other seed.
        queue: List[Tuple[int, int, int, int]] = []
        self._walk_insns(insns, reg, 0, 0, layout, queue, depth_limit, None, fn.start)
        seen: Set[Tuple[int, int, int]] = set()
        while queue and len(layout.functions) < self.max_functions:
            func_addr, r, base, depth = queue.pop(0)
            key = (func_addr, r, base)
            if key in seen:
                continue
            seen.add(key)
            callee_fn = self.analyzer.functions.get(func_addr)
            if callee_fn is None or callee_fn.size <= 0:
                continue
            layout.functions.add(func_addr)
            self._walk(callee_fn, r, base, depth, layout, queue, depth_limit, None)

    # -- the transfer function ---------------------------------------------

    def _walk(
        self,
        fn: Function,
        seed_reg: int,
        base_offset: int,
        depth: int,
        layout: StructLayout,
        queue: List[Tuple[int, int, int, int]],
        depth_limit: int,
        via_field: Optional[int] = None,
    ) -> None:
        data = self.space.try_read(fn.start, min(fn.size, 0x8000))
        if not data:
            return
        insns = ppc.decode_stream(data, fn.start)
        self._walk_insns(
            insns, seed_reg, base_offset, depth, layout, queue, depth_limit, via_field, fn.start
        )

    def _walk_insns(
        self,
        insns: Sequence[ppc.Insn],
        seed_reg: int,
        base_offset: int,
        depth: int,
        layout: StructLayout,
        queue: List[Tuple[int, int, int, int]],
        depth_limit: int,
        via_field: Optional[int],
        func_start: int,
    ) -> None:
        """The transfer function proper, over an already-decoded run.

        Split out from :meth:`_walk` so a seed can start part-way through a
        function, which is what :meth:`recover_returns` needs, since a call
        result only becomes live after the ``bl``.
        """
        merge_points = {i.target for i in insns if i.target is not None}
        # Where each address is first jumped to from code in front of it.
        jumped_from: Dict[int, int] = {}
        for i in insns:
            if i.target is not None and not i.link and i.target > i.addr:
                jumped_from.setdefault(i.target, i.addr)

        class _Fn:  # minimal stand-in so accesses attribute to the right function
            start = func_start

        fn = _Fn()

        if via_field is None:
            taint: Dict[int, _Taint] = {seed_reg: _Taint(base_offset, depth)}
            parent: Dict[int, _Taint] = {}
        else:
            # Track the parent separately; the child taint only appears once a
            # load from parent+via_field produces it.
            taint = {}
            parent = {seed_reg: _Taint(base_offset, depth)}
        # Registers holding a value loaded *out of* the struct, so we can tell
        # which fields are pointers: a loaded value later used as a base is one.
        loaded_from: Dict[int, int] = {}
        # Registers that were moved along the struct (lwzu, stwu, addi r9, r9, 8),
        # and where. Where a path with the move meets one without it, or a loop
        # that holds the move ends, the offset is not known any more.
        moved: Dict[int, int] = {}

        def forget(reg: int) -> None:
            for table in (taint, parent, loaded_from, moved):
                table.pop(reg, None)

        fresh: Set[int] = set()  # registers step() gave a new meaning

        def renew(reg: int) -> None:
            forget(reg)
            fresh.add(reg)

        def forget_moved_since(addr: int) -> None:
            for r in [r for r, at in moved.items() if at >= addr]:
                forget(r)

        def put(reg: int, src: int, by: int, at: int) -> None:
            """*reg* now holds what *src* held, plus *by*."""
            old = [(table, table.get(src)) for table in (taint, parent)]
            field, since = loaded_from.get(src), moved.get(src)
            renew(reg)
            for table, t in old:
                if t is not None and 0 <= t.offset + by < MAX_SANE_OFFSET:
                    table[reg] = _Taint(t.offset + by, t.depth)
            if field is not None and not by:
                loaded_from[reg] = field
            if by and reg == src:
                since = at
            if since is not None and (reg in taint or reg in parent):
                moved[reg] = since

        def step(ins: ppc.Insn) -> None:
            if ins.addr in jumped_from:
                forget_moved_since(jumped_from[ins.addr])
            if ins.addr in merge_points:
                for table in (taint, parent):
                    for r in list(table):
                        if r not in CALLEE_SAVED:
                            del table[r]
                loaded_from.clear()

            cat = ins.category
            fills_gpr = cat == ppc.CAT_LOAD and ins.mnemonic not in ppc.FLOAT_FORMS
            # lwzu r9, 4(r3) and stwu r9, 4(r3) leave r3 + 4 in r3.
            moves_base = ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1)

            # -- following a pointer field into the child struct -----------
            if via_field is not None and cat == ppc.CAT_LOAD and ins.ra in parent:
                p = parent[ins.ra]
                if moves_base:
                    put(ins.ra, ins.ra, ins.imm, ins.addr)
                if fills_gpr and p.offset + ins.imm == via_field and ins.width in (4, 8):
                    renew(ins.rt)
                    taint[ins.rt] = _Taint(0, p.depth)
                return

            # -- loads / stores -------------------------------------------
            if cat in (ppc.CAT_LOAD, ppc.CAT_STORE):
                # `lfs f9, 0(r31)` names an FPR, not r9. Letting a float load
                # write the GPR taint/loaded_from maps invents pointer fields out
                # of coincidental register numbers.
                is_fp = ins.mnemonic in ppc.FLOAT_FORMS
                t = taint.get(ins.ra)
                field = None
                if t is not None and ins.ra != 1:
                    offset = t.offset + ins.imm
                    if 0 <= offset < MAX_SANE_OFFSET:
                        layout.accesses.append(
                            Access(
                                offset=offset,
                                size=ins.width or 4,
                                is_write=(cat == ppc.CAT_STORE),
                                signed=ins.mnemonic in ("lha", "lhau", "lwa"),
                                is_float=is_fp,
                                site=ins.addr,
                                func=fn.start,
                                depth=depth,
                            )
                        )
                        field = offset
                elif ins.ra in loaded_from and not is_fp:
                    # The base register was itself loaded out of the struct, so the
                    # field it came from holds a pointer. Record that, but do not
                    # invent an access at the far end: we do not know that type.
                    layout.pointer_offsets.add(loaded_from[ins.ra])
                if fills_gpr and field is not None:
                    renew(ins.rt)
                    loaded_from[ins.rt] = field
                if moves_base:
                    put(ins.ra, ins.ra, ins.imm, ins.addr)
                return

            # -- pointer arithmetic ---------------------------------------
            if cat == ppc.CAT_IMM and ins.mnemonic == "addi":
                if ins.ra != 1:  # r1: an address on the stack
                    put(ins.rt, ins.ra, ins.imm, ins.addr)
                return

            if ins.mnemonic == "mulli":
                # `index * N` is how array element addresses are formed; N is a
                # strong candidate for sizeof(element).
                n = ins.imm
                if 8 <= n <= MAX_STRUCT_SIZE:
                    layout.size_hints[n] = layout.size_hints.get(n, 0) + 1
                return

            if cat == ppc.CAT_ROTATE and ins.preserved_mask >= 0xFFFFFFFF:
                # A zero-extending clrldi preserves a pointer; carry the taint.
                put(ins.rt, ins.ra, 0, ins.addr)
                return

            if ins.mnemonic == "mr":
                put(ins.rt, ins.ra, 0, ins.addr)
                return

            # -- calls: propagate into the callee --------------------------
            if cat == ppc.CAT_BRANCH and ins.link and ins.target is not None:
                if depth < depth_limit:
                    for reg in ARG_REGS:
                        t = taint.get(reg)
                        if t is not None and self.space.is_executable(ins.target):
                            # The callee receives the *child* pointer, so it is
                            # seeded normally rather than via the field again.
                            queue.append((ins.target, reg, t.offset, depth + 1))
                for table in (taint, parent):
                    for r in list(table):
                        if r not in CALLEE_SAVED:
                            del table[r]
                loaded_from.clear()
                return

            if cat == ppc.CAT_BRANCH_REG and ins.link:
                for table in (taint, parent):
                    for r in list(table):
                        if r not in CALLEE_SAVED:
                            del table[r]
                loaded_from.clear()
                return

            if cat in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND):
                if ins.target is not None and ins.target <= ins.addr:
                    forget_moved_since(ins.target)  # the end of a loop

        for ins in insns:
            fresh.clear()
            step(ins)
            # What it wrote and step did not work out is unknown from here on:
            # lwzux moves its base by an amount nobody knows, lmw loads them all.
            for reg in ppc.writes(ins).gpr - fresh:
                forget(reg)

    # -- aggregation --------------------------------------------------------

    def _aggregate(self, layout: StructLayout) -> None:
        by_offset: Dict[int, StructField] = {}
        for acc in layout.accesses:
            f = by_offset.get(acc.offset)
            if f is None:
                f = StructField(offset=acc.offset, size=acc.size)
                by_offset[acc.offset] = f
            if acc.size > f.size:
                f.sub_accesses.add(f.size)
                f.size = acc.size
            elif acc.size < f.size:
                f.sub_accesses.add(acc.size)
            if acc.is_write:
                f.writes += 1
            else:
                f.reads += 1
            f.signed_hits += 1 if acc.signed else 0
            f.float_hits += 1 if acc.is_float else 0
            f.touched_by.add(acc.func)

        for offset in layout.pointer_offsets:
            f = by_offset.get(offset)
            if f is not None:
                f.pointer_like = True

        fields = sorted(by_offset.values(), key=lambda f: f.offset)

        # Flag genuine overlaps so they are visible rather than silently dropped.
        cursor = 0
        for f in fields:
            if f.offset < cursor:
                layout.warnings.append(
                    f"field at +0x{f.offset:X} ({f.size}B) overlaps the previous field; "
                    "the struct probably has a union or a smaller member there"
                )
            cursor = max(cursor, f.end)
        layout.fields = fields

        if layout.best_size and layout.max_offset > layout.best_size:
            layout.warnings.append(
                f"accesses reach +0x{layout.max_offset:X} but the strongest sizeof hint is "
                f"0x{layout.best_size:X}: the seed probably mixes two different structs"
            )


def recover_many(
    space: AddressSpace,
    analyzer: CodeAnalyzer,
    specs: Dict[str, Sequence[Tuple[int, int]]],
    max_depth: int = 2,
) -> Dict[str, StructLayout]:
    """Recover several structs at once from ``{name: [(func, reg), ...]}``."""
    rec = StructRecoverer(space, analyzer, max_depth=max_depth)
    return {name: rec.recover(name, seeds) for name, seeds in specs.items() if seeds}


def emit_c_header(layouts: Iterable[StructLayout], guard: str = "CELLSCOPE_STRUCTS_H") -> str:
    lines = [
        "/* Generated by cellscope from observed access patterns.",
        " * These are RECOVERED layouts, not ground truth: an offset appears here",
        " * because analyzed code touched it. Padding means 'nothing observed',",
        " * not 'nothing there'. Rename fields as you identify them. */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        "#include <stdint.h>",
        "",
    ]
    for layout in layouts:
        lines.append(layout.to_c())
        lines.append("")
    lines.append(f"#endif /* {guard} */")
    return "\n".join(lines)


def parse_seed_spec(spec: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Parse ``name=0x1234:r3,0x5678:r4`` from the command line.

    The register defaults to r3 (the first argument) when omitted.
    """
    if "=" not in spec:
        raise ValueError(f"expected NAME=ADDR[:rN][,ADDR[:rN]...], got {spec!r}")
    name, rest = spec.split("=", 1)
    seeds: List[Tuple[int, int]] = []
    for part in rest.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            addr_s, reg_s = part.split(":", 1)
            reg = int(reg_s.lstrip("rR"))
        else:
            addr_s, reg = part, 3
        seeds.append((int(addr_s, 0), reg))
    return name.strip(), seeds
