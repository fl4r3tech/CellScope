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

The walk follows the function's own paths: each block starts with what all the
blocks that lead into it agree on (:class:`_Flow`). Where two paths meet and a
register holds ``base + 4`` on one and ``base`` on the other, its offset is not
known from there on. Inside a loop, a pointer that moves along is read as it is
in the first round, which is a real element, and is dropped where the loop ends.

A call drops the volatile registers (r0 to r13) and keeps the callee-saved ones
(r14 to r31), which is where compilers keep a pointer that stays live across it.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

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


# What a register can hold, as far as a layout goes.
IN_STRUCT = "struct"  # struct base + offset
IN_PARENT = "parent"  # parent base + offset, when a pointer field is followed
FROM_FIELD = "field"  # the value of the field at this offset


class _Value(NamedTuple):
    kind: str
    offset: int
    # Loops (by the address of their head) whose first round this is true for.
    # In a later round the register can hold something else.
    first_round_of: FrozenSet[int] = frozenset()


_State = Dict[int, _Value]


class _Flow:
    """The blocks of one function, the edges between them, and its loops.

    A block is named by the address it starts at. A jump through ``ctr`` leads to
    the cases of its switch table. When the table or its length is not known it can
    also lead to any block nothing else leads to.
    """

    def __init__(self, insns: Sequence[ppc.Insn], fn: Function) -> None:
        self.entry = insns[0].addr
        end = insns[-1].end
        switches = {sw.addr: sw for sw in fn.switches}

        def inside(addr: Optional[int]) -> bool:
            return addr is not None and self.entry <= addr < end and addr % 4 == 0

        leads_to: Dict[int, List[int]] = {}  # last instruction of a block -> targets
        unknown_jumps: List[int] = []
        starts = {self.entry}
        for ins in insns:
            if ins.link or ins.category not in (
                ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND, ppc.CAT_BRANCH_REG
            ):
                continue
            targets = [ins.target] if ins.target is not None else []
            always = ins.category == ppc.CAT_BRANCH or ins.branches_always
            if ins.category == ppc.CAT_BRANCH_REG and ins.mnemonic in ("bctr", "bcctr"):
                switch = switches.get(ins.addr)
                targets = list(switch.cases) if switch else []
                if switch is None or not switch.bounded:
                    unknown_jumps.append(ins.addr)
            if not always:
                targets = targets + [ins.end]
            leads_to[ins.addr] = [t for t in dict.fromkeys(targets) if inside(t)]
            starts.update(leads_to[ins.addr])
            if ins.end < end:
                starts.add(ins.end)

        order = sorted(starts)
        self.blocks: Dict[int, Sequence[ppc.Insn]] = {}
        self.successors: Dict[int, List[int]] = {}
        jumpers: List[int] = []
        for start, stop in zip(order, order[1:] + [end]):
            body = insns[(start - self.entry) // 4:(stop - self.entry) // 4]
            self.blocks[start] = body
            last = body[-1].addr
            self.successors[start] = list(leads_to.get(last, [stop] if stop < end else []))
            if last in unknown_jumps:
                jumpers.append(start)

        # Blocks nothing leads to: the targets of a jump that is not known, or
        # code that never runs, such as the nops in front of an aligned loop.
        # Code that never runs is walked too, on its own: it says nothing about
        # what holds in the code that does.
        self.roots = [self.entry]
        self.order: List[int] = []  # every block, before the ones it leads to
        runs: Set[int] = set()
        self._search(self.entry, runs)
        found = True
        while found:
            found = False
            for start in order:
                live = [j for j in jumpers if j in runs]
                if start in runs or not live or all(
                    i.category == ppc.CAT_NOP for i in self.blocks[start]
                ):
                    continue
                for j in live:
                    self.successors[j].append(start)
                self._search(start, runs)
                found = True
        for start in order:
            if start not in runs:
                self.successors[start] = [t for t in self.successors[start] if t not in runs]
        self.order = []
        seen: Set[int] = set()
        self._search(self.entry, seen)
        for start in order:
            if start not in seen:
                self.roots.append(start)
                self._search(start, seen)

        self.predecessors: Dict[int, List[int]] = {b: [] for b in self.blocks}
        for b, targets in self.successors.items():
            for t in targets:
                self.predecessors[t].append(b)
        self.loops = self._find_loops()  # head -> blocks of the loop

    def _search(self, root: int, seen: Set[int]) -> None:
        """Add the blocks reached from *root* to the front of the order."""
        found: List[int] = []
        seen.add(root)
        stack = [(root, iter(self.successors[root]))]
        while stack:
            block, targets = stack[-1]
            for t in targets:
                if t not in seen:
                    seen.add(t)
                    stack.append((t, iter(self.successors[t])))
                    break
            else:
                found.append(block)
                stack.pop()
        self.order = found[::-1] + self.order

    def _find_loops(self) -> Dict[int, Set[int]]:
        at = {b: i for i, b in enumerate(self.order)}
        back = [(b, t) for b in self.order for t in self.successors[b] if at[t] <= at[b]]
        if not back:
            return {}
        # Immediate dominators (Cooper, Harvey and Kennedy), above them all one
        # block that stands for "outside" and leads to every root.
        idom: Dict[int, int] = {}
        outside = -1
        at[outside] = -1
        roots = set(self.roots)

        def meet(a: int, b: int) -> int:
            while a != b:
                while at[a] > at[b]:
                    a = idom[a]
                while at[b] > at[a]:
                    b = idom[b]
            return a

        changed = True
        while changed:
            changed = False
            for b in self.order:
                new = outside if b in roots else None
                for p in self.predecessors[b]:
                    if p in idom:
                        new = p if new is None else meet(new, p)
                if new is not None and idom.get(b) != new:
                    idom[b] = new
                    changed = True

        loops: Dict[int, Set[int]] = {}
        for b, head in back:
            a = b
            while at[a] > at[head]:
                a = idom[a]
            if a != head:
                continue  # entered at more than one place: no first round
            body = loops.setdefault(head, {head})
            todo = [b]
            while todo:
                x = todo.pop()
                if x not in body:
                    body.add(x)
                    todo.extend(self.predecessors[x])
        return loops

    def enter(self, block: int, out: Dict[int, _State], first: _State) -> _State:
        """What holds at the start of *block*, from the ends of the blocks before it.

        *first* is what holds when the function is called.
        """
        loop = self.loops.get(block, ())
        state: Optional[_State] = None
        if block in self.roots:
            state = dict(first) if block == self.entry else {}
        rounds: List[_State] = []
        for p in self.predecessors[block]:
            if p not in out:
                continue  # not walked yet, it joins in when it is
            left = {h for h, body in self.loops.items() if p in body and block not in body}
            here = {r: v for r, v in out[p].items() if not left & v.first_round_of}
            if p in loop:
                rounds.append(here)
            elif state is None:
                state = here
            else:
                state = {
                    r: v._replace(first_round_of=v.first_round_of | here[r].first_round_of)
                    for r, v in state.items()
                    if r in here and here[r][:2] == v[:2]
                }
        state = state or {}
        for here in rounds:
            for r, v in state.items():
                w = here.get(r)
                tags = w.first_round_of if w and w[:2] == v[:2] else {block}
                if not tags <= v.first_round_of:
                    state[r] = v._replace(first_round_of=v.first_round_of | tags)
        return state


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
        self._last_flow: Tuple[Optional[Function], Optional[_Flow]] = (None, None)

    def _flow_of(self, fn: Function) -> Optional[_Flow]:
        if self._last_flow[0] is not fn:
            data = self.space.try_read(fn.start, min(fn.size, 0x8000))
            insns = ppc.decode_stream(data, fn.start) if data else []
            self._last_flow = (fn, _Flow(insns, fn) if insns else None)
        return self._last_flow[1]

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
        """Walk *fn* with *reg* tainted after the call at ``start_addr``."""
        # Queue entries generated here are followed exactly like any other seed.
        queue: List[Tuple[int, int, int, int]] = []
        self._walk(fn, reg, 0, 0, layout, queue, depth_limit, None, after=start_addr)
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
        after: Optional[int] = None,
    ) -> None:
        """Follow the seed through *fn*, from its start or from *after* a call.

        First every block is walked until what holds at its start stops
        changing. Only then are the accesses written down, once each, because
        until then a block can still learn of another way into it.
        """
        flow = self._flow_of(fn)
        if flow is None:
            return
        # Track the parent separately when a field is followed: the child only
        # appears once a load from parent + via_field produces it.
        seed = _Value(IN_STRUCT if via_field is None else IN_PARENT, base_offset)

        def step(ins: ppc.Insn, state: _State, record: bool) -> None:
            fresh: Set[int] = set()  # registers this instruction gives a meaning

            def put(reg: int, value: Optional[_Value]) -> None:
                state.pop(reg, None)
                fresh.add(reg)
                if value is not None:
                    state[reg] = value

            def moved(value: Optional[_Value], by: int) -> Optional[_Value]:
                if value is None or not by:
                    return value
                if value.kind == FROM_FIELD or not 0 <= value.offset + by < MAX_SANE_OFFSET:
                    return None
                return value._replace(offset=value.offset + by)

            def drop_volatile() -> None:
                for r in [r for r, v in state.items()
                          if r not in CALLEE_SAVED or v.kind == FROM_FIELD]:
                    del state[r]

            cat = ins.category
            base = state.get(ins.ra) if ins.ra not in (0, 1) else None  # r1: the stack
            if cat in (ppc.CAT_LOAD, ppc.CAT_STORE):
                is_fp = ins.mnemonic in ppc.FLOAT_FORMS
                loaded = None
                offset = base.offset + ins.imm if base is not None else -1
                if base is None:
                    pass
                elif base.kind == IN_STRUCT and 0 <= offset < MAX_SANE_OFFSET:
                    if record:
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
                    loaded = base._replace(kind=FROM_FIELD, offset=offset)
                elif base.kind == IN_PARENT and offset == via_field and ins.width in (4, 8):
                    # following a pointer field into the child struct
                    loaded = base._replace(kind=IN_STRUCT, offset=0)
                elif base.kind == FROM_FIELD and not is_fp and record:
                    # The base register was itself loaded out of the struct, so the
                    # field it came from holds a pointer. Record that, but do not
                    # invent an access at the far end: we do not know that type.
                    layout.pointer_offsets.add(base.offset)
                # `lfs f9, 0(r31)` names an FPR, not r9. Letting a float load
                # write r9 here invents pointer fields out of coincidental
                # register numbers.
                if cat == ppc.CAT_LOAD and not is_fp:
                    put(ins.rt, loaded)
                # lwzu r9, 4(r3) and stwu r9, 4(r3) leave r3 + 4 in r3.
                if ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1):
                    put(ins.ra, moved(base, ins.imm))
            elif cat == ppc.CAT_IMM and ins.mnemonic == "addi":
                put(ins.rt, moved(base, ins.imm))
            elif ins.mnemonic == "mulli":
                # `index * N` is how array element addresses are formed; N is a
                # strong candidate for sizeof(element).
                if record and 8 <= ins.imm <= MAX_STRUCT_SIZE:
                    layout.size_hints[ins.imm] = layout.size_hints.get(ins.imm, 0) + 1
            elif ins.mnemonic == "mr" or (
                cat == ppc.CAT_ROTATE and ins.preserved_mask >= 0xFFFFFFFF
            ):
                # A zero-extending clrldi preserves a pointer; carry the taint.
                put(ins.rt, state.get(ins.ra))
            elif cat == ppc.CAT_BRANCH and ins.link and ins.target is not None:
                # -- calls: propagate into the callee
                if record and depth < depth_limit and self.space.is_executable(ins.target):
                    for reg in ARG_REGS:
                        v = state.get(reg)
                        if v is not None and v.kind == IN_STRUCT:
                            # The callee receives the *child* pointer, so it is
                            # seeded normally rather than via the field again.
                            queue.append((ins.target, reg, v.offset, depth + 1))
                drop_volatile()
            elif cat == ppc.CAT_BRANCH_REG and ins.link:
                drop_volatile()

            # What it wrote and was not worked out above is unknown from here on:
            # lwzux moves its base by an amount nobody knows, lmw loads them all.
            for reg in ppc.flow_writes(ins).gpr - fresh:
                state.pop(reg, None)
            if ins.addr == after:
                state[seed_reg] = seed

        def walk(block: int, record: bool) -> _State:
            state = dict(begins[block])
            for ins in flow.blocks[block]:
                step(ins, state, record)
            return state

        first = {seed_reg: seed} if after is None else {}
        begins: Dict[int, _State] = {}
        ends: Dict[int, _State] = {}
        todo = set(flow.order)
        while todo:
            for block in flow.order:
                if block not in todo:
                    continue
                todo.discard(block)
                begins[block] = flow.enter(block, ends, first)
                end = walk(block, False)
                if ends.get(block) != end:
                    ends[block] = end
                    todo.update(flow.successors[block])
        for block in sorted(flow.blocks):
            walk(block, True)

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
