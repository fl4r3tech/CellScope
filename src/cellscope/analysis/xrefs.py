"""Function discovery and a TOC-aware cross-reference engine.

The problem this solves
-----------------------
On PPC64 there is no ``mov eax, offset aString``. An address is built in one of
three ways::

    lis  r9, aString@ha        # r9 = hi16
    addi r9, r9, aString@l     # r9 = full address        <- ref is split over 2 insns

    addis r9, r2, x@toc@ha     # TOC-relative
    addi  r9, r9, x@toc@l

    ld   r9, x@toc(r2)         # load a pointer *out of* the TOC   <- two levels

The third form is the common one in shipped PS3 code, and it only resolves if
you know ``r2``. When a disassembler can't infer ``r2``, every reference of that
shape disappears, which is exactly the "the string has no xrefs" symptom that
makes string-anchored function identification stop working.

This module tracks register values through straight-line code with ``r2`` seeded
from the module's real TOC base, so all three forms resolve, and a load out of
the TOC is followed one extra level to the pointed-at object. The result is a
reference graph that is *more* complete than the one you get in the GUI, which
is the whole point of doing it here rather than asking Ghidra nicely.
"""

from __future__ import annotations

import bisect
import dataclasses
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import AddressSpace
from . import ppc

REF_CALL = "call"
REF_BRANCH = "branch"
REF_DATA = "data"  # address computed into a register
REF_TOC_SLOT = "toc"  # the TOC slot itself was touched
REF_INDIRECT = "indirect"  # value loaded out of a TOC slot / pointer
REF_STRING = "string"  # resolved to printable text
REF_SWITCH = "switch"  # computed jump through a recovered switch table
REF_ICALL = "icall"  # call (or tail call) through a function pointer, resolved

# The kinds that can make the place they point at run. Reading, writing or taking
# the address of a word says nothing about whether it is code.
CONTROL_FLOW = frozenset((REF_CALL, REF_BRANCH, REF_SWITCH, REF_ICALL))

# The count register lives next to the GPRs in a RegisterFile under this key.
CTR = 64


@dataclasses.dataclass
class SwitchTable:
    """A jump table found behind a ``bctr``.

    ``targets`` has one entry per table slot, in index order, so
    ``targets[i]`` is where case ``i`` goes. ``relative`` tables store signed
    offsets from the table start (what GCC emits for PPC64); absolute tables
    store code addresses.
    """

    addr: int  # the bctr
    table: int  # first table entry
    targets: List[int]
    relative: bool
    bounded: bool  # entry count came from a compare in front of the jump
    # Merge points the bound was carried across (see _FlowState.merge). Empty
    # when the range check sits straight in front of the table read.
    merges: FrozenSet[int] = dataclasses.field(
        default_factory=frozenset, repr=False, compare=False
    )

    @property
    def cases(self) -> List[int]:
        """Distinct destinations, in the order they first appear."""
        seen: List[int] = []
        for t in self.targets:
            if t not in seen:
                seen.append(t)
        return seen


_LOW32 = 0xFFFFFFFF
_ALL64 = 0xFFFFFFFFFFFFFFFF


def _mask64(mb: int, me: int) -> int:
    """IBM-numbered bits mb..me of a 64-bit value (bit 0 is the most significant)."""
    if mb <= me:
        return ((1 << (64 - mb)) - 1) & ~((1 << (63 - me)) - 1) & _ALL64
    return (_mask64(0, me) | _mask64(mb, 63)) & _ALL64


def _rot_source(ins: ppc.Insn) -> Optional[Tuple[int, int]]:
    """For a rotate-and-mask, ``(kept, shift)``: the bits of rS the result is
    made of, and how far left they move, when the result is exactly
    ``(rS & kept) << shift``. None for a real rotate that wraps bits around."""
    sh = ins.sh
    if ins.mnemonic == "rlwinm":
        m = _mask64(32 + ins.mb, 32 + ins.me) if ins.mb <= ins.me else None
        if m is None:
            return None
    elif ins.mnemonic == "rldicl":
        m = _mask64(ins.mb, 63)
    elif ins.mnemonic == "rldicr":
        m = _mask64(0, ins.mb)  # the decoder keeps rldicr's me in .mb
    elif ins.mnemonic == "rldic":
        m = _mask64(ins.mb, 63 - sh)
    else:
        return None
    kept = m >> sh
    if (kept << sh) & _ALL64 != m:
        return None  # bits wrap around: not a plain shift
    if ins.mnemonic == "rlwinm" and kept & ~_LOW32:
        return None
    return kept, sh


def _copy_mask(ins: ppc.Insn) -> Optional[int]:
    """When rD is just rS with some bits cleared, the bits kept. ``mr``, a
    clear-left (``clrlwi``/``clrldi``) and ``extsw`` (low 32 bits) count."""
    if ins.mnemonic == "mr":
        return _ALL64
    if ins.mnemonic == "extsw":
        return _LOW32
    if ins.category == ppc.CAT_ROTATE:
        rot = _rot_source(ins)
        if rot is not None and rot[1] == 0:
            return rot[0]
    return None


class _FlowState:
    """Per-function facts that span instructions but are not register values.

    ``jt`` maps a register to the jump table it was loaded from, as
    ``(table, relative, signed, width, count)``. The register's *value* is
    unknown, since it depends on the switch index, but where it came from is
    known, and that is enough to recover the table when it reaches ``mtctr``
    and ``bctr``. ``count`` is ``(entries, merges)`` from the range check, or
    None when no range check covers the index.

    Range checks are facts about ``(register, mask)``: ``idx[(r, m)]`` says
    ``r & m`` is below a count, so a compare on ``rlwinm r0, r9, 0, 24, 31``
    also limits ``r9 & 0xFF``, and an index built from those bits of ``r9``.
    ``alias`` remembers such masked copies (``rD == rS & mask``) until either
    register is written.

    ``dead`` holds the same kind of keys for the *out of range* side of a
    check. A switch never takes that side into its table, so if such a path
    still reaches the table code (after calling an assert that never
    returns), it is not a real way in and the merge leaves it out.

    ``clobbered`` holds the volatile registers a call has just destroyed
    (``r0``, ``r3`` to ``r12``), with the address after that call, until each
    is written again or checked. Compiled code never indexes a table with such
    a register after a call that returns: the others hold garbage, and r3/r4
    hold a return value nothing has range-checked. So a path that reaches the
    table read that way is one where the call never returned (an assert), and
    it is left out too. A range check on the register ends this.

    Every fact also records ``merges``, the merge points it was carried
    across, and ``since``, the address where it was last established (its
    range check, or a merge point). After the walk, a branch the walk had not
    seen landing in that stretch of code would mean a way in that skipped the
    fact, and the function is walked again without carrying bounds across
    merges.
    """

    __slots__ = ("jt", "ctr_jt", "cmp", "idx", "dead", "since", "clobbered", "alias",
                 "taken", "touched", "fresh", "addr", "wrote")

    def __init__(self) -> None:
        self.jt: Dict[int, Tuple] = {}
        self.ctr_jt: Optional[Tuple] = None
        self.cmp: Dict[int, Tuple[int, int]] = {}  # CR field -> (register, constant)
        self.idx: Dict[Tuple[int, int], Tuple[int, FrozenSet[int]]] = {}
        self.dead: Dict[Tuple[int, int], FrozenSet[int]] = {}  # key -> merges
        self.since: Dict[Tuple[int, int], int] = {}
        self.clobbered: Dict[int, int] = {}  # register -> address after the call
        self.alias: Dict[int, Tuple[int, int]] = {}  # rD -> (rS, mask): rD == rS & mask
        # The facts on the taken side of the branch just applied, when they
        # differ from the fall-through side (a range check).
        self.taken: Optional[Tuple[Dict, Dict, Dict, Dict, Dict]] = None
        self.touched: Optional[int] = None  # register marked by the current step
        self.fresh: Set[int] = set()  # registers whose facts the current step set
        self.addr = 0  # the instruction being applied
        self.wrote: Dict[int, int] = {}  # register -> address that last wrote it

    def mark(self, reg: int, info) -> None:
        self.jt[reg] = info
        self.touched = reg

    def set_fact(self, key: Tuple[int, int], entry, since: Optional[int] = None) -> None:
        self.clobbered.pop(key[0], None)
        self.idx[key] = entry
        self.dead.pop(key, None)
        self.since[key] = self.addr if since is None else since
        self.fresh.add(key[0])

    def set_dead(self, key: Tuple[int, int], merges: FrozenSet[int] = frozenset(),
                 since: Optional[int] = None) -> None:
        self.clobbered.pop(key[0], None)
        self.dead[key] = merges
        self.idx.pop(key, None)
        self.since[key] = self.addr if since is None else since
        self.fresh.add(key[0])

    def drop_reg(self, reg: int) -> None:
        self.clobbered.pop(reg, None)
        for key in [k for k in self.idx if k[0] == reg]:
            del self.idx[key]
        for key in [k for k in self.dead if k[0] == reg]:
            del self.dead[key]

    def index_count(self, reg: int) -> Optional[Tuple[int, FrozenSet[int]]]:
        """The tightest count on *reg*'s whole value, if any."""
        best = None
        for (r, m), entry in self.idx.items():
            if r == reg and m & _LOW32 == _LOW32:
                if best is None or entry[0] < best[0]:
                    best = entry
        return best

    def carry(self, rt: int, ra: int, kept: int, shift: int) -> None:
        """rt = (ra & kept) << shift: bring ra's range facts over to rt."""
        old = [(k, v, self.since.get(k, self.addr)) for k, v in self.idx.items() if k[0] == ra]
        old_dead = [(k, v, self.since.get(k, self.addr)) for k, v in self.dead.items() if k[0] == ra]
        for (_, m), entry, since in old:
            # A check on a register's low 32 bits (cmplwi) covers the whole
            # register for this purpose: code that indexes a table with a
            # 32-bit value it just checked relies on the upper half being zero
            # (the compiler emits clrldi first when it cannot rely on that).
            whole = _ALL64 if m & _LOW32 == _LOW32 else m
            if kept & ~whole == 0:
                # Only bits the check limited: rt is a scaled, in-range index.
                self.set_fact((rt, _ALL64), entry, since)
            elif shift == 0 and m & ~kept == 0:
                self.set_fact((rt, m), entry, since)  # rt & m == ra & m
        for (_, m), merges, since in old_dead:
            if shift == 0 and m & ~kept == 0:
                self.set_dead((rt, m), merges, since)

    def range_keys(self, reg: int) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
        """Keys a check on *reg*'s low 32 bits limits, and the ones equal to it.

        ``(implied, equal)``: *implied* are below the count whenever *reg* is
        (the register itself, the bits of its source it is a masked copy of,
        masked copies of it, and narrower copies of the same source). *equal*
        are the ones that hold exactly *reg*'s value, so they are out of range
        exactly when it is.
        """
        implied = [(reg, _LOW32)]
        equal = [(reg, _LOW32)]
        src = self.alias.get(reg)
        if src is not None:
            s_reg, s_mask = src
            implied.append((s_reg, s_mask & _LOW32))
            equal.append((s_reg, s_mask & _LOW32))
        for d, (d_src, d_mask) in self.alias.items():
            if d == reg:
                continue
            if d_src == reg:
                implied.append((d, _LOW32))
                if d_mask & _LOW32 == _LOW32:
                    equal.append((d, _LOW32))
            elif src is not None and d_src == src[0] and d_mask & ~src[1] == 0:
                implied.append((d, _LOW32))
                if d_mask & _LOW32 == src[1] & _LOW32:
                    equal.append((d, _LOW32))
        return implied, equal

    def snapshot(self, consts: Optional[Dict[int, Tuple[int, int]]] = None):
        """``(idx, dead, since, clobbered, consts)``: everything a way into a
        merge point brings. *consts* maps a register holding a known value
        to ``(value, address that set it)``; a constant is in range exactly."""
        return (dict(self.idx), dict(self.dead), dict(self.since),
                dict(self.clobbered), dict(consts or {}))

    def call(self, after: int) -> None:
        """A call returned (or never did): the volatile registers are gone.

        r14 to r31 are preserved by every call (the ABI says so), so their
        range facts, and masked copies between them, still hold afterwards.
        """
        volatile = (0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
        self.jt.clear()
        self.ctr_jt = None
        self.cmp.clear()  # CR fields: keep it simple, none survive
        for key in [k for k in self.idx if k[0] in volatile]:
            del self.idx[key]
        for d in [d for d, (src, _) in self.alias.items() if d in volatile or src in volatile]:
            del self.alias[d]
        for reg in volatile:
            for key in [k for k in self.dead if k[0] == reg]:
                del self.dead[key]
            self.clobbered[reg] = after

    def forget(self) -> None:
        """At a call nothing about the index's value holds any more. Being on
        the out-of-range side of a check does: a call does not change that."""
        self.jt.clear()
        self.ctr_jt = None
        self.cmp.clear()
        self.idx.clear()
        self.alias.clear()

    def merge(self, ways_in, at: int) -> Dict[Tuple[int, int], Set[Tuple[int, int]]]:
        """Start a merge point from what holds on *every* real way into it.

        *ways_in* is ``[(last address on that way, snapshot)]``. A fact keeps a
        count when each way in that can reach this code with it in range has a
        count for it: the largest one wins. A way in on which it is out of
        range does not count. A way in with no count at all for it means no
        count here.

        Returns, per fact, the stretches of code ``(since, last address)`` it
        relied on, one per way in, for the check after the walk. A fact's
        ``merges`` names ``(merge point, fact)`` pairs, so the check looks only
        at the facts a switch bound really used.
        """
        self.forget()
        self.dead.clear()
        self.since.clear()
        self.clobbered.clear()
        spans: Dict[Tuple[int, int], Set[Tuple[int, int]]] = {}
        keys: Set[Tuple[int, int]] = set()
        for _, (idx, dead, _since, _clob, _consts) in ways_in:
            keys.update(idx)
            keys.update(dead)

        def out(snap, key):  # this way cannot bring the index in for this key
            if key[0] in snap[4]:
                return False
            return key in snap[1] or key[0] in snap[3]

        def fact(snap, key):
            if key in snap[0]:
                return snap[0][key]
            if key[0] in snap[4]:
                return ((snap[4][key[0]][0] & key[1]) + 1, frozenset())
            return None

        def started(snap, key, end):  # where that way's status for key began
            if key not in snap[0] and key[0] in snap[4]:
                return snap[4][key[0]][1]
            if key[0] in snap[3]:
                return snap[3][key[0]]
            return snap[2].get(key, end)

        for key in keys:
            live = [(end, snap) for end, snap in ways_in if not out(snap, key)]
            excluded = [(end, snap) for end, snap in ways_in if out(snap, key)]
            if not live:
                merges = frozenset().union(*(snap[1].get(key, frozenset())
                                             for _, snap in excluded)) | {(at, key)}
                self.set_dead(key, merges, at)
                spans[key] = {(started(snap, key, end), end) for end, snap in excluded}
            elif all(fact(snap, key) is not None for _, snap in live):
                count = max(fact(snap, key)[0] for _, snap in live)
                merges = frozenset().union(
                    *(fact(snap, key)[1] for _, snap in live),
                    *(snap[1].get(key, frozenset()) for _, snap in excluded),
                ) | {(at, key)}
                self.set_fact(key, (count, merges), at)
                spans[key] = {(started(snap, key, end), end) for end, snap in live + excluded}
        if ways_in:
            for reg in set.intersection(*(set(snap[3]) - set(snap[4]) for _, snap in ways_in)):
                self.clobbered[reg] = at
        self.fresh = set()
        return spans


@dataclasses.dataclass(frozen=True)
class Ref:
    frm: int  # instruction address
    to: int  # referenced address
    kind: str
    func: int = 0  # containing function, 0 if unknown
    text: Optional[str] = None  # for REF_STRING


@dataclasses.dataclass
class Function:
    start: int
    end: int = 0
    name: str = ""
    calls: Set[int] = dataclasses.field(default_factory=set)
    callers: Set[int] = dataclasses.field(default_factory=set)
    data_refs: Set[int] = dataclasses.field(default_factory=set)
    string_refs: List[Tuple[int, str]] = dataclasses.field(default_factory=list)
    insn_count: int = 0
    has_prologue: bool = False
    is_thunk: bool = False
    syscall: Optional[int] = None
    # every `sc` in the body -> the syscall number in r11 there, or None when
    # r11 is not a known constant at that point
    syscall_sites: Dict[int, Optional[int]] = dataclasses.field(default_factory=dict)
    source: str = ""
    switches: List[SwitchTable] = dataclasses.field(default_factory=list)
    # call-site address -> target, for calls made through a function pointer
    indirect_calls: Dict[int, int] = dataclasses.field(default_factory=dict)
    # r2 on entry. Comes from the function's own descriptor when it has one,
    # otherwise from its callers (see CodeAnalyzer.settle_tocs).
    toc: Optional[int] = None
    toc_from: str = ""  # "descriptor" | "caller" | "default"
    # callee -> r2 at the call, so callees without a descriptor can inherit it
    call_tocs: Dict[int, Optional[int]] = dataclasses.field(default_factory=dict)
    # for a TOC-adjusting stub: (r2 delta it applies, function it jumps to)
    toc_stub: Optional[Tuple[int, int]] = None

    @property
    def size(self) -> int:
        return max(0, self.end - self.start)

    @property
    def display_name(self) -> str:
        return self.name or f"sub_{self.start:08X}"


class RegisterFile:
    """Tracks known constant values in GPRs across straight-line code."""

    __slots__ = ("_v", "fresh")

    def __init__(self, initial: Optional[Dict[int, int]] = None) -> None:
        self._v: Dict[int, int] = dict(initial or {})
        self.fresh: Set[int] = set()  # registers set by the current instruction

    def get(self, reg: int) -> Optional[int]:
        return self._v.get(reg)

    def memory_base(self, ra: int) -> Optional[int]:
        """An RA field of zero supplies zero only in address calculations."""
        return 0 if ra == 0 else self.get(ra)

    def set(self, reg: int, value: Optional[int]) -> None:
        self.fresh.add(reg)
        if value is None:
            self._v.pop(reg, None)
        else:
            self._v[reg] = value & 0xFFFFFFFF

    def drop_rest(self, written: ppc.Writes) -> None:
        """Forget every register the instruction wrote and nobody worked out.

        Each walk clears ``fresh``, works out the values it can, and ends with
        this, so a write it does not follow can't leave an old value behind.
        """
        for reg in written.gpr:
            if reg not in self.fresh:
                self._v.pop(reg, None)
        if "ctr" in written.special and CTR not in self.fresh:
            self._v.pop(CTR, None)

    def clear_except(self, keep: Iterable[int]) -> None:
        keep = set(keep)
        for k in list(self._v):
            if k not in keep:
                del self._v[k]

    def known(self) -> Set[int]:
        return {r for r in self._v if r < 32}

    def copy(self) -> "RegisterFile":
        r = RegisterFile()
        r._v = dict(self._v)
        return r


# ---------------------------------------------------------------------------
# Core reference extraction
# ---------------------------------------------------------------------------

# Instructions after which a register's value is no longer trustworthy because
# control flow could have merged. We keep r2 (module-constant) and r1 (stack).
_STICKY_REGS = (1, 2, 13)

# What a call leaves behind is the callee's: the volatile registers of the ABI.
_CALL_WRITES = frozenset((0, *range(3, 13)))

# address -> (general registers written, branch target, whether it goes on)
_Rows = Dict[int, Tuple[FrozenSet[int], Optional[int], bool]]


class CodeAnalyzer:
    """Analyzes executable memory into functions plus a reference graph."""

    def __init__(
        self,
        space: AddressSpace,
        toc_base: Optional[int] = None,
        max_function_size: int = 0x20000,
        toc_of: Optional[Callable[[int], Optional[int]]] = None,
    ) -> None:
        self.space = space
        # toc_base is the module's main TOC, the fallback for a function that
        # has no descriptor and no caller to inherit from. toc_of maps a
        # function start to the r2 its own descriptor gives it.
        self.toc_base = toc_base
        self.toc_of = toc_of
        self._cur_toc: Optional[int] = toc_base
        self.max_function_size = max_function_size
        self.functions: Dict[int, Function] = {}
        self.refs: List[Ref] = []
        self.refs_to: Dict[int, List[Ref]] = {}
        self.strings: Dict[int, str] = {}
        self._flow = _FlowState()
        # Functions without a descriptor whose callers pass different r2 values.
        self.toc_conflicts: List[int] = []
        # Functions first reached by settle_tocs, through a corrected r2.
        self.settled_new = 0
        # Starts of functions found any way (calls, descriptors, symbols) that
        # a walk stops at. Filled by split_overruns; see there.
        self._stops: Set[int] = set()
        self.split_count = 0
        # Carry switch range checks across merge points (see _FlowState.merge).
        # Turned off only to walk a function again when that turned out unsafe.
        self._merge_bounds = True
        self._merge_ways: Dict[int, Set[int]] = {}
        self._merge_spans: Dict[int, Dict[Tuple[int, int], Set[Tuple[int, int]]]] = {}
        self._ways_all: Dict[int, List[Tuple[int, Tuple]]] = {}
        self._prior_used: Dict[int, Dict[int, Tuple]] = {}
        self._code_cache: Dict[Tuple[int, int], List[ppc.Insn]] = {}
        self.warnings: List[str] = []

    # -- helpers ------------------------------------------------------------

    def _decode_range(self, start: int, end: int) -> List[ppc.Insn]:
        key = (start, end)
        cached = self._code_cache.get(key)
        if cached is not None:
            return cached
        data = self.space.try_read(start, end - start)
        if data is None:
            return []
        out = ppc.decode_stream(data, start, self.space.try_u32)
        if end - start <= 0x400:
            self._code_cache[key] = out
        return out

    def _add_ref(self, ref: Ref) -> None:
        self.refs.append(ref)
        self.refs_to.setdefault(ref.to, []).append(ref)

    def _string_at(self, addr: int, min_len: int = 4) -> Optional[str]:
        if addr in self.strings:
            return self.strings[addr]
        s = self.space.printable_cstring(addr, 512, min_len=min_len)
        if s is not None and len(s) >= min_len:
            self.strings[addr] = s
            return s
        return None

    # -- function body walking ---------------------------------------------

    def _is_other_entry(self, target: int, start: int) -> bool:
        """*target* is where another function starts: it has its own descriptor.

        ``b`` to such an address is a tail call into that function, even when it
        sits right after this one. Following it as an internal branch would
        swallow the other function into this one.
        """
        if target == start:
            return False
        if target in self._stops:
            return True
        return self.toc_of is not None and self.toc_of(target) is not None

    def entry_toc(self, start: int, inherited: Optional[int] = None) -> Tuple[Optional[int], str]:
        """r2 on entry to *start*: its descriptor's, else the caller's, else the main TOC."""
        own = self.toc_of(start) if self.toc_of else None
        if own is not None:
            return own, "descriptor"
        if inherited is not None:
            return inherited, "caller"
        return self.toc_base, "default"

    def _match_toc_stub(self, start: int) -> Optional[Tuple[int, int]]:
        """A linker stub that moves r2 to another TOC and jumps on.

        Big programs have more than one TOC, and a call that crosses from one
        to the other goes through a stub like::

            std   r2, 40(r1)      # save the caller's r2 (optional)
            addis r2, r2, 1       # r2 += 0x10000
            addi  r2, r2, -80     # r2 -= 0x50, so +0xFFB0 in all
            b     target

        Returns ``(delta, target)``. The caller's ``ld r2, 40(r1)`` after the
        call puts its own TOC back.
        """
        insns = self._decode_range(start, start + 24)
        delta = 0
        touched = False
        for ins in insns[:6]:
            if ins.category == ppc.CAT_STORE and ins.rt == 2 and ins.ra == 1:
                continue
            if ins.category == ppc.CAT_IMM and ins.rt == 2 and ins.ra == 2:
                if ins.mnemonic == "addis":
                    delta += ins.imm << 16
                    touched = True
                    continue
                if ins.mnemonic == "addi":
                    delta += ins.imm
                    touched = True
                    continue
                return None
            if (ins.category == ppc.CAT_BRANCH and not ins.link
                    and ins.target is not None and touched):
                return delta, ins.target
            return None
        return None

    def analyze_function(
        self, start: int, name: str = "", source: str = "", toc: Optional[int] = None
    ) -> Optional[Function]:
        """Decode one function, recording its refs. Idempotent per address.

        *toc* is the r2 a caller had at the call. It only matters when the
        function has no descriptor of its own.
        """
        existing = self.functions.get(start)
        if existing is not None:
            if name and not existing.name:
                existing.name = name
            return existing
        if not self.space.is_executable(start) or start % 4:
            return None

        # A branch the walk only meets after it merged facts somewhere (a loop
        # back into the table code, a case that jumps back) is a way in that
        # merge never saw. Walk again with the ways in the last walk found,
        # until the facts on them agree with what the merges assumed. If that
        # does not settle, walk without carrying bounds across merges at all.
        # A switch left without a count in a function with such later ways in
        # also gets another walk: the facts on those ways may bound it.
        prior: Optional[Dict[int, List[Tuple[int, Tuple]]]] = None
        best: Optional[Tuple[int, Optional[Dict]]] = None  # (bounded switches, prior)
        fn: Optional[Function] = None
        for _ in range(self._MAX_WALKS):
            if fn is not None:
                self._drop_function(start)
            fn = self._walk(start, name, source, toc, prior)
            if not fn.switches:
                return fn
            bounded = sum(1 for sw in fn.switches if sw.bounded)
            if self._merge_ways_complete(fn):
                if best is not None and bounded <= best[0]:
                    break  # another walk found nothing more
                best = (bounded, prior)
                if bounded == len(fn.switches) or not self._has_later_ways():
                    return fn
            prior = self._ways_all
        self._drop_function(start)
        if best is not None:
            # The best walk whose merges all checked out, walked once more.
            return self._walk(start, name, source, toc, best[1])
        self._merge_bounds = False
        try:
            return self._walk(start, name, source, toc)
        finally:
            self._merge_bounds = True

    def _has_later_ways(self) -> bool:
        """The last walk met a way into some point only after passing it."""
        return any(src >= t for t, ways in self._ways_all.items() for src, _ in ways)

    _MAX_WALKS = 4

    def _way_snapshot(self, state: _FlowState, regs: RegisterFile, start: int, taken=None):
        """What a way into a merge point brings, constants included."""
        consts = {
            reg: (v, state.wrote.get(reg, start))
            for reg, v in regs._v.items()
            if reg not in (1, 2, 13) and reg < 32 and 0 <= v < self._MAX_BOUNDED_CASES
        }
        if taken is not None:
            snap = taken[:4] + (consts,)
        else:
            snap = state.snapshot(consts)
        return snap

    def _merge_ways_complete(self, fn: Function) -> bool:
        """Every way into a merge point a switch bound relied on was seen.

        For each such merge point: every branch to it was one of the ways the
        merge used, and nothing branches into the stretch of code between
        where a fact it used was established and the end of that way in. A
        branch the walk only met afterwards (a loop jumping back) was not part
        of the merge, and could carry a different index.
        """
        def status(snap, key):
            if key[0] in snap[4]:
                return ("in", (snap[4][key[0]][0] & key[1]) + 1)
            if key in snap[1] or key[0] in snap[3]:
                return ("out", 0)
            if key in snap[0]:
                return ("in", snap[0][key][0])
            return ("none", 0)

        for sw in fn.switches:
            for at, key in sw.merges:
                actual = {r.frm for r in self.refs_to.get(at, ())
                          if r.func == fn.start and r.kind in (REF_BRANCH, REF_SWITCH)}
                if actual - self._merge_ways.get(at, set()):
                    return False
                # Ways taken from the previous walk: this walk has to find the
                # same thing on them (or a tighter count).
                now = {src: snap for src, snap in self._ways_all.get(at, ())}
                for src, assumed in self._prior_used.get(at, {}).items():
                    if src not in now:
                        return False
                    was, got = status(assumed, key), status(now[src], key)
                    if was != got and not (was[0] == got[0] == "in" and got[1] <= was[1]):
                        return False
                for lo, hi in self._merge_spans.get(at, {}).get(key, ()):
                    # A merge point at the start is checked on its own (it is in
                    # sw.merges); a range check's own address is not skipped.
                    first = lo + 4 if lo in self._merge_ways else lo
                    for a in range(first, hi + 4, 4):
                        if any(r.func == fn.start and r.kind in (REF_BRANCH, REF_SWITCH)
                               for r in self.refs_to.get(a, ())):
                            return False
        return True

    def _drop_function(self, start: int) -> None:
        del self.functions[start]
        self.refs = [r for r in self.refs if r.func != start]
        self.refs_to = {}
        for r in self.refs:
            self.refs_to.setdefault(r.to, []).append(r)

    def _walk(
        self, start: int, name: str, source: str, toc: Optional[int],
        prior: Optional[Dict[int, List[Tuple[int, Tuple]]]] = None,
    ) -> Function:
        fn = Function(start=start, name=name, source=source)
        self.functions[start] = fn
        fn.toc, fn.toc_from = self.entry_toc(start, toc)
        self._cur_toc = fn.toc
        fn.toc_stub = self._match_toc_stub(start)

        regs = RegisterFile({2: fn.toc} if fn.toc else None)
        state = self._flow = _FlowState()
        branch_targets: Set[int] = set()
        # target -> [(branch address, facts on that branch's taken side)]
        ways_in: Dict[int, List[Tuple[int, Tuple]]] = {}
        self._ways_all = ways_in
        self._merge_ways = {}
        self._merge_spans = {}
        self._prior_used: Dict[int, Dict[int, Tuple]] = {}
        # Whether the previous instruction can run into this one: false after
        # an always-taken branch or return, and through the dead code after
        # it (padding, an inline table) until the next branch target.
        falls_in = True  # the entry itself is a way into the first instruction
        reachable = True
        ended = False  # the previous instruction never runs into this one
        rest: _Rows = {}  # see _rest_of_body
        addr = start
        limit = start + self.max_function_size
        max_internal = start
        if prior:
            branch_targets.update(t for t in prior if start < t < limit)

        while addr < limit:
            chunk_end = min(addr + 0x200, limit)
            insns = self._decode_range(addr, chunk_end)
            if not insns:
                break
            for i, ins in enumerate(insns):
                if ins.addr != start and self._is_other_entry(ins.addr, start):
                    # Another function starts here (it has its own descriptor),
                    # so this one has ended, even with no return in front of it:
                    # the last thing it did was call something that never comes
                    # back, such as an assert. Walking on would swallow the
                    # neighbour.
                    fn.end = ins.addr
                    self._finish(fn)
                    return fn
                fn.insn_count += 1
                if ins.own_address and self._is_other_entry(ins.target, start):
                    # Something else says a function starts there: it is a call.
                    ins = dataclasses.replace(ins, own_address=False, link=True)

                # A merge point invalidates most register knowledge. Range
                # checks survive when every real way in agrees.
                if ins.addr in branch_targets:
                    # The fall-through way's snapshot first: it needs the
                    # register values (constants) the merge is about to clear.
                    fall = (ins.addr - 4, self._way_snapshot(state, regs, start)) if falls_in else None
                    regs.clear_except(_STICKY_REGS)
                    ways = list(ways_in.get(ins.addr, ()))
                    seen = {src for src, _ in ways}
                    later = [(src, snap) for src, snap in (prior or {}).get(ins.addr, ())
                             if src not in seen]
                    ways += later
                    if fall is not None:
                        ways.append(fall)
                    if self._merge_bounds:
                        self._merge_spans[ins.addr] = state.merge(ways, ins.addr)
                        self._merge_ways[ins.addr] = seen | {src for src, _ in later}
                        self._prior_used[ins.addr] = dict(later)
                    else:
                        state.forget()
                        state.dead.clear()
                    reachable = True
                elif ended and ins.category != ppc.CAT_NOP:
                    # Nothing seen so far leads here, and the instruction in
                    # front does not run into it. Code further down may jump
                    # back, so this is not its end, but what the registers held
                    # there says nothing about here.
                    if ins.addr not in rest:
                        rest = self._rest_of_body(ins.addr, start, limit, max_internal)
                    over = [(src, to) for to, ways in ways_in.items() if to > ins.addr
                            for src, _ in ways]
                    held = self._held_at(
                        ins.addr, rest, over, regs.known(), state.wrote, start)
                    regs.clear_except(held | set(_STICKY_REGS))
                    state.forget()
                    state.dead.clear()

                if ins.raw == ppc.BCTR:
                    # Before _apply: the switch needs the bound and table the
                    # instructions in front of it left behind.
                    sw = self._recover_switch(ins, state, fn, limit)
                    if sw is not None:
                        branch_targets.update(sw.targets)
                        max_internal = max(max_internal, max(sw.targets))
                        snap = self._way_snapshot(state, regs, start)
                        for t in sw.cases:
                            ways_in.setdefault(t, []).append((ins.addr, snap))
                    else:
                        self._resolve_indirect(ins, regs, fn, tail=True)
                    state.forget()

                # The LV2 call consumes r11 before it clobbers volatile registers.
                syscall_number = regs.get(11) if ins.raw == ppc.SC else None
                self._apply(ins, regs, fn)

                if (ins.target is not None and not ins.link
                        and ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND)
                        and start <= ins.target < limit):
                    facts = self._way_snapshot(state, regs, start, state.taken)
                    ways_in.setdefault(ins.target, []).append((ins.addr, facts))
                ends_run = (
                    ins.is_return
                    or ins.raw == 0x7FE00008  # trap
                    or (ins.category == ppc.CAT_BRANCH and not ins.link)
                    or (ins.category == ppc.CAT_BRANCH_REG and not ins.link
                        and ins.branches_always)
                )
                ended = ends_run or (ended and ins.category == ppc.CAT_NOP)
                if ends_run:
                    reachable = False
                falls_in = reachable

                if ins.category == ppc.CAT_BRANCH and ins.target is not None:
                    if ins.link:
                        fn.calls.add(ins.target)
                        fn.call_tocs.setdefault(ins.target, regs.get(2))
                        self._add_ref(Ref(ins.addr, ins.target, REF_CALL, start))
                    elif fn.toc_stub is not None and ins.target == fn.toc_stub[1]:
                        # The stub's jump: a tail call with the adjusted r2.
                        fn.calls.add(ins.target)
                        fn.call_tocs[ins.target] = regs.get(2)
                        self._add_ref(Ref(ins.addr, ins.target, REF_BRANCH, start))
                    else:
                        self._add_ref(Ref(ins.addr, ins.target, REF_BRANCH, start))
                        if start <= ins.target < limit and not self._is_other_entry(
                            ins.target, start
                        ):
                            branch_targets.add(ins.target)
                            max_internal = max(max_internal, ins.target)
                        # An unconditional branch out of the function is a tail
                        # call; treat the target as a function too.
                        elif self.space.is_executable(ins.target):
                            fn.calls.add(ins.target)
                            fn.call_tocs.setdefault(ins.target, regs.get(2))
                elif ins.category == ppc.CAT_BRANCH_COND and ins.target is not None:
                    self._add_ref(Ref(ins.addr, ins.target, REF_BRANCH, start))
                    if start <= ins.target < limit:
                        branch_targets.add(ins.target)
                        max_internal = max(max_internal, ins.target)
                elif ins.category == ppc.CAT_SYSCALL and ins.raw == ppc.SC:
                    # Only 0x44000002 is the LV2 system call. Another primary
                    # opcode 17 word (sc 1 for the hypervisor, a reserved bit
                    # set) is not one, the same rule as outside functions.
                    # The number is whatever r11 holds here, however it got
                    # there: real code sets it several instructions earlier,
                    # with argument setup and branches in between.
                    num = syscall_number
                    if num is not None:
                        num &= 0xFFFFFFFF
                    fn.syscall_sites[ins.addr] = num
                    if num is not None and fn.syscall is None:
                        fn.syscall = num

                # Terminators: stop once we're past every internal branch target.
                terminal = (
                    ins.is_return
                    or (ins.category == ppc.CAT_BRANCH_REG and not ins.link
                        and ins.branches_always)
                    or (ins.category == ppc.CAT_BRANCH and not ins.link)
                )
                if terminal and ins.addr >= max_internal:
                    fn.end = ins.end
                    self._finish(fn)
                    return fn
            addr = chunk_end

        fn.end = min(addr, limit)
        self._finish(fn)
        return fn

    def _rest_of_body(self, addr: int, start: int, limit: int, last_target: int) -> _Rows:
        """``{address: (registers written, where it jumps, does it go on)}`` from
        *addr* to the end of the function, as the walk will find it."""
        rows: _Rows = {}
        while addr < limit:
            insns = self._decode_range(addr, min(addr + 0x200, limit))
            if not insns:
                break
            for ins in insns:
                if rows and self._is_other_entry(ins.addr, start):
                    return rows
                target = None
                if (ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND) and not ins.link
                        and ins.target is not None and start <= ins.target < limit):
                    target = ins.target
                    last_target = max(last_target, target)
                ends = not ins.link and (ins.category == ppc.CAT_BRANCH or (
                    ins.category == ppc.CAT_BRANCH_REG and ins.branches_always))
                rows[ins.addr] = (
                    _CALL_WRITES if ins.link else ppc.flow_writes(ins).gpr, target, not ends)
                if ends and ins.addr >= last_target:
                    return rows
            addr = insns[-1].end
        return rows

    @staticmethod
    def _held_at(at: int, rest: _Rows, over: List[Tuple[int, int]], known: Set[int],
                 wrote: Dict[int, int], start: int) -> Set[int]:
        """Those of the *known* registers that still have their value at *at*, a
        place right behind an instruction that never runs into it.

        Compilers put the body of a loop in front of its test::

                b    test
            body:   ...            <- here
            test:   ...
                bne  body

        Only code further down leads to *at*, and the jumps *over* it, given as
        ``(from, to)``, are the ways to get there. A register has the value the
        walk knows when it had it at each jump that can end up at *at*, and when
        there is a way from one of them that does not write it. In a loop that is
        the first round.
        """
        before: Dict[int, List[int]] = {}
        for addr, (_, target, goes_on) in rest.items():
            if goes_on:
                before.setdefault(addr + 4, []).append(addr)
            if target is not None:
                before.setdefault(target, []).append(addr)
        leads_here = {at}
        back = [at]
        while back:
            for addr in before.get(back.pop(), ()):
                if addr not in leads_here:
                    leads_here.add(addr)
                    back.append(addr)
        over = [(src, to) for src, to in over if to in leads_here]
        if not over:
            return set()
        first = min(src for src, _ in over)
        known = {r for r in known if wrote.get(r, start) <= first}
        kept: Dict[int, Set[int]] = {}
        todo = [(to, known) for _, to in over]
        while todo:
            addr, regs = todo.pop()
            there = kept.setdefault(addr, set())
            if addr not in rest or regs <= there:
                continue
            there |= regs
            if addr == at:
                continue
            written, target, goes_on = rest[addr]
            left = there - written
            if left:
                if goes_on:
                    todo.append((addr + 4, left))
                if target is not None:
                    todo.append((target, left))
        return kept.get(at, set())

    def _finish(self, fn: Function) -> None:
        head = self._decode_range(fn.start, min(fn.start + 32, fn.end or fn.start + 32))
        fn.has_prologue = ppc.looks_like_prologue(head)
        fn.is_thunk = fn.insn_count <= 4 and any(
            i.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_REG) for i in head
        )

    # -- the interesting part: value tracking -------------------------------

    def _apply(self, ins: ppc.Insn, regs: RegisterFile, fn: Function) -> None:
        """Update register state and emit data references.

        Facts that outlive one instruction but are not register values (where a
        jump-table entry came from, the last range check) live in
        ``self._flow``, which :meth:`analyze_function` resets per function.
        """
        state = getattr(self, "_flow", None)
        if state is None:
            state = self._flow = _FlowState()
        state.touched = None
        state.fresh = set()
        state.taken = None
        state.addr = ins.addr
        written = ppc.flow_writes(ins)
        regs.fresh.clear()
        self._apply_inner(ins, regs, fn, state)
        regs.drop_rest(written)
        if "ctr" in written.special and ins.mnemonic != "mtctr":
            state.ctr_jt = None
        # Whatever this instruction wrote into a register, it is no longer the
        # value loaded out of a jump table, or a range-checked index, unless
        # this step just marked it as one. A compare on it is stale too.
        for reg in written.gpr:
            if state.touched != reg:
                state.jt.pop(reg, None)
            state.wrote[reg] = ins.addr
            if reg not in state.fresh:
                state.drop_reg(reg)
            # It has a new value: it is no longer a masked copy of anything,
            # and nothing is a masked copy of its old value any more.
            state.alias.pop(reg, None)
            for d in [d for d, (src, _) in state.alias.items() if src == reg]:
                del state.alias[d]
            for crf in [c for c, (r, _) in state.cmp.items() if r == reg]:
                del state.cmp[crf]
        copy = _copy_mask(ins)
        if copy is not None and ins.rt != ins.ra:
            state.alias[ins.rt] = (ins.ra, copy)
        # A condition field something else wrote (fcmpu, a record form, mcrf) does
        # not hold the pending compare any more. A compare set its own above.
        if ins.category != ppc.CAT_COMPARE:
            for crf in written.cr:
                state.cmp.pop(crf, None)

    def _apply_inner(
        self, ins: ppc.Insn, regs: RegisterFile, fn: Function, state: _FlowState
    ) -> None:
        cat = ins.category

        if cat == ppc.CAT_IMM:
            if ins.mnemonic == "lis":
                regs.set(ins.rt, (ins.imm << 16) & 0xFFFFFFFF)
            elif ins.mnemonic == "li":
                regs.set(ins.rt, ins.imm & 0xFFFFFFFF)
            elif ins.mnemonic == "addis":
                base = regs.get(ins.ra)
                regs.set(ins.rt, None if base is None else base + (ins.imm << 16))
            elif ins.mnemonic == "addi":
                base = regs.get(ins.ra)
                if base is None:
                    regs.set(ins.rt, None)
                else:
                    value = (base + ins.imm) & 0xFFFFFFFF
                    regs.set(ins.rt, value)
                    # Completing an address build (hi then lo) is the moment the
                    # reference becomes real.
                    # addi r2, r2, x moves the TOC itself (a TOC stub), it does
                    # not point at data.
                    if ins.ra != 1 and ins.rt != 2 and self.space.is_mapped(value):
                        self._record_data(ins.addr, value, fn)
            elif ins.mnemonic in ("ori", "oris"):
                base = regs.get(ins.ra)
                if base is None:
                    regs.set(ins.rt, None)
                else:
                    shift = 16 if ins.mnemonic == "oris" else 0
                    value = (base | (ins.imm << shift)) & 0xFFFFFFFF
                    regs.set(ins.rt, value)
                    if self.space.is_mapped(value):
                        self._record_data(ins.addr, value, fn)
            else:
                regs.set(ins.rt, None)
            return

        if cat == ppc.CAT_LOAD:
            update = ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1)
            base = regs.memory_base(ins.ra)
            self._apply_load(ins, regs, fn)
            if update:
                # lwzu r9, 4(r11) also moves r11 forward by 4. Keeping the old
                # r11 would put every later reference through it 4 bytes off.
                regs.set(ins.ra, None if base is None else base + ins.imm)
            return

        if cat == ppc.CAT_STORE:
            base = regs.memory_base(ins.ra)
            if base is not None and ins.ra != 1:
                ea = (base + ins.imm) & 0xFFFFFFFF
                if self.space.is_mapped(ea):
                    self._add_ref(Ref(ins.addr, ea, REF_DATA, fn.start))
                    fn.data_refs.add(ea)
            if ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1):
                regs.set(ins.ra, None if base is None else base + ins.imm)
            return

        if cat == ppc.CAT_LOAD_INDEXED:
            self._apply_load_indexed(ins, regs, fn, state)
            return

        if cat == ppc.CAT_STORE_INDEXED:
            # stwx rS, rA, rB writes memory[rA + rB] (rA = 0 reads as zero).
            a = regs.memory_base(ins.ra)
            b = regs.get(ins.rb)
            if a is not None and b is not None:
                ea = (a + b) & 0xFFFFFFFF
                if self.space.is_mapped(ea):
                    self._add_ref(Ref(ins.addr, ea, REF_DATA, fn.start))
                    fn.data_refs.add(ea)
                if ins.mnemonic in ppc.UPDATE_FORMS and ins.ra != 0:
                    regs.set(ins.ra, ea)
            return

        if cat == ppc.CAT_ROTATE:
            # `clrldi rA, rS, 32` (rldicl with sh=0) is how PPC64 zero-extends
            # a 32-bit value into a 64-bit register. It is everywhere on PS3, where
            # every pointer is 32-bit. Treat a no-rotate mask as a move through
            # the surviving bits; anything else is opaque.
            mask = ins.preserved_mask
            src = regs.get(ins.ra)
            if mask and src is not None:
                regs.set(ins.rt, src & mask)
            else:
                regs.set(ins.rt, None)
            if mask >= 0xFFFFFFFF and ins.ra in state.jt:
                state.mark(ins.rt, state.jt[ins.ra])
            rot = _rot_source(ins)
            if rot is not None:
                # sldi r0, r3, 2 scales the checked index into a table offset;
                # rlwinm r9, r9, 2, 22, 29 does the same with r9's low byte.
                state.carry(ins.rt, ins.ra, *rot)
            return

        if cat == ppc.CAT_COMPARE:
            # A compare against a constant, then a branch on the same CR field,
            # is a switch's range check: `cmplwi cr7, r9, 6` then
            # `bgt cr7, default` means indexes 0 to 6. Only the branch says
            # which side is in range, so the compare waits here for it.
            crf = (ins.raw >> 23) & 7
            # Unsigned only: after a signed `cmpwi r3, 6; bgt` a negative r3
            # is still "in range" and would read in front of the table.
            if ins.mnemonic == "cmpli":
                value: Optional[int] = ins.imm & 0xFFFF
            elif ins.mnemonic == "cmpl":
                value = regs.get(ins.rb)
            else:
                value = None
            if value is not None and 0 <= value < self._MAX_BOUNDED_CASES:
                state.cmp[crf] = (ins.ra, value)
            else:
                state.cmp.pop(crf, None)
            return  # writes a CR field, never a GPR

        if ins.mnemonic == "mr":
            regs.set(ins.rt, regs.get(ins.ra))
            if ins.ra in state.jt:
                state.mark(ins.rt, state.jt[ins.ra])
            state.carry(ins.rt, ins.ra, _ALL64, 0)
            return

        if ins.mnemonic in ("extsw", "extsh", "extsb"):
            # extsw rD, rS: the same value, sign-extended. For a jump table
            # entry that makes it a signed offset, still from the same table.
            bits = {"extsw": 32, "extsh": 16, "extsb": 8}[ins.mnemonic]
            v = regs.get(ins.ra)
            regs.set(ins.rt, None if v is None
                     else ppc.sign_extend(v & ((1 << bits) - 1), bits))
            if ins.ra in state.jt:
                jt = state.jt[ins.ra]
                state.mark(ins.rt, (jt[0], jt[1], True, jt[3], jt[4]))
            # Counts are small, so an in-range value never has its sign bit set.
            state.carry(ins.rt, ins.ra, (1 << bits) - 1, 0)
            return

        if ins.mnemonic == "add":
            a, b = regs.get(ins.ra), regs.get(ins.rb)
            if a is not None and b is not None:
                regs.set(ins.rt, a + b)
                return
            # entry + table: the second half of a relative jump table read.
            for loaded, other in ((ins.ra, b), (ins.rb, a)):
                jt = state.jt.get(loaded)
                if jt is not None and other is not None and other == jt[0]:
                    state.mark(ins.rt, (jt[0], True, jt[2], jt[3], jt[4]))
                    break
            regs.set(ins.rt, None)
            return

        if cat == ppc.CAT_BRANCH_COND and not ins.link:
            self._range_check(ins, state)

        if cat in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND):
            # A call clobbers the volatile registers per the ABI.
            if ins.link:
                for r in range(3, 13):
                    regs.set(r, None)
                regs.set(0, None)
                regs.set(CTR, None)
                state.call(ins.addr + 4)
            return

        if cat == ppc.CAT_BRANCH_REG:
            if not ins.link and not ins.branches_always:
                # bgtlr cr6 after cmplwi cr6, r4, 7: return unless the index
                # is in range. As much a range check as bgt to a default.
                self._range_check(ins, state)
            if ins.link and ins.mnemonic in ("bctrl", "bcctrl"):
                self._resolve_indirect(ins, regs, fn, tail=False)
            if ins.link:
                for r in range(3, 13):
                    regs.set(r, None)
                regs.set(0, None)
                regs.set(CTR, None)
                state.call(ins.addr + 4)
            return

        if cat == ppc.CAT_SPR:
            if ins.mnemonic == "mtctr":
                regs.set(CTR, regs.get(ins.rt))
                state.ctr_jt = state.jt.get(ins.rt)
            elif ins.mnemonic == "mfctr":
                regs.set(ins.rt, regs.get(CTR))
            return

        # Anything we don't follow destroys what it writes: _apply drops it. Being
        # conservative here is what keeps false references out of the graph.

    def _apply_load(self, ins: ppc.Insn, regs: RegisterFile, fn: Function) -> None:
        # The TOC restore idiom. On PPC64 ELFv1 a call that may cross modules
        # can clobber r2, so the caller spills it to a fixed slot in its frame
        # and reloads it afterwards:
        #
        #     bl   some_import
        #     ld   r2, 40(r1)      <- restore the TOC pointer
        #
        # Treating that as an ordinary load kills our r2 and every
        # TOC-relative reference for the rest of the function is then lost.
        # On a real binary that is most of them, because the restore appears
        # after the *first* external call. r2 is module-constant by ABI, so
        # the correct response is to re-seed it, not to forget it.
        #
        # With more than one TOC in the module, "re-seed" means *this*
        # function's own TOC, the one it entered with, never a global one.
        fills_gpr = ins.mnemonic not in ppc.FLOAT_FORMS
        if fills_gpr and ins.rt == 2 and ins.ra == 1 and self._cur_toc is not None:
            regs.set(2, self._cur_toc)
            return

        base = regs.memory_base(ins.ra)
        if base is not None and ins.ra != 1:
            ea = (base + ins.imm) & 0xFFFFFFFF
            is_toc = ins.ra == 2
            if self.space.is_mapped(ea):
                self._add_ref(
                    Ref(ins.addr, ea, REF_TOC_SLOT if is_toc else REF_DATA, fn.start)
                )
                fn.data_refs.add(ea)
                # Follow one level: a TOC slot almost always holds a pointer.
                if fills_gpr and ins.width in (4, 8):
                    pointed = self.space.try_u32(ea if ins.width == 4 else ea + 4)
                    if pointed and self.space.is_mapped(pointed):
                        regs.set(ins.rt, pointed)
                        self._record_data(ins.addr, pointed, fn, kind=REF_INDIRECT)

    def _apply_load_indexed(
        self, ins: ppc.Insn, regs: RegisterFile, fn: Function, state: _FlowState
    ) -> None:
        """``lwzx rD, rA, rB``: rD = memory[rA + rB] (rA = 0 reads as zero)."""
        a = regs.memory_base(ins.ra)
        b = regs.get(ins.rb)
        update = ins.mnemonic in ppc.UPDATE_FORMS and ins.ra != 0
        fills_gpr = ins.mnemonic not in ppc.FLOAT_FORMS
        if a is not None and b is not None:
            ea = (a + b) & 0xFFFFFFFF
            value = None
            if self.space.is_mapped(ea):
                self._add_ref(Ref(ins.addr, ea, REF_DATA, fn.start))
                fn.data_refs.add(ea)
                if ins.width in (4, 8):
                    value = self.space.try_u32(ea if ins.width == 4 else ea + 4)
            if fills_gpr:
                regs.set(ins.rt, value)
            if update:
                regs.set(ins.ra, ea)
            return
        if not fills_gpr:
            return
        # One side known and pointing at memory, the other unknown: an indexed
        # read out of a table. This is the jump table read of a switch.
        if a is not None and ins.ra != 0:
            table, index_reg = a, ins.rb
        else:
            table, index_reg = b, ins.ra
        if table is not None and self.space.is_mapped(table) and ins.width in (4, 8):
            signed = ins.mnemonic in ("lwax", "lwaux", "lhax", "lhaux")
            count = state.index_count(index_reg)
            state.mark(ins.rt, (table, False, signed, ins.width, count))

    # -- switch tables and function pointers --------------------------------

    _MAX_UNBOUNDED_CASES = 256
    _MAX_BOUNDED_CASES = 4096

    @staticmethod
    def _range_check(ins: ppc.Insn, state: _FlowState) -> None:
        """A conditional branch that reads a pending compare limits its register.

        ``BI`` names the CR field and bit; ``BO`` says whether the branch is
        taken when that bit is set (12 to 15) or clear (4 to 7). For a compare
        against N, every form comes down to the bit alone:

        * GT bit (``bgt`` to the default, or ``ble`` to the table): the index
          is in range when it is at most N, so N + 1 entries.
        * LT bit (``bge`` to the default, or ``blt`` to the table): the index
          is in range when it is below N, so N entries.

        An EQ test, or a branch that also counts down ``ctr``, is no range check.

        The side the branch goes to and the side it falls through to get
        opposite facts: one is in range, the other is out of range (``dead``).
        The fall-through side is applied to *state*; the taken side is left in
        ``state.taken`` for the walk to carry to the branch target. That is how
        ``ble cr7, table_code`` reaches the table with its count.
        """
        bo = (ins.raw >> 21) & 0x1F
        bi = (ins.raw >> 16) & 0x1F
        if (bo >> 2) not in (0b001, 0b011):
            return
        pending = state.cmp.get(bi >> 2)
        if pending is None:
            return
        reg, value = pending
        bit = bi & 3
        if bit == 1:  # GT set: index > N, out of range
            count, in_range_when_set = value + 1, False
        elif bit == 0 and value > 0:  # LT set: index < N, in range
            count, in_range_when_set = value, True
        else:
            return
        branch_if_set = (bo >> 2) == 0b011
        taken_in_range = branch_if_set == in_range_when_set
        implied, equal = state.range_keys(reg)
        idx, dead, since, clobbered, consts = state.snapshot()
        entry = (count, frozenset())
        if taken_in_range:
            for key in implied:
                idx[key] = entry
                dead.pop(key, None)
                clobbered.pop(key[0], None)
                since[key] = ins.addr
            state.taken = (idx, dead, since, clobbered, consts)
            for key in equal:
                state.set_dead(key)
        else:
            for key in equal:
                idx.pop(key, None)
                dead[key] = frozenset()
                since[key] = ins.addr
            state.taken = (idx, dead, since, clobbered, consts)
            for key in implied:
                state.set_fact(key, entry)

    def _recover_switch(
        self, ins: ppc.Insn, state: _FlowState, fn: Function, limit: int
    ) -> Optional[SwitchTable]:
        """Read the jump table behind this ``bctr``, if one fed it.

        Two layouts are handled. **Absolute**: each entry is a code address
        (``lwzx`` then ``mtctr``). **Relative**: each entry is a signed offset
        from the table start, added back before the jump (``lwax``, ``add``,
        ``mtctr``), which is what GCC emits for PPC64. Every destination has to
        land on an aligned, executable address inside this function's reach,
        or the table is not trusted.
        """
        jt = state.ctr_jt
        if jt is None:
            return None
        table, relative, _signed, width, checked = jt
        if relative and width != 4:
            return None
        merges: FrozenSet[int] = frozenset()
        if checked is not None and self._merge_bounds is False and checked[1]:
            checked = None  # walking again without bounds carried across merges
        if checked is not None:
            checked, merges = checked
        bounded = checked is not None and 0 < checked <= self._MAX_BOUNDED_CASES
        count = checked if bounded else self._MAX_UNBOUNDED_CASES

        def valid(t: int) -> bool:
            return t % 4 == 0 and fn.start <= t < limit and self.space.is_executable(t)

        targets: List[int] = []
        for i in range(count):
            slot = table + i * width
            raw = self.space.try_u32(slot if width == 4 else slot + 4)
            if raw is None:
                t = None
            elif relative:
                t = (table + ppc.sign_extend(raw, 32)) & 0xFFFFFFFF
            else:
                t = raw
            if t is None or not valid(t):
                if bounded:
                    # The range check gives the exact entry count, so every
                    # entry has to be good. One that is not means this is not
                    # a jump table we understand. Trust nothing from it.
                    return None
                break
            targets.append(t)
        if len(targets) < 2:
            return None

        sw = SwitchTable(
            addr=ins.addr, table=table, targets=targets, relative=relative, bounded=bounded,
            merges=merges if bounded else frozenset(),
        )
        fn.switches.append(sw)
        for t in sw.cases:
            self._add_ref(Ref(ins.addr, t, REF_SWITCH, fn.start))
        return sw

    def _resolve_indirect(
        self, ins: ppc.Insn, regs: RegisterFile, fn: Function, tail: bool
    ) -> None:
        """A call (or tail call) through ``ctr`` whose value is known here.

        On PS3 a function pointer is the address of an 8-byte descriptor,
        ``{code, toc}``. The caller loads the code word into a register, moves
        it to ``ctr`` and calls ``bctrl``. Value tracking already follows the
        loads, so by the time ``ctr`` is set it holds the real code address
        whenever the pointer itself was a constant: a TOC slot, a static table
        entry, an import stub.
        """
        target = regs.get(CTR)
        if target is None or target % 4 or not self.space.is_executable(target):
            return
        if tail and fn.start <= target < max(fn.end, ins.addr + 4):
            return  # a jump inside this function, not a call
        fn.calls.add(target)
        # r2 here is what the caller loaded from the descriptor (lwz r2, 4(r9)),
        # the callee's own TOC, so a callee with no .opd entry still gets it.
        fn.call_tocs.setdefault(target, regs.get(2))
        fn.indirect_calls[ins.addr] = target
        self._add_ref(Ref(ins.addr, target, REF_ICALL, fn.start))

    def _record_data(self, frm: int, to: int, fn: Function, kind: str = REF_DATA) -> None:
        text = self._string_at(to)
        if text:
            self._add_ref(Ref(frm, to, REF_STRING, fn.start, text))
            fn.string_refs.append((to, text))
        else:
            self._add_ref(Ref(frm, to, kind, fn.start))
        fn.data_refs.add(to)

    # -- driving ------------------------------------------------------------

    def analyze_from_seeds(self, seeds: Iterable[Tuple[int, str, str]], max_functions: int = 0) -> None:
        """Recursive-descent analysis from ``(address, name, source)`` seeds."""
        pending: List[Tuple[int, str, str, Optional[int]]] = [
            (s[0], s[1], s[2], s[3] if len(s) > 3 else None) for s in seeds
        ]
        seen: Set[int] = set()
        while pending:
            addr, name, source, toc = pending.pop()
            if addr in seen:
                continue
            seen.add(addr)
            fn = self.analyze_function(addr, name, source, toc)
            if fn is None:
                continue
            if max_functions and len(self.functions) >= max_functions:
                self.warnings.append(
                    f"stopped after {max_functions} functions (max_functions limit)"
                )
                break
            for callee in fn.calls:
                if callee not in seen and self.space.is_executable(callee):
                    pending.append(
                        (callee, "", "call from 0x%08X" % addr, fn.call_tocs.get(callee))
                    )
        self._link_callers()

    def sweep_for_functions(self, regions=None, max_functions: int = 0) -> int:
        """Linear sweep for prologues in code not reached by recursive descent.

        Recursive descent misses anything only reachable through a function
        pointer (callbacks, vtables, command handlers). On an engine binary that
        is a large fraction of the interesting code, so the sweep matters.
        """
        found = 0
        regions = regions if regions is not None else self.space.executable_regions
        covered = self._coverage()
        for r in regions:
            addr = r.vaddr
            end = r.vaddr + r.filesz
            while addr + 16 <= end:
                if addr in covered:
                    fn = self.functions.get(addr)
                    addr = fn.end if fn and fn.end > addr else addr + 4
                    continue
                head = self._decode_range(addr, min(addr + 32, end))
                if head and ppc.looks_like_prologue(head) and self._sweep_start_is_sane(addr, head):
                    fn = self.analyze_function(addr, source="sweep")
                    if fn:
                        found += 1
                        covered.update(range(fn.start, max(fn.end, fn.start + 4), 4))
                        addr = max(fn.end, addr + 4)
                        if max_functions and len(self.functions) >= max_functions:
                            return found
                        continue
                addr += 4
        self._link_callers()
        return found

    def _sweep_start_is_sane(self, addr: int, head: List[ppc.Insn]) -> bool:
        """Reject sweep candidates that are really inter-function padding.

        Compilers pad between functions with ``nop``, and ``looks_like_prologue``
        scans a window, so starting one instruction early on a ``nop`` still
        sees the real prologue behind it and happily declares a function there.
        That produced a function at every padded boundary on the first real
        binary this ran against: same body, wrong start, overlapping the genuine
        one from ``.opd``.
        """
        if head[0].category == ppc.CAT_NOP or head[0].raw == 0:
            return False
        # If a known (more authoritative) function starts just ahead, this is the
        # tail of the previous one or padding before that one, not a new function.
        for probe in range(addr + 4, addr + 20, 4):
            if probe in self.functions:
                return False
        return True

    def prune_overlaps(self) -> int:
        """Drop swept functions that overlap a more authoritative discovery.

        Authority order: ``.opd`` / library tables / symbols > call targets >
        linear sweep. A sweep result that starts inside, or immediately before,
        a function we were *told* about is noise, and it distorts caller counts,
        clustering and the call graph if left in.
        """
        authoritative = {
            a for a, f in self.functions.items() if f.source not in ("sweep",)
        }
        by_start = sorted(self.functions.values(), key=lambda f: f.start)
        drop: Set[int] = set()
        for a, b in zip(by_start, by_start[1:]):
            if b.start >= a.end:
                continue
            # Keep the authoritative one; if both or neither are, keep the earlier.
            if a.start in authoritative and b.start not in authoritative:
                drop.add(b.start)
            elif b.start in authoritative and a.start not in authoritative:
                drop.add(a.start)
        for addr in drop:
            self.functions.pop(addr, None)
        if drop:
            self._link_callers()
        return len(drop)

    def split_overruns(self, max_rounds: int = 4) -> int:
        """Walk again every function whose body runs into another one's start.

        A function that ends by calling something that never returns (a panic,
        an assert) has no return at its end, so its walk carries on into the
        next function. A descriptor marks where that one starts, but code built
        by LLVM gives descriptors only to functions whose address is taken: in
        a Rust program 174 functions ran into a neighbor that was known only
        as a call target. Once every call target is known, each function that
        overlaps one is walked again and stops there, as at a descriptor.

        Sweep results are not stops: prune_overlaps already settles those.
        Returns how many functions were walked again.
        """
        redone = 0
        for _ in range(max_rounds):
            stops = {a for a, f in self.functions.items() if f.source != "sweep"}
            self._stops = stops
            starts = sorted(stops)
            todo = []
            for fn in self.functions.values():
                i = bisect.bisect_right(starts, fn.start)
                if i < len(starts) and starts[i] < fn.end:
                    todo.append(fn)
            if not todo:
                break
            gone = {fn.start for fn in todo}
            self.refs = [r for r in self.refs if r.func not in gone]
            self.refs_to = {}
            for r in self.refs:
                self.refs_to.setdefault(r.to, []).append(r)
            for fn in todo:
                del self.functions[fn.start]
                inherited = fn.toc if fn.toc_from == "caller" else None
                again = self.analyze_function(fn.start, fn.name, fn.source, inherited)
                if again is not None and fn.toc_from == "caller":
                    again.toc_from = "caller"
                redone += 1
        self.split_count += redone
        self._link_callers()
        return redone

    def settle_tocs(self, max_rounds: int = 8) -> int:
        """Give every function without a descriptor the r2 its callers pass.

        Analysis order can reach such a function before its caller (from the
        sweep, or from a different call first), so it may have been walked with
        the main TOC. Here every caller has been seen: when all of them agree
        on one r2 and it differs, the function is walked again with it, which
        can change what *it* passes on, so this repeats until nothing moves.
        Callers that disagree are reported, not guessed between.

        Returns how many functions were re-walked.
        """
        redone = 0
        conflicts: Set[int] = set()
        for _ in range(max_rounds):
            incoming: Dict[int, Set[int]] = {}
            for fn in self.functions.values():
                for callee, toc in fn.call_tocs.items():
                    if toc is not None:
                        incoming.setdefault(callee, set()).add(toc)
            todo: List[Tuple[Function, int]] = []
            for addr, tocs in incoming.items():
                fn = self.functions.get(addr)
                if fn is None or fn.toc_from == "descriptor":
                    continue
                if len(tocs) > 1:
                    conflicts.add(addr)
                    continue
                (toc,) = tocs
                if fn.toc != toc:
                    todo.append((fn, toc))
            if not todo:
                break
            gone = {fn.start for fn, _ in todo}
            self.refs = [r for r in self.refs if r.func not in gone]
            self.refs_to = {}
            for r in self.refs:
                self.refs_to.setdefault(r.to, []).append(r)
            fresh: List[Tuple[int, str, str, Optional[int]]] = []
            for fn, toc in todo:
                del self.functions[fn.start]
                again = self.analyze_function(fn.start, fn.name, fn.source, toc)
                if again is not None:
                    again.toc_from = "caller"
                    fresh.extend(
                        (c, "", "call from 0x%08X" % again.start, again.call_tocs.get(c))
                        for c in sorted(again.calls)
                        if c not in self.functions and self.space.is_executable(c)
                    )
                redone += 1
            if fresh:
                # With the right r2 a walk can reach code the first walk could
                # not, such as a call through a pointer in this TOC's slots.
                # Those functions get analyzed now, with the r2 passed to them.
                before = len(self.functions)
                self.analyze_from_seeds(fresh)
                self.settled_new += len(self.functions) - before
        if conflicts:
            self.toc_conflicts = sorted(conflicts)
            self.warnings.append(
                f"{len(conflicts)} functions without a descriptor are called with more than "
                "one r2. Each keeps the r2 it was first analyzed with: its first caller's, "
                "or the main TOC if nothing had called it yet"
            )
        self._link_callers()
        return redone

    def toc_groups(self) -> List[Tuple[int, int]]:
        """``[(toc, function count)]``, largest first."""
        counts: Dict[int, int] = {}
        for fn in self.functions.values():
            if fn.toc is not None:
                counts[fn.toc] = counts.get(fn.toc, 0) + 1
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))

    def _coverage(self) -> Set[int]:
        covered: Set[int] = set()
        for fn in self.functions.values():
            covered.update(range(fn.start, max(fn.end, fn.start + 4), 4))
        return covered

    def _link_callers(self) -> None:
        for fn in self.functions.values():
            fn.callers.clear()
        for fn in self.functions.values():
            for callee in fn.calls:
                target = self.functions.get(callee)
                if target is not None:
                    target.callers.add(fn.start)

    # -- queries ------------------------------------------------------------

    def function_containing(self, addr: int) -> Optional[Function]:
        best = None
        for fn in self.functions.values():
            if fn.start <= addr < max(fn.end, fn.start + 4):
                if best is None or fn.start > best.start:
                    best = fn
        return best

    def refs_to_address(self, addr: int) -> List[Ref]:
        return self.refs_to.get(addr, [])

    def functions_referencing_string(self, text: str, exact: bool = False) -> List[Function]:
        """Every function that references a string equal to / containing *text*.

        This is the programmatic form of the manual "Defined Strings -> xref ->
        walk to function top" loop, and it works on references the GUI lost.
        """
        out: List[Function] = []
        for addr, s in self.strings.items():
            if (s == text) if exact else (text in s):
                for ref in self.refs_to.get(addr, []):
                    fn = self.functions.get(ref.func) or self.function_containing(ref.frm)
                    if fn is not None and fn not in out:
                        out.append(fn)
        return out

    def call_graph(self) -> Dict[int, Set[int]]:
        return {a: set(f.calls) for a, f in self.functions.items()}

    def stats(self) -> Dict[str, int]:
        return {
            "functions": len(self.functions),
            "refs": len(self.refs),
            "string_refs": sum(1 for r in self.refs if r.kind == REF_STRING),
            "toc_refs": sum(1 for r in self.refs if r.kind == REF_TOC_SLOT),
            "indirect_refs": sum(1 for r in self.refs if r.kind == REF_INDIRECT),
            "strings": len(self.strings),
            "switches": sum(len(f.switches) for f in self.functions.values()),
            "switches_bounded": sum(
                1 for f in self.functions.values() for sw in f.switches if sw.bounded
            ),
            "switch_cases": sum(
                len(sw.cases) for f in self.functions.values() for sw in f.switches
            ),
            "pointer_calls": sum(len(f.indirect_calls) for f in self.functions.values()),
        }


# ---------------------------------------------------------------------------
# Standalone string table extraction
# ---------------------------------------------------------------------------


def extract_strings(
    space: AddressSpace, min_len: int = 4, max_len: int = 1024
) -> Dict[int, str]:
    """All printable NUL-terminated strings in non-executable mapped memory."""
    out: Dict[int, str] = {}
    for r in space.regions:
        if r.executable or r.filesz == 0:
            continue
        data = space.try_read(r.vaddr, r.filesz)
        if data is None:
            continue
        start = None
        for i, b in enumerate(data):
            if 32 <= b < 127 or b == 9:
                if start is None:
                    start = i
            else:
                if start is not None and b == 0 and i - start >= min_len:
                    length = min(i - start, max_len)
                    out[r.vaddr + start] = data[start : start + length].decode(
                        "utf-8", errors="replace"
                    )
                start = None
    return out
