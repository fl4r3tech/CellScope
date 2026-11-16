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

import dataclasses
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import AddressSpace
from . import ppc

REF_CALL = "call"
REF_BRANCH = "branch"
REF_DATA = "data"  # address computed into a register
REF_TOC_SLOT = "toc"  # the TOC slot itself was touched
REF_INDIRECT = "indirect"  # value loaded out of a TOC slot / pointer
REF_STRING = "string"  # resolved to printable text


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
    source: str = ""

    @property
    def size(self) -> int:
        return max(0, self.end - self.start)

    @property
    def display_name(self) -> str:
        return self.name or f"sub_{self.start:08X}"


class RegisterFile:
    """Tracks known constant values in GPRs across straight-line code."""

    __slots__ = ("_v",)

    def __init__(self, initial: Optional[Dict[int, int]] = None) -> None:
        self._v: Dict[int, int] = dict(initial or {})

    def get(self, reg: int) -> Optional[int]:
        return self._v.get(reg)

    def set(self, reg: int, value: Optional[int]) -> None:
        if value is None:
            self._v.pop(reg, None)
        else:
            self._v[reg] = value & 0xFFFFFFFF

    def clear_except(self, keep: Iterable[int]) -> None:
        keep = set(keep)
        for k in list(self._v):
            if k not in keep:
                del self._v[k]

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


class CodeAnalyzer:
    """Analyzes executable memory into functions plus a reference graph."""

    def __init__(
        self,
        space: AddressSpace,
        toc_base: Optional[int] = None,
        max_function_size: int = 0x20000,
    ) -> None:
        self.space = space
        self.toc_base = toc_base
        self.max_function_size = max_function_size
        self.functions: Dict[int, Function] = {}
        self.refs: List[Ref] = []
        self.refs_to: Dict[int, List[Ref]] = {}
        self.strings: Dict[int, str] = {}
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
        out = ppc.decode_stream(data, start)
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

    def analyze_function(self, start: int, name: str = "", source: str = "") -> Optional[Function]:
        """Decode one function, recording its refs. Idempotent per address."""
        existing = self.functions.get(start)
        if existing is not None:
            if name and not existing.name:
                existing.name = name
            return existing
        if not self.space.is_executable(start) or start % 4:
            return None

        fn = Function(start=start, name=name, source=source)
        self.functions[start] = fn

        regs = RegisterFile({2: self.toc_base} if self.toc_base else None)
        branch_targets: Set[int] = set()
        addr = start
        limit = start + self.max_function_size
        max_internal = start

        while addr < limit:
            chunk_end = min(addr + 0x200, limit)
            insns = self._decode_range(addr, chunk_end)
            if not insns:
                break
            for i, ins in enumerate(insns):
                fn.insn_count += 1

                # A merge point invalidates most register knowledge.
                if ins.addr in branch_targets:
                    regs.clear_except(_STICKY_REGS)

                self._apply(ins, regs, fn)

                if ins.category == ppc.CAT_BRANCH and ins.target is not None:
                    if ins.link:
                        fn.calls.add(ins.target)
                        self._add_ref(Ref(ins.addr, ins.target, REF_CALL, start))
                    else:
                        self._add_ref(Ref(ins.addr, ins.target, REF_BRANCH, start))
                        if start <= ins.target < limit:
                            branch_targets.add(ins.target)
                            max_internal = max(max_internal, ins.target)
                        # An unconditional branch out of the function is a tail
                        # call; treat the target as a function too.
                        elif self.space.is_executable(ins.target):
                            fn.calls.add(ins.target)
                elif ins.category == ppc.CAT_BRANCH_COND and ins.target is not None:
                    self._add_ref(Ref(ins.addr, ins.target, REF_BRANCH, start))
                    if start <= ins.target < limit:
                        branch_targets.add(ins.target)
                        max_internal = max(max_internal, ins.target)
                elif ins.category == ppc.CAT_SYSCALL:
                    num = regs.get(11)
                    if num is not None:
                        fn.syscall = num

                # Terminators: stop once we're past every internal branch target.
                terminal = (
                    ins.is_return
                    or (ins.category == ppc.CAT_BRANCH_REG and not ins.link)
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

    def _finish(self, fn: Function) -> None:
        head = self._decode_range(fn.start, min(fn.start + 32, fn.end or fn.start + 32))
        fn.has_prologue = ppc.looks_like_prologue(head)
        fn.is_thunk = fn.insn_count <= 4 and any(
            i.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_REG) for i in head
        )

    # -- the interesting part: value tracking -------------------------------

    def _apply(self, ins: ppc.Insn, regs: RegisterFile, fn: Function) -> None:
        """Update register state and emit data references."""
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
                    if ins.ra != 1 and self.space.is_mapped(value):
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
            if ins.rt == 2 and ins.ra == 1 and self.toc_base is not None:
                regs.set(2, self.toc_base)
                return

            base = regs.get(ins.ra)
            if base is not None and ins.ra != 1:
                ea = (base + ins.imm) & 0xFFFFFFFF
                is_toc = self.toc_base is not None and ins.ra == 2
                if self.space.is_mapped(ea):
                    self._add_ref(
                        Ref(ins.addr, ea, REF_TOC_SLOT if is_toc else REF_DATA, fn.start)
                    )
                    fn.data_refs.add(ea)
                    # Follow one level: a TOC slot almost always holds a pointer.
                    if ins.width in (4, 8):
                        pointed = self.space.try_u32(ea if ins.width == 4 else ea + 4)
                        if pointed and self.space.is_mapped(pointed):
                            regs.set(ins.rt, pointed)
                            self._record_data(ins.addr, pointed, fn, kind=REF_INDIRECT)
                            return
            regs.set(ins.rt, None)
            return

        if cat == ppc.CAT_STORE:
            base = regs.get(ins.ra)
            if base is not None and ins.ra != 1:
                ea = (base + ins.imm) & 0xFFFFFFFF
                if self.space.is_mapped(ea):
                    self._add_ref(Ref(ins.addr, ea, REF_DATA, fn.start))
                    fn.data_refs.add(ea)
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
            return

        if cat == ppc.CAT_COMPARE:
            return  # writes a CR field, never a GPR

        if ins.mnemonic == "mr":
            regs.set(ins.rt, regs.get(ins.ra))
            return

        if cat in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND):
            # A call clobbers the volatile registers per the ABI.
            if ins.link:
                for r in range(3, 13):
                    regs.set(r, None)
                regs.set(0, None)
            return

        if cat == ppc.CAT_BRANCH_REG:
            if ins.link:
                for r in range(3, 13):
                    regs.set(r, None)
            return

        if cat in (ppc.CAT_SPR, ppc.CAT_NOP, ppc.CAT_SYSCALL, ppc.CAT_TRAP):
            return

        # Anything we don't model destroys its destination register. Being
        # conservative here is what keeps false references out of the graph.
        regs.set(ins.rt, None)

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
        pending: List[Tuple[int, str, str]] = list(seeds)
        seen: Set[int] = set()
        while pending:
            addr, name, source = pending.pop()
            if addr in seen:
                continue
            seen.add(addr)
            fn = self.analyze_function(addr, name, source)
            if fn is None:
                continue
            if max_functions and len(self.functions) >= max_functions:
                self.warnings.append(
                    f"stopped after {max_functions} functions (max_functions limit)"
                )
                break
            for callee in fn.calls:
                if callee not in seen and self.space.is_executable(callee):
                    pending.append((callee, "", "call from 0x%08X" % addr))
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
