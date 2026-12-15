"""Call-site argument recovery.

Engine-level analysis is built on one question: *what constants were in
r3..r10 when this ``bl`` executed?* On the PPC64 ELFv1 ABI the first eight
integer/pointer arguments live in r3-r10, so recovering their values at a call
site recovers the call's arguments.

For engine analysis that is the difference between "some function is called 900
times" and "``Dvar_RegisterBool`` is called 900 times, and here is the name,
default, flags and description string for every one of them".

The recovery is intentionally conservative: a register only has a value if it
was provably set on the straight-line path since the last merge point. A wrong
argument is much worse than a missing one, because it silently poisons the
tables you build on top.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import AddressSpace
from . import ppc
from .xrefs import CodeAnalyzer, Function, RegisterFile, _STICKY_REGS

ARG_REGS = tuple(range(3, 11))  # r3..r10


@dataclasses.dataclass
class CallSite:
    caller: int  # containing function
    addr: int  # address of the bl
    callee: int  # branch target
    args: Dict[int, int] = dataclasses.field(default_factory=dict)  # reg -> value
    arg_strings: Dict[int, str] = dataclasses.field(default_factory=dict)  # reg -> text
    float_args: Set[int] = dataclasses.field(default_factory=set)  # fN written before call

    def arg(self, index: int) -> Optional[int]:
        """Argument *index* (0-based, so 0 == r3)."""
        return self.args.get(3 + index)

    def arg_string(self, index: int) -> Optional[str]:
        return self.arg_strings.get(3 + index)

    @property
    def string_arg_indices(self) -> List[int]:
        return sorted(r - 3 for r in self.arg_strings)

    @property
    def known_arg_count(self) -> int:
        """Highest argument slot with a known value (a lower bound on arity)."""
        return max((r - 3 + 1 for r in self.args), default=0)


@dataclasses.dataclass
class CallSiteIndex:
    sites: List[CallSite] = dataclasses.field(default_factory=list)
    by_callee: Dict[int, List[CallSite]] = dataclasses.field(default_factory=dict)

    def add(self, site: CallSite) -> None:
        self.sites.append(site)
        self.by_callee.setdefault(site.callee, []).append(site)

    def callees_ranked_by_string_first_arg(self, min_sites: int = 8) -> List[Tuple[int, int, int]]:
        """``(callee, sites_with_string_r3, distinct_strings)``, best first.

        A function that is called hundreds of times with a *different* string
        literal in r3 every time is a registrar: ``Dvar_Register*``,
        ``Cmd_AddCommand``, ``Scr_GetFunctionHandle``, an asset lookup. This one
        ranking finds all of them without knowing any addresses in advance.
        """
        out = []
        for callee, sites in self.by_callee.items():
            with_str = [s for s in sites if 3 in s.arg_strings]
            if len(with_str) < min_sites:
                continue
            distinct = len({s.arg_strings[3] for s in with_str})
            out.append((callee, len(with_str), distinct))
        out.sort(key=lambda t: (t[2], t[1]), reverse=True)
        return out

    def sites_for(self, callee: int) -> List[CallSite]:
        return self.by_callee.get(callee, [])


class CallSiteScanner:
    """Second pass over discovered functions that records call arguments."""

    def __init__(
        self,
        space: AddressSpace,
        analyzer: CodeAnalyzer,
        toc_base: Optional[int] = None,
        opd=None,
    ) -> None:
        self.space = space
        self.analyzer = analyzer
        self.toc_base = toc_base if toc_base is not None else analyzer.toc_base
        self.opd = opd
        self._cur_toc: Optional[int] = self.toc_base

    def _string_at(self, addr: int) -> Optional[str]:
        s = self.analyzer.strings.get(addr)
        if s is not None:
            return s
        return self.space.printable_cstring(addr, 512, min_len=2)

    def scan_function(self, fn: Function, index: CallSiteIndex) -> None:
        if fn.size <= 0:
            return
        data = self.space.try_read(fn.start, min(fn.size, 0x8000))
        if not data:
            return
        insns = ppc.decode_stream(data, fn.start)
        targets = {i.target for i in insns if i.target is not None}

        # The function's own r2 (its descriptor's, or its callers'), so a
        # function in a second TOC group reads its own TOC slots.
        toc = fn.toc if fn.toc is not None else self.toc_base
        self._cur_toc = toc
        regs = RegisterFile({2: toc} if toc else None)
        float_written: Set[int] = set()

        for ins in insns:
            if ins.addr in targets:
                regs.clear_except(_STICKY_REGS)
                float_written.clear()

            if ins.category == ppc.CAT_BRANCH and ins.link and ins.target is not None:
                site = CallSite(caller=fn.start, addr=ins.addr, callee=ins.target)
                for r in ARG_REGS:
                    v = regs.get(r)
                    if v is None:
                        continue
                    site.args[r] = v
                    if self.space.is_mapped(v):
                        s = self._string_at(v)
                        if s and len(s) >= 1:
                            site.arg_strings[r] = s
                site.float_args = set(float_written)
                index.add(site)
                for r in range(3, 13):
                    regs.set(r, None)
                regs.set(0, None)
                float_written.clear()
                continue

            if ins.mnemonic in ("lfs", "lfd"):
                float_written.add(ins.rt)

            self._step(ins, regs)

    def _step(self, ins: ppc.Insn, regs: RegisterFile) -> None:
        """A trimmed copy of the analyzer's transfer function.

        Kept separate on purpose: the xref pass wants to *emit* references as a
        side effect, this pass only wants values. Sharing one function would mean
        one of the two carries dead work over millions of instructions.
        """
        cat = ins.category
        if cat == ppc.CAT_IMM:
            if ins.mnemonic == "lis":
                regs.set(ins.rt, (ins.imm << 16) & 0xFFFFFFFF)
            elif ins.mnemonic == "li":
                regs.set(ins.rt, ins.imm & 0xFFFFFFFF)
            elif ins.mnemonic in ("addis", "addi"):
                base = regs.get(ins.ra)
                shift = 16 if ins.mnemonic == "addis" else 0
                regs.set(ins.rt, None if base is None else base + (ins.imm << shift))
            elif ins.mnemonic in ("ori", "oris"):
                base = regs.get(ins.ra)
                shift = 16 if ins.mnemonic == "oris" else 0
                regs.set(ins.rt, None if base is None else base | (ins.imm << shift))
            else:
                regs.set(ins.rt, None)
            return
        if cat == ppc.CAT_LOAD:
            # `ld r2, N(r1)` restores the TOC pointer after a cross-module call;
            # see the longer note in xrefs._apply. Without this, argument recovery
            # stops working after the first external call in every function.
            writes_rt = ppc.writes_rt(ins)  # not for lfs, lfd: those fill a float register
            if writes_rt and ins.rt == 2 and ins.ra == 1 and getattr(self, "_cur_toc", None) is not None:
                regs.set(2, self._cur_toc)
                return

            base = regs.get(ins.ra)
            value = None
            if base is not None and ins.ra != 1 and ins.width in (4, 8):
                ea = (base + ins.imm) & 0xFFFFFFFF
                pointed = self.space.try_u32(ea if ins.width == 4 else ea + 4)
                if pointed and self.space.is_mapped(pointed):
                    value = pointed
            if writes_rt:
                regs.set(ins.rt, value)
            if ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1):
                # lwzu also moves rA onto the address it read (see xrefs).
                regs.set(ins.ra, None if base is None else base + ins.imm)
            return
        if cat == ppc.CAT_STORE:
            if ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1):
                base = regs.get(ins.ra)
                regs.set(ins.ra, None if base is None else base + ins.imm)
            return
        if cat in (ppc.CAT_LOAD_INDEXED, ppc.CAT_STORE_INDEXED):
            if ppc.writes_rt(ins):
                regs.set(ins.rt, None)
            if ins.mnemonic in ppc.UPDATE_FORMS and ins.ra not in (0, 1):
                regs.set(ins.ra, None)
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
        if cat in (ppc.CAT_NOP, ppc.CAT_TRAP, ppc.CAT_SYSCALL):
            return
        if cat == ppc.CAT_BRANCH_REG and ins.link:
            for r in range(3, 13):
                regs.set(r, None)
            return
        if cat in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND):
            return
        if ppc.writes_rt(ins):
            regs.set(ins.rt, None)

    def scan(self, functions: Optional[Iterable[Function]] = None) -> CallSiteIndex:
        index = CallSiteIndex()
        for fn in functions if functions is not None else self.analyzer.functions.values():
            self.scan_function(fn, index)
        return index
