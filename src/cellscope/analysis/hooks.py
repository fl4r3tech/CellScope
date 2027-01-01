"""Patch-site safety assessment for trampoline hooks.

A trampoline hook overwrites the first N instructions of a function with a jump,
and re-executes the displaced ("stolen") instructions from a trampoline. Two
things can make that fatal, and both are statically decidable:

**A branch lands inside the patched region.** If anything in the binary jumps to
``site + 4`` while you have written a four-instruction jump sequence there, that
jump arrives in the *middle* of your sequence and executes half of it. The
symptom is a crash nowhere near the hook. This is the check that matters most and
the one nobody does by hand across a 7 MB binary.

**A stolen instruction is not position-independent.** A relative branch, or
anything whose bytes encode an address, computes the wrong target once it is
executing from the trampoline instead of from its original address. Some forms
can be rewritten for the new location; some cannot.

This module answers both, for any site and any patch width, using the reference
graph the analyzer already built. It reports a verdict with the reasons attached
rather than a boolean, because "unsafe" and "safe but relocate carefully" need
different responses from you.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, List, Optional, Sequence

from ..elf.elffile import AddressSpace
from . import ppc
from .xrefs import CONTROL_FLOW, CodeAnalyzer

SAFE = "safe"
CARE = "needs-care"
UNSAFE = "unsafe"

# Instruction forms we can rewrite to run from a different address.
RELOCATABLE = {"b", "bl", "bc", "bca", "bcl"}


@dataclasses.dataclass
class StolenInsn:
    addr: int
    raw: int
    mnemonic: str
    position_independent: bool
    relocatable: bool
    note: str = ""


@dataclasses.dataclass
class SiteAssessment:
    addr: int
    width: int  # instructions the patch will overwrite
    verdict: str = SAFE
    stolen: List[StolenInsn] = dataclasses.field(default_factory=list)
    inbound: Dict[int, List[int]] = dataclasses.field(default_factory=dict)
    reasons: List[str] = dataclasses.field(default_factory=list)
    notes: List[str] = dataclasses.field(default_factory=list)

    @property
    def max_safe_width(self) -> int:
        """Largest patch width with no branch landing inside it."""
        w = self.width
        while w > 1:
            if not any(self.addr + 4 * i in self.inbound for i in range(1, w)):
                return w
            w -= 1
        return 1

    def to_dict(self) -> Dict:
        return {
            "addr": f"0x{self.addr:08X}",
            "width": self.width,
            "verdict": self.verdict,
            "max_safe_width": self.max_safe_width,
            "stolen": [
                {
                    "addr": f"0x{s.addr:08X}",
                    "raw": f"0x{s.raw:08X}",
                    "mnemonic": s.mnemonic,
                    "position_independent": s.position_independent,
                    "relocatable": s.relocatable,
                    "note": s.note,
                }
                for s in self.stolen
            ],
            "inbound": {f"0x{k:08X}": [f"0x{a:08X}" for a in v] for k, v in self.inbound.items()},
            "reasons": self.reasons,
            "notes": self.notes,
        }

    def summary(self) -> str:
        lines = [f"0x{self.addr:08X}  width={self.width}  {self.verdict.upper()}"]
        for s in self.stolen:
            flag = "PI" if s.position_independent else ("reloc" if s.relocatable else "BLOCKER")
            lines.append(f"    +{s.addr - self.addr:2d}  {s.mnemonic:<8} {flag}"
                         + (f"  {s.note}" if s.note else ""))
        for k, v in sorted(self.inbound.items()):
            lines.append(f"    !! branch into +{k - self.addr} from "
                         + ", ".join(f"0x{a:08X}" for a in v[:4]))
        for r in self.reasons:
            lines.append(f"    - {r}")
        return "\n".join(lines)


def assess_patch_site(
    space: AddressSpace,
    analyzer: CodeAnalyzer,
    addr: int,
    width: int = 4,
) -> SiteAssessment:
    """Assess overwriting *width* instructions at *addr*."""
    out = SiteAssessment(addr=addr, width=width)

    data = space.try_read(addr, width * 4)
    if not data or len(data) < width * 4:
        out.verdict = UNSAFE
        out.reasons.append("cannot read the patch region")
        return out

    for ins in ppc.decode_stream(data, addr, space.try_u32):
        pi = not ins.embeds_address
        note = ""
        # A bl that reads its own address would read the trampoline's there.
        reloc = ins.mnemonic in RELOCATABLE and not ins.own_address
        if ins.category == ppc.CAT_BRANCH_REG:
            note = "register-indirect: position-independent"
        elif ins.embeds_address and ins.target is not None:
            note = f"target 0x{ins.target:08X}"
            if ins.own_address:
                note += " (reads its own address)"
            elif not reloc:
                note += " (absolute form)"
        elif ins.category in (ppc.CAT_LOAD, ppc.CAT_STORE) and ins.ra == 2:
            note = "TOC-relative: position-independent (r2 is preserved)"
        out.stolen.append(StolenInsn(ins.addr, ins.raw, ins.mnemonic, pi, reloc, note))

    # Inbound branches into the interior of the patched region.
    for i in range(1, width):
        target = addr + 4 * i
        froms = [
            r.frm
            for r in analyzer.refs_to_address(target)
            if r.kind in CONTROL_FLOW
        ]
        if froms:
            out.inbound[target] = froms

    if out.inbound:
        out.verdict = UNSAFE
        out.reasons.append(
            f"{len(out.inbound)} interior address(es) are branch targets; a "
            f"{width}-instruction patch would be entered mid-sequence"
        )
        safe = out.max_safe_width
        out.reasons.append(f"largest safe width here is {safe} instruction(s)")

    blockers = [s for s in out.stolen if not s.position_independent and not s.relocatable]
    if blockers:
        out.verdict = UNSAFE
        for b in blockers:
            out.reasons.append(
                f"+{b.addr - addr}: {b.mnemonic} embeds an address and has no "
                "relocatable form"
            )
    elif any(not s.position_independent for s in out.stolen):
        if out.verdict == SAFE:
            out.verdict = CARE
        n = sum(1 for s in out.stolen if not s.position_independent)
        out.reasons.append(f"{n} stolen instruction(s) must be rewritten for the trampoline")

    # The long-jump sequence lis/ori/mtctr/bctr clobbers r12 and ctr. At a
    # function entry both are caller-volatile and unset, so that is free. But
    # only if none of the stolen instructions themselves write them, because the
    # trampoline's jump back would then destroy a value the function had already
    # established.
    clobbered = []
    for ins in ppc.decode_stream(data, addr):
        if not ppc.on_the_ppu(ins):
            clobbered.append(f"+{ins.addr - addr}: not a PPU instruction, so it may be data")
            continue
        written = ppc.writes(ins)
        if "ctr" in written.special:
            clobbered.append(f"+{ins.addr - addr}: sets ctr")
        if 12 in written.gpr:
            clobbered.append(f"+{ins.addr - addr}: writes r12")
    if clobbered:
        if out.verdict == SAFE:
            out.verdict = CARE
        out.reasons.extend(clobbered)
        out.reasons.append(
            "the trampoline's return jump uses r12/ctr; pick different scratch or "
            "save and restore them"
        )
    else:
        out.notes.append("no stolen instruction touches r12 or ctr")

    fn = analyzer.functions.get(addr)
    if fn is None:
        containing = analyzer.function_containing(addr)
        out.notes.append(
            f"not a function entry; inside 0x{containing.start:08X}" if containing
            else "no analyzed function covers this address"
        )
    elif fn.size < width * 4:
        out.verdict = UNSAFE
        out.reasons.append(
            f"the function is only {fn.size} bytes, shorter than the patch"
        )

    # r12 is the ABI's scratch register for indirect calls, so a
    # lis/ori/mtctr/bctr sequence may use it at an ordinary function entry. That
    # convention does NOT hold at the process entry point: on retail hardware a
    # stub reached from the entry descriptor and ending in mtctr/bctr failed,
    # while the same stub ending in a relative `b` ran. Prefer a relative branch
    # whenever the target is within +/-32 MiB; it clobbers nothing.
    if fn is None:
        out.notes.append("r12 liveness unknown here; prefer a function entry")
    else:
        out.notes.append(
            "function entry: r12 and ctr are free by ABI convention (not at the "
            "process entry point); a relative `b` back is safer than mtctr/bctr"
        )
    return out


def assess_many(
    space: AddressSpace,
    analyzer: CodeAnalyzer,
    sites: Sequence[tuple],
    width: int = 4,
) -> Dict[str, SiteAssessment]:
    """``sites`` is a sequence of ``(name, address)``."""
    return {name: assess_patch_site(space, analyzer, addr, width) for name, addr in sites}
