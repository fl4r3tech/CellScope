"""Masked PPC signature generation: the successor to ``MakePpcSig.py``.

What a signature is, and why the mask matters
---------------------------------------------
A signature is a byte pattern plus a mask, e.g.::

    bytes = 7C 08 02 A6  F8 21 FF 91  3D 22 00 12  38 09 84 40 ...
    mask  = x x x x      x x x x      ? ? ? ?      ? ? ? ?

Kept bytes (``x``) must match; wildcarded bytes (``?``) are ignored. You
wildcard anything whose value depends on *where things ended up in this
particular build*: branch displacements, TOC offsets, the halves of a
materialized address. What survives is the shape of the code, which is stable
across patch versions, regions, and firmware. That is what lets a runtime
scanner find the function without a hardcoded offset.

Improvements over the original script
-------------------------------------
* Wildcarding is decided by an actual instruction decoder plus register
  tracking, not by whether the disassembler happened to attach a reference. If
  Ghidra missed a TOC reference (which is the common failure), the old script
  kept those bytes fixed and produced a signature that broke on the next build.
* Uniqueness is proven with an anchored search that is fast enough to run over a
  whole 8 MB ``.text`` for every candidate length.
* When a prologue is too generic to be unique, it falls back to an *offset*
  signature: anchored at a distinctive point inside the function, with the
  delta recorded so the scanner still lands on the entry point.
* Batch mode, plus emitters for C, JSON, Python and an IDA/x64dbg-style string.
"""

from __future__ import annotations

import dataclasses
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ..elf.elffile import AddressSpace, Region
from ..errors import SignatureError
from . import ppc

WILDCARD = "?"
KEEP = "x"


@dataclasses.dataclass
class Signature:
    name: str
    address: int  # the address the signature identifies
    anchor_offset: int  # bytes from `address` to the start of the pattern
    pattern: bytes
    mask: str
    matches: int = 1
    instructions: int = 0
    notes: List[str] = dataclasses.field(default_factory=list)

    @property
    def length(self) -> int:
        return len(self.pattern)

    @property
    def wildcard_ratio(self) -> float:
        return self.mask.count(WILDCARD) / len(self.mask) if self.mask else 0.0

    @property
    def safe_name(self) -> str:
        return "".join(c if (c.isalnum() or c == "_") else "_" for c in self.name)

    # -- emitters -----------------------------------------------------------

    def to_c(self) -> str:
        hexs = ", ".join(f"0x{b:02X}" for b in self.pattern)
        lines = [
            f"/* {self.name} @ 0x{self.address:08X}"
            + (f" (pattern starts +0x{self.anchor_offset:X})" if self.anchor_offset else "")
            + " */",
            f"/* {self.length} bytes / {self.instructions} insns, "
            f"{self.wildcard_ratio:.0%} wildcarded, unique in executable memory */",
            f"static const uint8_t sig_{self.safe_name}[] = {{ {hexs} }};",
            f'static const char    mask_{self.safe_name}[] = "{self.mask}";',
        ]
        if self.anchor_offset:
            lines.append(
                f"#define OFF_{self.safe_name} 0x{self.anchor_offset:X} "
                f"/* subtract from scan hit to reach the entry point */"
            )
        return "\n".join(lines)

    def to_ida_string(self) -> str:
        parts = []
        for i, b in enumerate(self.pattern):
            parts.append("?" if self.mask[i] == WILDCARD else f"{b:02X}")
        return " ".join(parts)

    def to_dict(self) -> Dict:
        return {
            "name": self.name,
            "address": self.address,
            "anchor_offset": self.anchor_offset,
            "pattern": self.pattern.hex().upper(),
            "mask": self.mask,
            "instructions": self.instructions,
            "wildcard_ratio": round(self.wildcard_ratio, 3),
            "ida": self.to_ida_string(),
            "notes": self.notes,
        }


# ---------------------------------------------------------------------------
# Masking policy
# ---------------------------------------------------------------------------


def classify_instructions(
    insns: Sequence[ppc.Insn], toc_reg: int = 2
) -> List[bool]:
    """Return, per instruction, ``True`` to keep and ``False`` to wildcard.

    The rules, and why each one is there:

    ``b`` / ``bl`` / ``bc``          wildcard: the displacement is where the
                                     target happens to sit in this build.
    ``lis`` / ``addis rX, r2``       wildcard: high half of an address.
    ``addi`` / ``ori`` completing    wildcard: low half of the same address.
      one of those
    ``ld/lwz/std rX, off(r2)``       wildcard: a TOC displacement.
    ``addi r1, r1, -N`` (stack)      **keep**: frame size is part of the
                                     function's identity, not its placement.
    ``blr`` / ``bctr`` / ``bctrl``   **keep**: the target is in a register, so
                                     no address is embedded.
    everything else                  keep.
    """
    keep: List[bool] = []
    # Registers currently holding a partially-built address.
    building: Dict[int, bool] = {}
    for ins in insns:
        wildcard = False
        if ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND) and ins.target is not None:
            wildcard = True
        elif ins.mnemonic == "lis":
            wildcard = True
            building[ins.rt] = True
        elif ins.mnemonic == "addis":
            if ins.ra == toc_reg:
                wildcard = True
                building[ins.rt] = True
            else:
                building.pop(ins.rt, None)
        elif ins.mnemonic in ("addi", "ori", "oris"):
            if building.get(ins.ra):
                wildcard = True
                building[ins.rt] = True
            elif ins.ra == toc_reg and ins.mnemonic == "addi":
                wildcard = True
                building[ins.rt] = True
            else:
                building.pop(ins.rt, None)
        elif ins.category in (ppc.CAT_LOAD, ppc.CAT_STORE):
            if ins.ra == toc_reg:
                wildcard = True
            # A load into a register invalidates any address it was building.
            if ins.category == ppc.CAT_LOAD:
                building.pop(ins.rt, None)
        else:
            if ins.category not in (ppc.CAT_BRANCH_REG, ppc.CAT_SPR):
                building.pop(ins.rt, None)
        keep.append(not wildcard)
    return keep


def build_pattern(insns: Sequence[ppc.Insn], keep: Sequence[bool]) -> Tuple[bytes, str]:
    out = bytearray()
    mask_chars: List[str] = []
    for ins, k in zip(insns, keep):
        out.extend(ins.raw.to_bytes(4, "big"))
        mask_chars.extend([KEEP if k else WILDCARD] * 4)
    return bytes(out), "".join(mask_chars)


def trim_trailing_wildcards(pattern: bytes, mask: str) -> Tuple[bytes, str]:
    end = len(mask)
    while end >= 4 and mask[end - 1] == WILDCARD:
        end -= 4
    return pattern[:end], mask[:end]


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


class ExecutableSearchSpace:
    """Pre-flattened executable bytes, for fast repeated masked searches."""

    def __init__(self, space: AddressSpace, regions: Optional[Sequence[Region]] = None) -> None:
        self.blocks: List[Tuple[int, bytes]] = []
        for r in (regions if regions is not None else space.executable_regions):
            data = space.try_read(r.vaddr, r.filesz)
            if data:
                self.blocks.append((r.vaddr, data))

    def count_matches(self, pattern: bytes, mask: str, stop_after: int = 2) -> List[int]:
        """Addresses matching the masked pattern, up to *stop_after* hits.

        Anchored on the longest run of fixed bytes so the hot loop is
        ``bytes.find`` (C speed) rather than a Python comparison per position.
        """
        anchor_off, anchor = _longest_fixed_run(pattern, mask)
        if not anchor:
            raise SignatureError("pattern is entirely wildcards")
        fixed_idx = [i for i, c in enumerate(mask) if c == KEEP]
        hits: List[int] = []
        for base, data in self.blocks:
            pos = 0
            n = len(data)
            plen = len(pattern)
            while True:
                found = data.find(anchor, pos)
                if found < 0:
                    break
                pos = found + 1
                start = found - anchor_off
                if start < 0 or start % 4 or start + plen > n:
                    continue
                ok = True
                for i in fixed_idx:
                    if data[start + i] != pattern[i]:
                        ok = False
                        break
                if ok:
                    hits.append(base + start)
                    if len(hits) >= stop_after:
                        return hits
        return hits


def _longest_fixed_run(pattern: bytes, mask: str) -> Tuple[int, bytes]:
    best_start = best_len = 0
    cur_start = None
    for i, c in enumerate(mask):
        if c == KEEP:
            if cur_start is None:
                cur_start = i
            if i - cur_start + 1 > best_len:
                best_len = i - cur_start + 1
                best_start = cur_start
        else:
            cur_start = None
    return best_start, pattern[best_start : best_start + best_len]


# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------


def make_signature(
    space: AddressSpace,
    address: int,
    name: str = "",
    search: Optional[ExecutableSearchSpace] = None,
    max_instructions: int = 40,
    min_instructions: int = 3,
    allow_offset_anchor: bool = True,
) -> Signature:
    """Generate the shortest unique masked signature identifying *address*."""
    search = search or ExecutableSearchSpace(space)
    name = name or f"sub_{address:08X}"

    data = space.try_read(address, max_instructions * 4)
    if not data or len(data) < min_instructions * 4:
        raise SignatureError(f"cannot read code at 0x{address:08X}")
    insns = ppc.decode_stream(data, address)
    keep = classify_instructions(insns)

    notes: List[str] = []

    # -- pass 1: grow from the entry point
    for count in range(min_instructions, len(insns) + 1):
        sub_i, sub_k = insns[:count], keep[:count]
        if not any(sub_k):
            continue
        pattern, mask = build_pattern(sub_i, sub_k)
        pattern, mask = trim_trailing_wildcards(pattern, mask)
        if not pattern:
            continue
        hits = search.count_matches(pattern, mask)
        if len(hits) == 1:
            if hits[0] != address:
                raise SignatureError(
                    f"unique match at 0x{hits[0]:08X} but expected 0x{address:08X}: "
                    "the executable ranges you searched do not contain this function"
                )
            return Signature(
                name=name,
                address=address,
                anchor_offset=0,
                pattern=pattern,
                mask=mask,
                matches=1,
                instructions=len(mask) // 4,
                notes=notes,
            )

    # -- pass 2: anchor inside the function
    if allow_offset_anchor:
        notes.append(
            "prologue was not unique within "
            f"{max_instructions} instructions; anchored inside the function instead"
        )
        for start in range(1, min(len(insns) - min_instructions, 24)):
            for count in range(min_instructions, len(insns) - start + 1):
                sub_i = insns[start : start + count]
                sub_k = keep[start : start + count]
                if not any(sub_k):
                    continue
                pattern, mask = build_pattern(sub_i, sub_k)
                pattern, mask = trim_trailing_wildcards(pattern, mask)
                if not pattern:
                    continue
                hits = search.count_matches(pattern, mask)
                if len(hits) == 1 and hits[0] == address + start * 4:
                    return Signature(
                        name=name,
                        address=address,
                        anchor_offset=start * 4,
                        pattern=pattern,
                        mask=mask,
                        matches=1,
                        instructions=len(mask) // 4,
                        notes=notes,
                    )

    raise SignatureError(
        f"no unique signature for {name} @ 0x{address:08X} within "
        f"{max_instructions} instructions. This function's code is duplicated "
        "(template/inlined helper): hook a distinctive caller instead."
    )


def verify_signature(
    sig: Signature, space: AddressSpace, search: Optional[ExecutableSearchSpace] = None
) -> Tuple[bool, str]:
    """Re-scan and confirm the signature still resolves to its address."""
    search = search or ExecutableSearchSpace(space)
    hits = search.count_matches(sig.pattern, sig.mask, stop_after=3)
    if not hits:
        return False, "no match"
    if len(hits) > 1:
        return False, f"{len(hits)}+ matches, so not unique"
    resolved = hits[0] - sig.anchor_offset
    if resolved != sig.address:
        return False, f"resolved to 0x{resolved:08X}, expected 0x{sig.address:08X}"
    return True, f"unique match -> 0x{resolved:08X}"


def batch(
    space: AddressSpace,
    targets: Iterable[Tuple[int, str]],
    **kwargs,
) -> Tuple[List[Signature], List[Tuple[str, str]]]:
    """Generate many signatures against one shared search space.

    Returns ``(signatures, failures)`` where each failure is ``(name, reason)``.
    Failures are returned rather than raised so one impossible function does not
    cost you the other twenty.
    """
    search = ExecutableSearchSpace(space)
    out: List[Signature] = []
    failures: List[Tuple[str, str]] = []
    for addr, name in targets:
        try:
            out.append(make_signature(space, addr, name, search=search, **kwargs))
        except SignatureError as exc:
            failures.append((name or f"sub_{addr:08X}", str(exc)))
    return out, failures


def emit_c_header(sigs: Sequence[Signature], guard: str = "CELLSCOPE_SIGS_H") -> str:
    """A paste-ready header for the SPRX side."""
    lines = [
        "/* Generated by cellscope. Do not edit by hand. */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        "#include <stdint.h>",
        "",
    ]
    for s in sigs:
        lines.append(s.to_c())
        lines.append("")
    lines.append("/* Usage:")
    lines.append(" *   uintptr_t a = pph_sig_scan(text_lo, text_hi, sig_X, mask_X);")
    lines.append(" *   if (!a) { /* signature broke - bail loudly, do not patch blind */ }")
    for s in sigs:
        if s.anchor_offset:
            lines.append(f" *   {s.safe_name}: subtract OFF_{s.safe_name} from the hit.")
    lines.append(" */")
    lines.append("")
    lines.append(f"#endif /* {guard} */")
    return "\n".join(lines)
