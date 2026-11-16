"""Cross-version function matching.

The problem: you spent a week naming functions in one build of a game, and now you
need the same names in the next update, where everything moved. Addresses are useless. What
survives a rebuild is *behavior*: which strings a function touches, what shape
its code has, and who it calls.

The matcher runs in rounds, most-confident first, and each round only considers
functions that are still unmatched:

1. **Unique string sets.** If a function in build A references the string
   ``"Couldn't find script '%s'"`` and exactly one function in build B does too,
   that is a match at very high confidence. Engine binaries are full of unique
   error strings, which makes this round do most of the work.
2. **Exact masked-code equality.** Wildcard the volatile bytes of both functions
   and compare. Identical shape + identical length = the function did not change,
   it just moved.
3. **Call-graph propagation.** If ``A -> B`` and matched ``A' -> B'``, and B and
   B' are each the only unmatched callee at that position with compatible size,
   match them. This round repeats until it stops finding anything, so confidence
   spreads outward from the anchors.
4. **Fuzzy shape.** Remaining candidates are scored on masked-code similarity,
   size, caller/callee counts and shared strings; matches above a threshold are
   reported as low confidence and flagged for review.

Anything left over is reported as added/removed, which is itself the interesting
signal when you are asking "what changed in script loading between patches?".
"""

from __future__ import annotations

import dataclasses
import difflib
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import AddressSpace
from . import ppc, sigs
from .xrefs import CodeAnalyzer, Function

CONF_STRING = "string-set"
CONF_EXACT = "exact-code"
CONF_GRAPH = "call-graph"
CONF_FUZZY = "fuzzy-shape"

_CONFIDENCE = {CONF_STRING: 0.97, CONF_EXACT: 0.95, CONF_GRAPH: 0.80, CONF_FUZZY: 0.55}


@dataclasses.dataclass
class Match:
    old: int
    new: int
    method: str
    confidence: float
    name: str = ""
    delta: int = 0
    changed: bool = False
    detail: str = ""


@dataclasses.dataclass
class DiffResult:
    matches: List[Match] = dataclasses.field(default_factory=list)
    removed: List[int] = dataclasses.field(default_factory=list)
    added: List[int] = dataclasses.field(default_factory=list)
    old_names: Dict[int, str] = dataclasses.field(default_factory=dict)

    @property
    def matched_old(self) -> Set[int]:
        return {m.old for m in self.matches}

    @property
    def matched_new(self) -> Set[int]:
        return {m.new for m in self.matches}

    @property
    def changed(self) -> List[Match]:
        return [m for m in self.matches if m.changed]

    def name_map(self) -> Dict[int, str]:
        """New-build address -> the name it had in the old build."""
        return {m.new: m.name for m in self.matches if m.name}

    def summary(self) -> str:
        by_method: Dict[str, int] = {}
        for m in self.matches:
            by_method[m.method] = by_method.get(m.method, 0) + 1
        parts = [f"{len(self.matches)} matched"] + [
            f"{v} by {k}" for k, v in sorted(by_method.items())
        ]
        parts.append(f"{len(self.changed)} changed body")
        parts.append(f"{len(self.removed)} removed")
        parts.append(f"{len(self.added)} added")
        return ", ".join(parts)


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Fingerprint:
    addr: int
    name: str
    size: int
    insn_count: int
    strings: frozenset
    masked: bytes  # normalized code: volatile bytes zeroed
    mask: str
    call_count: int
    caller_count: int

    @property
    def is_tiny(self) -> bool:
        return self.insn_count <= 4


def fingerprint(
    space: AddressSpace, fn: Function, max_bytes: int = 0x400
) -> Optional[Fingerprint]:
    n = min(fn.size or 0x40, max_bytes)
    if n < 8:
        n = 8
    data = space.try_read(fn.start, n)
    if not data:
        return None
    insns = ppc.decode_stream(data, fn.start)
    keep = sigs.classify_instructions(insns)
    norm = bytearray()
    mask_chars: List[str] = []
    for ins, k in zip(insns, keep):
        if k:
            norm.extend(ins.raw.to_bytes(4, "big"))
            mask_chars.append("x")
        else:
            # Keep the opcode's primary field so shape survives, drop the operand.
            norm.extend(bytes([(ins.raw >> 26) << 2 & 0xFF, 0, 0, 0]))
            mask_chars.append("?")
    return Fingerprint(
        addr=fn.start,
        name=fn.name,
        size=fn.size,
        insn_count=fn.insn_count,
        strings=frozenset(s for _, s in fn.string_refs if len(s) >= 6),
        masked=bytes(norm),
        mask="".join(mask_chars),
        call_count=len(fn.calls),
        caller_count=len(fn.callers),
    )


def fingerprint_all(
    space: AddressSpace, analyzer: CodeAnalyzer
) -> Dict[int, Fingerprint]:
    out: Dict[int, Fingerprint] = {}
    for addr, fn in analyzer.functions.items():
        fp = fingerprint(space, fn)
        if fp is not None:
            out[addr] = fp
    return out


# ---------------------------------------------------------------------------
# The matcher
# ---------------------------------------------------------------------------


def diff(
    old_space: AddressSpace,
    old: CodeAnalyzer,
    new_space: AddressSpace,
    new: CodeAnalyzer,
    fuzzy_threshold: float = 0.82,
    max_graph_rounds: int = 6,
) -> DiffResult:
    fp_old = fingerprint_all(old_space, old)
    fp_new = fingerprint_all(new_space, new)
    result = DiffResult(old_names={a: f.name for a, f in old.functions.items() if f.name})

    matched_old: Set[int] = set()
    matched_new: Set[int] = set()

    def record(o: int, n: int, method: str, detail: str = "") -> None:
        if o in matched_old or n in matched_new:
            return
        matched_old.add(o)
        matched_new.add(n)
        fo, fn_ = fp_old[o], fp_new[n]
        result.matches.append(
            Match(
                old=o,
                new=n,
                method=method,
                confidence=_CONFIDENCE[method],
                name=old.functions[o].name,
                delta=n - o,
                changed=fo.masked != fn_.masked or fo.insn_count != fn_.insn_count,
                detail=detail,
            )
        )

    # -- round 1: unique string sets ---------------------------------------
    def string_index(fps: Dict[int, Fingerprint]) -> Dict[str, List[int]]:
        idx: Dict[str, List[int]] = {}
        for addr, fp in fps.items():
            for s in fp.strings:
                idx.setdefault(s, []).append(addr)
        return idx

    idx_old = string_index(fp_old)
    idx_new = string_index(fp_new)
    for s, olds in idx_old.items():
        news = idx_new.get(s)
        if news and len(olds) == 1 and len(news) == 1:
            record(olds[0], news[0], CONF_STRING, f"unique string {s!r}")

    # Multi-string agreement for functions that share individually-common strings.
    for o, fo in fp_old.items():
        if o in matched_old or len(fo.strings) < 2:
            continue
        best: Optional[Tuple[int, int]] = None
        for n, fn_ in fp_new.items():
            if n in matched_new:
                continue
            common = len(fo.strings & fn_.strings)
            if common >= 2 and (best is None or common > best[1]):
                best = (n, common)
        if best and best[1] >= max(2, len(fo.strings) // 2):
            record(o, best[0], CONF_STRING, f"{best[1]} shared strings")

    # -- round 2: exact masked code ----------------------------------------
    by_code_new: Dict[bytes, List[int]] = {}
    for n, fn_ in fp_new.items():
        if n not in matched_new and not fn_.is_tiny:
            by_code_new.setdefault(fn_.masked, []).append(n)
    for o, fo in fp_old.items():
        if o in matched_old or fo.is_tiny:
            continue
        cands = by_code_new.get(fo.masked)
        if cands and len(cands) == 1:
            record(o, cands[0], CONF_EXACT, "identical masked body")

    # -- round 2b: tiny functions, exact bytes, unique on BOTH sides --------
    # Stubs and thunks are excluded above because a 3-instruction body is easy
    # to collide with. But a syscall stub `li r11,801; sc; blr` is unique by its
    # bytes, so match those when nothing else on either side looks the same.
    tiny_old: Dict[bytes, List[int]] = {}
    tiny_new: Dict[bytes, List[int]] = {}
    for o, fo in fp_old.items():
        if o not in matched_old and fo.is_tiny:
            tiny_old.setdefault(fo.masked, []).append(o)
    for n, fn_ in fp_new.items():
        if n not in matched_new and fn_.is_tiny:
            tiny_new.setdefault(fn_.masked, []).append(n)
    for code, olds in tiny_old.items():
        news = tiny_new.get(code)
        if news and len(olds) == 1 and len(news) == 1:
            record(olds[0], news[0], CONF_EXACT, "identical stub body")

    # -- round 3: call-graph propagation ------------------------------------
    for _ in range(max_graph_rounds):
        progress = 0
        pairs = [(m.old, m.new) for m in result.matches]
        for o, n in pairs:
            o_calls = sorted(c for c in old.functions[o].calls if c in fp_old and c not in matched_old)
            n_calls = sorted(c for c in new.functions[n].calls if c in fp_new and c not in matched_new)
            if len(o_calls) == 1 and len(n_calls) == 1:
                a, b = o_calls[0], n_calls[0]
                if _size_compatible(fp_old[a], fp_new[b]):
                    record(a, b, CONF_GRAPH, f"sole unmatched callee of 0x{o:08X}")
                    progress += 1
                continue
            # Positional pairing when counts agree and sizes line up.
            if o_calls and len(o_calls) == len(n_calls) and len(o_calls) <= 8:
                if all(
                    _size_compatible(fp_old[a], fp_new[b]) for a, b in zip(o_calls, n_calls)
                ):
                    for a, b in zip(o_calls, n_calls):
                        record(a, b, CONF_GRAPH, f"positional callee of 0x{o:08X}")
                        progress += 1
        if not progress:
            break

    # -- round 4: fuzzy shape ------------------------------------------------
    remaining_old = [o for o in fp_old if o not in matched_old and not fp_old[o].is_tiny]
    remaining_new = [n for n in fp_new if n not in matched_new and not fp_new[n].is_tiny]
    # Bucket by instruction count to keep this O(n) rather than O(n^2).
    buckets: Dict[int, List[int]] = {}
    for n in remaining_new:
        buckets.setdefault(fp_new[n].insn_count // 4, []).append(n)
    for o in remaining_old:
        fo = fp_old[o]
        bucket_key = fo.insn_count // 4
        cands: List[int] = []
        for k in (bucket_key - 1, bucket_key, bucket_key + 1):
            cands.extend(buckets.get(k, []))
        best_n, best_score = None, 0.0
        for n in cands:
            if n in matched_new:
                continue
            score = _similarity(fo, fp_new[n])
            if score > best_score:
                best_n, best_score = n, score
        if best_n is not None and best_score >= fuzzy_threshold:
            record(o, best_n, CONF_FUZZY, f"similarity {best_score:.2f}")

    result.removed = sorted(a for a in fp_old if a not in matched_old)
    result.added = sorted(a for a in fp_new if a not in matched_new)
    result.matches.sort(key=lambda m: m.old)
    return result


def _size_compatible(a: Fingerprint, b: Fingerprint) -> bool:
    if a.insn_count == 0 or b.insn_count == 0:
        return False
    ratio = min(a.insn_count, b.insn_count) / max(a.insn_count, b.insn_count)
    return ratio >= 0.6


def _similarity(a: Fingerprint, b: Fingerprint) -> float:
    if not _size_compatible(a, b):
        return 0.0
    code = difflib.SequenceMatcher(None, a.masked, b.masked, autojunk=False).quick_ratio()
    size = min(a.insn_count, b.insn_count) / max(a.insn_count, b.insn_count)
    calls = 1.0 - min(1.0, abs(a.call_count - b.call_count) / max(1, max(a.call_count, b.call_count)))
    strings = 0.0
    if a.strings or b.strings:
        strings = len(a.strings & b.strings) / max(1, len(a.strings | b.strings))
    return 0.5 * code + 0.2 * size + 0.15 * calls + 0.15 * strings


def port_names(result: DiffResult, new: CodeAnalyzer, min_confidence: float = 0.75) -> int:
    """Apply old-build names to the new build. Returns how many were applied."""
    n = 0
    for m in result.matches:
        if m.name and m.confidence >= min_confidence:
            fn = new.functions.get(m.new)
            if fn is not None and not fn.name:
                fn.name = m.name
                n += 1
    return n
