"""Push an analysis result into an open Ghidra program.

Ordering matters and is the reason this is its own module:

1. **``r2`` first.** Register context feeds the reference analyzer and the
   decompiler. Setting the TOC base before anything else means Ghidra resolves
   TOC-relative loads by itself, which fixes the missing-string-xref problem at
   the root instead of papering over it.
2. **Functions before names.** A label on an address with no function is
   invisible in the function list.
3. **Then what hangs off a function.** Library prototypes, switch tables and
   resolved pointer calls all need the function to exist first.
4. **References last.** Injecting the references the analyzer missed is cheap
   but noisy; do it after the structural work so a failure there costs nothing.

Every step is independently switchable, because on a 30 MB executable you will
want to re-run one part without redoing all of it.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from ..pipeline import ProgramMap
from .compat import GhidraFacade


class ApplyReport:
    def __init__(self) -> None:
        self.counts: Dict[str, int] = {}
        self.errors: List[str] = []

    def bump(self, key: str, n: int = 1) -> None:
        self.counts[key] = self.counts.get(key, 0) + n

    def __str__(self) -> str:
        lines = ["cellscope: applied to program"]
        for k in sorted(self.counts):
            lines.append("  %-22s %d" % (k, self.counts[k]))
        if self.errors:
            lines.append("  errors: %d (first 5 below)" % len(self.errors))
            for e in self.errors[:5]:
                lines.append("    " + e)
        return "\n".join(lines)


def apply_program_map(
    facade: GhidraFacade,
    pm: ProgramMap,
    set_toc: bool = True,
    create_functions: bool = True,
    apply_names: bool = True,
    apply_comments: bool = True,
    apply_missing_refs: bool = True,
    max_refs: int = 200000,
    rebase_delta: int = 0,
    apply_signatures: bool = True,
    apply_switches: bool = True,
    apply_pointer_calls: bool = True,
    log=None,
) -> ApplyReport:
    """Apply everything. ``rebase_delta`` is added to every address.

    *log*, when given, is called with one line as each step starts and ends,
    with its time. On a large game some steps take minutes, and Ghidra shows
    nothing meanwhile.
    """
    import time

    rep = ApplyReport()

    def A(addr: int) -> int:
        return addr + rebase_delta

    clock = {"t": time.time(), "name": ""}

    def step(name: str) -> None:
        if log is None:
            return
        if clock["name"]:
            log("cellscope:   %s done in %.1fs" % (clock["name"], time.time() - clock["t"]))
        if name:
            log("cellscope: applying %s ..." % name)
        clock["t"], clock["name"] = time.time(), name

    # -- 1. TOC / r2 --------------------------------------------------------
    step("r2 (TOC) context")
    if set_toc and pm.toc_base is not None:
        if pm.toc_confidence < 0.5:
            rep.errors.append(
                "refusing to set r2: confidence %.0f%% (%s). A wrong r2 makes every "
                "TOC reference point somewhere plausible but false."
                % (pm.toc_confidence * 100, pm.toc_source)
            )
        else:
            if facade.set_register_everywhere("r2", A(pm.toc_base)):
                rep.bump("r2 context set")
                facade.create_label(A(pm.toc_base), "TOC_BASE")
            # A function in another TOC group gets its own r2 over its body.
            # Neighbors in the same group share one range when only padding
            # lies between them: one write instead of thousands on a big game,
            # and code nobody analyzed never inherits another TOC's r2.
            if pm.analyzer:
                others = set()
                for start, end, toc, count in toc_ranges(pm):
                    if facade.set_register_range("r2", A(start), A(end - 4), A(toc)):
                        rep.bump("functions given another TOC's r2", count)
                        rep.bump("r2 ranges set")
                        others.add(toc)
                for toc in sorted(others):
                    facade.create_label(A(toc), "TOC_BASE_%08X" % A(toc))

    # Every function CellScope found, with its exact end. Ghidra gets the
    # bodies handed to it instead of tracing each one itself.
    ends = {}
    if pm.analyzer:
        ends = {a: fn.end for a, fn in pm.analyzer.functions.items() if fn.end > fn.start}

    def make(addr: int, name: str = "") -> bool:
        end = ends.get(addr)
        if end is None:
            return facade.create_function(A(addr), name)
        return facade.create_function(A(addr), name, end=A(end))

    if create_functions and ends:
        step("disassembly")
        facade.disassemble_bodies([(A(s), A(e)) for s, e in sorted(ends.items())])

    # -- 2. descriptors -----------------------------------------------------
    step("functions from descriptors")
    if create_functions:
        for e in pm.opd.entries:
            if make(e.code):
                rep.bump("functions from .opd")
            facade.create_label(A(e.descriptor), "OPD_%08X" % e.code, primary=False)

    # -- 3. imports / exports ----------------------------------------------
    step("import and export names")
    if pm.libraries and apply_names:
        for sym in pm.libraries.symbols:
            if sym.code_addr:
                if make(sym.code_addr, sym.label):
                    rep.bump("library functions named")
            elif sym.target:
                if facade.create_label(A(sym.target), sym.label):
                    rep.bump("library data labelled")
            facade.create_label(A(sym.table_addr), "%s_slot" % sym.label, primary=False)

    # -- 4. syscalls --------------------------------------------------------
    # Wrappers are named with the other discovered functions (step 5); here
    # every sc instruction gets a comment saying which syscall it makes.
    step("syscalls")
    for site in pm.syscalls:
        if not apply_comments:
            break
        if site.number is None:
            text = "PS3 syscall (r11 not a known constant here)"
        elif site.name:
            text = "PS3 syscall %d: %s" % (site.number, site.name)
        else:
            text = "PS3 syscall %d" % site.number
        facade.set_comment(A(site.addr), text, kind="eol")
        rep.bump("syscall sites commented")

    # -- 5. discovered functions -------------------------------------------
    step("discovered functions")
    if pm.analyzer and create_functions:
        names = pm.function_names()
        for addr, fn in pm.analyzer.functions.items():
            name = names.get(addr, "")
            if make(addr, name if apply_names else ""):
                rep.bump("functions created/named")

    # -- 5b. prototypes on library functions ---------------------------------
    step("import signatures")
    if apply_signatures and pm.libraries:
        for sym in pm.libraries.symbols:
            proto = getattr(sym, "prototype", None)
            if proto is None or not sym.code_addr:
                continue
            if facade.apply_signature(A(sym.code_addr), proto.c_declaration(sym.label)):
                rep.bump("library functions typed")

    # -- 5c. switch tables ----------------------------------------------------
    step("switch tables")
    if apply_switches:
        apply_switch_tables(facade, pm, rebase_delta, rep)

    # -- 5d. calls through function pointers --------------------------------
    step("pointer calls")
    if apply_pointer_calls and pm.analyzer:
        from ..analysis import ppc

        for fn in pm.analyzer.functions.values():
            for site, target in fn.indirect_calls.items():
                raw = pm.elf.address_space.try_u32(site)
                tail = raw == ppc.BCTR
                if facade.set_call_target(A(site), A(target), tail=tail):
                    rep.bump("pointer calls resolved")

    # -- 6. extension annotations ------------------------------------------
    step("extensions")
    for name, result in pm.extensions.items():
        hook = getattr(result, "apply_to_ghidra", None)
        if callable(hook):
            try:
                hook(facade, A, rep, apply_comments=apply_comments)
            except Exception as exc:  # one bad extension must not abort the rest
                rep.errors.append("extension %s: %s" % (name, exc))

    # -- 7. missing references ---------------------------------------------
    step("references")
    if apply_missing_refs and pm.analyzer:
        from ..analysis.xrefs import REF_INDIRECT, REF_STRING, REF_TOC_SLOT

        n = 0
        for ref in pm.analyzer.refs:
            if ref.kind not in (REF_STRING, REF_TOC_SLOT, REF_INDIRECT):
                continue
            if facade.add_reference(A(ref.frm), A(ref.to), "read"):
                n += 1
                if ref.kind == REF_STRING:
                    facade.create_data_string(A(ref.to))
            if n >= max_refs:
                break
        rep.bump("references injected", n)

    step("")
    rep.errors.extend(facade.errors)
    return rep


def toc_ranges(pm: ProgramMap, max_gap: int = 0x100):
    """``[(start, end, toc, functions)]`` for code that needs an r2 other than
    the main TOC, merging neighbors in the same TOC group when only padding
    (zero words or nops) separates them."""
    space = pm.elf.address_space

    def padding_only(a: int, b: int) -> bool:
        if b < a or b - a > max_gap:
            return False
        raw = space.try_read(a, b - a) if b > a else b""
        if raw is None:
            return False
        return all(raw[i:i + 4] in (b"\0\0\0\0", b"\x60\0\0\0") for i in range(0, len(raw), 4))

    out = []
    cur = None
    for fn in sorted(pm.analyzer.functions.values(), key=lambda f: f.start):
        if fn.end <= fn.start:
            continue
        if fn.toc is not None and fn.toc != pm.toc_base:
            if cur is not None and cur[2] == fn.toc and padding_only(cur[1], fn.start):
                cur[1] = fn.end
                cur[3] += 1
            else:
                if cur is not None:
                    out.append(tuple(cur))
                cur = [fn.start, fn.end, fn.toc, 1]
        elif cur is not None:
            out.append(tuple(cur))
            cur = None
    if cur is not None:
        out.append(tuple(cur))
    return out


def apply_switch_tables(
    facade: GhidraFacade, pm: ProgramMap, rebase_delta: int = 0,
    rep: Optional[ApplyReport] = None,
) -> ApplyReport:
    """Only the switch tables. Safe to run again after Ghidra's auto-analysis,
    which rebuilds function bodies: the fix-up then pulls every case back in."""
    rep = rep if rep is not None else ApplyReport()
    if pm.analyzer:
        for fn in pm.analyzer.functions.values():
            for sw in fn.switches:
                targets = [t + rebase_delta for t in sw.cases]
                if facade.set_switch_targets(sw.addr + rebase_delta, targets):
                    rep.bump("switch tables recovered")
    return rep


def apply_names_only(facade: GhidraFacade, names: Dict[int, str], rebase_delta: int = 0) -> int:
    """Apply a name map: used by the cross-version port-forward workflow."""
    n = 0
    for addr, name in names.items():
        if facade.create_function(addr + rebase_delta, name):
            n += 1
    return n


def find_load_delta(facade: GhidraFacade, pm: ProgramMap, original: Optional[bytes] = None,
                    probes: int = 4, width: int = 16) -> int:
    """How far Ghidra placed the program from the addresses in the file.

    Ghidra's *image base* is not proof of where the code is. An ELF with an
    empty PT_LOAD at address 0 (retail PS3 games have three) gets image base 0
    while its code still loads at 0x10000, and trusting it would put every
    annotation 0x10000 too low. So each candidate shift is proven: the bytes
    CellScope has at a few addresses must be the bytes Ghidra has at those
    addresses plus the shift. No shift is tried first, then the lowest loaded
    memory block, then the image base.

    *original* is the file as Ghidra imported it, when that may differ from
    the analyzed image (a PRX Ghidra did not relocate). Probes then only use
    bytes that relocation left alone.

    Raises CellScopeError when no candidate matches, before anything is applied.
    """
    from ..errors import CellScopeError

    space = pm.elf.address_space
    data = pm.elf.data
    regions = sorted((r for r in space.regions if r.filesz >= width),
                     key=lambda r: -r.filesz)
    picks: List[Tuple[int, bytes]] = []
    for r in regions:
        if len(picks) >= probes:
            break
        for k in range(0, min(r.filesz - width, 64 * 0x100) + 1, 0x100):
            off = r.offset + k
            window = data[off:off + width]
            if len(window) < width or not any(window):
                continue
            if original is not None and original[off:off + width] != window:
                continue  # relocation changed these bytes: Ghidra may not have
            picks.append((r.vaddr + k, bytes(window)))
            break
    low = min((r.vaddr for r in space.regions if r.filesz), default=0)
    candidates: List[int] = [0]
    starts = facade.loaded_block_starts()
    if starts:
        candidates.append(min(starts) - low)
    candidates.append(facade.image_base() - low)
    tried: List[int] = []
    for delta in candidates:
        if delta in tried:
            continue
        tried.append(delta)
        if not picks:
            return delta
        if all(facade.read_bytes(addr + delta, width) == want for addr, want in picks):
            return delta
    raise CellScopeError(
        "Ghidra's copy of the program does not match the file at any expected load "
        "address (tried shifts %s). Nothing was applied. Re-import the file without "
        "changing its base address, or load the relocated image for a PRX."
        % ", ".join("%+#x" % d for d in tried)
    )
