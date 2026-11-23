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

from typing import Dict, Iterable, List, Optional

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
) -> ApplyReport:
    """Apply everything. ``rebase_delta`` is added to every address."""
    rep = ApplyReport()

    def A(addr: int) -> int:
        return addr + rebase_delta

    # -- 1. TOC / r2 --------------------------------------------------------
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
            if pm.analyzer:
                others = set()
                for fn in pm.analyzer.functions.values():
                    if fn.toc is None or fn.toc == pm.toc_base or fn.end <= fn.start:
                        continue
                    if facade.set_register_range("r2", A(fn.start), A(fn.end - 4), A(fn.toc)):
                        rep.bump("functions given another TOC's r2")
                        others.add(fn.toc)
                for toc in sorted(others):
                    facade.create_label(A(toc), "TOC_BASE_%08X" % A(toc))

    # -- 2. descriptors -----------------------------------------------------
    if create_functions:
        for e in pm.opd.entries:
            if facade.create_function(A(e.code)):
                rep.bump("functions from .opd")
            facade.create_label(A(e.descriptor), "OPD_%08X" % e.code, primary=False)

    # -- 3. imports / exports ----------------------------------------------
    if pm.libraries and apply_names:
        for sym in pm.libraries.symbols:
            if sym.code_addr:
                if facade.create_function(A(sym.code_addr), sym.label):
                    rep.bump("library functions named")
            elif sym.target:
                if facade.create_label(A(sym.target), sym.label):
                    rep.bump("library data labelled")
            facade.create_label(A(sym.table_addr), "%s_slot" % sym.label, primary=False)

    # -- 4. syscalls --------------------------------------------------------
    for stub in pm.syscalls:
        if facade.create_function(A(stub.addr), stub.display_name):
            rep.bump("syscall stubs named")
        if apply_comments:
            facade.set_comment(A(stub.addr), "PS3 syscall %d" % stub.number)

    # -- 5. discovered functions -------------------------------------------
    if pm.analyzer and create_functions:
        names = pm.function_names()
        for addr, fn in pm.analyzer.functions.items():
            name = names.get(addr, "")
            if facade.create_function(A(addr), name if apply_names else ""):
                rep.bump("functions created/named")

    # -- 5b. prototypes on library functions ---------------------------------
    if apply_signatures and pm.libraries:
        for sym in pm.libraries.symbols:
            proto = getattr(sym, "prototype", None)
            if proto is None or not sym.code_addr:
                continue
            if facade.apply_signature(A(sym.code_addr), proto.c_declaration(sym.label)):
                rep.bump("library functions typed")

    # -- 5c. switch tables ----------------------------------------------------
    if apply_switches:
        apply_switch_tables(facade, pm, rebase_delta, rep)

    # -- 5d. calls through function pointers --------------------------------
    if apply_pointer_calls and pm.analyzer:
        from ..analysis import ppc

        for fn in pm.analyzer.functions.values():
            for site, target in fn.indirect_calls.items():
                raw = pm.elf.address_space.try_u32(site)
                tail = raw == ppc.BCTR
                if facade.set_call_target(A(site), A(target), tail=tail):
                    rep.bump("pointer calls resolved")

    # -- 6. extension annotations ------------------------------------------
    for name, result in pm.extensions.items():
        hook = getattr(result, "apply_to_ghidra", None)
        if callable(hook):
            try:
                hook(facade, A, rep, apply_comments=apply_comments)
            except Exception as exc:  # one bad extension must not abort the rest
                rep.errors.append("extension %s: %s" % (name, exc))

    # -- 7. missing references ---------------------------------------------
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

    rep.errors.extend(facade.errors)
    return rep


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
