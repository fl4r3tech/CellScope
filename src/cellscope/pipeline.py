"""The one-call pipeline: bytes in, full program map out.

Everything below is composition: each stage is independently usable and
independently tested. The stages, and what each one buys you:

    load        ELF/SELF container, address space
    metadata    PROC_PARAM / PROC_PRX / sceModuleInfo
    opd         descriptor table + TOC base
    libraries   imports/exports, NID-resolved
    code        function discovery + TOC-aware xrefs
    syscalls    every sc in the analyzed code, numbered from r11
    callsites   argument recovery at every call
    extensions  game/engine-specific analyses (see cellscope.extensions)

Each stage records how it reached its conclusion, so ``ProgramMap.report()``
tells you what was found *and how confident it is*: every derived value carries
its evidence.
"""

from __future__ import annotations

import dataclasses
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .analysis.callsites import CallSiteIndex, CallSiteScanner
from .analysis.xrefs import CodeAnalyzer, extract_strings
from .elf.elffile import KIND_EXEC, KIND_PRX, KIND_SPU, ElfFile, find_embedded_spu_elfs
from .elf.symbols import (
    InnerLabel, MisplacedSymbol, SymbolTable, apply_to_analyzer, inner_labels,
    misplaced_symbols, parse_symbols, with_absolute_symbols,
)
from .extensions import Extension, report_lines as _ext_report_lines
from .extensions import suggested_names as _ext_suggested_names
from .ps3.libraries import LibraryTables, parse_libraries
from .ps3.moduleinfo import MetadataResult, parse_metadata
from .ps3.nid import NidDatabase
from .ps3.nidharvest import HarvestResult, apply_to_tables, harvest_corpus, harvest_file
from .ps3.opd import (
    OpdTable,
    entry_code_outside_table,
    entry_descriptor_outside_table,
    find_opd_table,
    resolve_toc_base,
)
from .ps3.prototypes import PrototypeDatabase, attach as _attach_prototypes
from .ps3.relocs import RelocationResult, needs_relocation, relocate_file
from .ps3.syscalls import SyscallStub, SyscallTable, annotate_functions, find_syscalls, find_syscalls_in_space


@dataclasses.dataclass
class Options:
    """Knobs. Defaults are tuned for a retail game main executable."""

    analyze_code: bool = True
    linear_sweep: bool = True
    max_functions: int = 0  # 0 = unlimited
    extract_strings_table: bool = True
    nid_dirs: Sequence[str] = ()
    min_toc_confidence: float = 0.5
    verbose: bool = False

    # Relocation. A PRX must be relocated before anything downstream works;
    # a main executable has nothing to relocate and is unaffected either way.
    relocate: bool = True

    # NID harvesting from the target itself (see cellscope.ps3.nidharvest).
    harvest_nids: bool = True
    harvest_from_strings: bool = True
    nid_corpus: Optional[str] = None  # directory of other modules to cross-join

    # C prototypes for imports, by NID (see cellscope.ps3.prototypes).
    prototypes: bool = True
    prototype_dirs: Sequence[str] = ()

    # Game/engine-specific analyses run after code analysis, in order.
    # See cellscope.extensions for the protocol.
    extensions: Sequence[Extension] = ()


@dataclasses.dataclass
class Stage:
    name: str
    seconds: float
    detail: str = ""
    ok: bool = True


@dataclasses.dataclass
class ProgramMap:
    elf: ElfFile
    kind: str
    metadata: MetadataResult
    opd: OpdTable
    original_elf: Optional[ElfFile] = None  # pre-relocation image, when relocated
    relocations: Optional[RelocationResult] = None
    symbols: Optional[SymbolTable] = None
    nid_harvest: Optional[HarvestResult] = None
    toc_base: Optional[int] = None
    toc_source: str = ""
    toc_confidence: float = 0.0
    libraries: Optional[LibraryTables] = None
    syscalls: List[SyscallStub] = dataclasses.field(default_factory=list)
    analyzer: Optional[CodeAnalyzer] = None
    call_sites: Optional[CallSiteIndex] = None
    extensions: Dict[str, Any] = dataclasses.field(default_factory=dict)
    strings: Dict[int, str] = dataclasses.field(default_factory=dict)
    embedded_spu: List[Tuple[int, int]] = dataclasses.field(default_factory=list)
    stages: List[Stage] = dataclasses.field(default_factory=list)
    warnings: List[str] = dataclasses.field(default_factory=list)
    #: Parts of the analysis that stopped with an error (also in ``warnings``).
    failures: List[str] = dataclasses.field(default_factory=list)

    # -- convenience --------------------------------------------------------

    @property
    def entry_point(self) -> int:
        e = self.elf.header.e_entry
        code = self.opd.code_for(e) if self.opd else None
        return code or entry_code_outside_table(self.elf.address_space, e, self.opd) or e

    def image_to_load(self) -> Optional[bytes]:
        """The copy a disassembler should load instead of the file, or ``None``
        when the file is fine as it is: relocated, and with symbol values that
        are addresses."""
        fixed = with_absolute_symbols(self.elf)
        if fixed is not None:
            return fixed
        if self.relocations is not None and self.relocations.changed:
            return bytes(self.elf.data)
        return None

    def misplaced_in_ghidra(self) -> List[MisplacedSymbol]:
        """The symbols Ghidra puts at the wrong address when the file itself is
        loaded, and not the copy from :meth:`image_to_load`."""
        return misplaced_symbols(self.original_elf or self.elf)

    def labels_inside_functions(self) -> List[InnerLabel]:
        """The labels that Ghidra's auto-analysis takes for functions, when it runs
        before the functions they are in have their whole bodies."""
        if self.analyzer is None or self.symbols is None:
            return []
        return inner_labels(self.elf, self.symbols,
                            {a: fn.end for a, fn in self.analyzer.functions.items()})

    def ghidra_references(self) -> Set[Tuple[int, int, str]]:
        """Every reference ``apply_program_map`` adds, as (from, to, Ghidra's name for its
        type). Ghidra stores them as user-defined, like the ones a person makes, so
        whatever looks for a person's work has to know these. test_apply.py holds the two
        together."""
        from .analysis import ppc
        from .analysis.xrefs import REF_INDIRECT, REF_STRING, REF_TOC_SLOT

        out: Set[Tuple[int, int, str]] = set()
        if self.analyzer is None:
            return out
        for ref in self.analyzer.refs:
            if ref.kind in (REF_STRING, REF_TOC_SLOT, REF_INDIRECT):
                out.add((ref.frm, ref.to, "READ"))
        for fn in self.analyzer.functions.values():
            for sw in fn.switches:
                out.update((sw.addr, case, "COMPUTED_JUMP") for case in sw.cases)
            for site, target in fn.indirect_calls.items():
                tail = self.elf.address_space.try_u32(site) == ppc.BCTR
                out.add((site, target, "COMPUTED_CALL" if tail else "CALL_OVERRIDE_UNCONDITIONAL"))
        return out

    def function_names(self) -> Dict[int, str]:
        """Every name we can justify, keyed by code address."""
        out: Dict[int, str] = {}
        if self.libraries:
            for addr, sym in self.libraries.by_address().items():
                out[addr] = sym.label
        out.update(_ext_suggested_names(self.extensions))
        if self.analyzer:
            for addr, fn in self.analyzer.functions.items():
                if fn.name and addr not in out:
                    out[addr] = fn.name
        return out

    def toc_groups(self) -> List[Tuple[int, int, int]]:
        """``[(toc, descriptors, functions)]`` for every r2 value in use.

        Descriptor counts come from the descriptor table; function counts from
        the code analysis, which also covers functions with no descriptor.
        Largest group first.
        """
        desc: Dict[int, int] = dict(self.opd.toc_groups) if self.opd else {}
        funcs: Dict[int, int] = dict(self.analyzer.toc_groups()) if self.analyzer else {}
        tocs = set(desc) | set(funcs)
        rows = [(t, desc.get(t, 0), funcs.get(t, 0)) for t in tocs]
        return sorted(rows, key=lambda r: (-r[1], -r[2], r[0]))

    def report(self) -> str:
        lines: List[str] = [self.elf.describe(), ""]
        lines.append(f"kind            : {self.kind}")
        if self.relocations is not None:
            lines.append(f"relocations     : {self.relocations.summary()}")
        if self.symbols is not None and len(self.symbols):
            lines.append(
                f"symbols         : {len(self.symbols)} retained "
                f"({', '.join(self.symbols.sources)})"
            )
        if self.metadata.module_name:
            lines.append(f"module name     : {self.metadata.module_name}")
        if self.metadata.proc_param:
            lines.append(
                f"sdk version     : {self.metadata.proc_param.sdk_version_string} "
                f"(0x{self.metadata.proc_param.sdk_version:08X})"
            )
        lines.append(
            f"entry point     : 0x{self.entry_point:08X}"
            + (
                f"  (descriptor 0x{self.elf.header.e_entry:08X})"
                if self.entry_point != self.elf.header.e_entry
                else ""
            )
        )
        groups = self.toc_groups()
        if len(groups) > 1:
            lines.append(
                f"TOC groups (r2) : {len(groups)}, each function gets the r2 of its own "
                "descriptor or its callers"
            )
            for toc, descriptors, functions in groups:
                main = "  (main TOC)" if toc == self.toc_base else ""
                lines.append(
                    f"  0x{toc:08X}    : {descriptors} descriptors, {functions} functions{main}"
                )
        elif self.toc_base is not None:
            lines.append(
                f"TOC base (r2)   : 0x{self.toc_base:08X}  "
                f"[{self.toc_source}] confidence {self.toc_confidence:.0%}"
            )
        else:
            lines.append("TOC base (r2)   : NOT RESOLVED, so TOC-relative refs will be missing")
        lines.append(f".opd            : {len(self.opd)} descriptors via {self.opd.source}")
        if self.libraries:
            lines.append(
                f"libraries       : {len(self.libraries.imports)} imported, "
                f"{len(self.libraries.exports)} exported, "
                f"{len(self.libraries.symbols)} symbols "
                f"({sum(1 for s in self.libraries.symbols if s.name)} named)"
            )
        if self.nid_harvest is not None:
            h = self.nid_harvest
            lines.append(
                f"nid harvest     : {len(h.pairs)} pairs "
                f"({len(h.exact_pairs)} exact, {len(h.inferred_pairs)} inferred), "
                f"{len(h.unresolved)} still unknown"
            )
            if h.adopted_variant is not None:
                best, matched, total = h.variant_ranking[0]
                lines.append(
                    f"  hash variant  : {best.label}, reproduces {matched}/{total} "
                    f"harvested pairs ({best.note})"
                )
            elif h.variant_ranking:
                lines.append("  hash variant  : INCONCLUSIVE, see warnings")
        if self.libraries and any(s.prototype for s in self.libraries.symbols):
            funcs = [s for s in self.libraries.symbols if s.kind == "func"]
            typed = sum(1 for s in funcs if s.prototype)
            lines.append(f"prototypes      : {typed} of {len(funcs)} library functions typed")
        if self.syscalls:
            lines.append(f"syscalls        : {_syscall_summary(self.syscalls)}")
        if self.embedded_spu:
            total = sum(sz for _, sz in self.embedded_spu)
            lines.append(
                f"embedded SPU    : {len(self.embedded_spu)} images, {total / 1024:.0f} KiB total"
            )
        if self.analyzer:
            st = self.analyzer.stats()
            lines.append(
                f"code            : {st['functions']} functions, {st['refs']} refs "
                f"({st['string_refs']} string, {st['toc_refs']} TOC-slot, "
                f"{st['indirect_refs']} indirect)"
            )
            if st["switches"]:
                lines.append(
                    f"switch tables   : {st['switches']} recovered "
                    f"({st['switches_bounded']} with an exact count), "
                    f"{st['switch_cases']} cases"
                )
            if st["pointer_calls"]:
                lines.append(
                    f"pointer calls   : {st['pointer_calls']} resolved to their target"
                )
        lines.extend(_ext_report_lines(self.extensions))
        if self.stages:
            lines.append("")
            lines.append("timing:")
            for s in self.stages:
                mark = "" if s.ok else "  !!"
                lines.append(f"  {s.name:<12} {s.seconds:6.2f}s  {s.detail}{mark}")
        if self.warnings:
            lines.append("")
            lines.append("warnings:")
            for w in self.warnings[:30]:
                lines.append(f"  - {w}")
        return "\n".join(lines)


def analyze(data_or_path, options: Optional[Options] = None) -> ProgramMap:
    """Run the whole pipeline. Accepts a path or raw bytes."""
    opt = options or Options()
    stages: List[Stage] = []

    def stage(name: str):
        class _Timer:
            def __enter__(self_inner):
                self_inner.t0 = time.time()
                self_inner.detail = ""
                return self_inner

            def __exit__(self_inner, *exc):
                ok = exc[0] is None and not getattr(self_inner, "failed", False)
                stages.append(Stage(name, time.time() - self_inner.t0, self_inner.detail, ok))
                return False

        return _Timer()

    with stage("load") as st:
        elf = (
            ElfFile.from_path(data_or_path)
            if isinstance(data_or_path, str)
            else ElfFile(data_or_path)
        )
        kind = elf.classify()
        st.detail = f"{kind}, {len(elf.data) / 1024 / 1024:.1f} MiB"

    warnings: List[str] = []
    original_elf: Optional[ElfFile] = None
    reloc_result: Optional[RelocationResult] = None

    # Relocation must happen before anything reads a pointer out of the image.
    # On a PRX, every table entry, descriptor and materialized address is
    # unrelocated until this runs, so descriptor detection, the TOC base and the
    # import tables all fail without it.
    if opt.relocate and needs_relocation(elf):
        with stage("relocate") as st:
            original_elf = elf
            elf, reloc_result = relocate_file(elf)
            st.detail = reloc_result.summary()
            warnings.extend(reloc_result.warnings)
    elif needs_relocation(elf):
        warnings.append(
            "this image carries relocations but relocation was disabled; "
            "pointers read out of it will be wrong"
        )

    space = elf.address_space

    with stage("symbols") as st:
        symbol_table = parse_symbols(elf)
        st.detail = (
            f"{len(symbol_table)} symbols ({', '.join(symbol_table.sources)})"
            if len(symbol_table)
            else "none retained (stripped)"
        )
        warnings.extend(symbol_table.warnings)

    with stage("metadata") as st:
        metadata = parse_metadata(elf)
        st.detail = (
            f"proc_prx={'yes' if metadata.proc_prx else 'no'} "
            f"module_info={'yes' if metadata.module_info else 'no'}"
        )

    with stage("opd") as st:
        opd = find_opd_table(elf)
        st.detail = f"{len(opd)} descriptors ({opd.source})"
        warnings.extend(opd.warnings)

    toc_base, toc_source, toc_conf = resolve_toc_base(
        elf, opd, metadata.module_info.toc if metadata.module_info else None
    )
    if toc_base is not None and toc_conf < opt.min_toc_confidence:
        warnings.append(
            f"TOC base 0x{toc_base:08X} has low confidence ({toc_conf:.0%}, {toc_source}); "
            "TOC-relative references may be wrong. Verify before applying r2 in Ghidra"
        )

    pmap = ProgramMap(
        elf=elf,
        kind=kind,
        metadata=metadata,
        opd=opd,
        original_elf=original_elf,
        relocations=reloc_result,
        symbols=symbol_table,
        toc_base=toc_base,
        toc_source=toc_source,
        toc_confidence=toc_conf,
        stages=stages,
        warnings=warnings,
    )

    if reloc_result is not None and reloc_result.applied < reloc_result.total:
        pmap.failures.append("relocations: " + reloc_result.summary())

    nid_db = NidDatabase.load_default(opt.nid_dirs)
    with stage("libraries") as st:
        pmap.libraries = parse_libraries(
            space,
            metadata.libstub_range,
            metadata.libent_range,
            opd=opd,
            nid_resolver=nid_db.resolve,
        )
        named = sum(1 for s in pmap.libraries.symbols if s.name)
        st.detail = f"{len(pmap.libraries.symbols)} symbols, {named} named from {len(nid_db)} NIDs"
        warnings.extend(pmap.libraries.warnings[:10])

    if opt.harvest_nids and pmap.libraries and pmap.libraries.symbols:
        with stage("nid-harvest") as st:
            harvest = harvest_file(
                elf,
                tables=pmap.libraries,
                opd=opd,
                use_strings=opt.harvest_from_strings,
            )
            if opt.nid_corpus:
                corpus = harvest_corpus(opt.nid_corpus, use_strings=False)
                harvest.merge(corpus)
                if corpus.adopted_variant and not harvest.adopted_variant:
                    harvest.adopted_variant = corpus.adopted_variant
                    harvest.variant_ranking = corpus.variant_ranking
            if harvest.adopted_variant is not None:
                nid_db.variant = harvest.adopted_variant
            harvest.to_database(nid_db)
            added = apply_to_tables(pmap.libraries, nid_db)
            pmap.nid_harvest = harvest
            st.detail = (
                f"{len(harvest.pairs)} pairs harvested, {added} table entries named"
            )
            warnings.extend(harvest.warnings)

    if opt.prototypes and pmap.libraries and pmap.libraries.symbols:
        with stage("prototypes") as st:
            proto_db = PrototypeDatabase.load_default(opt.prototype_dirs)
            typed = _attach_prototypes(pmap.libraries, proto_db)
            funcs = sum(1 for s in pmap.libraries.symbols if s.kind == "func")
            st.detail = f"{typed} of {funcs} library functions typed from {len(proto_db)} prototypes"

    if kind != KIND_SPU:
        with stage("spu-scan") as st:
            pmap.embedded_spu = find_embedded_spu_elfs(elf.data)
            st.detail = f"{len(pmap.embedded_spu)} embedded SPU images"

    if opt.extract_strings_table:
        with stage("strings") as st:
            pmap.strings = extract_strings(space)
            st.detail = f"{len(pmap.strings)} strings"

    if not opt.analyze_code:
        # No code walk: syscalls by the straight-line rule only, as v0.6.1
        # still reported them without code analysis.
        with stage("syscalls") as st:
            pmap.syscalls = find_syscalls_in_space(space, SyscallTable.load_default())
            st.detail = _syscall_summary(pmap.syscalls) + " (no code analysis)"
        return pmap

    with stage("code") as st:
        # An entry descriptor away from the table still gives its function's r2.
        alone = entry_descriptor_outside_table(space, elf.header.e_entry, opd)

        def toc_of(code: int) -> Optional[int]:
            own = opd.toc_for_code(code)
            if own is None and alone is not None and alone.code == code:
                own = alone.toc or None  # 0: _start loads r2 itself
            return own

        analyzer = CodeAnalyzer(
            space, toc_base=toc_base, toc_of=toc_of if len(opd) or alone else None
        )
        analyzer.strings.update(pmap.strings)
        seeds: List[Tuple[int, str, str]] = []
        ep = pmap.entry_point
        if space.is_executable(ep):
            seeds.append((ep, "", "entry point"))
        for e in opd.entries:
            seeds.append((e.code, "", "opd"))
        if pmap.libraries:
            for addr, sym in pmap.libraries.by_address().items():
                seeds.append((addr, sym.label, "library table"))
        if symbol_table is not None:
            for sym in symbol_table.functions:
                # On ELFv1 a FUNC symbol usually names the descriptor, not the
                # code. Walking the descriptor as code made a bogus function
                # for every symbol in a PSL1GHT program (425 in one sample).
                code = opd.code_for(sym.value)
                if code:
                    seeds.append((code, sym.name, "symtab/opd"))
                elif space.is_executable(sym.value) and not opd.lookup(sym.value):
                    seeds.append((sym.value, sym.name, "symtab"))
        analyzer.analyze_from_seeds(seeds, max_functions=opt.max_functions)
        detail = f"{len(analyzer.functions)} from seeds"
        if opt.linear_sweep:
            found = analyzer.sweep_for_functions(max_functions=opt.max_functions)
            detail += f" + {found} from sweep"
            pruned = analyzer.prune_overlaps()
            if pruned:
                detail += f" - {pruned} overlapping"
        split = analyzer.split_overruns()
        settled = analyzer.settle_tocs()
        split += analyzer.split_overruns()
        if split:
            detail += f", {split} ended at the next function's start"
        if settled:
            detail += f", {settled} re-walked with their callers' r2"
            if analyzer.settled_new:
                detail += f" ({analyzer.settled_new} more functions reached that way)"
        if symbol_table is not None and len(symbol_table):
            named = apply_to_analyzer(symbol_table, analyzer, opd)
            detail += f", {named} named from symbols"
        pmap.analyzer = analyzer
        warnings.extend(analyzer.warnings)
        st.detail = detail

    with stage("syscalls") as st:
        pmap.syscalls = find_syscalls(analyzer, SyscallTable.load_default())
        wrappers = annotate_functions(pmap.syscalls, analyzer)
        st.detail = _syscall_summary(pmap.syscalls) + f", {wrappers} wrappers named"

    with stage("callsites") as st:
        scanner = CallSiteScanner(space, analyzer, toc_base=toc_base, opd=opd)
        pmap.call_sites = scanner.scan()
        st.detail = f"{len(pmap.call_sites.sites)} call sites"

    for ext in opt.extensions:
        with stage(f"ext:{ext.name}") as st:
            # One broken extension must never cost the user the core analysis,
            # or the other extensions: report the error and carry on.
            try:
                result = ext.run(pmap, opt)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"extension {ext.name} failed: {type(exc).__name__}: {exc}")
                st.detail = f"FAILED: {type(exc).__name__}: {exc}"
                st.failed = True
                pmap.failures.append(f"extension {ext.name}: {type(exc).__name__}: {exc}")
                continue
            if result is not None:
                pmap.extensions[ext.name] = result
                warnings.extend(getattr(result, "warnings", None) or [])
                lines = getattr(result, "report_lines", None)
                st.detail = (lines() or [""])[0] if callable(lines) else "done"
            else:
                st.detail = "no result"

    return pmap


def _syscall_summary(sites: List[SyscallStub]) -> str:
    """``453 sc sites in 120 functions, 440 numbered (300 named), 13 unknown``."""
    funcs = {s.function for s in sites}
    numbered = sum(1 for s in sites if s.number is not None)
    named = sum(1 for s in sites if s.name)
    return (
        f"{len(sites)} sc sites in {len(funcs)} functions, {numbered} numbered "
        f"({named} named), {len(sites) - numbered} unknown"
    )
