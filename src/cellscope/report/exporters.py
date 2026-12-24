"""Exporters: JSON, symbol lists, C headers, Markdown.

The JSON document is the interchange format between the analysis core and every
consumer: the Ghidra adapter, a diff against another build, your own scripts.
It deliberately contains addresses as hex strings so it stays readable in a
diff tool, which matters when you are comparing two patch versions by eye.
"""

from __future__ import annotations

import json
from typing import Dict, Iterable, List, Optional, Sequence

from ..pipeline import ProgramMap


def program_to_dict(pm: ProgramMap, include_strings: bool = False) -> Dict:
    doc: Dict = {
        "format": "cellscope/1",
        "file": {
            "path": pm.elf.path,
            "size": len(pm.elf.data),
            "kind": pm.kind,
            "class": "ELF64" if pm.elf.is64 else "ELF32",
            "endian": "big" if pm.elf.big_endian else "little",
            "machine": pm.elf.header.machine_name,
            "type": pm.elf.header.type_name,
            "entry_descriptor": f"0x{pm.elf.header.e_entry:08X}",
            "entry_code": f"0x{pm.entry_point:08X}",
        },
        "segments": [
            {
                "index": p.index,
                "type": p.type_name,
                "flags": p.flag_string,
                "vaddr": f"0x{p.p_vaddr:08X}",
                "memsz": p.p_memsz,
                "offset": p.p_offset,
                "filesz": p.p_filesz,
            }
            for p in pm.elf.program_headers
        ],
        "toc": {
            "base": f"0x{pm.toc_base:08X}" if pm.toc_base is not None else None,
            "source": pm.toc_source,
            "confidence": round(pm.toc_confidence, 3),
            "groups": [
                {"toc": f"0x{t:08X}", "descriptors": d, "functions": n}
                for t, d, n in pm.toc_groups()
            ],
        },
        "opd": {
            "source": pm.opd.source,
            "entry_size": pm.opd.entry_size,
            "count": len(pm.opd),
            "range": f"0x{pm.opd.start:08X}-0x{pm.opd.end:08X}",
        },
        "warnings": pm.warnings,
        "timing": [{"stage": s.name, "seconds": round(s.seconds, 3), "detail": s.detail}
                   for s in pm.stages],
    }

    md = pm.metadata
    doc["metadata"] = {
        "module_name": md.module_name,
        "libent_range": [f"0x{a:08X}" for a in md.libent_range],
        "libstub_range": [f"0x{a:08X}" for a in md.libstub_range],
        "sdk_version": md.proc_param.sdk_version_string if md.proc_param else None,
        "diagnostics": [str(c) for c in md.diagnostics[:20]],
    }

    if pm.libraries:
        doc["libraries"] = {
            "imports": [
                {
                    "name": h.name,
                    "addr": f"0x{h.addr:08X}",
                    "functions": h.num_func,
                    "variables": h.num_var,
                    "attributes": h.attribute_names,
                }
                for h in pm.libraries.imports
            ],
            "exports": [
                {
                    "name": h.name,
                    "addr": f"0x{h.addr:08X}",
                    "functions": h.num_func,
                    "attributes": h.attribute_names,
                }
                for h in pm.libraries.exports
            ],
        }
        doc["symbols"] = [
            {
                "name": s.display_name,
                "library": s.library,
                "nid": f"0x{s.nid:08X}",
                "kind": s.kind,
                "import": s.is_import,
                "code": f"0x{s.code_addr:08X}" if s.code_addr else None,
                "slot": f"0x{s.table_addr:08X}",
                "resolved": s.resolved_from,
            }
            for s in pm.libraries.symbols
        ]

    if pm.relocations is not None:
        doc["relocations"] = {
            "summary": pm.relocations.summary(),
            "applied": pm.relocations.applied,
            "total": pm.relocations.total,
            "coverage": round(pm.relocations.coverage, 3),
            "by_type": pm.relocations.by_type,
            "unsupported": {str(k): v for k, v in pm.relocations.unsupported.items()},
            "sources": pm.relocations.sources,
        }

    if pm.symbols is not None and len(pm.symbols):
        doc["elf_symbols"] = {
            "count": len(pm.symbols),
            "sources": pm.symbols.sources,
            "functions": [
                {"addr": f"0x{s.value:08X}", "name": s.name, "size": s.size}
                for s in pm.symbols.functions
            ][:5000],
        }

    if pm.nid_harvest is not None:
        h = pm.nid_harvest
        doc["nid_harvest"] = {
            "summary": h.summary(),
            "exact": len(h.exact_pairs),
            "inferred": len(h.inferred_pairs),
            "unresolved": len(h.unresolved),
            "adopted_variant": h.adopted_variant.label if h.adopted_variant else None,
            "variant_ranking": [
                {"variant": v.label, "matched": m, "total": t} for v, m, t in h.variant_ranking
            ],
            "pairs": [
                {
                    "nid": f"0x{p.nid:08X}",
                    "name": p.name,
                    "library": p.library,
                    "source": p.source,
                    "exact": p.exact,
                }
                for p in h.pairs
            ],
        }

    if pm.syscalls:
        doc["syscalls"] = [
            {
                "addr": f"0x{s.addr:08X}",
                "number": s.number,
                "name": s.display_name,
                "function": f"0x{s.function:08X}" if s.function is not None else None,
            }
            for s in pm.syscalls
        ]

    if pm.embedded_spu:
        doc["embedded_spu"] = [
            {"offset": f"0x{o:X}", "size": sz} for o, sz in pm.embedded_spu
        ]

    if pm.analyzer:
        doc["stats"] = pm.analyzer.stats()
        doc["functions"] = [
            {
                "addr": f"0x{f.start:08X}",
                "end": f"0x{f.end:08X}",
                "name": f.display_name,
                "insns": f.insn_count,
                "calls": len(f.calls),
                "callers": len(f.callers),
                "strings": [s for _, s in f.string_refs[:6]],
                "source": f.source,
                "syscall": f.syscall,
                # r2 on entry, and where it came from: "descriptor",
                # "caller" or "default" (the main TOC).
                "toc": f"0x{f.toc:08X}" if f.toc is not None else None,
                "toc_from": f.toc_from or None,
            }
            for f in sorted(pm.analyzer.functions.values(), key=lambda f: f.start)
        ]

    for name, result in pm.extensions.items():
        to_dict = getattr(result, "to_dict", None)
        if callable(to_dict):
            doc.setdefault("extensions", {})[name] = to_dict()

    if include_strings:
        doc["strings"] = {f"0x{a:08X}": s for a, s in sorted(pm.strings.items())}

    return doc


def write_json(pm: ProgramMap, path: str, include_strings: bool = False) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(program_to_dict(pm, include_strings), fh, indent=1)


def write_symbols(pm: ProgramMap, path: str) -> int:
    """A plain ``0xADDRESS name`` list: the format the Ghidra adapter imports."""
    names = pm.function_names()
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# cellscope symbol export: <address> <name>\n")
        if pm.toc_base is not None:
            fh.write(f"# TOC_BASE 0x{pm.toc_base:08X} ({pm.toc_confidence:.0%} confidence)\n")
            # Functions in another TOC group: their own r2 over their own body.
            if pm.analyzer:
                for fn in sorted(pm.analyzer.functions.values(), key=lambda f: f.start):
                    if fn.toc is not None and fn.toc != pm.toc_base and fn.end > fn.start:
                        fh.write(f"# TOC_RANGE 0x{fn.start:08X} 0x{fn.end - 4:08X} 0x{fn.toc:08X}\n")
        # What Ghidra's loader put at the wrong address (a PRX from Sony's linker).
        # o: a variable, g: global, n / e: a symbol of that name / a global one
        # really is at the old address.
        for s in sorted(pm.misplaced_in_ghidra(), key=lambda s: (not s.is_object, not s.is_global)):
            flags = "".join(c for c, on in (("o", s.is_object), ("g", s.is_global),
                                            ("n", s.name_belongs_there),
                                            ("e", s.global_belongs_there)) if on) or "-"
            fh.write(f"# MISPLACED 0x{s.was:08X} 0x{s.address:08X} {s.size} {flags} {s.name}\n")
        # Start and end of each function named below, and of those with a global label
        # inside, which Ghidra's auto-analysis would cut into pieces.
        if pm.analyzer:
            cut = {x.start for x in pm.labels_inside_functions()}
            pieces = []
            for start, fn in sorted(pm.analyzer.functions.items()):
                if (start in names or start in cut) and fn.end > start:
                    fh.write(f"# BODY 0x{start:08X} 0x{fn.end:08X}\n")
                    # The two kinds that auto-analysis cuts: a global label inside, and a
                    # first instruction that branches to the next one.
                    if start in cut or pm.elf.address_space.try_u32(start) == 0x48000004:
                        pieces.append((start, fn.end))
            # The references PS3_Analyze.py adds there. Ghidra keeps them as if you had
            # made them, and the script leaves a piece alone that has one of yours.
            if pieces:
                for frm, to, kind in sorted(pm.ghidra_references()):
                    if any(a <= frm < b or a <= to < b for a, b in pieces):
                        fh.write(f"# REFERENCE 0x{frm:08X} 0x{to:08X} {kind}\n")
        for addr in sorted(names):
            fh.write(f"0x{addr:08X} {names[addr]}\n")
    return len(names)


def write_markdown(pm: ProgramMap, path: str) -> None:
    lines: List[str] = [f"# {pm.elf.path or 'image'}, cellscope map", ""]
    lines.append("```")
    lines.append(pm.report())
    lines.append("```")

    for name, result in pm.extensions.items():
        md = getattr(result, "markdown_lines", None)
        if callable(md):
            lines += ["", f"## {name}", ""] + list(md())

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
