"""Command line interface.

The headless path. Everything the Ghidra scripts do is available here, which
means a broken Ghidra Python install never blocks you: run the analysis on the
command line, export symbols, and import them with the Jython-safe script.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import Options, __version__, analyze
from .errors import EncryptedFileError, CellScopeError


def _cmd_analyze(args) -> int:
    from .extensions import load_extension

    opts = Options(
        analyze_code=not args.no_code,
        linear_sweep=not args.no_sweep,
        max_functions=args.max_functions,
        nid_dirs=args.nids or (),
        relocate=not args.no_reloc,
        harvest_nids=not args.no_harvest,
        nid_corpus=args.nid_corpus,
        extensions=[load_extension(spec) for spec in (args.ext or ())])
    pm = analyze(args.file, opts)
    print(pm.report())

    image = pm.image_to_load() if args.write_relocated else None
    if image is not None:
        with open(args.write_relocated, "wb") as fh:
            fh.write(image)
        print(f"\nwrote {args.write_relocated} (relocated image: load THIS in Ghidra)")
    if args.write_nids and pm.nid_harvest is not None:
        pm.nid_harvest.save_json(args.write_nids)
        print(f"wrote {args.write_nids} ({len(pm.nid_harvest.pairs)} harvested NIDs)")

    from .report.exporters import write_json, write_markdown, write_symbols

    if args.json:
        write_json(pm, args.json, include_strings=args.include_strings)
        print(f"\nwrote {args.json}")
    if args.symbols:
        n = write_symbols(pm, args.symbols)
        print(f"wrote {args.symbols} ({n} symbols)")
    if args.markdown:
        write_markdown(pm, args.markdown)
        print(f"wrote {args.markdown}")
    return 0


def _cmd_sig(args) -> int:
    from .analysis.sigs import ExecutableSearchSpace, batch, emit_c_header, verify_signature
    from .elf.elffile import ElfFile

    elf = ElfFile.from_path(args.file)
    space = elf.address_space

    targets = []
    for spec in args.address:
        if "=" in spec:
            name, addr = spec.split("=", 1)
        else:
            name, addr = "", spec
        targets.append((int(addr, 0), name))
    if args.from_symbols:
        with open(args.from_symbols, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2:
                    targets.append((int(parts[0], 0), parts[1]))

    if not targets:
        print("no targets; pass addresses or --from-symbols", file=sys.stderr)
        return 2

    sigs, failures = batch(space, targets, max_instructions=args.max_insns)
    search = ExecutableSearchSpace(space)
    for s in sigs:
        ok, detail = verify_signature(s, space, search)
        s.notes.append(("verified: " if ok else "VERIFY FAILED: ") + detail)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([s.to_dict() for s in sigs], fh, indent=1)
        print(f"wrote {args.json}")
    if args.header:
        with open(args.header, "w", encoding="utf-8") as fh:
            fh.write(emit_c_header(sigs))
        print(f"wrote {args.header}")
    if not args.json and not args.header:
        for s in sigs:
            print(s.to_c())
            for n in s.notes:
                print(f"// {n}")
            print()
    for name, reason in failures:
        print(f"FAILED {name}: {reason}", file=sys.stderr)
    return 0 if sigs else 1


def _cmd_diff(args) -> int:
    from .analysis.diff import diff, port_names

    opts = Options(linear_sweep=not args.no_sweep)
    print(f"analyzing {args.old} ...")
    old = analyze(args.old, opts)
    print(f"analyzing {args.new} ...")
    new = analyze(args.new, opts)

    if args.symbols:
        applied = 0
        with open(args.symbols, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                parts = line.split(None, 1)
                if len(parts) == 2:
                    fn = old.analyzer.functions.get(int(parts[0], 0))
                    if fn is not None:
                        fn.name = parts[1]
                        applied += 1
        print(f"loaded {applied} names into the old build")

    result = diff(old.elf.address_space, old.analyzer, new.elf.address_space, new.analyzer)
    print(result.summary())
    ported = port_names(result, new.analyzer)
    print(f"ported {ported} names forward")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "summary": result.summary(),
                    "matches": [
                        {
                            "old": f"0x{m.old:08X}",
                            "new": f"0x{m.new:08X}",
                            "name": m.name,
                            "method": m.method,
                            "confidence": round(m.confidence, 3),
                            "changed": m.changed,
                            "detail": m.detail,
                        }
                        for m in result.matches
                    ],
                    "removed": [f"0x{a:08X}" for a in result.removed],
                    "added": [f"0x{a:08X}" for a in result.added],
                },
                fh,
                indent=1)
        print(f"wrote {args.out}")
    if args.port_symbols:
        from .report.exporters import write_symbols

        n = write_symbols(new, args.port_symbols)
        print(f"wrote {args.port_symbols} ({n} symbols for the new build)")
    return 0


def _cmd_strings(args) -> int:
    from .analysis.xrefs import extract_strings
    from .elf.elffile import ElfFile

    elf = ElfFile.from_path(args.file)
    table = extract_strings(elf.address_space, min_len=args.min_len)
    needle = args.grep.lower() if args.grep else None
    for addr in sorted(table):
        s = table[addr]
        if needle and needle not in s.lower():
            continue
        print(f"0x{addr:08X}  {s}")
    return 0


def _cmd_xref(args) -> int:
    opts = Options()
    pm = analyze(args.file, opts)
    an = pm.analyzer
    if an is None:
        print("code analysis did not run", file=sys.stderr)
        return 1
    if args.string:
        fns = an.functions_referencing_string(args.string, exact=args.exact)
        print(f"{len(fns)} function(s) reference a string containing {args.string!r}:")
        for fn in fns:
            hits = [s for _, s in fn.string_refs if args.string in s][:3]
            print(f"  0x{fn.start:08X} {fn.display_name:<24} insns={fn.insn_count:<5} "
                  f"callers={len(fn.callers):<4} {hits}")
    if args.address is not None:
        addr = int(args.address, 0)
        refs = an.refs_to_address(addr)
        print(f"{len(refs)} reference(s) to 0x{addr:08X}:")
        for r in refs[:200]:
            fn = an.functions.get(r.func)
            print(f"  from 0x{r.frm:08X} ({r.kind}) in {fn.display_name if fn else '?'}")
    return 0


def _cmd_nids(args) -> int:
    from .ps3.nid import NidDatabase, nid_for_name, resolve_by_wordlist
    from .ps3.nidharvest import harvest_corpus, harvest_path

    if args.harvest or args.harvest_dir:
        if args.harvest:
            result = harvest_path(args.harvest, use_strings=not args.no_strings)
        else:
            def progress(path, res):
                print(f"  {os.path.basename(path):<40} {len(res.pairs):5d} pairs")

            # Only the folder's own name: the full path would put the user's
            # home directory into any output they paste into an issue.
            print(f"harvesting {os.path.basename(os.path.normpath(args.harvest_dir))} ...")
            result = harvest_corpus(
                args.harvest_dir, use_strings=not args.no_strings, on_file=progress
            )
        print()
        print(result.summary())
        if args.show:
            print()
            for p in result.pairs[: args.show]:
                print(f"  {p}")
        if args.out:
            result.save_json(args.out)
            print(f"\nwrote {args.out}")
            print("Load it on the next run with --nids <dir containing that file>.")
        elif not args.show:
            print("\n(pass --out db.json to save, or --show N to print pairs)")
        return 0

    db = NidDatabase.load_default(args.dir or ())
    print(f"database: {len(db)} NIDs from {len(db.sources)} source(s)")
    for s in db.sources:
        print(f"  {s}")
    matched, checked, bad = db.verify_algorithm()
    if checked:
        print(f"hash self-check: {matched}/{checked} externally-sourced pairs reproduce")
        for b in bad:
            print(f"  mismatch: {b}")
        if matched == 0 and checked > 5:
            print("  -> the suffix constant does not match this database's dialect;")
            print("     brute-force resolution will not work until it is corrected.")
    else:
        print(
            "hash self-check: skipped, because every loaded entry had its NID computed by us,\n"
            "  so checking it would prove nothing. Load a table with explicit\n"
            "  `0xNID name` pairs, or use --resolve against a real binary, which\n"
            "  validates the algorithm empirically."
        )
    if args.name:
        for n in args.name:
            print(f"0x{nid_for_name(n):08X}  {n}")
    if args.resolve:
        pm = analyze(args.resolve, Options(analyze_code=False))
        syms = pm.libraries.symbols if pm.libraries else []
        unknown = [s.nid for s in syms if not s.name]
        known = len(syms) - len(unknown)
        print(f"{args.resolve}: {len(syms)} NIDs, {known} resolved, {len(unknown)} unresolved")
        if known:
            print(
                "  -> a nonzero hit rate against a real binary is the empirical proof\n"
                "     that the hash suffix and database are correct."
            )
        if args.wordlist:
            words: List[str] = []
            for path in args.wordlist:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    words.extend(w.strip() for w in fh)
            found = resolve_by_wordlist(unknown, words)
            print(f"resolved {len(found)} more from the wordlist:")
            for nid, name in sorted(found.items()):
                print(f"  0x{nid:08X}  {name}")
    return 0


def _cmd_relocs(args) -> int:
    from .elf.elffile import ElfFile
    from .elf.symbols import with_absolute_symbols
    from .ps3.relocs import (
        apply_relocations,
        needs_relocation,
        parse_elf_relocations,
        parse_sce_relocations)

    elf = ElfFile.from_path(args.file)
    print(elf.describe())
    print()
    if not needs_relocation(elf):
        print(
            "no relocations in this image.\n"
            "That is normal and correct for a main executable (EBOOT): it is "
            "already linked at a fixed base, and PS3 has no ASLR."
        )
        return 0

    sce = parse_sce_relocations(elf)
    std = parse_elf_relocations(elf)
    print(f"SCE PPURELA entries : {len(sce)}")
    print(f"standard RELA       : {len(std)}")

    result = apply_relocations(elf, sce or std)
    print(f"\n{result.summary()}")
    for w in result.warnings:
        print(f"  ! {w}")

    if args.show:
        print("\nfirst relocations:")
        for rel in (sce or std)[: args.show]:
            print(f"  0x{rel.where:010X}  {rel.type_name:<14} -> 0x{rel.value:X}")

    if args.out:
        with open(args.out, "wb") as fh:
            fh.write(with_absolute_symbols(ElfFile(result.data)) or result.data)
        print(
            f"\nwrote {args.out}\n"
            "Load this relocated image in Ghidra instead of the original .sprx. "
            "Ghidra cannot apply SCE PPU relocations itself, which is why PRX "
            "analysis normally produces nothing but unmapped pointers."
        )
    return 0


def _cmd_symbols(args) -> int:
    from .elf.elffile import ElfFile
    from .elf.symbols import parse_symbols

    elf = ElfFile.from_path(args.file)
    table = parse_symbols(elf)
    if not len(table):
        print(
            "no symbols retained in this file (stripped).\n"
            "Try `cellscope nids --harvest-dir` over a folder of related modules. One "
            "unstripped module names NIDs for every stripped one that imports them."
        )
        return 0
    print(f"{len(table)} symbols from {', '.join(table.sources)}\n")
    for sym in sorted(table.symbols, key=lambda s: (s.value, s.name)):
        if args.functions_only and not sym.is_function:
            continue
        if not sym.name:
            continue
        print(f"0x{sym.value:010X}  {sym.type_name:<8} {sym.bind_name:<7} {sym.name}")
    return 0


def _cmd_struct(args) -> int:
    from .analysis.structs import emit_c_header
    from .analysis.structs import parse_seed_spec

    seeds = {}
    for spec in args.seed:
        name, pairs = parse_seed_spec(spec)
        seeds.setdefault(name, []).extend(pairs)

    pm = analyze(args.file, Options(harvest_nids=False))
    from .analysis.structs import StructRecoverer

    # A seed that is not a function start silently recovers nothing, which is a
    # miserable way to find out you mistyped an address.
    bad = False
    for name, pairs in seeds.items():
        for addr, reg in pairs:
            if addr in pm.analyzer.functions:
                continue
            bad = True
            containing = pm.analyzer.function_containing(addr)
            if containing is not None:
                print(
                    f"error: 0x{addr:X} is inside {containing.display_name} but is not its "
                    f"entry point: seed 0x{containing.start:X} instead",
                    file=sys.stderr)
            else:
                print(
                    f"error: no analyzed function at 0x{addr:X} "
                    f"({'not executable' if not pm.elf.address_space.is_executable(addr) else 'not discovered'})",
                    file=sys.stderr)
    if bad:
        return 2

    rec = StructRecoverer(pm.elf.address_space, pm.analyzer, max_depth=args.depth)
    layouts = [rec.recover(name, pairs) for name, pairs in seeds.items()]
    for layout in layouts:
        print(layout.to_c())
        print()
        for w in layout.warnings:
            print(f"  ! {w}")
    if args.header:
        with open(args.header, "w", encoding="utf-8") as fh:
            fh.write(emit_c_header(layouts))
        print(f"wrote {args.header}")
    return 0


def _cmd_spu(args) -> int:
    from .elf.elffile import find_embedded_spu_elfs

    with open(args.file, "rb") as fh:
        data = fh.read()
    found = find_embedded_spu_elfs(data)
    print(f"{len(found)} embedded SPU image(s)")
    for i, (off, size) in enumerate(found):
        print(f"  [{i:3d}] offset 0x{off:08X}  size 0x{size:X} ({size / 1024:.1f} KiB)")
        if args.extract:
            os.makedirs(args.extract, exist_ok=True)
            out = os.path.join(args.extract, f"spu_{off:08X}.elf")
            with open(out, "wb") as fh:
                fh.write(data[off : off + size])
            print(f"        -> {out}")
    return 0


#: ghidra-import's exit codes. Argparse gives 2 for bad arguments too.
IMPORT_OK, IMPORT_INCOMPLETE, IMPORT_NOT_DONE = 0, 1, 2

_IMPORT_EXIT_CODES = """\
exit codes:
  0  finished, and every part of the import worked
  1  finished and saved, but some parts failed: the summary at the end lists them
     (0 with --allow-errors)
  2  not done: bad arguments, a missing file, no Ghidra, a file it cannot
     import, or it had to stop before the project was saved
"""


def _cmd_ghidra_import(args) -> int:
    from .extensions import load_extension
    from .ghidra import importer

    try:
        opts = Options(
            linear_sweep=not args.no_sweep,
            nid_dirs=args.nids or (),
            extensions=[load_extension(spec) for spec in (args.ext or ())])
    except Exception as exc:  # whatever the extension's own file raises
        print(f"error: --ext: {type(exc).__name__}: {exc}", file=sys.stderr)
        return IMPORT_NOT_DONE
    try:
        res = importer.ghidra_import(
            args.file,
            ghidra_dir=args.ghidra,
            project_dir=args.project,
            project_name=args.project_name,
            options=opts,
            auto_analyze=not args.no_analysis,
            overwrite=args.overwrite,
            clean_conflicting_data=args.clean_conflicting_data,
        )
    except CellScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return IMPORT_NOT_DONE
    except OSError:
        raise  # main() words these, and returns 2
    except Exception as exc:  # Ghidra's own errors arrive as Java exceptions
        import traceback

        traceback.print_exc()
        print(f"error: the import stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        return IMPORT_NOT_DONE
    print()
    print(f"done: {res.program_path} in Ghidra project "
          f"{os.path.join(res.project_dir, res.project_name)}")
    print("open it in Ghidra with File > Open Project, then double-click the program.")
    if not res.failures:
        return IMPORT_OK
    n = len(res.failures)
    print(f"\nfailed: {n} {'part' if n == 1 else 'parts'} of the import. Everything else is in the project.")
    for failure in res.failures:
        print(f"  {failure}")
    return IMPORT_OK if args.allow_errors else IMPORT_INCOMPLETE


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cellscope", description="PS3 PPU/SPU binary analysis")
    p.add_argument("--version", action="version", version=f"cellscope {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="full analysis of a decrypted ELF")
    a.add_argument("file", help="the decrypted ELF, PRX, or SPRX to analyze")
    a.add_argument("--json", help="write the full map as JSON")
    a.add_argument("--symbols", help="write a symbol list for PS3_ImportSymbols.py")
    a.add_argument("--markdown", help="write a human-readable report")
    a.add_argument("--include-strings", action="store_true",
                   help="include every string in the --json output (large)")
    a.add_argument("--no-code", action="store_true", help="metadata only, skip code analysis")
    a.add_argument("--no-sweep", action="store_true", help="skip the linear function sweep")
    a.add_argument("--max-functions", type=int, default=0,
                   help="stop after discovering this many functions (default 0, no limit)")
    a.add_argument("--nids", action="append", help="extra NID database directory")
    a.add_argument("--no-reloc", action="store_true", help="do not apply relocations")
    a.add_argument("--no-harvest", action="store_true", help="do not harvest NIDs from the target")
    a.add_argument("--nid-corpus", help="directory of other modules to cross-join NIDs with")
    a.add_argument("--write-relocated", metavar="OUT.elf",
                   help="save the relocated image (load THIS in Ghidra for a PRX)")
    a.add_argument("--write-nids", metavar="OUT.json", help="save harvested NID pairs")
    a.add_argument("--ext", action="append", metavar="SPEC",
                   help="run an extension, given as FILE.py:OBJECT or MODULE:OBJECT; "
                        "repeat to run several (see docs/EXTENSIONS.md)")
    a.set_defaults(func=_cmd_analyze)

    s = sub.add_parser("sig", help="generate masked signatures")
    s.add_argument("file", help="the decrypted ELF, PRX, or SPRX the functions live in")
    s.add_argument("address", nargs="*", help="ADDR or NAME=ADDR")
    s.add_argument("--from-symbols", help="read `ADDR NAME` lines from a file")
    s.add_argument("--header", help="write a C header")
    s.add_argument("--json", help="write JSON")
    s.add_argument("--max-insns", type=int, default=40,
                   help="longest signature to try, in instructions (default 40)")
    s.set_defaults(func=_cmd_sig)

    d = sub.add_parser("diff", help="match functions between two builds")
    d.add_argument("old", help="the older build, whose names you already have")
    d.add_argument("new", help="the newer build to match against")
    d.add_argument("--symbols", help="names you already have for the OLD build")
    d.add_argument("--out", help="write the diff as JSON")
    d.add_argument("--port-symbols", help="write ported names for the NEW build")
    d.add_argument("--no-sweep", action="store_true",
                   help="skip the linear function sweep (faster, finds fewer functions)")
    d.set_defaults(func=_cmd_diff)

    st = sub.add_parser("strings", help="dump strings with addresses")
    st.add_argument("file", help="the ELF, PRX, or SPRX to read strings from")
    st.add_argument("--grep", help="only show strings containing this text (not case-sensitive)")
    st.add_argument("--min-len", type=int, default=4,
                    help="shortest string to report, in characters (default 4)")
    st.set_defaults(func=_cmd_strings)

    x = sub.add_parser("xref", help="find what references a string or address")
    x.add_argument("file", help="the decrypted ELF, PRX, or SPRX to search")
    x.add_argument("--string", help="find the functions that use a string containing this text")
    x.add_argument("--exact", action="store_true",
                   help="with --string, match the whole string instead of part of it")
    x.add_argument("--address", help="find what references this address (hex, e.g. 0x10174)")
    x.set_defaults(func=_cmd_xref)

    n = sub.add_parser("nids", help="harvest / inspect / verify / brute-force NIDs")
    n.add_argument("--dir", action="append", help="extra NID database directory")
    n.add_argument("--name", action="append", help="compute the NID for a name")
    n.add_argument("--resolve", help="list unresolved NIDs in this ELF")
    n.add_argument("--wordlist", action="append", help="candidate names to try")
    n.add_argument("--harvest", metavar="FILE", help="extract NID<->name pairs from one module")
    n.add_argument("--harvest-dir", metavar="DIR",
                   help="harvest a directory of modules and cross-join them")
    n.add_argument("--no-strings", action="store_true",
                   help="skip the own-strings brute force (exact sources only)")
    n.add_argument("--show", type=int, metavar="N", help="print the first N harvested pairs")
    n.add_argument("--out", metavar="db.json", help="write the harvested database")
    n.set_defaults(func=_cmd_nids)

    rl = sub.add_parser("relocs", help="inspect and apply relocations (PRX/SPRX)")
    rl.add_argument("file", help="the PRX or SPRX whose relocations to inspect or apply")
    rl.add_argument("--out", metavar="OUT.elf", help="write the relocated image")
    rl.add_argument("--show", type=int, default=0, metavar="N", help="print the first N entries")
    rl.set_defaults(func=_cmd_relocs)

    sy = sub.add_parser("symbols", help="dump any retained ELF symbols")
    sy.add_argument("file", help="the ELF, PRX, or SPRX to read symbols from")
    sy.add_argument("--functions-only", action="store_true",
                    help="list only function symbols, not data")
    sy.set_defaults(func=_cmd_symbols)

    stc = sub.add_parser("struct", help="recover a struct layout from seeds")
    stc.add_argument("file", help="the decrypted ELF, PRX, or SPRX the seed functions live in")
    stc.add_argument("seed", nargs="+", metavar="NAME=ADDR[:rN]",
                     help="e.g. player_s=0x812340:r3")
    stc.add_argument("--depth", type=int, default=2,
                     help="how many call levels to follow the pointer into (default 2)")
    stc.add_argument("--header", metavar="OUT.h", help="also write the recovered structs as a C header")
    stc.set_defaults(func=_cmd_struct)

    gi = sub.add_parser(
        "ghidra-import", allow_abbrev=False,
        help="make a Ghidra project from a decrypted ELF or PRX in one step (needs PyGhidra)",
        epilog=_IMPORT_EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    gi.add_argument("file", help="the decrypted ELF, PRX, or SPRX to import")
    gi.add_argument("--ghidra", metavar="DIR",
                    help="your Ghidra folder (default: the GHIDRA_INSTALL_DIR variable)")
    gi.add_argument("--project", metavar="DIR",
                    help="folder for the Ghidra project (default: next to the file)")
    gi.add_argument("--project-name", metavar="NAME",
                    help="project name (default: the file name plus _cellscope)")
    gi.add_argument("--overwrite", action="store_true",
                    help="replace the program if the project already has it")
    gi.add_argument("--clean-conflicting-data", action="store_true",
                    help="delete matching undefined data at misplaced PRX symbols, even if user-created")
    gi.add_argument("--no-analysis", action="store_true",
                    help="skip Ghidra's own auto-analysis (faster, less complete)")
    gi.add_argument("--allow-errors", action="store_true",
                    help="exit with code 0 even when parts of the import failed (they are still listed)")
    gi.add_argument("--no-sweep", action="store_true", help="skip the linear function sweep")
    gi.add_argument("--nids", action="append", help="extra NID database directory")
    gi.add_argument("--ext", action="append", metavar="SPEC",
                    help="run an extension, given as FILE.py:OBJECT or MODULE:OBJECT")
    gi.set_defaults(func=_cmd_ghidra_import)

    sp = sub.add_parser("spu", help="find/extract embedded SPU images")
    sp.add_argument("file", help="the PPU binary to search for embedded SPU images")
    sp.add_argument("--extract", help="directory to write extracted images to")
    sp.set_defaults(func=_cmd_spu)

    return p


def _never_crash_on_output() -> None:
    """Keep printing when the output encoding cannot hold a character.

    On Windows, output redirected to a file uses the locale code page (usually
    cp1252), not UTF-8. A symbol name from a binary can hold a character that
    code page lacks, and a strict stream would then end the command with
    UnicodeEncodeError. Escape such characters instead.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass  # not a TextIOWrapper (a test's StringIO, say): nothing to do


def _explain(exc: OSError) -> str:
    """What the system refused, and for which file."""
    name = exc.filename
    if name is None:
        return str(exc) or type(exc).__name__
    # Windows reports opening a folder as PermissionError, not IsADirectoryError.
    if isinstance(exc, (IsADirectoryError, PermissionError)) and os.path.isdir(name):
        return f"expected a file but got a folder: {name}"
    if isinstance(exc, FileNotFoundError):
        return f"file not found: {name}"
    if isinstance(exc, PermissionError):
        return f"permission denied: {name}"
    return f"{exc.strerror or type(exc).__name__}: {name}"


def _drop_output() -> None:
    """Nothing more can be written to stdout: a closed pipe, or a full disk.

    Python writes what is left in its buffer once more when it ends, and a
    second error there would replace the exit code.
    """
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass


def main(argv: Optional[List[str]] = None) -> int:
    _never_crash_on_output()
    args = build_parser().parse_args(argv)
    try:
        code = args.func(args)
        sys.stdout.flush()
        return code
    except EncryptedFileError as exc:
        print(f"\n{exc}\n", file=sys.stderr)
        return 3
    except CellScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:  # every kind, with a file name or without
        _drop_output()
        print(f"error: {_explain(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
