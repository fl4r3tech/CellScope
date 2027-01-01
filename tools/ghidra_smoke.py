#!/usr/bin/env python3
"""Smoke-test CellScope's Ghidra scripts inside a real Ghidra.

Uses only the synthetic test binaries that ship in tests/ -- no game data, no
dumps. It loads them into a throwaway Ghidra project, runs each script the way
Ghidra would, and checks that what CellScope's analysis core finds is what
actually lands in Ghidra.

    python tools/ghidra_smoke.py --ghidra "C:\\ghidra_12.2_PUBLIC"
    python tools/ghidra_smoke.py --samples OUTDIR   # just write the test binaries

Needs PyGhidra in the Python you run this with (Ghidra ships it: see
docs/TESTING_IN_GHIDRA.md). Exit status 0 means every check passed.

Checks, per test binary:
  PS3_Analyze.py      runs to the end with no error; r2 is set to the true TOC
                      base; a TOC_BASE label exists; every function the core
                      found exists in Ghidra; every name the core assigned is
                      on that address in Ghidra
  PS3_MakeSig.py      produces a signature for a known function that verifies
  PS3_ImportSymbols.py  on a fresh import, applies a `cellscope analyze
                      --symbols` export: every name lands, r2 is set
  extensions          PS3_Analyze.py --ext loads examples/string_registrars.py
                      and its names and comments land in Ghidra

v0.6 checks, on two more synthetic images:
  two TOCs            every function's r2 in Ghidra is its own TOC group's, after
                      PS3_Analyze and after PS3_ImportSymbols
  switch tables       the bctr has a reference to every case, and every case is
                      inside the switch's function
  pointer calls       each resolved bctrl carries a primary call override to
                      its target
  import signatures   typed imports have the prototype's parameter count
  ghidra-import       one call makes a project, imports, applies and analyzes
  loaded by hand      a PRX with section-relative symbols, opened as it is: each
                      script moves them, before and after auto-analysis
  order               each script before and after auto-analysis ends at CellScope's
                      functions, and functions of yours stay
"""

import argparse
import os
import shutil
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "ghidra_scripts"
LANG = "PowerPC:BE:64:64-32addr"  # must equal cellscope.ghidra.compat.PPU_LANGUAGE

RESULTS = []
VERBOSE = False


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (f"  ({detail})" if detail else ""))
    return ok


# ---------------------------------------------------------------- ghidra glue

def load(pyghidra, project, path):
    loader = pyghidra.program_loader().project(project).source(str(path)).language(LANG)
    with loader.load() as results:
        results.save(pyghidra.task_monitor())
    return "/" + path.name


def run_script(pyghidra, script, project, program, args=(), address=None):
    """pyghidra.ghidra_script(), plus an optional cursor address (for MakeSig)."""
    from generic.jar import ResourceFile
    from ghidra.app.script import GhidraScriptUtil, GhidraState, ScriptControls
    from ghidra.program.util import ProgramLocation
    from java.io import File, PrintWriter, StringWriter
    from java.lang import System

    GhidraScriptUtil.acquireBundleHostReference()
    try:
        src = ResourceFile(File(str(script)))
        provider = GhidraScriptUtil.getProvider(src)
        instance = provider.getScriptInstance(src, PrintWriter(System.out))
        location = None
        if address is not None:
            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            location = ProgramLocation(program, addr)
        state = GhidraState(None, project, program, location, None, None)
        out, err = StringWriter(), StringWriter()
        controls = ScriptControls(PrintWriter(out, True), PrintWriter(err, True),
                                  pyghidra.task_monitor())
        instance.setScriptArgs(list(args))
        tx = program.startTransaction("cellscope smoke: " + script.name)
        ok = False
        try:
            instance.execute(state, controls)
            ok = True
        finally:
            program.endTransaction(tx, ok)
        if VERBOSE:
            print(f"    --- {script.name} stdout ---\n" + str(out) + f"    --- {script.name} stderr ---\n" + str(err))
        return str(out), str(err)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()


def names_at(program, address):
    addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
    return {str(s.getName()) for s in program.getSymbolTable().getSymbols(addr)}


def r2_at(program, address):
    addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
    ctx = program.getProgramContext()
    val = ctx.getValue(ctx.getRegister("r2"), addr, False)
    return None if val is None else int(val.longValue())


def image_delta(program, pm):
    """Ghidra may load the image at a different base than the ELF says."""
    lo = min(int(b.getStart().getOffset()) for b in program.getMemory().getBlocks()
             if b.isInitialized() and b.isLoaded())
    return lo - min(r.vaddr for r in pm.elf.address_space.regions)


def plate_comment(program, address):
    addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
    cu = program.getListing().getCodeUnitAt(addr)
    if cu is None:
        return ""
    try:
        from ghidra.program.model.listing import CommentType
        text = cu.getComment(CommentType.PLATE)
    except ImportError:
        from ghidra.program.model.listing import CodeUnit
        text = cu.getComment(CodeUnit.PLATE_COMMENT)
    return str(text or "")


def test_extension(pyghidra, project, path, data, truth):
    """An extension passed with --ext runs inside Ghidra and its annotations land."""
    spec = str(ROOT / "examples" / "string_registrars.py") + ":StringRegistrars"
    ext_copy = path.with_name(path.stem + "_ext" + path.suffix)
    shutil.copyfile(path, ext_copy)
    progpath = load(pyghidra, project, ext_copy)
    with pyghidra.program_context(project, progpath) as program:
        out, err = run_script(pyghidra, SCRIPTS / "PS3_Analyze.py", project, program,
                              args=["--ext", spec])
        script_ran_clean("EXT  PS3_Analyze --ext", out, err)
        check("EXT  extension loaded", "extension loaded: string_registrars" in out)
        from cellscope import Options, analyze
        pm = analyze(data, Options())
        d = image_delta(program, pm)
        for key in ("dvar_registrar", "cmd_registrar"):
            addr = truth[key]
            name = "registrar_%08X" % addr
            check(f"EXT  {key} named in Ghidra", name in names_at(program, addr + d))
            check(f"EXT  {key} commented in Ghidra",
                  "cellscope registrar" in plate_comment(program, addr + d))


def refs_from(program, address):
    addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
    out = []
    for ref in program.getReferenceManager().getReferencesFrom(addr):
        out.append((int(ref.getToAddress().getOffset()), str(ref.getReferenceType()),
                    bool(ref.isPrimary())))
    return out


def function_start(program, address):
    addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
    fn = program.getFunctionManager().getFunctionContaining(addr)
    return None if fn is None else int(fn.getEntryPoint().getOffset())


def script_ran_clean(label, out, err):
    bad = [l for l in (out + "\n" + err).splitlines()
           if "Traceback" in l or "Error" in l or "Exception" in l]
    check(f"{label}: ran without an error", not bad, bad[0][:120] if bad else "")


# ---------------------------------------------------------------- the checks

def test_binary(pyghidra, project, path, data, label, sig_target=None):
    from cellscope import Options, analyze
    from cellscope.report.exporters import write_symbols

    pm = analyze(data, Options())
    expect_names = pm.function_names()
    expect_funcs = set(pm.analyzer.functions)

    # ---- PS3_Analyze.py
    progpath = load(pyghidra, project, path)
    # Move the file off disk while the script runs. The analysis must come from
    # the copy Ghidra stores in the program, never from re-opening the path: on
    # Windows Ghidra reports paths as /C:/..., which open() rejects.
    away = path.with_name(path.name + ".away")
    with pyghidra.program_context(project, progpath) as program:
        os.replace(path, away)
        try:
            out, err = run_script(pyghidra, SCRIPTS / "PS3_Analyze.py", project, program)
        finally:
            os.replace(away, path)
        script_ran_clean(f"{label} PS3_Analyze", out, err)
        check(f"{label} PS3_Analyze: used the copy stored in the program",
              "as stored in the program" in out)
        check(f"{label} PS3_Analyze: finished", "cellscope: done" in out,
              "" if "cellscope: done" in out else out.strip().splitlines()[-1:])
        d = image_delta(program, pm)
        if pm.toc_base is not None:
            check(f"{label} PS3_Analyze: TOC_BASE label", "TOC_BASE" in names_at(program, pm.toc_base + d))
            entry = min(expect_funcs)
            got = r2_at(program, entry + d)
            check(f"{label} PS3_Analyze: r2 = TOC base", got == pm.toc_base + d,
                  f"r2={hex(got) if got is not None else None} want {hex(pm.toc_base + d)}")
        fm = program.getFunctionManager()
        af = program.getAddressFactory().getDefaultAddressSpace()
        missing_f = [a for a in expect_funcs if fm.getFunctionAt(af.getAddress(a + d)) is None]
        check(f"{label} PS3_Analyze: every function found is in Ghidra",
              not missing_f, f"{len(expect_funcs) - len(missing_f)}/{len(expect_funcs)}")
        missing_n = [(a, n) for a, n in expect_names.items() if n not in names_at(program, a + d)]
        check(f"{label} PS3_Analyze: every name assigned is in Ghidra",
              not missing_n, f"{len(expect_names) - len(missing_n)}/{len(expect_names)}"
              + (f", e.g. {missing_n[0][1]} @ {hex(missing_n[0][0])}" if missing_n else ""))
        program.save("cellscope smoke", pyghidra.task_monitor())

        # ---- PS3_MakeSig.py, cursor on a known function
        if sig_target is not None:
            out, err = run_script(pyghidra, SCRIPTS / "PS3_MakeSig.py", project, program,
                                  address=sig_target + d)
            script_ran_clean(f"{label} PS3_MakeSig", out, err)
            check(f"{label} PS3_MakeSig: signature verifies", "verification: PASS" in out)

    # ---- PS3_ImportSymbols.py on a fresh import of the same file
    fresh = path.with_name(path.stem + "_import" + path.suffix)
    shutil.copyfile(path, fresh)
    syms = path.with_suffix(".syms.txt")
    write_symbols(pm, str(syms))
    progpath = load(pyghidra, project, fresh)
    with pyghidra.program_context(project, progpath) as program:
        d = image_delta(program, pm)
        if d:
            # The export is in ELF addresses; ImportSymbols applies them as-is.
            check(f"{label} PS3_ImportSymbols: image loaded at the ELF's own base", False,
                  f"Ghidra rebased by {hex(d)}; symbol export would land off by that much")
            return
        out, err = run_script(pyghidra, SCRIPTS / "PS3_ImportSymbols.py", project, program,
                              args=[str(syms)])
        script_ran_clean(f"{label} PS3_ImportSymbols", out, err)
        missing_n = [(a, n) for a, n in expect_names.items() if n not in names_at(program, a)]
        check(f"{label} PS3_ImportSymbols: every exported name applied",
              not missing_n, f"{len(expect_names) - len(missing_n)}/{len(expect_names)}")
        if pm.toc_base is not None:
            got = r2_at(program, min(expect_funcs))
            check(f"{label} PS3_ImportSymbols: r2 = TOC base", got == pm.toc_base,
                  f"r2={hex(got) if got is not None else None}")


def test_two_toc(pyghidra, project, path, data, truth):
    from cellscope import Options, analyze
    from cellscope.report.exporters import write_symbols

    pm = analyze(data, Options())
    progpath = load(pyghidra, project, path)
    with pyghidra.program_context(project, progpath) as program:
        out, err = run_script(pyghidra, SCRIPTS / "PS3_Analyze.py", project, program)
        script_ran_clean("TOC2 PS3_Analyze", out, err)
        d = image_delta(program, pm)
        wrong = [(n, r2_at(program, truth["functions"][n] + d))
                 for n, want in truth["expected_toc"].items()
                 if r2_at(program, truth["functions"][n] + d) != want + d]
        check("TOC2 PS3_Analyze: every function has its own TOC group's r2", not wrong,
              f"{len(truth['expected_toc']) - len(wrong)}/{len(truth['expected_toc'])}"
              + (f", e.g. {wrong[0][0]} r2={hex(wrong[0][1] or 0)}" if wrong else ""))
        check("TOC2 PS3_Analyze: second TOC labelled",
              "TOC_BASE_%08X" % (truth["toc_high"] + d) in names_at(program, truth["toc_high"] + d))
        program.save("cellscope smoke", pyghidra.task_monitor())

    fresh = path.with_name(path.stem + "_import" + path.suffix)
    shutil.copyfile(path, fresh)
    syms = path.with_suffix(".syms.txt")
    write_symbols(pm, str(syms))
    progpath = load(pyghidra, project, fresh)
    with pyghidra.program_context(project, progpath) as program:
        if image_delta(program, pm):
            check("TOC2 PS3_ImportSymbols: image loaded at the ELF's own base", False)
            return
        out, err = run_script(pyghidra, SCRIPTS / "PS3_ImportSymbols.py", project, program,
                              args=[str(syms)])
        script_ran_clean("TOC2 PS3_ImportSymbols", out, err)
        wrong = [n for n, want in truth["expected_toc"].items()
                 if r2_at(program, truth["functions"][n]) != want]
        check("TOC2 PS3_ImportSymbols: every function has its own TOC group's r2", not wrong,
              f"{len(truth['expected_toc']) - len(wrong)}/{len(truth['expected_toc'])}")


def test_v06(pyghidra, project, path, data, truth):
    from cellscope import Options, analyze

    pm = analyze(data, Options())
    progpath = load(pyghidra, project, path)
    with pyghidra.program_context(project, progpath) as program:
        out, err = run_script(pyghidra, SCRIPTS / "PS3_Analyze.py", project, program)
        script_ran_clean("V06  PS3_Analyze", out, err)
        d = image_delta(program, pm)
        for kind in ("abs", "rel", "unbounded"):
            sw = truth["switches"][kind]
            got = {to for to, t, _ in refs_from(program, sw["bctr"] + d) if "COMPUTED_JUMP" in t}
            want = {x + d for x in sw["targets"]}
            check(f"V06  switch {kind}: a reference to every case", got == want,
                  f"{len(got & want)}/{len(want)}")
            outside = [x for x in sw["targets"] if function_start(program, x + d) != sw["start"] + d]
            check(f"V06  switch {kind}: every case inside the function", not outside,
                  f"{len(sw['targets']) - len(outside)}/{len(sw['targets'])}")
        for kind in ("toc", "stub", "vtable"):
            _, site, target = truth["calls"][kind]
            refs = refs_from(program, site + d)
            ok = any(to == target + d and "CALL_OVERRIDE" in t and prim for to, t, prim in refs)
            check(f"V06  pointer call {kind}: primary call override to the target", ok,
                  "" if ok else str(refs))
        _, site, target = truth["calls"]["tail"]
        ok = any(to == target + d and "COMPUTED_CALL" in t for to, t, _ in refs_from(program, site + d))
        check("V06  pointer call tail: computed call reference to the target", ok)
        fm = program.getFunctionManager()
        af = program.getAddressFactory().getDefaultAddressSpace()
        typed = [s for s in pm.libraries.symbols if s.prototype and s.code_addr]
        bad = []
        for s in typed:
            fn = fm.getFunctionAt(af.getAddress(s.code_addr + d))
            if fn is None or fn.getParameterCount() != s.prototype.param_count:
                bad.append(s.label)
        check("V06  import signatures: parameter counts match the prototypes",
              typed and not bad, f"{len(typed) - len(bad)}/{len(typed)}" + (f", e.g. {bad[0]}" if bad else ""))


def test_import_exit_codes(work):
    """The command itself on a PRX shaped like an SDK-built one. Its symbols read
    as addresses put data over the switch and functions where there are none."""
    import contextlib
    import io

    import pyghidra
    import synthetic_prx_symbols

    from cellscope import cli

    data, truth = synthetic_prx_symbols.build()
    prx, project_dir = work / "section_symbols.prx", work / "gi_symbols"
    prx.write_bytes(data)
    bad = work / "bad_extension.py"
    bad.write_text(
        "class Result:\n"
        "    def apply_to_ghidra(self, *args, **kwargs):\n"
        "        raise ValueError('boom')\n\n\n"
        "class Bad:\n"
        "    name = 'bad'\n\n"
        "    def run(self, pm, options):\n"
        "        return Result()\n\n\n"
        "EXT = Bad()\n", encoding="utf-8")

    def run(extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["ghidra-import", str(prx), "--project", str(project_dir),
                             "--project-name", "gi", "--overwrite"] + extra)
        if VERBOSE:
            print(out.getvalue())
        return code, out.getvalue()

    ext = ["--ext", "%s:EXT" % bad]
    code, text = run(ext)
    check("GI   exit code: 1 when a part failed, and the summary names it",
          code == 1 and "failed: 1 part of the import" in text and "extension bad: boom" in text, "exit %s" % code)
    code, text = run(["--allow-errors"] + ext)
    check("GI   exit code: 0 with --allow-errors, with the same summary",
          code == 0 and "failed: 1 part of the import" in text, "exit %s" % code)
    code, text = run([])
    failed = text[text.find("\nfailed: "):].strip().splitlines() if "\nfailed: " in text else []
    check("GI   exit code: 0 when everything worked", code == 0 and not failed,
          "exit %s%s" % (code, ", " + failed[1].strip() if len(failed) > 1 else ""))

    with pyghidra.open_project(str(project_dir), "gi") as project:
        with pyghidra.program_context(project, "/section_symbols.prx") as program:
            space = program.getAddressFactory().getDefaultAddressSpace()
            fm = program.getFunctionManager()
            found = sorted(int(f.getEntryPoint().getOffset()) for f in fm.getFunctions(True))
            refs = program.getReferenceManager().getReferencesFrom(space.getAddress(truth["bctr"]))
            cases = sorted({int(r.getToAddress().getOffset()) for r in refs
                            if str(r.getReferenceType()) == "COMPUTED_JUMP"})
            label = program.getSymbolTable().getSymbols(space.getAddress(0x1040))
            labels = [str(s.getName()) for s in label]
    want = sorted(truth["functions"].values())
    check("GI   section-relative symbols: functions only where the code has them",
          found == want, "%s want %s" % ([hex(a) for a in found], [hex(a) for a in want]))
    check("GI   section-relative symbols: the switch is applied, every case",
          cases == sorted(truth["cases"]), "%d of %d cases" % (len(cases), len(truth["cases"])))
    check("GI   section-relative symbols: a data symbol is at its address",
          "g_counters" in labels, str(labels))


def test_prx_loaded_by_hand(work):
    """The same PRX opened in Ghidra as it is. The loader puts its symbols at the
    wrong addresses, and each script has to move them, before or after
    auto-analysis."""
    import pyghidra
    import synthetic_prx_symbols

    from cellscope import Options, analyze
    from cellscope.report.exporters import write_symbols

    data, truth = synthetic_prx_symbols.build()
    (work / "hand").mkdir()
    syms = work / "by_hand.txt"
    write_symbols(analyze(data, Options()), str(syms))
    analyze_it = ("PS3_Analyze.py", ("--clean-conflicting-data",))
    import_it = ("PS3_ImportSymbols.py", (str(syms), "--clean-conflicting-data"))
    want = sorted(truth["functions"].values())
    for i, (label, first, (script, script_args)) in enumerate((
        ("PS3_Analyze", False, analyze_it),
        ("PS3_Analyze after auto-analysis", True, analyze_it),
        ("PS3_ImportSymbols", False, import_it),
        ("PS3_ImportSymbols after auto-analysis", True, import_it),
        ("PS3_Analyze default", False, (analyze_it[0], ())),
        ("PS3_ImportSymbols default", False, (import_it[0], (str(syms),))),
    )):
        path = work / ("by_hand_%d.prx" % i)
        path.write_bytes(data)
        with pyghidra.open_project(str(work / "hand"), "hand", create=True) as project:
            where = load(pyghidra, project, path)
            with pyghidra.program_context(project, where) as program:
                wrong = "g_counters" in names_at(program, 0x40)
                if first:
                    pyghidra.analyze(program, pyghidra.task_monitor())
                out, err = run_script(pyghidra, SCRIPTS / script, project, program, args=script_args)
                if "--clean-conflicting-data" not in script_args:
                    script_ran_clean(label, out, err)
                    at = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x40)
                    unit = program.getListing().getDefinedDataAt(at)
                    last = out.rstrip().split("\n")[-1]
                    check(label + ": keeps data and moves the symbol",
                          wrong and unit is not None and unit.getLength() == 0x80
                          and "g_counters" not in names_at(program, 0x40)
                          and "g_counters" in names_at(program, 0x1040))
                    check(label + ": reports the conflict and cleanup option",
                          "kept data at 0x00000040" in out and "kept 1 data unit" in last
                          and "--clean-conflicting-data" in last and "ghidra-import" in last, last)
                    continue
                pyghidra.analyze(program, pyghidra.task_monitor())
                found = sorted(int(f.getEntryPoint().getOffset())
                               for f in program.getFunctionManager().getFunctions(True))
                left = [str(m.getComment()) for m in program.getBookmarkManager().getBookmarksIterator("Error")]
                right = ("g_counters" in names_at(program, 0x1040)
                         and "g_counters" not in names_at(program, 0x40))
        ok = wrong and right and "cellscope: moved 5 of 5 symbols" in out
        check("HAND %s: every symbol is moved to its address" % label, ok,
              "" if ok else out[-200:] + err[-200:])
        check("HAND %s: functions only where the code has them, no bad instructions" % label,
              found == want and not left, "%d functions" % len(found) if found == want and not left
              else "%s want %s, %s" % ([hex(a) for a in found], [hex(a) for a in want], left[:1]))

    # What you set yourself stays, even under a name like the loader's own types.
    for i, (label, (script, script_args)) in enumerate((("PS3_Analyze", analyze_it),
                                                        ("PS3_ImportSymbols", import_it))):
        path = work / ("by_hand_yours_%d.prx" % i)
        path.write_bytes(data)
        with pyghidra.open_project(str(work / "hand"), "hand", create=True) as project:
            where = load(pyghidra, project, path)
            with pyghidra.program_context(project, where) as program:
                from ghidra.program.model.data import TypedefDataType, Undefined

                at = program.getAddressFactory().getDefaultAddressSpace().getAddress
                listing, marks = program.getListing(), program.getBookmarkManager()
                tx = program.startTransaction("yours")
                listing.clearCodeUnits(at(0x40), at(0xBF), False)
                listing.createData(at(0x40), TypedefDataType(
                    "undefined_custom", Undefined.getUndefinedDataType(0x80)))
                marks.setBookmark(at(0x300), "Error", "Bad Instruction", "conflicting data, yours")
                program.endTransaction(tx, True)
                out, err = run_script(pyghidra, SCRIPTS / script, project, program, args=script_args)
                kept = listing.getDefinedDataAt(at(0x40))
                name = "nothing" if kept is None else str(kept.getDataType().getName())
                mark = [str(m.getComment()) for m in marks.getBookmarks(at(0x300))]
        ok = name == "undefined_custom" and "cellscope: moved 5 of 5 symbols" in out
        check("HAND %s: a type of yours stays where a symbol was moved" % label, ok,
              "" if ok else name + out[-200:] + err[-200:])
        check("HAND %s: a mark nowhere near a moved symbol stays" % label,
              mark == ["conflicting data, yours"], str(mark))


def test_order_of_script_and_analysis(work):
    """Each script before and after auto-analysis, with and without the cleanup, on a
    PRX with global labels inside a function, a function that starts with a branch to
    its next instruction, and data over a whole other one. The order must not matter,
    and auto-analysis need not come again."""
    import pyghidra
    import synthetic_prx_symbols as P

    from cellscope import Options, analyze
    from cellscope.ghidra.importer import ghidra_import
    from cellscope.report.exporters import write_symbols
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.program.model.symbol import RefType, SourceType

    data, truth = P.build(assembly=True)
    pm = analyze(data, Options())
    corrected = pm.image_to_load()
    want = sorted(truth["functions"].values())
    whole = {a: fn.end for a, fn in pm.analyzer.functions.items()}
    every = sorted(a for start, end in whole.items() for a in range(start, end, 4))
    # What only the switch leads to: PS3_ImportSymbols.py does not bring switch tables.
    cases = set(range(min(truth["cases"]), max(truth["cases"]) + 8, 4))
    inner = [P.ASM_INNER, P.ASM_TAIL, P.JUMP + 4]
    (work / "orders").mkdir()
    syms = work / "orders.txt"
    write_symbols(pm, str(syms))
    clean = "--clean-conflicting-data"

    def state(program):
        found = {int(f.getEntryPoint().getOffset()): int(f.getBody().getNumAddresses())
                 for f in program.getFunctionManager().getFunctions(True)}
        code = [int(i.getAddress().getOffset()) for i in program.getListing().getInstructions(True)]
        marks = [str(m.getComment()) for m in program.getBookmarkManager().getBookmarksIterator("Error")]
        return found, code, marks

    def run(n, image, steps, yours=None):
        """The program's state after each step, and what the scripts printed."""
        path = work / ("orders_%s.prx" % n)
        path.write_bytes(image)
        states, said = [], ""
        with pyghidra.open_project(str(work / "orders"), "orders", create=True) as project:
            with pyghidra.program_context(project, load(pyghidra, project, path)) as program:
                for step in steps:
                    if step == "auto":
                        pyghidra.analyze(program, pyghidra.task_monitor())
                    elif step == "yours":
                        tx = program.startTransaction("yours")
                        yours(program)
                        program.endTransaction(tx, True)
                    else:
                        args = ([str(syms)] if "Import" in step[0] else []) + list(step[1:])
                        out, err = run_script(pyghidra, SCRIPTS / step[0], project, program, args=args)
                        said += out + err
                    states.append(state(program))
        return states, said

    n = 0
    for script in ("PS3_Analyze.py", "PS3_ImportSymbols.py"):
        short = script[4:-3]
        code = every if short == "Analyze" else [a for a in every if a not in cases]
        for image, where in ((data, "by hand"), (corrected, "corrected copy")):
            n += 1
            # The program as it is with the script first, for comparison.
            first, said = run(n, image, ((script, clean), "auto"))
            n += 1
            after, said_after = run(n, image, ("auto", (script, clean), "auto"))
            label = "ORDR %s, %s: " % (short, where)
            check(label + "script first ends at CellScope's functions",
                  sorted(first[-1][0]) == want and not first[-1][2], str([hex(a) for a in first[-1][0]]))
            check(label + "Ghidra cut the functions into pieces",
                  set(inner) <= set(after[0][0]), str([hex(a) for a in after[0][0]]))
            check(label + "auto-analysis first ends at the same functions, each body whole",
                  after[1][0] == {a: whole[a] - a for a in want},
                  str({hex(a): size for a, size in after[1][0].items()}))
            check(label + "no error in either order",
                  not [l for l in (said + said_after).splitlines()
                       if "errors:" in l or "could not" in l or "Traceback" in l] and not after[1][2],
                  said_after[-300:] if "errors:" in said_after or "could not" in said_after else "")
            missing = sorted(set(code) - set(after[1][1]))
            check(label + "the script reads the code itself", not missing,
                  "%d instructions, missing %s" % (len(after[1][1]), [hex(a) for a in missing]))
            check(label + "it says what a second auto-analysis is for only after it cleared data",
                  ("once more only for" in said_after) is (image is data) and "once more only for" not in said)
            # Ghidra can read this switch table by itself. Not every one, see the README.
            more = set(after[2][1]) - set(after[1][1]) - (set() if short == "Analyze" else cases)
            check(label + "a second auto-analysis adds no other code and no function",
                  not more and sorted(after[1][0]) == sorted(after[2][0]) and not after[2][2],
                  "%d and %d instructions" % (len(after[1][1]), len(after[2][1])))
            n += 1
            kept, said = run(n, image, ("auto", (script,)))
            check(label + "without the option the pieces stay, reported and no error",
                  set(inner) <= set(kept[1][0]) and said.count("cellscope: kept function ") == 3
                  and "kept 3 functions inside" in said and "body 0x" not in said,
                  said[-300:] if said.count("cellscope: kept function ") != 3 else "")

        # Yours: one with your name, one with your comment, and one made before any analysis.
        def named(program):
            at = program.getAddressFactory().getDefaultAddressSpace().getAddress
            functions = program.getFunctionManager()
            functions.getFunctionAt(at(P.ASM_INNER)).setName("mine", SourceType.USER_DEFINED)
            functions.getFunctionAt(at(P.ASM_TAIL)).setComment("mine too")

        n += 1
        states, said = run(n, data, ("auto", "yours", (script, clean)), named)
        check("ORDR %s: functions you changed stay, with the option too" % short,
              {P.ASM_INNER, P.ASM_TAIL} <= set(states[-1][0]) and P.JUMP + 4 not in states[-1][0]
              and "(you named it)" in said
              and "(it has a comment or a tag)" in said, said[-300:])

        # A bookmark or a reference of yours, somewhere in the body. An analyzer's bookmark
        # and reference at the same places are no reason to keep anything.
        def marked(program):
            at = program.getAddressFactory().getDefaultAddressSpace().getAddress
            marks, refs = program.getBookmarkManager(), program.getReferenceManager()
            user, analysis = SourceType.USER_DEFINED, SourceType.ANALYSIS
            what, a = marks_and_references[current[0]]
            if what == "bookmark":
                marks.setBookmark(at(P.ASM_INNER + 4), a, "mine", "look here")
            else:
                frm, to, kind, source = a
                refs.addMemoryReference(at(frm), at(to), getattr(RefType, kind),
                                        user if source == "user" else analysis, 0)

        current, inside, outside = [""], P.ASM_INNER + 4, P.HELPER
        marks_and_references = {
            "a note": ("bookmark", "Note"),
            "a bookmark of a type of your own": ("bookmark", "todo"),
            "a data reference to it": ("reference", (outside, inside, "DATA", "user")),
            "a data reference from it": ("reference", (inside, outside, "DATA", "user")),
            "a jump to its middle": ("reference", (outside, inside, "COMPUTED_JUMP", "user")),
            "a call from it": ("reference", (inside, outside, "COMPUTED_CALL", "user")),
            "an analyzer's bookmark": ("bookmark", "Analysis"),
            "an analyzer's reference": ("reference", (outside, inside, "DATA", "analyzer")),
        }
        for name, (what, a) in marks_and_references.items():
            current[0] = name
            n += 1
            states, said = run(n, data, ("auto", "yours", (script, clean)), marked)
            found = states[-1][0]
            why = "(it has a bookmark)" if what == "bookmark" else "(a reference to or from it is yours)"
            if name.startswith("an analyzer's"):
                ok = not set(inner) & set(found) and "kept function" not in said
            else:
                ok = {P.ASM_INNER, P.ASM_TAIL} <= set(found) and P.JUMP + 4 not in found and why in said
            check("ORDR %s: with %s a function inside another %s" % (
                short, name, "goes" if name.startswith("an analyzer's") else "stays"), ok, said[-300:])

        # The first run leaves CellScope's own references, which are user-defined too.
        n += 1
        states, said = run(n, data, ("auto", ("PS3_Analyze.py",), (script, clean)))
        check("ORDR %s: a second run, with the option, puts the functions together" % short,
              not set(inner) & set(states[-1][0]) and set(inner) <= set(states[1][0]), said[-300:])

        def pressed(program):
            from ghidra.app.cmd.disassemble import DisassembleCommand

            at = program.getAddressFactory().getDefaultAddressSpace().getAddress(P.ASM_INNER)
            DisassembleCommand(at, None, True).applyTo(program, pyghidra.task_monitor())
            CreateFunctionCmd(None, at, None, SourceType.USER_DEFINED, False, False).applyTo(
                program, pyghidra.task_monitor())

        n += 1
        states, said = run(n, data, ("yours", (script, clean)), pressed)
        check("ORDR %s: a function you made before any analysis stays" % short,
              P.ASM_INNER in states[-1][0] and "(auto-analysis has not run)" in said, said[-300:])

    path = work / "orders_gi.prx"
    path.write_bytes(data)
    res = ghidra_import(str(path), project_dir=str(work / "orders_gi"), project_name="gi",
                        log=(print if VERBOSE else (lambda *_: None)))
    with pyghidra.open_project(res.project_dir, res.project_name) as project:
        with pyghidra.program_context(project, res.program_path) as program:
            before = state(program)
            pyghidra.analyze(program, pyghidra.task_monitor())
            again = state(program)
    check("ORDR ghidra-import, then auto-analysis: CellScope's functions, before and after",
          before == again and before[0] == {a: whole[a] - a for a in want} and not res.failures
          and before[1] == every, "%d functions, %d instructions" % (len(again[0]), len(again[1])))


def test_ghidra_import(work, data):
    """The one-command import, into its own project, in this same Ghidra."""
    from cellscope.ghidra.importer import ghidra_import

    path = work / "import_me.prx"
    path.write_bytes(data)
    res = ghidra_import(str(path), project_dir=str(work / "gi"), project_name="gi",
                        log=(print if VERBOSE else (lambda *_: None)))
    check("GI   ghidra-import: relocated copy was imported", res.imported_file.endswith(".relocated.prx"))
    check("GI   ghidra-import: project saved", (work / "gi" / "gi.gpr").is_file())
    check("GI   ghidra-import: applied the analysis",
          "functions from .opd" in res.apply_report and "r2 context set" in res.apply_report,
          res.apply_report.splitlines()[0] if res.apply_report else "")
    try:
        ghidra_import(str(path), project_dir=str(work / "gi"), project_name="gi",
                      log=lambda *_: None)
        check("GI   ghidra-import: refuses to overwrite without --overwrite", False)
    except Exception as exc:
        check("GI   ghidra-import: refuses to overwrite without --overwrite", "overwrite" in str(exc))

    # Retail games carry empty PT_LOAD entries at address 0. Ghidra then
    # reports image base 0 while the code loads at 0x10000, and before this
    # check ghidra-import moved every annotation 0x10000 too low.
    import pyghidra
    import synthetic

    gap = work / "empty_segments.elf"
    gap.write_bytes(synthetic.build(empty_loads=3)[0])
    res = ghidra_import(str(gap), project_dir=str(work / "gap"), project_name="gap",
                        auto_analyze=False, log=(print if VERBOSE else (lambda *_: None)))
    check("GI   ghidra-import: empty segments at 0 do not shift anything",
          res.load_delta == 0, "shift %+#x" % res.load_delta)
    starts = sorted(res.analysis.opd.code_addresses)[:20]
    with pyghidra.open_project(res.project_dir, res.project_name) as project:
        with pyghidra.program_context(project, res.program_path) as program:
            fm = program.getFunctionManager()
            space = program.getAddressFactory().getDefaultAddressSpace()
            here = [a for a in starts if fm.getFunctionAt(space.getAddress(a)) is not None]
            low = [a for a in starts if a >= 0x10000
                   and fm.getFunctionAt(space.getAddress(a - 0x10000)) is not None]
            # Each function's body is the one CellScope found, handed to Ghidra
            # rather than traced again (tracing took 27 minutes on a retail game).
            wrong = []
            for a, f in res.analysis.analyzer.functions.items():
                if f.end <= f.start:
                    continue
                g = fm.getFunctionAt(space.getAddress(a))
                if g is None or not g.getBody().contains(space.getAddress(a), space.getAddress(f.end - 4)):
                    wrong.append(a)
            n_bodies = len(res.analysis.analyzer.functions)
    check("GI   ghidra-import: functions sit at CellScope's addresses",
          len(here) == len(starts) and not low,
          "%d/%d in place, %d moved 0x10000 down" % (len(here), len(starts), len(low)))
    check("GI   ghidra-import: every function's body is CellScope's [start, end)",
          not wrong, "%d of %d wrong%s" % (len(wrong), n_bodies,
                                           ", first 0x%08X" % wrong[0] if wrong else ""))

    # On a retail game Ghidra's loader makes a function at every .opd entry
    # with a body of one address, before CellScope runs. The synthetic file
    # does not trigger that, so make one by hand: CellScope must grow it.
    from ghidra.program.flatapi import FlatProgramAPI  # type: ignore
    from ghidra.program.model.address import AddressSet  # type: ignore
    from cellscope.ghidra.compat import GhidraFacade

    fn0 = max((f for f in res.analysis.analyzer.functions.values() if f.end > f.start),
              key=lambda f: f.end - f.start)
    with pyghidra.open_project(res.project_dir, res.project_name) as project:
        with pyghidra.program_context(project, res.program_path) as program:
            space = program.getAddressFactory().getDefaultAddressSpace()
            a = space.getAddress(fn0.start)
            tx = program.startTransaction("smoke (thrown away)")
            try:
                g = program.getFunctionManager().getFunctionAt(a)
                g.setBody(AddressSet(a, a))
                facade = GhidraFacade(FlatProgramAPI(program), program)
                facade.create_function(fn0.start, "", end=fn0.end)
                grown = g.getBody().contains(a, space.getAddress(fn0.end - 4))
                size = g.getBody().getNumAddresses()
            finally:
                program.endTransaction(tx, False)
    check("GI   a one-address function from Ghidra's loader grows to CellScope's body",
          grown, "body now %d bytes, CellScope's is %d" % (size, fn0.end - fn0.start))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ghidra", default=os.environ.get("GHIDRA_INSTALL_DIR"),
                    help="Ghidra install folder (or set GHIDRA_INSTALL_DIR)")
    ap.add_argument("--keep", action="store_true", help="keep the temporary project folder")
    ap.add_argument("--verbose", action="store_true", help="print every script's own output")
    ap.add_argument("--samples", metavar="OUTDIR",
                    help="only write synthetic.elf / synthetic.prx to OUTDIR (no Ghidra needed)")
    args = ap.parse_args(argv)
    global VERBOSE
    VERBOSE = args.verbose

    if args.samples:
        sys.path.insert(0, str(ROOT / "src"))
        sys.path.insert(0, str(ROOT / "tests"))
        import synthetic
        import synthetic_prx
        out = Path(args.samples)
        out.mkdir(parents=True, exist_ok=True)
        import synthetic_v06
        exe, truth = synthetic.build()
        prx, _, _ = synthetic_prx.build_prx(with_symbols=True)
        (out / "synthetic.elf").write_bytes(exe)
        (out / "synthetic.prx").write_bytes(prx)
        (out / "synthetic_two_toc.elf").write_bytes(synthetic.build_two_toc()[0])
        (out / "synthetic_v06.elf").write_bytes(synthetic_v06.build()[0])
        for name in ("synthetic.elf", "synthetic.prx", "synthetic_two_toc.elf", "synthetic_v06.elf"):
            print(f"wrote {out / name} ({(out / name).stat().st_size} bytes)")
        print(f"MakeSig target (FS_ReadFile): {truth['fs_read']:#010x}")
        return 0
    if not args.ghidra or not Path(args.ghidra).is_dir():
        ap.error("give --ghidra <your Ghidra folder> (the one containing ghidraRun)")

    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT / "tests"))
    os.environ["CELLSCOPE_SRC"] = str(ROOT / "src")
    import pyghidra
    import synthetic
    import synthetic_prx
    import synthetic_v06

    pyghidra.start(install_dir=Path(args.ghidra))
    from ghidra.framework import Application
    print(f"Ghidra {Application.getApplicationVersion()}, CellScope from {ROOT}\n")

    work = Path(tempfile.mkdtemp(prefix="cellscope_smoke_"))
    try:
        exe, truth = synthetic.build()
        prx, _, _ = synthetic_prx.build_prx(with_symbols=True)
        (work / "synthetic.elf").write_bytes(exe)
        (work / "synthetic.prx").write_bytes(prx)

        with pyghidra.open_project(str(work), "smoke", create=True) as project:
            for path, data, label, target in (
                (work / "synthetic.elf", exe, "EXEC", truth["fs_read"]),
                (work / "synthetic.prx", prx, "PRX ", None),
            ):
                print(f"[{label.strip()}] {path.name}")
                try:
                    test_binary(pyghidra, project, path, data, label, target)
                except Exception:
                    check(f"{label} harness", False, traceback.format_exc().strip().splitlines()[-1])
                    traceback.print_exc()
                print()
            print("[EXT ] synthetic.elf with examples/string_registrars.py")
            try:
                test_extension(pyghidra, project, work / "synthetic.elf", exe, truth)
            except Exception:
                check("EXT  harness", False, traceback.format_exc().strip().splitlines()[-1])
                traceback.print_exc()
            print()

            two, two_truth = synthetic.build_two_toc()
            (work / "synthetic_two_toc.elf").write_bytes(two)
            v06, v06_truth = synthetic_v06.build()
            (work / "synthetic_v06.elf").write_bytes(v06)
            # bin_args, not args: args holds the command line (--keep and so on).
            for label, fn, bin_args in (
                ("TOC2", test_two_toc, (work / "synthetic_two_toc.elf", two, two_truth)),
                ("V06 ", test_v06, (work / "synthetic_v06.elf", v06, v06_truth)),
            ):
                print(f"[{label.strip()}] {bin_args[0].name}")
                try:
                    fn(pyghidra, project, *bin_args)
                except Exception:
                    check(f"{label} harness", False, traceback.format_exc().strip().splitlines()[-1])
                    traceback.print_exc()
                print()

        for what, fn, fn_args in (
            ("synthetic.prx", test_ghidra_import, (work, prx)),
            ("a PRX with section-relative symbols", test_import_exit_codes, (work,)),
            ("a PRX with section-relative symbols, loaded by hand", test_prx_loaded_by_hand, (work,)),
            ("each script before and after auto-analysis", test_order_of_script_and_analysis, (work,)),
        ):
            print({test_prx_loaded_by_hand: "[HAND] ", test_order_of_script_and_analysis: "[ORDR] "}.get(
                fn, "[GI  ] cellscope ghidra-import on ") + what)
            try:
                fn(*fn_args)
            except Exception:
                check("GI   harness", False, traceback.format_exc().strip().splitlines()[-1])
                traceback.print_exc()
            print()
    finally:
        if args.keep:
            print(f"project kept at {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    failed = [r for r in RESULTS if not r[1]]
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    print("GHIDRA SMOKE TEST:", "PASS" if not failed else "FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
