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
LANG = "PowerPC:BE:64:default"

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
        exe, truth = synthetic.build()
        prx, _, _ = synthetic_prx.build_prx(with_symbols=True)
        (out / "synthetic.elf").write_bytes(exe)
        (out / "synthetic.prx").write_bytes(prx)
        print(f"wrote {out / 'synthetic.elf'} ({len(exe)} bytes)")
        print(f"wrote {out / 'synthetic.prx'} ({len(prx)} bytes)")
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
