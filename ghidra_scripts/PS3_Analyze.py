# PS3_Analyze.py: full PS3 binary analysis, applied to the open program.
# @author cellscope
# @category PS3
# @runtime PyGhidra
# @keybinding
# @menupath Tools.PS3.Analyze PS3 Binary
# @toolbar
#
# Run this BEFORE Ghidra's auto-analysis if you can. It sets r2 (the TOC base),
# which is what lets Ghidra's own reference analyzer resolve TOC-relative loads.
# Running it afterwards still works; it just has to inject those references
# itself rather than letting the analyzer find them.
#
# Requires PyGhidra (Python 3). Under Jython this file only prints instructions.

import sys


def _fail(msg):
    print("=" * 72)
    print("cellscope: " + msg)
    print("=" * 72)


def _bootstrap():
    """Make `cellscope` importable without requiring a pip install."""
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (
        os.path.join(here, "..", "src"),
        os.path.join(here, "src"),
        os.environ.get("CELLSCOPE_SRC", ""),
    ):
        if candidate and os.path.isdir(candidate) and candidate not in sys.path:
            sys.path.insert(0, os.path.abspath(candidate))


def _extension_specs():
    """Extensions to run: ``--ext SPEC`` script arguments (headless) plus the
    ``CELLSCOPE_EXTENSIONS`` environment variable (specs separated by ``;``)."""
    import os

    from cellscope.extensions import specs_from_env

    specs = []
    try:
        args = list(getScriptArgs())  # noqa: F821
    except NameError:
        args = []
    for i, arg in enumerate(args):
        if arg == "--ext" and i + 1 < len(args):
            specs.append(args[i + 1])
        elif arg.startswith("--ext="):
            specs.append(arg[len("--ext="):])
    return specs + specs_from_env(os.environ.get("CELLSCOPE_EXTENSIONS"))


def _load_extensions():
    from cellscope.extensions import load_extension

    loaded = []
    for spec in _extension_specs():
        try:
            ext = load_extension(spec)
        except Exception as exc:  # a broken extension must not stop the analysis
            print("cellscope: could not load extension %s: %s" % (spec, exc))
            continue
        print("cellscope: extension loaded: %s (%s)" % (ext.name, spec))
        loaded.append(ext)
    return loaded


def _want_sweep():
    """Ask in the GUI; in headless mode there is nobody to click, so default to
    running the sweep unless the script was given ``--no-sweep``."""
    try:
        if isRunningHeadless():  # noqa: F821
            return "--no-sweep" not in list(getScriptArgs())  # noqa: F821
    except NameError:
        pass
    return askYesNo(  # noqa: F821
        "cellscope",
        "Run the linear sweep for unreferenced functions?\n"
        "(slower, but finds callbacks and command handlers)",
    )


def _want_cleanup(misplaced, guesses):
    """Whether to delete what Ghidra may have made and you may have made too:
    data at misplaced symbols, and functions inside other functions."""
    text = []
    if misplaced:
        text.append("Delete matching undefined data at misplaced PRX symbols?\n"
                    "This can delete data you created. No keeps the data in place.")
    if guesses:
        text.append("Delete %d function%s inside other functions?\n"
                    "Auto-analysis makes these. This can delete one you created there "
                    "and did not change. No keeps them."
                    % (guesses, "" if guesses == 1 else "s"))
    if not text:
        return False
    try:
        if isRunningHeadless():  # noqa: F821
            return "--clean-conflicting-data" in list(getScriptArgs())  # noqa: F821
        return askYesNo("cellscope: repair", "\n\n".join(text))  # noqa: F821
    except NameError:
        return False


def main():
    if sys.platform.startswith("java") or sys.version_info[0] < 3:
        _fail(
            "this script needs PyGhidra (Python 3), not Jython.\n"
            "  Ghidra 11.3+ : run Ghidra with PyGhidra enabled, or start it via\n"
            "                 `pyghidra` / the PyGhidra launcher.\n"
            "  Ghidra 12.x  : PyGhidra mode is the supported Python path; Jython is\n"
            "                 an optional legacy extension.\n"
            "Headless alternative that needs no Ghidra Python at all:\n"
            "  cellscope analyze EBOOT.elf --symbols syms.txt\n"
            "  then run PS3_ImportSymbols.py, which is Jython-safe."
        )
        return

    _bootstrap()
    try:
        from cellscope import Options, analyze
        from cellscope.errors import CellScopeError
        from cellscope.ghidra.apply import apply_program_map, find_load_delta
        from cellscope.ghidra.compat import facade_from_globals, native_path
    except ImportError as exc:
        _fail(
            "could not import cellscope (%s).\n"
            "Either `pip install -e .` into the interpreter PyGhidra uses, or set\n"
            "CELLSCOPE_SRC to the toolkit's src/ directory." % exc
        )
        return

    facade = facade_from_globals(globals())
    if facade is None:
        _fail("no currentProgram: run this from the Script Manager with a program open.")
        return

    # The analysis core needs the original file, ELF headers included. Ghidra
    # keeps a copy of it inside the program, so try that first. It is exactly
    # what was imported and does not care where the file lives now.
    source = facade.original_file_bytes()
    if source is not None:
        print("cellscope: analyzing the original file as stored in the program (%d bytes)" % len(source))
    else:
        program_path = None
        try:
            program_path = native_path(currentProgram.getExecutablePath())  # noqa: F821
        except Exception:
            pass
        if program_path:
            try:
                with open(program_path, "rb") as fh:
                    source = fh.read()
                print("cellscope: analyzing the original file at %s" % program_path)
            except (IOError, OSError) as exc:
                print("cellscope: could not open %s (%s)" % (program_path, exc))
    if source is None:
        _fail(
            "could not get the original file. Ghidra has no stored copy of it, and\n"
            "the file it was imported from could not be opened. Re-import the file\n"
            "and run this script again."
        )
        return

    options = Options(analyze_code=True, linear_sweep=_want_sweep(),
                      extensions=_load_extensions())

    try:
        from cellscope.ghidra.compat import language_warning

        warning = language_warning(currentProgram.getLanguageID())  # noqa: F821
        if warning:
            print("cellscope: WARNING: " + warning)
    except Exception:
        pass

    print("cellscope: analyzing ...")
    pm = analyze(source, options)
    print(pm.report())

    # Proven from the bytes, never taken from Ghidra's image base (an empty
    # PT_LOAD at 0 makes that 0 while the code is at 0x10000). Ghidra holds the
    # file as imported, which may be an unrelocated PRX, so only bytes that
    # relocation left alone are compared.
    try:
        delta = find_load_delta(facade, pm, original=source)
    except CellScopeError as exc:
        _fail(str(exc))
        return
    if delta:
        print("cellscope: Ghidra placed the program %+#x from the file's addresses; "
              "shifting annotations to match." % delta)

    # A PRX from Sony's linker keeps offsets in its symbol table, and Ghidra's
    # loader takes them for addresses. Its labels and data then lie over code.
    misplaced = pm.misplaced_in_ghidra()
    # When auto-analysis ran first, it cut some functions into pieces.
    inside = facade.functions_inside({a: fn.end for a, fn in pm.analyzer.functions.items()}, delta,
                                     own=pm.ghidra_references())
    going = {(s.was + delta, s.name) for s in misplaced}  # these go with their symbol
    clean = _want_cleanup(len(misplaced), len([1 for f in inside if not f[3] and f[:2] not in going]))
    kept = {}
    if misplaced:
        n = facade.move_symbols(misplaced, delta, clean_conflicting_data=clean, log=print, kept=kept)
        print("cellscope: moved %d of %d symbols that Ghidra's loader had put at the "
              "wrong address" % (n, len(misplaced)))
    functions_kept = facade.settle_functions_inside(inside, clean=clean, log=print)

    report = apply_program_map(facade, pm, rebase_delta=delta, log=print)
    print(str(report))
    print("cellscope: done. Run Ghidra auto-analysis now if you have not already.")
    if facade.data_cleared and facade.is_analyzed():
        print("cellscope: the code under the deleted data is in place. Run auto-analysis once "
              "more only for Ghidra's own references there (stack variables, address tables).")
    if functions_kept:
        print("cellscope: kept %d function%s inside other functions. Pass "
              "--clean-conflicting-data to delete those that auto-analysis makes."
              % (functions_kept, "" if functions_kept == 1 else "s"))
    if misplaced:
        print("cellscope: kept %d data unit%s. Use ghidra-import for a fresh import "
              "or pass --clean-conflicting-data on first repair."
              % (len(kept), "" if len(kept) == 1 else "s"))


main()
