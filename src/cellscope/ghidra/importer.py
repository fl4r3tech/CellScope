"""``cellscope ghidra-import``: one command from a decrypted ELF to a Ghidra project.

What it does, in order:

1. Analyzes the file with the core (no Ghidra needed for this part).
2. Picks what Ghidra should load. A PRX is relocated first and the relocated
   image is what gets imported, so Ghidra's own analysis sees real pointers
   instead of zero-based ones. Symbol values that are offsets into their
   sections become addresses in it, the only kind Ghidra reads in a PRX. The
   relocated copy is kept next to the project.
3. Starts Ghidra headless through PyGhidra, creates or opens the project, and
   imports with the PowerPC 64-bit big-endian language, the right one for the
   PS3's PPU.
4. Applies everything ``PS3_Analyze`` would, ``r2`` first, then runs Ghidra's
   auto-analysis, then applies the switch tables once more so the function
   bodies Ghidra just rebuilt include every case.
5. Saves. Open the project in Ghidra and the program is ready.

Everything Ghidra-specific stays in :mod:`cellscope.ghidra.compat`; this module
only drives PyGhidra's documented entry points.
"""

from __future__ import annotations

import dataclasses
import os
import time
from pathlib import Path
from typing import Callable, List, Optional

from ..elf.elffile import KIND_SPU
from ..errors import CellScopeError
from ..pipeline import Options, ProgramMap, analyze
from .compat import PPU_LANGUAGE  # noqa: F401  (why this language: see compat.py)


@dataclasses.dataclass
class ImportResult:
    project_dir: str
    project_name: str
    program_path: str  # inside the project, e.g. "/EBOOT.ELF"
    imported_file: str  # the file Ghidra loaded (the relocated copy for a PRX)
    analysis: ProgramMap
    apply_report: str
    auto_analyzed: bool
    load_delta: int = 0  # how far Ghidra placed the program from the file's addresses
    #: Every part that failed while the rest went on. Empty: all of it worked.
    failures: List[str] = dataclasses.field(default_factory=list)


def default_project(path: str) -> tuple:
    """Next to the file, named after it: ``EBOOT.ELF`` -> ``EBOOT_cellscope``."""
    p = Path(path).resolve()
    return str(p.parent), p.stem + "_cellscope"


def what_failed(pm: ProgramMap, first, redone=None, analysis_error: str = "") -> List[str]:
    """Every part of an import that failed and left the program without something.

    *first* is the report of applying the analysis, *redone* the one of applying
    the switch tables again after auto-analysis. A switch is judged by the last
    attempt: one that only worked the second time did not fail.
    """
    failed = list(pm.failures)
    for error in first.errors:
        if redone is not None and error.startswith("switch "):
            continue
        failed.append(error)
    if analysis_error:
        failed.append("auto-analysis: " + analysis_error)
    if redone is not None:
        failed.extend(redone.errors)
    return failed


def ghidra_import(
    path: str,
    ghidra_dir: Optional[str] = None,
    project_dir: Optional[str] = None,
    project_name: Optional[str] = None,
    options: Optional[Options] = None,
    auto_analyze: bool = True,
    overwrite: bool = False,
    log: Callable[[str], None] = print,
    clean_conflicting_data: bool = False,
) -> ImportResult:
    if not os.path.isfile(path):
        raise FileNotFoundError(2, "No such file", path)
    opts = options or Options()
    # Fail before the slow part, and before anything is written to disk.
    pyghidra = _start_pyghidra(ghidra_dir, log)

    log("cellscope: analyzing %s ..." % path)
    pm = analyze(path, opts)
    log(pm.report())
    if pm.kind == KIND_SPU:
        raise CellScopeError(
            "this is an SPU program. Ghidra has no SPU processor of its own: load it with "
            "the GhidraSPU extension instead. ghidra-import handles PPU executables and PRX modules."
        )

    default_dir, default_name = default_project(path)
    project_dir = os.path.abspath(project_dir or default_dir)
    project_name = project_name or default_name
    program_name = os.path.basename(path)
    os.makedirs(project_dir, exist_ok=True)

    to_load = os.path.abspath(path)
    image = pm.image_to_load()
    if image is not None:
        stem, ext = os.path.splitext(program_name)
        to_load = os.path.join(project_dir, "%s.relocated%s" % (stem, ext or ".elf"))
        with open(to_load, "wb") as fh:
            fh.write(image)
        log("cellscope: relocated image written to %s (this is what Ghidra loads)" % to_load)

    from ghidra.program.flatapi import FlatProgramAPI  # type: ignore

    from .apply import apply_program_map, apply_switch_tables, find_load_delta
    from .compat import GhidraFacade

    program_path = "/" + program_name
    with pyghidra.open_project(project_dir, project_name, create=True) as project:
        existing = project.getProjectData().getFile(program_path)
        if existing is not None:
            if not overwrite:
                raise CellScopeError(
                    "%s is already in project %s. Use --overwrite to replace it, or "
                    "--project-name to import into a different project."
                    % (program_path, os.path.join(project_dir, project_name))
                )
            existing.delete()
            log("cellscope: replaced the existing %s" % program_path)

        log("cellscope: importing into Ghidra project %s (a big file takes minutes) ..."
            % os.path.join(project_dir, project_name))
        t_import = time.time()
        loader = (pyghidra.program_loader().project(project).source(to_load)
                  .name(program_name).language(PPU_LANGUAGE))
        with loader.load() as results:
            results.save(pyghidra.task_monitor())
        log("cellscope:   imported in %.0fs" % (time.time() - t_import))

        with pyghidra.program_context(project, program_path) as program:
            monitor = pyghidra.task_monitor()
            facade = GhidraFacade(FlatProgramAPI(program), program, monitor)
            # Proven from the bytes, never taken from Ghidra's image base: see
            # find_load_delta. Raises before anything is applied if nothing fits.
            delta = find_load_delta(facade, pm)
            if delta:
                log("cellscope: Ghidra placed the program %+#x from the file's addresses; "
                    "shifting annotations to match." % delta)

            log("cellscope: the program is where the file says (shift 0)." if not delta else
                "cellscope: shift proven from the bytes: %+#x." % delta)
            with pyghidra.transaction(program, "cellscope: apply analysis"):
                # A corrected image normally has no matching misplaced labels.
                misplaced = pm.misplaced_in_ghidra()
                if misplaced:
                    facade.move_symbols(misplaced, delta, clean_conflicting_data=clean_conflicting_data,
                                        log=log)
                report = apply_program_map(facade, pm, rebase_delta=delta, log=log)
            log(str(report))

            redone, analysis_error = None, ""
            if auto_analyze:
                t0 = time.time()
                log("cellscope: running Ghidra auto-analysis (this is the slow part, and "
                    "Ghidra prints nothing until it ends) ...")
                try:
                    pyghidra.analyze(program, monitor)
                    log("cellscope:   auto-analysis done in %.0fs" % (time.time() - t0))
                except Exception as exc:  # what was applied before it is still worth saving
                    analysis_error = "%s: %s" % (type(exc).__name__, exc)
                    log("cellscope:   auto-analysis stopped: %s" % analysis_error)
                with pyghidra.transaction(program, "cellscope: switch tables after analysis"):
                    facade.errors.clear()
                    redone = apply_switch_tables(facade, pm, rebase_delta=delta)
                    redone.errors.extend(facade.errors)
                if redone.errors:
                    log(str(redone))
            t0 = time.time()
            log("cellscope: saving the project ...")
            program.save("cellscope ghidra-import", monitor)
            log("cellscope:   saved in %.0fs" % (time.time() - t0))

    return ImportResult(
        project_dir=project_dir,
        project_name=project_name,
        program_path=program_path,
        imported_file=to_load,
        analysis=pm,
        apply_report=str(report),
        auto_analyzed=auto_analyze,
        load_delta=delta,
        failures=what_failed(pm, report, redone, analysis_error),
    )


def _start_pyghidra(ghidra_dir: Optional[str], log: Callable[[str], None]):
    try:
        import pyghidra  # type: ignore
    except ImportError:
        raise CellScopeError(
            "ghidra-import needs PyGhidra in this Python. Install it from your Ghidra "
            "folder (see docs/TESTING_IN_GHIDRA.md) or with: pip install pyghidra"
        )
    if pyghidra.started():
        return pyghidra
    install = ghidra_dir or os.environ.get("GHIDRA_INSTALL_DIR")
    if not install:
        raise CellScopeError(
            "tell me where Ghidra is: pass --ghidra <your Ghidra folder> "
            "or set GHIDRA_INSTALL_DIR"
        )
    if not os.path.isdir(install):
        raise CellScopeError("Ghidra folder not found: %s" % install)
    log("cellscope: starting Ghidra from %s ..." % install)
    pyghidra.start(install_dir=Path(install))
    return pyghidra
