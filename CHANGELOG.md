# Changelog

## v0.5.1 (2026-11-22): release check fix

A bug fix for `tools/release_check.py`, the check that runs before every
release and that the pull request template asks contributors to run. Nothing
in the analysis changed, and the same 125 tests pass.

### Fixed

- **The release check failed whenever pytest was installed.** It printed
  `RELEASE CHECK: FAIL` with 0 problems listed, even with every test passing.
  `run_tests.py` hands off to pytest when it is installed, and pytest ends with
  a line like `125 passed in 8.4s`. The check looked for the text `0 failed`,
  which only the built-in runner prints. Anyone who installed the dev extras
  (`pip install -e .[dev]`, as `CONTRIBUTING.md` says) ran into it.
- The check now goes by the test run's exit code, which both runners set.

## v0.5.0 (2026-11-16): first public release

CellScope is a PS3 reverse-engineering toolkit for Ghidra. Its analysis is plain,
tested Python that never imports Ghidra, and a thin adapter pushes the results
into it. It replaces the Java `Ps3GhidraScripts` extension and, unlike it,
handles PRX relocations.

**Tested on Ghidra 12.2** with PyGhidra 3.2.0 and JPype 1.7.1, on Windows 11
(Java 27, Python 3.14) and on Linux (Java 25 with Python 3.10, and Java 27 with
Python 3.14). All three Ghidra scripts, and the example extension, pass an
automatic check inside a real Ghidra against both an executable and a
relocatable PRX (`tools/ghidra_smoke.py`, 28 of 28 checks). The analysis core
has 125 tests that need no Ghidra at all.

### What it does

- **Containers:** ELF32/64, PPU and SPU, and EXEC, PRX, and SPRX. It recognizes
  a still-encrypted SELF and says so plainly, and it finds and extracts embedded
  SPU images.
- **Relocations:** applies SCE `PT_SCE_PPURELA` and standard `RELA`, so a PRX's
  descriptors and import tables resolve. It can also write the relocated image
  for loading into Ghidra.
- **PS3 metadata:** `sceModuleInfo`, the import and export tables, `.opd`, and
  the TOC (`r2`) base with a confidence score. It refuses to set `r2` below 50%.
- **NIDs from the binary itself:** symbol-table join, cross-module join,
  own-strings brute force, and hash-variant discovery.
- **Code analysis:** a PPC64 decoder, function discovery, and a TOC-aware
  cross-reference engine that recovers the references Ghidra loses without `r2`.
- **Tools:** masked signatures, cross-version function matching, struct recovery
  from seeded functions, table scanning, and hook-site safety assessment.
- **Extensions:** engine-specific analyses plug in without forking CellScope,
  from a single file or a package, on the command line, from Python, and inside
  Ghidra through `CELLSCOPE_EXTENSIONS`. A broken extension is reported as a
  warning and never stops the rest of the analysis. `docs/EXTENSIONS.md` is the
  guide, and `examples/string_registrars.py` is a complete, tested example.

### Measured, not assumed

I confirmed three behaviors against real retail binaries and hardware, and the
toolkit now encodes them:

- The NID hash is truncated **little-endian**. 16 of a retail binary's 18 imports
  resolve that way, and none resolve the other way.
- Padding inside an `r-x` segment but outside the `SHF_EXECINSTR` sections is
  **not** executable on the console, whatever the program headers say. The cave
  finder refuses it.
- At the process entry point, `r12` and `ctr` are **not** free. A stub ending in
  `mtctr`/`bctr` failed, while the same stub ending in a relative `b` ran.

### Fixed during release testing

- `PS3_Analyze.py` and `PS3_MakeSig.py` reported "no currentProgram" under
  PyGhidra. PyGhidra builds a script's globals on demand, and the lookup used
  `dict.get()`, which skips that step. This is fixed, with a regression test that
  needs no Ghidra.
- `PS3_Analyze.py` no longer stops on a dialog when it runs headless.
- The PyGhidra scripts now declare `@runtime PyGhidra`, so Ghidra never hands
  them to the legacy Jython runtime.
- On Windows, `PS3_Analyze.py` failed with "not an ELF". Ghidra reports the
  imported file's path as `/C:/...`, which Python cannot open. The script now
  reads the copy of the original file that Ghidra keeps inside the program, so it
  no longer depends on where the file lives.
- A file that does not exist now gets a one-line error instead of a traceback.
- Output redirected to a file on Windows could crash on a symbol name with an
  unusual character. It now prints an escape code instead.
- A normal `pip install` left out the bundled NID table, so imports went
  unnamed. Every data file now ships, and the release check makes sure of it.
- Python 3.14 is supported. Ghidra's own installer only has JPype for Python 3.13
  and older, so the guide installs JPype 1.7.1 from PyPI instead.

### Documentation

- A step-by-step guide to installing and checking CellScope in Ghidra, a guide to
  writing extensions, and a command-line reference generated from the tool
  itself.
- A code of conduct, a security policy, and issue and pull request templates.

### Known limits

- There is no SELF decryption. Bring a decrypted PPU ELF from software you own.
- Only a small seed of well-known NID names ships. Harvest the rest from your own
  modules.
- Recovered structs are observation: a field exists because code touched it.
- Float values held only in floating-point registers are under-reported.

### Next

See [ROADMAP.md](ROADMAP.md) for what comes next: a one-command Ghidra import,
real signatures on OS imports, switch-table recovery, and resolving calls through
function pointers.
