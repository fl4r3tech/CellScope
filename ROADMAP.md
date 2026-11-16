# Roadmap

The README covers what CellScope does today. This page covers what comes next, in
order, and each item says what it fixes for you in Ghidra.

## v0.6: make Ghidra's PS3 output readable

- **One-command import.** `cellscope ghidra-import EBOOT.elf` creates the
  project, relocates a PRX, picks the right processor, sets `r2`, runs the
  analysis, and applies everything, with no manual setup steps.
- **Real signatures on imports.** OS calls decompile as
  `cellFsOpen(path, flags, &fd, NULL, 0)` instead of `FUN_xxx(param_1, ...)`.
  The prototypes come from PSL1GHT's open-source headers.
- **Switch-table recovery.** A PPC64 `switch` statement indexes a jump table
  that is addressed through the TOC. Ghidra usually cannot follow it, so it cuts
  the function in half.
- **Function-pointer calls.** Calls through 8-byte `{code, toc}` descriptors,
  including C++ virtual calls, will resolve to their targets instead of ending
  at a dead end.

## Later

- **SDK library matching.** FLIRT-style naming of statically linked SDK code in
  stripped games. CellScope will ship the *generator*, and you build the
  database from libraries you own.
- **C++ class recovery.** Rebuilding class hierarchies from GCC vtables and type
  names, with virtual methods named after their class.
- **SPU support.** Loading embedded SPU programs with
  [GhidraSPU](https://github.com/aerosoul94/GhidraSPU) and linking them to the
  PPU code that uploads them.
- **IDA and Binary Ninja export.** The analysis core does not depend on Ghidra,
  so the same results can be imported into other disassemblers.

I would love help with any of these. For anything large, open an issue first so
we can agree on the design before the code is written. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how to get started.
