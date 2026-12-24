# Verification scripts

Used for [docs/VERIFICATION_v0.6.2.md](../../docs/VERIFICATION_v0.6.2.md).

* `run_ps3ghidrascripts.sh BINARY WORKDIR` runs Ps3GhidraScripts unmodified, as
  its README's headless section says, then `DumpPs3State.java` writes
  `WORKDIR/state.tsv` (read only). Set `GHIDRA` to a Ghidra 11.4.2 folder and
  `PGS` to a Ps3GhidraScripts checkout.
* `python3 compare.py SRC BINARY STATE OUT.json` compares syscall sites and
  names, with `SRC` the CellScope `src` folder.
* `python3 compare_imports.py SRC BINARY STATE OUT.json` compares import and
  export names, and hashes every name either tool gives against its NID, the
  ones both agree on included. Names of the 9 fixed NIDs, which are not hashes,
  are held to a list and counted apart. The entry list is read from the ELF and matched
  entry by entry. It exits with 1 when a name does not hash, or when CellScope
  leaves an entry out, lists one twice, adds one or describes one differently.
* `python3 allpaths.py BINARY STATE ADDRESS...` checks, for each `sc`, whether
  every path into it loads the same `r11`. It runs without CellScope: Capstone 6
  decodes the instructions (`pip install capstone==6.0.0a11`) and the script reads the
  ELF itself, so a wrong decode in CellScope shows up as a difference. It finds
  the ways into an instruction by the same method CellScope uses, so agreement
  does not show that no path was missed. A way in it cannot read fails the path, a
  computed jump in the function is named in the verdict, and an address that holds
  no `sc` gets no verdict and exit code 1.
* `python3 check_references.py SRC BINARY` decodes and propagates independently,
  using CellScope's function boundaries and TOCs. The subprocess imports CellScope
  from `SRC` and supplies the references, switch targets and image, including PRX
  relocation. Install `capstone==6.0.0a11`. Use `--list` for non-identical results.
  A disagreement or an unverified switch gives exit code 1.
  It gives 0 on the two programs in `tests/corpus/bin`. It gives 1 on 6 of the 24
  programs tested, because it can't read 59 of their switch tables: the retail game (49),
  the SDK-built PRX (2), and `psl1ght-graphics-blitting` and `psl1ght-sys-msgdialog`, each
  with symbols and stripped (2 in each of the 4). Each table was traced by hand, and
  CellScope is right in all 59. `docs/REVIEW_FINDINGS.md`, "Each open case, traced by
  hand" and "Fifth review", says why the script stops and what decides.

* `python3 check_sleigh.py GHIDRA_FOLDER` compares the registers CellScope says each
  instruction writes with the ones Ghidra's own p-code writes, on 32,502 instruction
  words. It needs pyghidra, and `JAVA_HOME` for Ghidra's Java. Each known difference has
  its reason and source in the script. An unexplained difference or a drop below the
  recorded Ghidra 12.2 decode counts gives exit code 1.
* `python3 check_bitflow.py words | vmx | sequences | calls | cell | ghidra GHIDRA_FOLDER` holds
  `analysis/bitflow.py`, which follows a return address bit by bit, to other people's idea
  of the same instructions. QEMU runs them on real values (`qemu/state.c` says how to build
  its part). `calls` puts a call in the middle, to a function that overwrites everything the
  ABI lets it. Ghidra's p-code does the ones it has a meaning for (`sleigh_pcode.py`), and
  RPCS3's formulas stand in for what only the Cell has. A bit that differs gives exit code 1.
  `record` writes `tests/data/qemu_results.tsv`, so the tests need none of that.
* `python3 history_audit.py CLONE OUT.tsv` lists every commit and pull request of
  Ps3GhidraScripts with what happened to it. The result is in
  `tests/data/ps3ghidrascripts_history.tsv`, and the tests hold the claims file
  to it.
* `python3 baseline_tests.py 8bf7d1c` runs the tests added for issue #3 against the
  v0.6.1 code, with an adapter for the function v0.6.1 does not have. Needs the
  `v0.6.1` tag and pytest.
