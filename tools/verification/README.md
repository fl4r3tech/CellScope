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
  ones both agree on included. It exits with 1 when a name does not hash. The
  entry list is read from the ELF, so entries CellScope leaves out are counted.
* `python3 allpaths.py BINARY STATE ADDRESS...` checks, for each `sc`, whether
  every path into it loads the same `r11`. It shares no code with CellScope:
  Capstone 6 decodes the instructions (`pip install "capstone>=6"`) and the
  script reads the ELF itself, so a mistake in CellScope's decoder or walk
  cannot hide in both.
* `python3 history_audit.py CLONE OUT.tsv` lists every commit and pull request of
  Ps3GhidraScripts with what happened to it. The result is in
  `tests/data/ps3ghidrascripts_history.tsv`, and the tests hold the claims file
  to it.
* `python3 baseline_tests.py fe6f829` runs the tests added for issue #3 against the
  v0.6.1 code, with an adapter for the function v0.6.1 does not have. Needs the
  `v0.6.1` tag and pytest.
