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
* `python3 check_references.py SRC BINARY` works out every data reference again and
  compares it with CellScope's, with `SRC` the CellScope `src` folder. CellScope runs
  in another process and the script imports nothing of it: it reads the ELF itself and
  needs `capstone==6.0.0a11`. It also looks up each `r2` in the file and reads each
  switch table again. It exits with 1 when something is different. `--list` prints each
  reference that is not simply the same. It works on the two open source programs in
  `tests/corpus/bin`, so anyone can run it.
* `python3 history_audit.py CLONE OUT.tsv` lists every commit and pull request of
  Ps3GhidraScripts with what happened to it. The result is in
  `tests/data/ps3ghidrascripts_history.tsv`, and the tests hold the claims file
  to it.
* `python3 baseline_tests.py fe6f829` runs the tests added for issue #3 against the
  v0.6.1 code, with an adapter for the function v0.6.1 does not have. Needs the
  `v0.6.1` tag and pytest.
