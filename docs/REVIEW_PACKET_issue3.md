# Review packet: issue #3

This packet is for reviewing the issue #3 fixes before v0.6.2 is released. It holds
the issue, the references, the checks behind every statement, the changelog
section, the reply drafted for the issue, and the findings of the outside reviews. The code changes are in the pull
request and in the comparison against v0.6.1. Nothing here is released yet.

## 1. Issue #3

[Issue #3](https://github.com/fl4r3tech/CellScope/issues/3), "Wrong syscall numbers, missed syscalls and false claims about Ps3GhidraScripts", opened by
clienthax on 2026-12-12. The introduction above the first point is left out here and is on
the issue page. The rest is quoted as written:

````text
### 1. The seed syscall table is wrong

`src/cellscope/ps3/syscalls.py`, `SEED_SYSCALLS`. The names look plausible but the numbers don't line up:

| CellScope | Name it uses | Correct number | What the number actually is |
|---|---|---|---|
| 25 | sys_process_kill | 19 | sys_process_get_sdk_version |
| 24 | sys_process_getppid | 18 | (unnamed) |
| 46 | sys_ppu_thread_set_priority | 47 | sys_ppu_thread_get_join_state |
| 49 | sys_ppu_thread_stack_t | not a syscall | sys_ppu_thread_get_stack_information |
| 90 | sys_timer_usleep | 141 | sys_semaphore_create |
| 141 | sys_timer_sleep | 142 | sys_timer_usleep |
| 182 | sys_mmapper_allocate_address | 330 | sys_spu_thread_read_ls |
| 193 | sys_mmapper_search_and_map | 337 | sys_spu_thread_bind_queue |
| 228 | sys_memory_container_create | 324 / 341 | |
| 484 | sys_prx_get_module_list | 494 | _sys_prx_register_module |
| 486 | sys_prx_get_module_info | 495 | _sys_prx_register_library |
| 494 | sys_prx_get_module_id_by_name | 496 | _sys_prx_get_module_list |
| 834 | sys_fs_fcntl | 817 | sys_fs_chmod |
| 872 | sys_ss_access_control_engine | 871 | sys_ss_get_open_psid |

The docstring calls this table "deliberately small rather than pretending to be authoritative". As it stands it names `sys_semaphore_create` call sites as `sys_timer_usleep`. A complete, checked table has been available in RPCS3 and in Ps3GhidraScripts' `data/syscall.txt` for years.

### 2. Syscall discovery misses most real syscalls

`find_syscall_stubs` only matches the exact sequence `li r11,N; sc; blr`. Any `sc` where r11 was loaded earlier, or that isn't followed straight away by `blr`, gets missed. Ps3GhidraScripts' `DefinePS3Syscalls` finds every `sc` inside a defined function and works out r11 with constant propagation.

### 3. Exports with only variables are dropped

`parse_libraries`, exports loop:

```python
if not h.num_func or not h.nid_table or not h.addr_table:
    continue
```

A libent with `num_func == 0` and `num_var > 0` loses all its variables. `_header_is_sane` also only checks the function tables.

### 4. Library entry sizes contradict each other

The `libraries.py` docstring says Sony shipped 0x1C, 0x20 and 0x2C entry sizes. `_decode_libent` accepts `0x1C, 0x20, 0x28`. `_decode_libstub` accepts `0x2C, 0x30, 0x1C`. That's three different answers in one file, with no source for any of them.

### 5. False claims about Ps3GhidraScripts

- `syscalls.py`: "The old toolkit resolved syscalls from a library table." It didn't. See point 2.
- `nid.py`: "the old toolkit hardcoded a NID table and had no way to tell you the table was stale". `nids.txt` is a 9,100-entry data file that gets loaded at runtime, and every NID it can't resolve is printed. Hashing every entry with SHA-1 plus the PPU suffix (little-endian) reproduces 9,091 of 9,100. The other 9 are the special module NIDs (`module_start`, `module_info`, ...), which aren't hashes. So the "folklore-documented and drifted" framing in `nid.py` has nothing behind it.
- `pipeline.py`: "Silent guessing is what made the old toolkit hard to trust". Unresolved NIDs and syscalls were always printed.
- `README.md`: says the old scripts lose TOC references when Ghidra fails to infer r2. `AnalyzePs3Binary` sets r2 across the program before analysis runs, and `AssignPs3R2FromOpd` sets it per function from the OPD. CellScope's `apply.py` calls `set_register_everywhere("r2", ...)` too, which is the same approach.
- `analysis/sigs.py` and `PS3_MakeSig.py` describe what "the old script" (`MakePpcSig.py`) did wrong. That script isn't in Ps3GhidraScripts and never was.

### 6. The bundled NID database

`data/nids/ps3_common.txt` has about 155 entries, compared with about 9,100 in what it claims to replace. Most of those 155 are bare names that get hashed at runtime. On a real retail binary, most imports will come out unnamed.

### Requests

1. Fix the syscall numbers, or load a complete table that has been checked.
2. Remove or correct the statements about Ps3GhidraScripts listed above.
3. Drop "replaces" from the README and CHANGELOG until CellScope at least matches the existing tooling on syscall and NID coverage.
````

## 2. References

* This review: draft pull request <https://github.com/fl4r3tech/CellScope/pull/4>,
  changes since v0.6.1:
  <https://github.com/fl4r3tech/CellScope/compare/v0.6.1...review/issue-3>
* Ps3GhidraScripts, pinned at commit
  [`ea29835ae0d1412d8a7795dc49142ed51acb72cd`](https://github.com/clienthax/Ps3GhidraScripts/tree/ea29835ae0d1412d8a7795dc49142ed51acb72cd)
* psdevwiki, syscall names:
  <https://www.psdevwiki.com/ps3/LV2_Functions_and_Syscalls>
* psdevwiki, library entry layouts: <https://www.psdevwiki.com/ps3/PRX>
* RPCS3 syscall table, `rpcs3/Emu/Cell/lv2/lv2.cpp` at commit `33afa21`:
  <https://github.com/RPCS3/rpcs3/blob/33afa21ffc9d/rpcs3/Emu/Cell/lv2/lv2.cpp>
* RPCS3 PRX loader (entry layouts, how exports hold variables),
  `rpcs3/Emu/Cell/PPUModule.cpp`:
  <https://github.com/RPCS3/rpcs3/blob/33afa21ffc9d/rpcs3/Emu/Cell/PPUModule.cpp>
* RPCS3 module NID names, `rpcs3/Emu/Cell/PPUFunction.cpp`:
  <https://github.com/RPCS3/rpcs3/blob/33afa21ffc9d/rpcs3/Emu/Cell/PPUFunction.cpp>
* Ps3GhidraScripts pull requests (all 38 read from `refs/pull`, numbers 2 to 62):
  <https://github.com/clienthax/Ps3GhidraScripts/pulls?q=is%3Apr>
* Ps3GhidraScripts issues (24, all closed, 7 read in full and 17 by title on
  Dec 14, 2026):
  <https://github.com/clienthax/Ps3GhidraScripts/issues?q=is%3Aissue>

## 3. The claims file (docs/PS3GHIDRASCRIPTS_CLAIMS.md)

### What CellScope says about Ps3GhidraScripts, and the evidence

CellScope was started after working with clienthax's
[Ps3GhidraScripts](https://github.com/clienthax/Ps3GhidraScripts). Issue #3 pointed
out that some of what CellScope said about that project was false. This file lists
every statement CellScope v0.6.1 made about it, checks each one, and records what
was done. **Rule: no statement about another tool ships without a row here backing
it.**

#### How each statement was checked

1. **Source.** Ps3GhidraScripts at commit
   [`ea29835ae0d1412d8a7795dc49142ed51acb72cd`](https://github.com/clienthax/Ps3GhidraScripts/tree/ea29835ae0d1412d8a7795dc49142ed51acb72cd)
   (written Nov 7, 2026, committed Nov 15, 2026, the newest commit on Dec 14,
   2026). Line numbers below are at that commit.
2. **Running it.** The scripts were run unmodified, the way its README's "Headless
   mode" section says: import with `-processor PowerPC:BE:64:A2ALT-32addr -cspec
   default -noanalysis -postScript AnalyzePs3Binary.java`, then auto analysis with
   `-preScript Ps3DisableNoReturnDiscovery.java -postScript DefinePS3Syscalls.java`,
   with the `r2` line its README asks for added to `ppc_64_32.cspec`. A separate
   read only script then wrote out what the program held (symbols, functions, every
   `sc` and its references, `r2` per memory block). The test binaries and the
   results are in [VERIFICATION_v0.6.2.md](VERIFICATION_v0.6.2.md).
   * On Ghidra 12.2 `DefinePS3Syscalls.java` does not compile (see row 3), so the
     scripts were run on **Ghidra 11.4.2**, a version in the project's own CI
     matrix, with Java 21. Ghidra 11.4.2's `TaskMonitor` still has
     `checkCanceled()`, and Ghidra 12.2's does not (checked in both `Utility.jar`
     files).
3. **History, pull requests and issues.** All 97 commits on its branches were
   checked for older versions of each claim. All 38 pull requests (numbers 2 to 62)
   were read from the repository itself (`refs/pull`): 33 landed on `master`, some
   by rebase or squash, so they were matched by content, and 5 did not (2, 30, 40, 53, 60).
   The list is published: `tests/data/ps3ghidrascripts_history.tsv` has every
   commit, every pull request with where it landed, every file the history has ever
   held (the files inside the one `.zip` that was committed for a time included), and
   the searches behind "no commit mentions". `tools/verification/history_audit.py`
   writes it from a clone, so anyone can run it again. It covers the repository as it
   was on Dec 14, 2026, and gave the same commits and pull requests on Dec 15. What it
   can show has limits: a search finds a word and not what code does, the `.jar` files
   are not opened, and the files attached to releases were not looked at.
   The issues page, read on Dec 14, 2026 with the Open filter, lists no open
   issues. The other 24 numbers from 1 to 62 (1, 4, 5, 7, 10, 12, 17, 19 to 25, 28,
   29, 41, 42, 46, 47, 52, 54, 55, 59) are all closed issues: the same page with the
   Closed filter lists exactly these 24, with their titles and comment counts. The
   text of seven of them, 1, 5, 10, 19, 22, 24 and 41, was read on Dec 14, 2026 (5, 10,
   22, 24 and 41 from screenshots of every comment, where long lines of logs and code
   are cut off). The text of the other 17 could not be read here, so each of
   those counts as evidence only for what its title says. What the tracker shows for each row is in
   "The tracker, row by row" at the end.
4. **The version before the 2026 changes.** Two pull requests changed how the
   scripts behave in 2026: 56 (on `master` Apr 9) catches a failed `createData`
   and prints a warning where the script used to stop, and 62 (Nov 15) lets the
   scripts find `nids.txt` and `syscall.txt` next to the scripts folder, adds
   `Ps3DisableNoReturnDiscovery.java`, and adds the README's "Headless mode"
   section. Commit `d8893f6` (Apr 8, 2026), from before both, was run unmodified on
   the same three real binaries the way its README said then, installed as an
   extension (before 62 it found its data files only that way).

Verdicts: **confirmed**, **wrong**, **unproven** (no evidence either way, so it was
removed), **true for an older version only**. No statement turned out to be true
only for an older version. The data files changed twice in its history:
`54ab5e9` (Nov 5, 2021) added 28 NIDs to `nids.txt` (9,072 entries to 9,100), and
`d3d76fa` (Apr 19, 2025) corrected the spelling of comments in `syscall.txt`. Both
files are the same at `d8893f6` and `ea29835`. `d8893f6` ran to the end on all three real
binaries and gave the same symbols, NID names and syscall numbers as `ea29835`.
The only difference was one retail game `sc` that fell outside every function
without the newer pre script, so it was not named.

#### Statements about Ps3GhidraScripts

| # | Where (v0.6.1) | Statement | Verdict | Evidence | Done |
|---|---|---|---|---|---|
| 1 | README.md:9 | "CellScope is a ground-up replacement for the `Ps3GhidraScripts` family." | wrong | On the retail game it named all 203 imports to CellScope's 57, and before v0.6.2 it found syscalls CellScope did not (VERIFICATION, sections 3 and 4). | Removed. |
| 2 | README.md:9 to 10 | "a Java Ghidra extension, so every Ghidra release needs a matching `.zip`" | confirmed | Its README line 17: "grab the .zip in release corresponding to your Ghidra version". Its CI (`.github/workflows/main.yml`) builds one per Ghidra version, 18 versions from 11.2 to 12.2. | Kept, reworded. |
| 3 | README.md:11 | "every internal API change breaks them" | partly: one case shown, "every" not | On Ghidra 12.2, `DefinePS3Syscalls.java` line 250 calls `tMonitor.checkCanceled()`, which Ghidra 12.2 no longer has: the run fails with `error: cannot find symbol ... method checkCanceled()`. Its CI builds the extension with `./gradlew`, which packs the scripts without compiling them, so the CI passes anyway. | Replaced by this one case. |
| 4 | README.md:11 to 13 | "a stack trace from inside Ghidra that you cannot reproduce outside the GUI" | wrong | Its README lines 45 to 54 document headless mode (added Nov 15, 2026, pull request 62), and every run here was headless, `d8893f6` from before that included. | Removed. |
| 5 | README.md:13 to 15 | When the analyzer fails to infer `r2`, every TOC reference silently disappears. | wrong | `AnalyzePs3Binary.setR2` (lines 308 to 317) sets `r2` on every memory block before analysis. On the retail game every memory block held the same `r2` value afterwards (see the note below the table). `AssignPs3R2FromOpd` (lines 116 to 140) sets it per function from the descriptors. | Removed. |
| 6 | README.md:146 | Signatures are "the successor to `MakePpcSig.py`". | wrong as a statement about Ps3GhidraScripts | No file of that name is in the published list of every file its branches, tags and pull requests have held, and no change or commit message has the name. The list holds one Python script, `FindPs3JumptableTargets.py`, which finds switch targets. In the scripts the word "signature" is only in two comments of `DefinePS3Syscalls.java`, about the argument types of system calls. So no signature script was found. Code kept somewhere else is not covered. Where that script comes from is not known here. | Removed. |
| 7 | README.md:440 | "CellScope was inspired by, and replaces, clienthax's `Ps3GhidraScripts`." | "replaces" wrong (see row 1) | | Reworded: "inspired by" kept, and the next sentence says CellScope does not replace it, with the import counts. |
| 8 | CHANGELOG.md:156 | "It replaces the Java `Ps3GhidraScripts` extension and, unlike it, handles PRX relocations." | "replaces" wrong. Relocations confirmed | Its README line 5: "Relocations are not currently supported." On the SDK-built PRX (3,602 relocations), Ghidra did not disassemble three functions in its run that CellScope analyzed after relocating (VERIFICATION, section 3). | "replaces" removed. |
| 9 | ghidra_scripts/PS3_MakeSig.py:7 to 10 | "The successor to MakePpcSig.py", and "the old script kept those bytes fixed". | wrong as a statement about Ps3GhidraScripts (see row 6) | | Removed. The comment now says what PS3_MakeSig does. |
| 10 | src/cellscope/analysis/sigs.py:1, 17 to 22 | The same, and "the old script kept those bytes fixed and produced a signature that broke on the next build". | wrong as a statement about Ps3GhidraScripts (see row 6) | | Removed. |
| 11 | src/cellscope/ps3/syscalls.py:3 | "The old toolkit resolved syscalls from a library table." | wrong | `DefinePS3Syscalls` finds every `sc` in every defined function (lines 249 to 256) and works out `r11` with Ghidra's `SymbolicPropogator` (lines 286 to 289). `Data/syscall.txt` only names the number. Run: 451 of 453 `sc` sites on the retail game got a number. | Removed. |
| 12 | src/cellscope/ps3/nid.py:19 to 20 | "the old toolkit hardcoded a NID table and had no way to tell you the table was stale" | wrong | `FnidUtils.loadFnids` (lines 34 to 41) reads `data/nids.txt` at run time. `GetNameForFnid` prints `Missing fnid, module: ...` for every NID it cannot name (line 27). | Removed. |
| 13 | src/cellscope/ps3/nid.py:14 to 15, 35 to 36, 67 | The NID hash is "folklore-documented and has drifted between sources". | unproven | No source was given. Hashing every name in its 9,100 entry `nids.txt` with CellScope's own `nid_for_name` reproduces 9,091. The other 9 are fixed NIDs, which are not hashes: 6 that RPCS3 names the same way (`module_start`, `module_info`, ...) and 3 found only in that file (`module_stop_level`, `init`, `fini`). | Removed. |
| 14 | src/cellscope/pipeline.py:16 to 17 | "Silent guessing is what made the old toolkit hard to trust" | wrong | Unknown NIDs are printed (row 12). A syscall whose number cannot be worked out is printed and bookmarked (`DefinePS3Syscalls` lines 291 to 293). The retail game run printed and bookmarked 2. | Removed. |
| 15 | src/cellscope/ps3/libraries.py:11 to 13 | "Sony shipped 0x1C, 0x20 and 0x2C variants. Hardcoding one is why the old scripts desynced and produced garbage on unusual modules." | partly | It does use fixed sizes: the entry count is the table size divided by 0x2C for imports and 0x1C for exports (`AnalyzePs3Binary` lines 322, 338, 356, 367, and the same for exports). But 0x20 has no source, every entry in every test binary is 0x2C or 0x1C, and no case of it going wrong was found. | Removed. The docstring now cites psdevwiki and RPCS3 for the sizes. |
| 16 | src/cellscope/ps3/moduleinfo.py:5 to 8 | It "located these structures by trusting one thing: a segment type, or a fixed arithmetic trick on program header 0", and "the whole run failed" on unusual binaries. | partly | It does find them by program header type (`AnalyzePs3Binary` lines 111 to 133), as RPCS3's loader does. No failure was found: it ran on all three real test binaries. It stopped only on the synthetic test image, which has no section headers. It finds `.opd` by address: the section just before the first one that starts after the entry pointer (lines 51 to 62). With no section list there is nothing to find, and the run stops at line 71 on address 0. | Removed. |
| 17 | src/cellscope/elf/elffile.py:618 | "The old toolkit's most common 'it doesn't work' report is someone feeding it a retail `EBOOT.BIN`." | unproven | No count backs it. Two of its 24 issue titles name an eboot ([4](https://github.com/clienthax/Ps3GhidraScripts/issues/4), [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20)), but a title does not say what caused the report, and several reports have titles that name no cause. So the titles can neither show the statement nor rule it out. No commit and no pull request has `SELF` as a word, and the letters `EBOOT` are only in NID names such as `cellGameBootCheck` (published list). | Removed. |
| 18 | src/cellscope/errors.py:6 to 7 | The parser's error design is "the whole reason the old toolkit was painful to debug". | unproven | No evidence. An opinion stated as fact. | Removed. |
| 19 | README.md:13 | "They also inherit Ghidra's PPC64 weaknesses." | unproven | No evidence was ever given, and it names no weakness that can be checked. The example after it is row 5, which is wrong. | Removed, and not brought back. |
| 20 | README.md:377 to 378, src/cellscope/data/nids/README.md | "A stale table baked into a release is exactly the failure this toolkit exists to avoid." | wrong if it means Ps3GhidraScripts, which it does not name | Its `nids.txt` is a data file read at run time that says which NIDs it cannot name (row 12), it was added to in 2021 (`54ab5e9`), and it named all 203 imports on the retail game. | Removed in both files. |

Note on row 5: the claim is wrong as written. What is true, and what the
verification shows, is narrower: `AnalyzePs3Binary` gives the whole program one
`r2`.

* In an executable it is the one in the first descriptor of `.opd` (`handleExec`,
  lines 69 to 91), so in a program with more than one TOC the functions of the
  second TOC get the first one's value unless `AssignPs3R2FromOpd` is also run. Its
  README does not list `AssignPs3R2FromOpd` among the steps.
* In a PRX it is `gp_value` from the module information (`setR2FromModuleInfo`,
  lines 302 to 306). `AssignPs3R2FromOpd` does not handle PRX files: it prints
  "Wrong type of file" and stops (lines 78 to 82).

CellScope does not say this anywhere public. It is recorded here only because it
explains a difference in the comparison.

#### Statements v0.6.2 makes about Ps3GhidraScripts

Every public text of v0.6.2 was searched for statements about Ps3GhidraScripts:
README.md, the CHANGELOG, VERIFICATION, CONTRIBUTING.md, the other docs, the source
comments, and the reply drafted for issue #3. Each one is listed here with what
backs it, checked again at `ea29835`. A test fails when a quoted sentence is no
longer in the file named.

| # | Where | Statement | Verdict | Evidence |
|---|---|---|---|---|
| N1 | README.md | "Its README asks for the release `.zip` that matches your Ghidra version" | confirmed | Its README line 17 (row 2). |
| N2 | README.md | "on Ghidra 12.2, `DefinePS3Syscalls.java` no longer compiles" | confirmed | Line 250 calls `checkCanceled()`, and the run on 12.2 fails on it (row 3). It is the only call of that name in the scripts. |
| N3 | README.md | "its 9,100 entry NID database named 203 of 203 imports" | confirmed | `data/nids.txt` has 9,100 lines. VERIFICATION section 4, 203 of 203, every name hashes. |
| N4 | CHANGELOG.md | "Ps3GhidraScripts gives the same 451 numbers" | confirmed | VERIFICATION section 3: 451 numbered by both, 0 different, the same 2 numbered by neither. |
| N5 | CHANGELOG.md | "Ps3GhidraScripts sets the same value." | confirmed | Its run on the PSL1GHT sample left `r2` at 0x103F4 on 26 of the 27 memory blocks and no value on the other. |
| N6 | CHANGELOG.md | "Unlike the Java `Ps3GhidraScripts` extension, it handles PRX relocations" | confirmed | Its README line 5: "Relocations are not currently supported." (row 8). |
| N7 | CHANGELOG.md | "33 of its 38 landed and 5 did not" | confirmed | `tests/data/ps3ghidrascripts_history.tsv`, held by a test. |
| N8 | docs/VERIFICATION_v0.6.2.md | "the repository has no license file" | confirmed | No file named like a license or a copying notice is in the published list of every file it has held, `ea29835` included. `DefinePS3Syscalls.java` starts with Ghidra's own Apache 2.0 header, and pull request 40, which did not land, put that header on six other scripts. Neither covers `data/nids.txt`, which has no header. |
| N9 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts' `data/syscall.txt` names it `sys_time_get_system_time`" | confirmed | Line 152 of that file, for number 146. RPCS3 has `sys_time_set_current_time` (`tests/data/rpcs3_syscalls.tsv`). |
| N10 | docs/VERIFICATION_v0.6.2.md | "`DefinePS3Syscalls` only looks inside function bodies" | confirmed | Lines 249 to 256: it goes through the instructions of each function's body. |
| N11 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts stops on the synthetic file with "Could not find OPD"" | confirmed | `AnalyzePs3Binary.java` line 64, and the log of that run. The exception that ends it comes from line 71. |
| N12 | docs/VERIFICATION_v0.6.2.md | "reads `num_func + num_var + num_tlsvar` NIDs for every entry" | confirmed, from its source only | `AnalyzePs3Binary.java` lines 591 and 611. No run shows it, because no real binary at hand has such an entry. |
| N13 | docs/VERIFICATION_v0.6.2.md | "as both projects' READMEs ask" | confirmed | Its README lines 21 to 24, the `r2` line in `ppc_64_32.cspec`. |
| N14 | reply | "Your CI builds the extension without compiling the scripts" | confirmed | `.github/workflows/main.yml` line 38 runs `./gradlew`, which packs `ghidra_scripts` (row 3). |
| N15 | reply | "neither can number the other 2" | confirmed | Its run printed and bookmarked both (row 14), and CellScope lists both as unknown. |
| N16 | reply | "Your scripts end up with the same value on the sample I tested (0x103F4)" | confirmed | See N5. |
| N17 | CHANGELOG.md | "Ps3GhidraScripts' database names 203 of 203 imports and CellScope's names 57" | confirmed | See N3. |
| N18 | docs/VERIFICATION_v0.6.2.md | "11.4.2 is in its CI matrix" | confirmed | `.github/workflows/main.yml` line 10. |
| N19 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts prints and bookmarks them" | confirmed | `DefinePS3Syscalls.java` lines 291 to 293, and the log of the run on the retail game (row 14). |
| N20 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts was right." | confirmed | About the 10 sites CellScope first left unnumbered: its numbers are the ones `allpaths.py` finds on every path, VERIFICATION section 3. |
| N21 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts does not apply the PRX's relocations (its README says so)" | confirmed | See N6. |
| N22 | docs/VERIFICATION_v0.6.2.md | "section that holds the entry pointer as `.opd`, by address and not by name" | confirmed | `AnalyzePs3Binary.java` lines 51 to 62 (row 16). |
| N23 | reply | "both tools number the same 451 with the same numbers" | confirmed | See N4. |
| N24 | reply | "your database names all 203 imports" | confirmed | See N3. |
| N25 | reply | "the repo has no license file" | confirmed | See N8. |
| N26 | reply | "line 250 calls `TaskMonitor.checkCanceled()`, which 12.2 no longer has" | confirmed | See N2. |
| N27 | reply | "data/syscall.txt names 146 `sys_time_get_system_time`" | confirmed | See N9. |

The text written for pull request #4 says three things about Ps3GhidraScripts, and all
three are in rows above: the same 451 numbers (N4), all 203 imports named (N3), and no
license file (N8).

#### Statements about CellScope's own results that were wrong

Issue #3 also showed that CellScope's statements about itself had not been checked
against real data. These were.

| # | Where (v0.6.1) | Statement | Verdict | Evidence | Done |
|---|---|---|---|---|---|
| A | README.md:79 to 80, syscalls.py docstring | "Syscall stubs, found by their shape (`li r11,N`, `sc`, `blr`), so the result cannot go stale" | wrong | That shape matched 0 `sc` sites in every real test binary (0 of 453 in the retail game, 0 of 53 in the PSL1GHT sample, 0 of 7 in the PRX). | Fixed in v0.6.2. The README now says how syscalls are found. |
| B | README.md:87 to 89, nidharvest.py docstring | The symbol-table join "gives you ground truth" | wrong for imports | In PSL1GHT builds an import's stub symbol is PSL1GHT's name (`ioPadGetData_stub` for `cellPadGetData`), and v0.6.1 used 100 such names as NID names in one sample. In an SDK-built PRX, v0.6.1 named the two module entry points after data symbols that are somewhere else. | Fixed in v0.6.2. |
| C | syscalls.py comment | The table "is deliberately small rather than pretending to be authoritative" | confirmed for v0.6.1 (57 entries), still small | v0.6.2 has 112 entries, every one the same call in psdevwiki and RPCS3 (99 spelled the same, 13 that differ by one leading underscore or a version number). | Kept, reworded. |

#### The tracker, row by row

What Ps3GhidraScripts' pull requests and issues say about each row. "Landed" means
the change is on `master` at `ea29835`. Except for 1, 5, 10, 19, 22, 24 and 41, issues were read by title only
(see "How each statement was checked"), so any other issue is listed when its title bears
on the row, and what its text says is not known.

| # | Tracker evidence |
|---|---|
| 1 | Nothing relevant. |
| 2 | Backs it. Pull requests [44](https://github.com/clienthax/Ps3GhidraScripts/pull/44), [45](https://github.com/clienthax/Ps3GhidraScripts/pull/45), [49](https://github.com/clienthax/Ps3GhidraScripts/pull/49), [50](https://github.com/clienthax/Ps3GhidraScripts/pull/50), [51](https://github.com/clienthax/Ps3GhidraScripts/pull/51), [57](https://github.com/clienthax/Ps3GhidraScripts/pull/57) and [58](https://github.com/clienthax/Ps3GhidraScripts/pull/58) (landed) each add Ghidra versions to the build matrix, one `.zip` per version. Issues [23](https://github.com/clienthax/Ps3GhidraScripts/issues/23), [55](https://github.com/clienthax/Ps3GhidraScripts/issues/55) and [59](https://github.com/clienthax/Ps3GhidraScripts/issues/59) ask for builds for newer Ghidra versions. |
| 3 | Backs the "partly" with more cases. The scripts needed changes for Ghidra 9.2 ([2](https://github.com/clienthax/Ps3GhidraScripts/pull/2) and the commits before it, which change which ELF header fields are read), 10.3 (`cbbdf6c`, a changed `ConstantPropagationContextEvaluator` constructor in `DefinePS3Syscalls`), 11.0 (`5f6fd26`, `ExtensionUtils` moved package) and 12.2 (`checkCanceled`, not fixed). [26](https://github.com/clienthax/Ps3GhidraScripts/pull/26) dropped builds before 10.3 "as the API has changed", and [40](https://github.com/clienthax/Ps3GhidraScripts/pull/40) (not merged) is titled "bump ghidra APIs". Issue titles name Ghidra versions it did not work with, [17](https://github.com/clienthax/Ps3GhidraScripts/issues/17) (10.1.3) and [21](https://github.com/clienthax/Ps3GhidraScripts/issues/21) (10.2.2), and scripts not compiling or not showing, [19](https://github.com/clienthax/Ps3GhidraScripts/issues/19), [52](https://github.com/clienthax/Ps3GhidraScripts/issues/52) and [54](https://github.com/clienthax/Ps3GhidraScripts/issues/54). Issue 19's text was read: the cause was never found, and one user got past it with an older Java, so it is not shown to be a Ghidra API break. The text of the others was not read. No pull request or issue title mentions `checkCanceled`. Four breaks are shown, not every change. |
| 4 | Verdict holds, evidence corrected. The "Headless mode" section came with [62](https://github.com/clienthax/Ps3GhidraScripts/pull/62) (landed Nov 15, 2026). Its commit message says headless runs without the extension installed used to stop at the first import stub (reproduced here at `d8893f6`), and that runs with the extension installed already worked (the baseline it compares against). The README line numbers were given as 45 to 56. The file has 54 lines. |
| 5 | The statement stays wrong as written, but users did report TOC problems. Issue [5](https://github.com/clienthax/Ps3GhidraScripts/issues/5) is titled "TOC incorrectly parsed on prototype elfs" and [41](https://github.com/clienthax/Ps3GhidraScripts/issues/41) "Understanding R2 register". Both were read, and both are about prototype builds. In 5 the user reports that `AnalyzePs3Binary` picks the wrong TOC, and clienthax's answer is to use auto analysis and then the script that sets `r2` from `.opd`. In 41 the user had wrong `r2` values from `AnalyzePs3Binary` too, then ran the `.opd` script: it found 3 TOCs and set many functions correctly, but some functions got no `r2` at all, partly because Ghidra had no function at their address and partly for a reason the thread does not find. The user set those by hand. clienthax closed it with "Mostly fixed by ghidra fixes now". That fits the code at `ea29835` (see the note on row 5): one value for the whole program unless the second script is run. It shows wrong values, and missing ones for some functions of a prototype, not every TOC reference disappearing, which is what the statement said. |
| 6 | Backs it, as far as the name goes: no commit on a branch, a tag or a pull request mentions `MakePpcSig`. |
| 7 | Nothing relevant. |
| 8 | Backs the relocations part. No pull request mentions relocations, and the sentence is in the README of every commit that has one (line 5, or line 6 in older ones). Issue [47](https://github.com/clienthax/Ps3GhidraScripts/issues/47) asks how to decompile static libraries. Its text was not read. |
| 9 | Backs it (see row 6). |
| 10 | Backs it (see row 6). |
| 11 | Backs it. [48](https://github.com/clienthax/Ps3GhidraScripts/pull/48) (landed) changes only comment typos in `data/syscall.txt` and `DefinePS3Syscalls.java`, and 62 only changes where `syscall.txt` is found. `d8893f6` numbered every `sc` it reached the same way. |
| 12 | Backs it. The commit message of 62 reports its own test printing the same 76 unknown NIDs with and without the change. The title of issue [12](https://github.com/clienthax/Ps3GhidraScripts/issues/12) is "New nid". Commit `54ab5e9` added 28 NIDs to the file (see above), so the table was kept up to date. [53](https://github.com/clienthax/Ps3GhidraScripts/pull/53) (Oct 2025, not merged) would rewrite 1,663 names in `nids.txt` as demangled C++ names. It is not part of the published file. |
| 13 | Nothing that changes it. The count of 9,091 is for the published `nids.txt`. If 53 were merged, its 1,663 demangled names would no longer hash to their NIDs as written. |
| 14 | Backs it for `ea29835`. [56](https://github.com/clienthax/Ps3GhidraScripts/pull/56) (landed Apr 9, 2026) prints "Could not create data at" where a failed `createData` used to stop the script, and 62 shows unknown NIDs being printed. Issue [10](https://github.com/clienthax/Ps3GhidraScripts/issues/10) (2021, text read) says the script never asks for `nids.txt` (its title spells it `ndis.txt`), and clienthax answers that the file is bundled in the extension now. That is no sign of silent guessing: since `0eb1987` (Mar 22, 2021) the file comes inside the extension, and in every commit with the scripts the code calls `askFile` when it does not find it, so no version goes on without it. Issue [1](https://github.com/clienthax/Ps3GhidraScripts/issues/1) (2020, text read) also says the script did not ask: there it had already stopped on an error, fixed in `e040832`. |
| 15 | Nothing relevant. The only commits that touch a line with `0x2C` or `0x1C` in a script are the first one and the move to an extension (`221f86d`, `0eb1987`). |
| 16 | Verdict holds, and no issue adds to it. Issues [22](https://github.com/clienthax/Ps3GhidraScripts/issues/22) ("shData" is null) and [24](https://github.com/clienthax/Ps3GhidraScripts/issues/24) (a null from `Data.getComponent(int)`) are not evidence of a failure on a normal PS3 program. Both were read. Both errors come from `Ps3ElfUtils.parseSections`. 22's user closed it after finding they had taken the PS3 for little endian. 24 was about a program from a CTF competition, which clienthax said does not seem to follow some of the script's assumptions. Another contributor later asked there which endianness was picked, no answer is shown, and it was closed after that contributor's README change landed ([39](https://github.com/clienthax/Ps3GhidraScripts/pull/39)), so its cause is not confirmed. That README change is line 11, which gives 22's mistake as a known one: "Make sure to select the BIG endian, otherwise the scripts will throw an error". Issue [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20) is titled "Cannot find elf header of eboot", cause not known here. Before 56 a failed `createData` also stopped the whole run. `d8893f6`, from before 56, ran to the end on all three real binaries. The synthetic image stops both versions at the same call (`applyDataForce` from `handleExec`, line 71), which 56 did not change. |
| 17 | Does not settle it. Issues [4](https://github.com/clienthax/Ps3GhidraScripts/issues/4) and [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20) are the only titles that name an eboot. An earlier version of this file counted titles and called the statement wrong. Counting titles cannot show how often something was the cause, so the verdict is unproven. Another reviewer quotes 4's error, a `NullPointerException` in `applyProcessInfo`, and says `7d72232` closed it. That commit is on `master` (Jan 7, 2021) and makes the script search for the program headers instead of assuming where they are, so that error led to a fix in the script. The first reviewer says the same issue also had trouble unpacking the file at the start. In three of the issues read in full the user had a decrypted file: the user in [1](https://github.com/clienthax/Ps3GhidraScripts/issues/1) had decrypted the program first, and the user in [19](https://github.com/clienthax/Ps3GhidraScripts/issues/19) got the same script loading error with three decrypted eboots, and the user in [22](https://github.com/clienthax/Ps3GhidraScripts/issues/22) had decrypted theirs too. |
| 18 | Nothing relevant. |
| 19 | Nothing relevant. |
| 20 | See row 12. |
| A to C | Nothing relevant. These are about CellScope. |

## 4. The verification (docs/VERIFICATION_v0.6.2.md)

### Verifying v0.6.2 end to end, beside Ps3GhidraScripts

This is what was run to check the issue #3 fixes, the numbers it gave, and every
place CellScope and Ps3GhidraScripts disagree, with which one is right and why.
The statements about Ps3GhidraScripts themselves are checked in
[PS3GHIDRASCRIPTS_CLAIMS.md](PS3GHIDRASCRIPTS_CLAIMS.md).

The first runs were on Dec 14, 2026, on Linux, on my own setup, and they
were repeated the same way on Dec 15 and Dec 16 after the review fixes and the fixes
that came after them. Only the tests have also run on Windows, in CI. Nobody else has repeated the runs on real programs.

#### 1. What was run

| | |
|---|---|
| CellScope | this branch, version 0.6.2, against v0.6.1 (`ae0b2b3`) for the before numbers |
| Ps3GhidraScripts | commit `ea29835ae0d1412d8a7795dc49142ed51acb72cd`, unmodified |
| Ghidra for CellScope | 12.2 (`ghidra_12.2_PUBLIC_20261016.zip`, sha256 `2c2cd776...a7be67`), Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 |
| Ghidra for Ps3GhidraScripts | 11.4.2 (`ghidra_11.4.2_PUBLIC_20250826.zip`, sha256 `795a0207...e037a6`), OpenJDK 21. Its `DefinePS3Syscalls.java` does not compile on 12.2 (claims file, row 3). 11.4.2 is in its CI matrix. |
| Ghidra change | `<register name="r2"/>` added to the `<unaffected>` list of `ppc_64_32.cspec` in both Ghidras, as both projects' READMEs ask |

Ps3GhidraScripts was run the way its README's "Headless mode" section says
(`tools/verification/run_ps3ghidrascripts.sh`), then
`tools/verification/DumpPs3State.java` wrote out what each program held, read
only. `tools/verification/compare.py` and `compare_imports.py` line the two up.
`allpaths.py` is a second check of the syscall numbers that runs without CellScope.
Section 3 says what it can and cannot show.

**Test binaries.** The same file went to both tools each time.

| Name here | What it is | Why |
|---|---|---|
| retail game | the main executable of a commercial PS3 game, decrypted from my own disc copy. Not named and not shipped: CellScope keeps game files out of the repository. | the case that matters |
| PSL1GHT sample | `sys/threadtest` from PSL1GHT, built for CellScope's test corpus (sha256 `c4914474...f97796`) | open source homebrew, with symbols to check answers against |
| SDK-built PRX | a PRX I built with Sony's SDK for a private project, with symbols. Not shipped. | exports, variables, relocations |
| synthetic export file | `tests/synthetic_varexport.py`: CellScope's synthetic executable plus an export entry with only variables | no real binary at hand has one |

#### 2. CellScope's own tests

```
python3 -m pytest -q
229 passed in 19.35s

python3 run_tests.py   (pytest blocked, the built-in runner)
229 passed, 0 failed, 0 skipped
```

These counts are for the issue #3 fixes as first reviewed (`8bf7d1c`). The fixes
after that added more tests. There are 563 now. With Ghidra installed they pass.
Without it, as in CI, both runners pass 562 and skip 1, the one that asks Ghidra
([REVIEW_FINDINGS.md](REVIEW_FINDINGS.md)).

v0.6.1 had 206 tests, so there are 23 new tests: 12 for syscall discovery, 1 for
the syscall table, 9 for the library tables and 1 for the harvest. They were also
run against the v0.6.1 code, where 18 of them fail:

| | new tests | fail on v0.6.1 | pass on v0.6.1 |
|---|---|---|---|
| syscall discovery | 12 | 10 | 2 |
| syscall table | 1 | 1 | 0 |
| library tables | 9 | 6 | 3 |
| harvest | 1 | 1 | 0 |

The 5 that pass pin behavior v0.6.1 already had right (a stray `sc` word is not
reported, and an `li` and `sc` together outside every function are found, among
them).

As committed, `tests/test_syscall_sites.py` cannot be collected on v0.6.1, because
it imports `find_syscalls`, which is new. `tools/verification/baseline_tests.py
8bf7d1c` does the run above: it puts v0.6.1's `src` under these tests with a small
adapter that calls v0.6.1's `find_syscall_stubs` and reports its results the new
way. An earlier version of this section gave 11 of 12 for syscall discovery from a
run whose adapter was not kept. With the published one it is 10 of 12.

Each of the 8 pieces of the new syscall code was also broken in turn by hand, and a
test caught every one. That was done once, at `8bf7d1c`, and has no script.

Ghidra smoke test on Ghidra 12.2, `python tools/ghidra_smoke.py --ghidra ...`:
`132/132 checks passed`, `GHIDRA SMOKE TEST: PASS`. It had 53 checks at `8bf7d1c`, and 79
came later, for the exit codes, for PRX symbols, for each script before and after
auto-analysis, and for functions with a bookmark or a reference of yours. The Ghidra runs here and in section
6 were first made at `8bf7d1c` and repeated between Dec 15 and 24, 2026 after each round of fixes,
with the same results for the retail game, apart from the three counts in section 6.

#### 3. Syscalls

| | retail game | PSL1GHT sample | SDK-built PRX |
|---|---|---|---|
| `sc` instructions in the code | 453 | 53 | 7 |
| CellScope v0.6.1: sites found | 0 | 0 | 0 |
| CellScope v0.6.2: sites found, numbered | 453, 451 | 53, 53 | 7, 7 |
| Ps3GhidraScripts: sites seen, numbered | 453, 451 | 53, 53 | 1, 1 |
| same number in both | 451 | 53 | 1 |
| different number | 0 | 0 | 0 |
| numbered by one tool only | 0 | 0 | 6 (CellScope) |
| numbered by neither | 2 | 0 | 0 |
| distinct numbers seen, same name in both | 70 of 70 | 40 of 41 | 1 of 1 |

**Checked without CellScope's code.** `allpaths.py` was rerun on all 453 retail
game sites after it was rewritten on Capstone 6. It finds one `r11` value on every
path for 451 of them, the same number CellScope gives each time, whether or not
`sc` is assumed to keep `r11`. It settles none of the other 2, which CellScope
leaves unnumbered.

What that shows is limited. The script decodes with Capstone and reads the ELF
itself, so a wrong decode in CellScope would show up as a difference. But both
tools find the ways into an instruction by the same method: the instruction before
it, and the direct branches to it from inside the function. A path that method
misses is missed by both. The case to fear is a computed jump (`bctr`) inside the
function. None of the 453 retail sites, the 7 in the SDK-built PRX or the 982 in
the 22 corpus programs sits in a function that has one. A jump in from another
function is not looked for.

**Functions named after their syscall: 5 on the retail game.** The first v0.6.2
draft named 24 and the first review fix 8. Each of the 24 was decoded with
Capstone 6, and a name stayed only when the function makes one call on every path
and returns its result ([REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), rows A7 and
R2-4, and "Chunk 4b"). One of the 5 fixes an argument: `sys_spu_thread_write_ls`
is always called with a size of 4. The sites and their numbers did not change.

**Where they disagree, and who is right:**

* **Retail game, 2 sites numbered by neither.** Both are a shared syscall entry,
  `sc` then a sign extend then a branch, right after another function's return.
  Its callers load `r11`, so the entry has no number of its own. Ps3GhidraScripts
  prints and bookmarks them ("Couldn't resolve value of r11"). CellScope lists
  them as `syscall_unknown`. Both right.
* **Retail game, 10 sites (before the last fix).** A first version of the v0.6.2
  fix gave no number to 10 sites Ps3GhidraScripts numbered: CellScope's code walk
  forgets `r11` where two paths meet. `allpaths.py` walked every path into each
  of the 10 and found the same `li r11` value on all of them, the value
  Ps3GhidraScripts gave, whether or not `sc` is assumed to keep `r11`.
  Ps3GhidraScripts was right. CellScope now runs the same all paths check for a
  site its walk cannot number (test:
  `test_paths_that_merge_with_the_same_r11_keep_the_number`), and the 10 agree.
* **PSL1GHT sample, number 146.** Ps3GhidraScripts' `data/syscall.txt` names it
  `sys_time_get_system_time`. psdevwiki and RPCS3's `lv2.cpp` both name 146
  `sys_time_set_current_time`, and the function making the call is PSL1GHT's
  `__librt_settod_r`, which sets the time. CellScope is right.
* **SDK-built PRX, 6 sites only CellScope saw.** They are in three functions that
  Ghidra had not disassembled in the Ps3GhidraScripts run: Ghidra's loader made
  each a one address function, and Ps3GhidraScripts does not apply the PRX's
  relocations (its README says so). `DefinePS3Syscalls` only looks inside function
  bodies, so it never met these `sc`s. CellScope numbers all 6 as 351,
  `sys_memory_get_page_attribute`, and `allpaths.py` finds 351 on every path into
  each. CellScope is right.

Every syscall name either tool gives that the other does not was checked: on the
numbers both name, the names are equal except 146 above.

#### 4. Imports and NID names

| | retail game | PSL1GHT sample | SDK-built PRX |
|---|---|---|---|
| import and export entries | 203 | 166 | 11 |
| CellScope v0.6.1 names | 57 | 166 | 10 |
| CellScope v0.6.1 names that are wrong (do not hash to the NID) | 0 | 100 | 2 |
| CellScope v0.6.2 names | 57 | 72 | 11 |
| CellScope v0.6.2 names that are wrong | 0 | 0 | 0 |
| Ps3GhidraScripts names | 203 | 166 | 11 |
| same name in both | 57 | 72 | 11 |
| named by Ps3GhidraScripts only | 146 | 94 | 0 |
| named by CellScope only | 0 | 0 | 0 |
| different names | 0 | 0 | 0 |

Where the counts come from: `compare_imports.py` reads the list of entries from
the ELF's own import and export tables with its own walker, not CellScope's. Entries
are matched one by one, by the address of the NID word, and each one's NID, library,
kind, direction and address slot are compared. The script fails when CellScope leaves
an entry out, lists one twice, adds one or describes one differently. Run this way on
Dec 15, 2026, the retail game has 203 entries and the PSL1GHT sample 166, all imports,
and CellScope lists every one with the same details. The first version of the script
went through CellScope's own list, and the second matched by NID alone, where a missing
entry and a duplicate could cancel out. Neither could have shown this. Ps3GhidraScripts' names are taken from the `FNID_` labels its script puts on
each NID, which hold only what its `nids.txt` gave, so a name from the ELF's symbols
or from Ghidra's analysis cannot be counted as one of its. The retail game cannot
be shipped, so nobody else can repeat that column. The PSL1GHT column can be
repeated from PSL1GHT's `sys/threadtest` source.

"Wrong" means the name does not hash to the NID, or for the module's own fixed
NIDs (`module_start` and the rest), is not the name RPCS3 gives that NID.

* **No name either tool gives is wrong.** Every one hashes to its NID on the retail game (57 and
  203 names) and the PSL1GHT sample (72 and 166), the ones both agree on included.
  `compare_imports.py` first hashed only the names CellScope did not have. It now
  hashes all of them with its own copy of the hash, and these two programs were run
  through it again on Dec 14, 2026, the PSL1GHT sample once more on Dec 15 after its
  `r2` was fixed. The SDK-built PRX was run through it on Dec 15:
  11 entries, 11 names from each tool, the same 11. The 8 imports hash. The 3 exports
  (`module_start`, `module_stop` and `module_info`) are fixed NIDs that no name hashes
  to, so they are held to RPCS3's list instead and counted apart. For a PRX
  the script reads the entries from the NID labels, not from the file's tables, so
  there it compares the NID at each address and nothing else about the entry.
* **Ps3GhidraScripts names every import here.**
  Its 9,100 entry database names every import here, and CellScope's seed table
  (about 155 entries) names 57 of the retail game's 203. Ps3GhidraScripts is
  better at this, by a wide margin. The README now says so. CellScope cannot copy
  that database: the repository has no license file, so it may not be
  redistributed. The gap is open.
* **PSL1GHT sample, the 100 wrong names v0.6.1 gave.** v0.6.1 took the
  symbol at each import stub as the function's name. PSL1GHT calls the stub for
  `cellPadGetData` `ioPadGetData_stub` (and `__ioPadInit` for `cellPadInit`), so
  those were the stubs' names, not the functions'. v0.6.2 only uses a stub's
  symbol when the name hashes to the NID. 6 of the 100 entries now have their right
  name that way (`sys_config_start` and 5 more), because the descriptors those
  symbols point at are read since the `r2` fix. The other 94 have none.
* **SDK-built PRX, exports.** v0.6.1 named `module_start` and `module_stop` after
  two data symbols that are somewhere else, and left `module_info` unnamed. In this
  PRX a symbol's value is an offset into its section, and v0.6.1 took it for an
  address. v0.6.2 adds the section's address, takes only function symbols, drops
  ELFv1's leading dot, and names the module's fixed NIDs the way RPCS3 does. All three now match Ps3GhidraScripts.

#### 5. Exports with only variables

| | CellScope v0.6.1 | CellScope v0.6.2 | Ps3GhidraScripts |
|---|---|---|---|
| SDK-built PRX (2 functions, 1 variable) | 3 of 3 | 3 of 3 | 3 of 3 |
| synthetic export file (an entry with 0 functions, 2 variables) | 0 of 2 | 2 of 2 | not run (below) |

Ps3GhidraScripts stops on the synthetic file with "Could not find OPD". It takes the
section that holds the entry pointer as `.opd`, by address and not by name
(`AnalyzePs3Binary.java` lines 51 to 62), and the synthetic image has no section
headers to search. It then goes on with address 0 and stops with an exception at line
71, because nothing is mapped there. That says nothing about exports. Its
source settles the question instead: `createExportEnts` reads
`num_func + num_var + num_tlsvar` NIDs for every entry (`AnalyzePs3Binary.java`
lines 591 and 611) and skips none for having no functions, so it handles them.
CellScope did not before v0.6.2. None of the real binaries at hand has such an
entry, and neither has any of the 33 ELFs in RPCS3's `ps3autotests` (`b5cff06`).

#### 6. `ghidra-import` on the retail game

```
cellscope ghidra-import <retail game> --ghidra <Ghidra 12.2> --project ... --overwrite
  functions created/named 18349
  functions from .opd    17501
  library functions named 203      (146 of them by library and NID only)
  library functions typed 122
  r2 ranges set          901
  references injected    81956
  switch tables recovered 211
  syscall sites commented 453
  auto-analysis done in 139s, saved, exit code 0, 319 s in all
```

The times are from the first run. Every later run gave the same counts until the last
round of fixes ([REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), chunk 7e, L5), which changed
three: 913 `r2` ranges, 70,058 references and 204 switch tables before. There are fewer
ranges because 17 functions between others of the second TOC now get its `r2` too. R3-5
then took out 3 references, 81,959 before.

Read back from the saved project: language `PowerPC:BE:64:64-32addr`, 18,350
functions, all 451 numbered `sc` sites disassembled (the 2 shared entries above
are outside every function, so Ghidra leaves them as bytes, with the comment).

**The other programs.** `ghidra-import` now ends with exit code 0 and no errors on the
retail game, the SDK-built PRX and all 22 corpus programs. Before the last fixes it
printed 29 errors on the PRX and applied 1 of its 4 switch tables, and it printed 12 to
935 errors on each of the 11 corpus programs that still have their symbols. It ended
with code 0 all the same. The causes and the runs before and after are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), chunks 7c to 7c3.

#### 7. What this does not settle

* **The text of 17 of Ps3GhidraScripts' 24 issues was not read.** All 24 are
  closed. Issues 1, 5, 10, 19, 22, 24 and 41 were read, the others by title only, so
  a detail in one that bears on a claim may not have been seen.
  Every pull request was checked
  ([PS3GHIDRASCRIPTS_CLAIMS.md](PS3GHIDRASCRIPTS_CLAIMS.md), "The tracker, row by
  row").
* **Ps3GhidraScripts was run on Ghidra 11.4.2 and CellScope on 12.2.** Both READMEs
  ask for the same language family (32 bit addresses) and the same cspec change.
* **The runs in Ghidra and on real programs were made on Linux only.** The tests also run
  on Windows, in CI. Nothing here was run on macOS.

#### 8. Data references, worked out again

`tools/verification/check_references.py` decodes and propagates independently,
using CellScope's function boundaries and TOCs. A subprocess imports CellScope
and supplies its references, switch targets for control flow and ELF image,
including PRX relocation. The descriptor lookup checks consistency of supplied
TOCs. Agreement cannot validate those inputs or prove path feasibility.

```
python3 -m pip install capstone==6.0.0a11
python3 tools/verification/check_references.py src tests/corpus/bin/psl1ght-sys-threadtest.elf
python3 tools/verification/check_references.py src tests/corpus/bin/rust-hello-world-release.elf
```

The 24 programs, measured again after the seventh review:

| Programs | Same | One path | Not settled | Different | Switches verified |
|---|---:|---:|---:|---:|---:|
| retail game | 107,121 | 118 | 10 | 0 | 162 of 211 |
| SDK-built PRX | 8,511 | 9 | 5 | 0 | 2 of 4 |
| 14 PSL1GHT programs | 29,554 | 126 | 42 | 0 | 170 of 178 |
| 8 Rust programs | 18,376 | 0 | 0 | 0 | none |

Anyone can repeat these two:

| Program | Same | One path | Not settled | Different | Switches verified |
|---|---:|---:|---:|---:|---:|
| `psl1ght-sys-threadtest` | 1,661 | 9 | 3 | 0 | 12 of 12 |
| `rust-hello-world-release` | 161 | 0 | 0 | 0 | none |

The 57 that are not settled and the 59 tables it can't follow were traced by hand, and
CellScope is right in each. The table per program and the reasoning are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), "Each open case, traced by hand" and, for the
59th table, "Fifth review". Loop back edges are cut.

"One path" requires two distinct known addresses. Unknown
alternatives alone leave a match unsettled. More than 16 incoming states
are reduced to their common facts. The switch check recognizes local unsigned
guards and straight-line unguarded tables. Unsupported forms are unverified, and give
exit code 1.

So the exit code is 1 on 6 of the 24 programs, and 0 on the other 18, the two in
`tests/corpus/bin` among them. The 6, with the tables the script can't read:

| Program | Unverified tables |
|---|---:|
| retail game | 49 of 211 |
| SDK-built PRX | 2 of 4 |
| `psl1ght-graphics-blitting` | 2 of 15 |
| `psl1ght-graphics-blitting`, stripped | 2 of 15 |
| `psl1ght-sys-msgdialog` | 2 of 14 |
| `psl1ght-sys-msgdialog`, stripped | 2 of 14 |

That makes 59. Each was traced by hand, and CellScope has the right cases in all 59.

The first run of the script was at `ca80d5a`, and it found 84 wrong references: 19 in the
retail game, 3 in the PRX and 62 in the 14 PSL1GHT programs. Their causes and fixes are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), R3-5.

The script also lists 13,765 addresses in the retail game that CellScope does not give.
They are candidates, and nobody has checked them one by one.

The checker forgets the volatile registers after an LV2 call, and keeps an unknown
pointer apart from the address it was loaded from. For a switch it wants one table
address on every path, and looks for branches that skip the limit. A way in that it
can't read leaves the table unverified.

#### 9. What each instruction writes

CellScope has one table of the registers that each PPU instruction writes. The tests check
it on 32,502 instruction words:

| How | Words |
|---|---:|
| Capstone 6 reads the word and has the same registers | 24,390 |
| the same, once the reserved bits are cleared | 7,896 |
| the manuals | 216 |
| nobody | 0 |

The Capstone counts include the adjustments in `tests/capstone_writes.py`.
These cover update bases, multiple loads, condition fields, CTR and XER.
They measure agreement with that corrected register set.

The processor ignores reserved bits (PowerPC Book I, version 2.02, section 1.5.2, page 3).
`tests/data/reserved_fields.tsv` has them for each instruction, with the manual and page.

```
python3 tools/verification/check_sleigh.py /path/to/ghidra_12.2_PUBLIC
```

compares the table with the p-code of Ghidra 12.2 on the same words. Ghidra decodes 32,304
of them. 26,050 are the same. The other 6,254 are 12 kinds of difference, each with its
reason in the script. Most are one slip in Ghidra, which sets a bit of `cr3` where it means
`cr1` behind a float instruction with the record bit.

#### 10. Where a return address goes

A `bl` to code nearby is either a call or a way to read the current address. When the code
there puts the return address back into `lr`, it is a call. `analysis/bitflow.py` follows
the address for that, bit by bit, through every kind of register and the stack.

`tools/verification/check_bitflow.py` runs the same instructions on real values in QEMU
8.2.2 and in Ghidra's p-code, and compares each bit that `bitflow.py` says it knows:

| Check | Size | Wrong bits |
|---|---|---:|
| VMX words in QEMU | 73,656 words, 66,368,512 known bits | 0 |
| VMX words, and the vector loads and stores, in Ghidra's p-code | 3,089 words of the 15 instructions Ghidra has a meaning for, 50,470,869 known bits | 0, but for `lvebx` |
| every kind of instruction QEMU has, a dozen words of each | 4,658 words of 392 forms, 43,733,376 known bits | 0 |
| random sequences in QEMU | 7,481 sequences, 126,733,694 known bits | 0 |
| the same with a call in the middle | 6,726 sequences, 114,121,020 known bits | 0 |
| the loads and stores only the Cell has, against RPCS3's formulas | 352 cases | 0 |

```
cd tools/verification/qemu
powerpc64-linux-gnu-gcc -mcpu=970 -maltivec -O1 -fno-stack-protector -static -o state state.c state.S
cd ../../..
python3 tools/verification/check_bitflow.py words
python3 tools/verification/check_bitflow.py sequences
python3 tools/verification/check_bitflow.py cell
```

On `lvebx` Ghidra and CellScope differ. Ghidra fills the bytes around the loaded one with 0,
and a PS3 loads the whole line. This needs Linux with `gcc-powerpc64-linux-gnu` and `qemu-user`. The tests don't:
`tests/data/qemu_results.tsv` has 2,947 of QEMU's results, 471 of them sequences. The details are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), "Seventh review". None of the 24 programs
reaches this check.

## 5. The v0.6.2 changelog section

#### v0.6.2 (2027-01-01): issue #3

Issue #3 (clienthax, the author of Ps3GhidraScripts) showed that CellScope missed
most syscalls, dropped exports that hold only variables, and said things about
Ps3GhidraScripts that were not true. This release fixes that, and the bugs that
turned up while checking the fixes. I ran the result on 24 programs: a retail game,
22 PSL1GHT and Rust programs, and a PRX built with Sony's SDK. Three of them were also run
through Ps3GhidraScripts, side by side:
[docs/VERIFICATION_v0.6.2.md](docs/VERIFICATION_v0.6.2.md).

Two checks were done outside the test runs: XER read back on a PS3 (it keeps only its
defined bits, so no address can pass through it), and the scripts' yes/no question
clicked in a real Ghidra window, in each of the four combinations of order and answer. Both are at the end of
[docs/REVIEW_FINDINGS.md](docs/REVIEW_FINDINGS.md).

##### Fixed

The six points of issue #3:

- **1. Syscall names.** The wrong names were fixed in v0.6.1. The table now has 112
  numbers, 55 more than before, and psdevwiki and RPCS3 both name the 112 as the
  same calls. 99 are spelled the same in both. The other 13 differ by one leading
  underscore or a version number.
- **2. Syscalls are found in real code.** CellScope only recognized `li r11,N` / `sc` /
  `blr` written back to back, and it found none in the 24 programs. It now finds
  1,442 sites in them and numbers 1,440, from the value `r11` holds there. Where paths
  meet before the `sc`, the number is kept only when the paths it finds load the same
  one. A site whose number can't be worked out is listed as `syscall_unknown`. On the
  retail game that is 453 sites, 451 numbered, and Ps3GhidraScripts gives the same 451
  numbers. The v0.6.1 changelog said the numbers CellScope read were right. In these
  programs it read none, so that said nothing.
- **3. Exports with only variables are kept.** An export entry with no functions was
  dropped with its variables. The NID and address tables of an entry are now checked
  word by word. A table that crosses a gap in memory or runs past the file's
  bytes is rejected with a warning. Before, part of it was read and nothing was said.
- **4. Only documented library entry sizes are read:** 0x1C for exports and 0x2C for
  imports, the two layouts psdevwiki gives. Another size is listed in the warnings
  and not skipped silently, and so are entries that run past the end of the table and
  bytes passed over between entries, zero padding aside. The search stops after 8,192
  steps and then reports the part it did not read.
- **5. Wrong statements about Ps3GhidraScripts are gone.** The README and this changelog
  no longer say CellScope replaces it. 20 statements from earlier versions and 27
  from this one were checked against its source, a run of its scripts, and its history. The
  wrong and unproven ones are removed. The individual rows are in
  [docs/PS3GHIDRASCRIPTS_CLAIMS.md](docs/PS3GHIDRASCRIPTS_CLAIMS.md).
- **6. The README states the NID coverage.** On the retail game, Ps3GhidraScripts'
  database names 203 of 203 imports and CellScope's names 57. The gap itself is still
  open.

Names:

- **An import only takes its name from a symbol when the name hashes to the NID.** A
  stub's symbol is the stub's own name, which PSL1GHT makes up (`ioPadGetData_stub`
  for `cellPadGetData`). v0.6.1 gave 100 wrong names that way in one PSL1GHT program.
- **Import names no longer help decide which NID hash is in use.** An import name must
  pass the PS3's hash. Another hash is used only when the module's exports show it.
- **A module's own exports are named** (`module_start`, `module_stop`, `module_info`
  and three more). Their NIDs are fixed values and not hashes. The names are RPCS3's.
- **Thread-local (TLS) entries are named from thread-local symbols**, when the name
  hashes to the NID.
- **The order of the files in a NID corpus no longer changes the result.** An export is
  better evidence than an import with the same name, and is now kept when the import is
  read first. Folders are read in name order.

Programs that were analyzed or imported wrong:

- **`_start` is found in Rust programs built with rust-ps3.** Their linker step writes
  the entry point's descriptor in the 32 bit form and the others in the 64 bit form, and
  CellScope rejected that one. In the Rust release programs tested, the 198 syscall
  sites in `_start` now belong to it, with the same numbers as before.
- **PSL1GHT programs get the right `r2`.** `r2` points 0x8000 past the start of the TOC,
  and in a small program that is past the end of the mapped data. CellScope rejected
  the function descriptors for that and took a code address for `r2`: 0x103F4 on the
  PSL1GHT test program, where 0x4AA00 is right. Ps3GhidraScripts sets the same value.
  The right `r2` is now found with or without a section table. In the 7 PSL1GHT
  programs tested, the functions that have a descriptor are now found, with their TOC
  references, strings and switch tables. Rust debug builds had an `r2` that was 8 too
  high from the same fault.
- **`ghidra-import` of a PRX built with Sony's SDK works without errors.** Such a PRX
  stores its symbols' values as offsets into their sections, and CellScope and Ghidra's
  ELF loader both took them for addresses. CellScope made functions where there are
  none, and Ghidra laid variables over the code. CellScope now reads the offsets, and
  the copy it loads into Ghidra has addresses in their place. So has the copy that
  `analyze --write-relocated` and `relocs --out` write. On the one such PRX tested,
  `ghidra-import` gave 29 errors, 1 of 4 switch tables and 27,008 instructions in
  v0.6.1. It gives no errors, 4 of 4 and 65,260 now.
- **`ghidra-import` of a PSL1GHT program that still has its symbols works without
  errors.** In these programs a function's symbol points at its descriptor, a small
  record that says where the code is. CellScope read the descriptor as code too and made
  a second function there. Ghidra refused most of them: 424 errors in PSL1GHT's
  `threadtest` sample. Now only the real function is made.
- **A function ends at a call that never returns, also in Rust programs.** When the last
  thing a function did was call a panic, CellScope read on into the next function. It
  now stops at the start of a function it knows from a call, a descriptor or a symbol.
  In the 4 Rust programs with symbols that were tested, 11 to 180 functions ran into
  the next one, and now none do. `ghidra-import` gave 12 to 181 errors on them and now
  gives none. References that were counted for both functions are counted once, so there
  are fewer: 749 and not 987 in the smallest program, with none missing.
- **References no longer get lost behind float, vector and cache instructions.** `lfs f9`
  loads a float register, but CellScope took it for a write of `r9`. It lost the address
  in `r9`, or put the bits of the float there. Float math, vector math, some stores and
  cache hints did the same. On the retail game that hid data and string references
  and 7 of 211 switch tables. 37 references were wrong, and 17
  functions had the wrong `r2`. Signatures and the hook site check made the same mistake.
- **A reference in the body of a loop no longer uses what a register held before the
  loop's test.** Compilers put the test behind the body and jump to it first. CellScope
  read from top to bottom and did not see that the test had changed the register. 19
  references of the retail game and 3 of the SDK-built PRX pointed at the wrong address.
  38 more on the retail game and 8 on the PRX are no longer given, because they can't be
  worked out for certain that way. From v0.6.1 to v0.6.2 the retail game goes from 255,600
  references to 270,159 and the PRX goes from 19,192 to 20,026. The PRX had 19,182
  just before the register fixes.
- **`struct` follows the paths of a function.** It read a function from top to bottom as one
  path. A register that got another value on one path kept it after the paths met, what
  came after a return in the middle was lost, and a load that also moves its base
  (`lwzu r0, 4(r3)` adds 4 to `r3`) gave the fields after it the wrong offset. On the
  retail game CellScope recorded 26,826 field accesses in v0.6.1, 26,832 before the base fix, 29,807 after
  it and 53,348 after the path changes.
- **The entry point of a PSL1GHT program is the address of its code.** It was given as the
  address of its descriptor, 0x10000000. It is 0x103F4 in the 14 tested. A descriptor
  outside the table that names the `r2` of the table is read too.
- **An address in code is not taken for `r2`**, whichever part of the file it comes from:
  the descriptors, the entry point, the module information or the `.toc` section.
- **Without a section table, one odd entry no longer ends the descriptor table.** The entry
  point's 32 bit descriptor, a bad one or padding can be at any position, and the
  descriptors around it are still found. No program tested has one in the middle.
- **`bl .+4` followed by `mflr` is not a call.** It is how code reads its own address.
  CellScope made a function at the `mflr` and cut the one around it in two. A function
  right behind its caller, which keeps `lr` in a register while it calls something, is
  still a function. No program tested has either.
- **A `bc` that always branches is a jump.** The word behind it counted as code that runs,
  so an `sc` word in data there became a syscall site. No program tested has one.
- **Text that runs into the end of a segment is not a string.** 62 references in the 14
  PSL1GHT programs were marked as strings and are plain data.
- **The scripts can put an SDK-built PRX right that you load into Ghidra by hand.**
  Ghidra's loader puts its symbols at the wrong addresses. `PS3_Analyze.py` and
  `PS3_ImportSymbols.py` now move them first, also when auto-analysis ran before. They
  move imported labels and functions. Data that matches what the loader made is cleared
  only when you ask for it. With that cleanup, `PS3_Analyze.py` and auto-analysis, in
  either order, leave the PRX tested with the functions and the code `ghidra-import`
  gives it: no errors, 841 functions, 4 of 4 switch tables and 65,260 instructions. The
  script and then auto-analysis gave 29 errors, 1 and 27,008 in v0.6.1. Without the
  cleanup they give 24 errors, 1 and 27,005. With auto-analysis first and
  `PS3_Analyze.py` second, still without the cleanup, it is 24 errors, 1 and 27,008.
  `ghidra-import` needs no cleanup. For
  `PS3_ImportSymbols.py`, write the symbol file again with this version.
- **`PS3_ImportSymbols.py` reads the code under the data it clears.** After auto-analysis it
  left 38,629 instructions on that PRX until auto-analysis ran again. Now it ends at
  65,004 by itself, in either order. The other 256 are code that only 4 switch tables lead
  to, and this script brings no switch tables.
- **Functions that auto-analysis cut into pieces are put together again, when you ask for
  it.** Ghidra makes a function at each global label inside a function written in assembly,
  4 in the SDK-built PRX. Where a function begins with a branch to its next instruction, it
  makes a thunk of the first and a function of the rest, 11 times in each of 4 Rust
  programs. When auto-analysis ran before `PS3_Analyze.py`, each cut function gave an error.
  Both scripts now list the pieces and leave them, because one you made with F there is the
  same. `--clean-conflicting-data`, or "Yes" in the Ghidra window, removes the ones that
  carry no change of yours, and the function gets its whole body. One with a bookmark or a
  reference of yours stays, too.
- **A function at address 0 keeps the name of its symbol.** The code of a PRX starts there,
  and the symbol was taken for an undefined one. That is one more named function in the
  SDK-built PRX, and nothing else in the 24 programs.

Corrected while this release was in review:

- **The first three outside reviews** gave 44 findings: 29 confirmed and fixed, 15
  rejected with the evidence. They found ways a syscall could get a stale number (a
  branch back to an `sc`, instructions that write `r11` through another field, calls
  that depend on a condition), tables that were only partly checked, and statements that
  went further than the evidence. Two counts in earlier drafts were wrong. The issue #3
  fixes came with 23 new tests, not 22, and 18 of them fail on v0.6.1. Of the 12 syscall
  discovery tests 10 fail there, not 11. Ps3GhidraScripts' pull request 38 did land, so
  33 of its 38 landed and 5 did not.
- **A second review** gave 18 more. 18 were confirmed and 17 are fixed. The last one is
  the limit on what others can check, below. What changed:
  - A function reports the same syscall number as the site inside it.
  - 14 load and store forms that also move their base register were not recognized, so a
    stale number could stay in `r11`.
  - An `sc` word in data that a branch jumps over is not a syscall site.
  - `allpaths.py`, the second check of syscall numbers, fails a path it can't read and
    gives no verdict for an address that holds no `sc`. The docs now say what it can't
    show: it looks for paths the same way CellScope does, so both could miss the same
    one.
  - `compare_imports.py` matches entries by address and not only by NID, hashes the
    names, and fails when an entry is missing, extra or doubled. It knows the 9 fixed
    NIDs.
  - The check against RPCS3's names accepts only one leading underscore more or less, or
    a version number at the end. Before, digits at the end were enough to pass.
- **A third review** gave 17 more. Two of its blocking findings were faults that the
  fixes above had made. 15 are fixed, this text among them. One is the text of the pull
  request, and one is the limit on what others can check, below. The bugs that programs
  can run into are listed above. The rest:
  - One table says which registers an instruction writes, and the parts that track
    registers use it. Before, `lmw` and `lswi` could leave a stale number in `r11`, and
    `lfsu` could leave a switch with too few cases. The table was checked on 32,502
    instruction words: 24,390 with Capstone 6 and the register corrections in
    `tests/capstone_writes.py`, 7,896 the same way once the reserved
    bits are cleared, which the PPU ignores, and 216 with the manuals. Ghidra 12.2's
    p-code was compared too, and each difference has its reason in
    `tools/verification/check_sleigh.py`. The 24 programs tested kept their syscall
    numbers and switch tables.
  - Indexed stores (`stfsx`, `stwx`) give a reference when the address is known: 6 more
    on the retail game and 3 in each of the 14 PSL1GHT programs.
  - A word that another function only reads is not taken for code. No `sc` site in the
    24 programs changed.
  - `tools/verification/check_references.py` decodes and propagates
    independently, using CellScope's function boundaries and TOCs. Its subprocess
    also supplies switch targets and the program image, including PRX relocation.
    In the 24 programs it agrees on 163,562 of 163,872 references and finds none that
    is different. 253 have more than one known address, and CellScope gives one of them.
    For 57 another path loads or works out the address while the program runs. I traced
    those by hand, and 59 of the 393 switch tables, which it can't follow by itself.
  - The scripts that repair an SDK-built PRX could delete data of a type whose name
    starts with `undefined`, and error marks far from what they moved. They now record
    the addresses they free and stay within them.
- **A fourth review** gave 15 more, 4 of them blocking. 12 are fixed. One is the text of
  the pull request, one is the limit on what others can check, below, and one names no
  fault.
  - After an `sc`, CellScope still held what the registers had before, so a switch on the
    result of a syscall could get the bound of an older value. It now forgets `r0` and `r3`
    to `r12` there. Sites, numbers and switch tables of the 24 programs are the same. 107
    calls show fewer known arguments, 35 of them in the retail game, because those values
    were set before a syscall.
  - A `bc` that always branches counted as conditional, so an `sc` word in data behind it
    became a site. No program tested has one.
  - A function right behind its caller that keeps `lr` in a register and calls something was
    not found, or code that reads its own address was cut in two. What goes back into `lr`
    after the call now decides. No program tested has either.
  - The PRX repair deleted data that you could have made yourself. See "Changed".
  - `struct` and the call arguments kept `r3` and others over a call that depends on a
    condition (`bnel`). 2 calls in the 24 programs show fewer float arguments.
  - A load or store with base 0 (`lwz r3, 8(r0)`) used the value in `r0` and not the
    number 0. No program tested has one where that matters.
  - `check_references.py` mixed values of different paths, took an unknown value for a
    second address, and passed a switch table that was cut short.
  - The test of the write table excused words it had never compared. Checking those
    showed two faults: `sc`, `stwcx.` and `stdcx.` without their fixed 1 bit counted as
    instructions, and `lwzu r5, 4(r0)` left an old value in `r0`.
- **A fifth review** gave 11 more, and they are fixed. They changed no result in the 24
  programs.
  - A function that reads or writes thread-local data no longer takes a syscall's name.
    The old rule took such a store for `errno`, and nothing in the code proves that.
  - A callee that copies its return address with `addi r0, r30, 0` or another form that
    changes nothing, or through the stack, was taken for code reading its own address.
  - `struct` and the call arguments kept `r3` and others over a `bcl` that always
    branches to another function.
  - `check_references.py` held registers over a syscall, could take the wrong load slot
    for an unknown pointer, and missed a way into a switch that skips its limit.
    `check_sleigh.py` passed when Ghidra could read fewer of the words.
- **A sixth review** gave 10 more, 3 of them blocking, and they are fixed. They changed no
  result in the 24 programs.
  - A callee that copies its return address in a way CellScope did not know was taken for
    code reading its own address, and a store over part of a saved address was missed.
    The address is now followed through the general registers, `ctr`, the condition
    fields, VRSAVE, `lr`, the float registers and the stack, byte by byte. The 44 kinds of
    PPU instruction that write memory are known with their sizes, and a call keeps only
    what the ABI says it keeps. Ghidra's p-code for the 4,567,662 words that write `r0`
    gives the same list of one-word copies. No program tested reaches this part of the
    check.
  - A syscall wrapper that replaces `r1` no longer takes the syscall's name.
  - `check_references.py` reads the index and the table of a switch in either order and
    wants no way into an unguarded dispatch behind its scaling. Two tests of the fifth
    review could pass for the wrong reason, and one could no longer show a site's number.
- **A seventh review** gave 4 more that hold, and they are fixed. They changed no result in
  the 24 programs. 2 were rejected with the evidence.
  - A callee that copies its return address through a vector register was taken for code
    reading its own address. The address is now followed bit by bit, through vector
    registers as well, whole or in pieces. The VMX instructions were held to what QEMU
    gives on real values, and to Ghidra's p-code where that says what one does. On a
    PS3 `lvebx`, `lvehx` and `lvewx` load the whole 16 bytes, so they count as copies too.
  - A call loses a copy in `r2`, whether it leaves the module or not.
  - The cleanup of `PS3_Analyze.py` and `PS3_ImportSymbols.py` deleted a function inside
    another one that had a bookmark of yours, or a reference of yours to or from it. Both
    keep it now. CellScope's own references don't count as yours.
- The rows of the reviews, with the evidence, are in
  [docs/REVIEW_FINDINGS.md](docs/REVIEW_FINDINGS.md).

##### Added

- **The 112 syscall names are tested against RPCS3.** `tools/check_syscalls.py
  --write-snapshot` saves RPCS3's name for each number in the table (from `lv2.cpp` at
  `33afa21`) to `tests/data/rpcs3_syscalls.tsv`, and the tests hold the 112 entries to
  it.
- **`tools/verification/`**: the scripts used for the comparison, so anyone can repeat it
  on their own files.
- **Two open source programs in `tests/corpus/`**, one Rust and one PSL1GHT, with their
  sources, checksums and license notices. The tests read them.
- **The tests need Capstone 6** (`pip install capstone==6.0.0a11`), for `allpaths.py`
  and `check_references.py`. The latter launches CellScope. Without Capstone those tests fail, so a run can't pass
  with the check left out. CellScope itself still needs nothing but Python.
  `.github/workflows/tests.yml` runs both test runners on Linux and Windows.

##### Changed

- **PRX repair preserves conflicting data by default** and lists each retained
  address and length. For destructive cleanup on the first repair, pass
  `--clean-conflicting-data` to `ghidra-import`, `PS3_Analyze.py`, or
  `PS3_ImportSymbols.py` (after the symbol file). Matching undefined data can
  be user-created. A corrected import normally has nothing to clean. In the Ghidra
  window, where a script can't be given an option, the two scripts ask instead, and
  "No" keeps the data. Their last line says how many pieces were kept.
- **`ghidra-import` takes its options only in full**, so `--clean` or `--over` is an error.
- **`ghidra-import` now exits with code 1 when a part of the import fails.** The last
  lines list each part that failed, and the project is still saved. Before, it exited
  with 0. Use `--allow-errors` to get 0 as before.
- **`ghidra-import` exits with code 2 when the import was not done**, for example without
  Ghidra or with an encrypted file. Those were 1 and 3. `--allow-errors` does not change
  this one.
- **An error of the operating system gives exit code 2**, in `ghidra-import` and the other
  commands: a full disk, for example, or a pipe that closes early. Some left as a
  traceback with exit code 1.
- **A 0x28 export is now reported in the warnings and not read.** v0.6.1 read it.
  psdevwiki only mentions that size, with a question mark and no layout, and RPCS3 has no
  layout for it either. No program tested has one.
- **A function is named after its syscall only when it makes that one call on the paths
  through it and returns its result.** Before the call it may move an argument, widen it
  or set it to a constant. After it, it may widen the result. A thread-local
  access rules out naming because its purpose is unknown. The name
  does not promise that the arguments are passed through: one of the 5 below always
  sends a size of 4. The first draft of this release named 24 functions on the retail
  game, and most of those did more than the call, like a wait loop called
  `sys_timer_usleep`. 5 are named now. No site lost its number or its comment.
- **Syscall sites in Ghidra get a comment** at the `sc` saying which call it makes.
- **For scripts that use the Python API.** `find_syscall_stubs` is replaced by
  `find_syscalls` (with a code analyzer) and `find_syscalls_in_space` (without one). The
  old name still works and warns. `SyscallStub.addr` is now the `sc` instruction, not the
  `li` before it, `SyscallStub.function` is the function that holds it, and `number` is
  None when `r11` is not a known constant there. The JSON export gains a `function` field,
  and its `number` can be null. With `analyze_code=False` syscalls are still reported, by
  the straight-line rule only.

##### What the test numbers rest on

Two facts about the testing that no code can change:

- **The retail game and the SDK-built PRX can't be shared**, so others can't check the
  numbers that come from them. The packet in
  [docs/REVIEW_PACKET_issue3.md](docs/REVIEW_PACKET_issue3.md), section 8, lists what
  rests on them and what anyone can rerun.
- **No real program at hand has an unusual library entry**: an export with only
  variables, a TLS entry, or a size other than 0x1C (exports) or 0x2C (imports). That
  goes for the 24 programs tested and the 33 ELFs in RPCS3's `ps3autotests`. Those entries
  are tested on tables built by hand from psdevwiki's layout.

## 6. The reply drafted for issue #3

Not posted yet. This is my draft.

Thanks for taking the time to go through the code and write this up. You were right on almost the whole list, and checking them properly turned up more problems on my side. Here is what got fixed, what didn't, and why.

**1. Syscall numbers.** Fixed in v0.6.1. You opened this issue on Dec 12, [your post on X](https://x.com/clienthax/status/2131854416189759669) went up a minute later, and I released the fix about 20 minutes after that, with credit to you. The entries are checked against psdevwiki for the names and RPCS3's lv2.cpp for the numbers, and what they disagree on is left out. For v0.6.2 the table goes from 57 to 112 entries under the same rule, and a test holds the 112 to RPCS3's table. 13 of them are spelled a little differently there (a leading underscore or a version number), but they are the same calls.

**2. Syscall discovery.** Fixed. You were right, and it was worse than missing most of them. The strict `li r11,N; sc; blr` match found zero syscalls in the 24 binaries I tested. v0.6.2 finds 1,442 `sc` sites in the same 24 and numbers 1,440 of them, from what r11 holds there, with a check over the paths it finds where paths merge. On the retail game, run beside your scripts on the same file: 453 `sc` sites, both tools number the same 451 with the same numbers, and neither can number the other 2 (a shared entry whose callers set r11). A second check built on Capstone, which runs without CellScope, gets the same number for those 451, and for the 1,440 in the 24 binaries. It follows the same kinds of paths CellScope does, so that backs up the decoding and not the claim that no path was missed.

I also got stricter about naming a function after its syscall. My first version named 24 functions in that game. Most of them did more than the call, like a wait loop that got named `sys_timer_usleep`, so now it names 5. It also leaves a function without a name when it touches thread-local data, because the code doesn't say what that is for. No site lost its number because of that: 451 are still numbered, the other 2 are still listed as unknown, and the 453 get a comment.

**3. Variable-only exports.** Fixed. The checks now cover the NID and address tables an entry uses, word by word, not just the function tables. None of the 24 binaries contains a variable-only entry, and neither do the 33 ELFs in RPCS3's ps3autotests, so this one is tested on a file I built by hand.

**4. Entry sizes.** Fixed. Only the two layouts psdevwiki documents are read now, 0x1C for exports and 0x2C for imports. psdevwiki mentions a 0x28 export with a question mark and no layout, and RPCS3's loader doesn't have one either, so a 0x28 entry gets reported instead of read. Other sizes are reported too, instead of skipped silently. The entries in the 24 programs I tested have one of the two documented sizes, so those reports are only tested on hand-built tables.

**5. The statements about Ps3GhidraScripts.** Fixed. I went through them one by one, checking your source at ea29835, running your scripts unmodified, and going through the history. docs/PS3GHIDRASCRIPTS_CLAIMS.md has a row for each: 20 for what earlier versions said and 27 for what v0.6.2 says. The wrong and unproven ones are removed, including the ones you listed and the MakePpcSig.py mentions. CellScope no longer says it replaces your scripts, because it doesn't. The README credits them as what inspired it.

**6. NID coverage.** Not fixed, but the README now says it plainly. On the retail game your database names 203 of 203 imports and CellScope's names 57. I haven't pulled in nids.txt because the repo has no license file, so I can't redistribute it. If you're open to adding one, I'd like to use it with credit.

Running this on the 24 programs turned up more bugs in CellScope that you didn't list. These are fixed in v0.6.2 too:

- On PSL1GHT programs CellScope set the wrong r2. It took the address of `_start` for it, because the right one points past the end of the data in a program that small. Your scripts end up with the same value on the sample I tested (0x103F4), so it may be worth a look on your side. The right one there is 0x4AA00.
- In Rust programs built with rust-ps3, CellScope missed the `_start` function, because its descriptor is in the 32 bit form while the rest are 64 bit.
- On the one PRX built with Sony's SDK that I tested, `ghidra-import` printed 29 errors and left out 3 of the 4 switch tables. Now it prints 0 and 4 of 4 are there.
- `ghidra-import` also printed errors on PSL1GHT and Rust programs that still have their symbols. The 11 that I tested now import with 0 errors.
- CellScope lost track of a register when a float or vector instruction used the same number. `lfs f9` wiped what it knew about `r9`. On the retail game that hid references to data and 7 of its 211 switch tables.
- In the body of a loop CellScope could use what a register held before the loop's test changed it. 19 references of the retail game pointed at the wrong address because of that.
- The `struct` command gave wrong field offsets after loads like `lwzu`, which also move their base register, and where two paths of a function meet.
- On PSL1GHT programs the entry point was given as the address of its descriptor and not of the code.
- If you load an SDK-built PRX into Ghidra by hand, the scripts now move the symbols that Ghidra misplaces, 1,446 on the one PRX I tested. The data Ghidra put over the code stays unless you say otherwise, because the scripts can't tell it from data of yours. In the Ghidra window they ask, and headless you pass `--clean-conflicting-data`. `ghidra-import` gets it right without that.

One change to know about if you run it from a script: `ghidra-import` used to exit with code 0 even when parts of the import failed. Now that's a 1, and a 2 means the import wasn't done. `--allow-errors` brings back the 0 for failed parts.

Two things I found along the way that you might want to know about:

- On Ghidra 12.2, DefinePS3Syscalls.java doesn't compile: line 250 calls `TaskMonitor.checkCanceled()`, which 12.2 no longer has (it's `checkCancelled()`). Your CI builds the extension without compiling the scripts, so it stays green. I ran your scripts on 11.4.2 for the comparison.
- data/syscall.txt names 146 `sys_time_get_system_time`. psdevwiki and RPCS3 both have 146 as `sys_time_set_current_time`, and PSL1GHT calls it from `__librt_settod_r`.

The fixes are in v0.6.2, released Jan 1 through #4: https://github.com/fl4r3tech/CellScope/releases/tag/v0.6.2 docs/VERIFICATION_v0.6.2.md has the side by side numbers for syscalls, import and export names, and variable-only exports, with each difference I found there. If something in there is still wrong about your project, tell me and I'll fix it.

Thanks again, and thanks for building Ps3GhidraScripts in the first place.

## 7. Review findings

Three outside reviews of this branch at `8bf7d1c` gave 44 findings: 29 were
confirmed and fixed, 15 were rejected because the check showed the code or the
text was already right, or because the reviewer could not open a page. The letter
is the review. The evidence for each row, and the test that holds it, is in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md).

What changed in this packet because of them:

* **0x28 exports are reported, not read** (A12). No source gives their layout.
* **Pull request 38 landed** (A20). 33 of Ps3GhidraScripts' 38 pull requests landed
  and 5 did not, not 32 and 6.
* **23 new tests, not 22** (A25). 18 of them fail on v0.6.1. For syscall discovery
  it is 10 of 12, not 11.
* **5 functions on the retail game are named after their syscall, not 24** (A7). 16
  names went with the first fix and 3 more when the 8 left were held to the same
  evidence. Those functions do more than make the call.
* **Three limits that earlier drafts listed are fixed**: the wrong `r2` on PSL1GHT
  programs (C9), the missed `_start` in some Rust programs, found while checking A26,
  and the errors `ghidra-import` printed on a PRX built with Sony's SDK (R2-15, from a
  second review). So are the errors it printed on PSL1GHT and Rust programs with
  symbols. `ghidra-import` also has exit codes that say when a part failed. The runs
  before and after are in chunks 7a to 7c3 of [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md).
* **The known limitations that earlier drafts listed are fixed** (chunk 7e): references
  lost behind float loads, `struct` after a load that moves its base, the entry point of
  PSL1GHT programs, and an SDK-built PRX loaded into Ghidra by hand (since the fourth
  review only when the cleanup is chosen). What is left is two facts about the test
  files, at the end of section 5.

A second review, of the branch at `da3794e`, gave 18 more findings, 3 of them
blocking: R2-1 to R2-18 in [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md). All 18 were
confirmed. 17 are fixed. R2-18 is a limit that cannot be fixed, described in section 8.

A third review, of the branch at `0935934`, gave 17 more, 4 of them blocking: R3-1 to
R3-17 in [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md). 15 are fixed, the 4 blocking ones among
them. R3-15 is the text of the pull request, which I post separately. R3-17 is the same
limit as R2-18. Since R3-5, data references have a second check that anyone can run.

A fourth review, of the branch at `4c2e8ca`, gave 15 more, 4 of them blocking: R4-1 to
R4-15 in [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md). 12 are fixed, the 4 blocking ones among
them. R4-12 is the text of the pull request, which I post separately. R4-14 is the same
limit as R2-18, and R4-15 says what the reviewer could not run and names no fault.

A fifth review, of the branch at `6b4c2a4`, gave 11 more: R5-1 to R5-11 in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md). They are fixed, and so are 2 things found next
to them. The 24 programs give the same results as before.

A sixth review, of the branch at `506d24d`, gave 10 more, 3 of them blocking: R6-1 to
R6-10 in [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md). They are fixed. Next to R6-1 and R6-2 I
looked for every other way to copy, reload or overwrite a return address and fixed what I
found. The 24 programs give the same results as before.

A seventh review, of the branch at `4903629`, gave 6, and 2 of them were rejected with the
evidence: R7-1 to R7-4, NEW-1 and "XER and FPSCR" in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md). The other 4 are fixed. The return address is now
followed bit by bit, vector registers included, and QEMU runs the same instructions as a
check. The 24 programs give the same results as before.

| ID | Area | Finding | Severity given | Result |
|---|---|---|---|---|
| A1 | Syscall table | All 55 additions match, but 13 entries need a spelling alias, so "every name agreed" overstates it | minor | confirmed, fixed |
| A2 | Syscall tests | The table test pins 8 of 55 additions, and the checker swaps in the RPCS3 alias without checking the canonical name | should fix | confirmed, fixed |
| A3 | Numbering | A backward branch to an `sc` after `r11` changed keeps the first number | blocking | confirmed, fixed |
| A4 | Numbering | Logical ops that write `r11` through the RA field (`xor r11,r3,r4`) are missed | blocking | confirmed, fixed |
| A5 | Numbering | The all paths check does not treat a conditional call (`bnel`) as a call | blocking | confirmed, fixed |
| A6 | Sites | Every primary opcode 17 word is taken as `sc` inside functions | should fix | confirmed, fixed |
| A7 | Wrappers | Any unnamed leaf of up to 24 instructions with one numbered `sc` is renamed | should fix | confirmed, fixed |
| A8 | API | `find_syscall_stubs` is gone, `addr` moved to the `sc`, `number` can be None, and `analyze_code=False` skips syscalls | should fix | confirmed, fixed |
| A26 | Verification | `allpaths.py` reuses CellScope's decoder and predecessor walk, so it shares their mistakes | should fix | confirmed, fixed |
| B3 | Syscall table | Numbers and names not checked against psdevwiki and RPCS3 (reviewer could not open the branch) | blocking | rejected |
| C1 | Syscall table | Listed wrong mappings fixed, checked against RPCS3 | none | rejected |
| C2 | Sites | Adjacent `li; sc; blr` no longer required, synthetic shapes covered | none | rejected |
| C7 | Syscall tests | Unit tests pin a subset and use a stand-in `lv2.cpp`, so a drift of an unpinned entry is not caught | should fix | confirmed, fixed |
| C8 | Syscall table | 341 is seeded while RPCS3 binds the same name at 324 and 341, and 324 is not in the table | minor | rejected |
| A9 | Library tables | Validation checks only the first and last address, so a table over a gap or zeros passes | blocking | confirmed, fixed |
| A10 | Library tables | The harvest filter drops every non-function symbol, losing variable names | blocking | confirmed, fixed |
| A11 | Library tables | Both malformed table tests break the NID and address tables together, and TLS validation is untested | should fix | confirmed, fixed |
| A12 | Entry sizes | The 0x28 export layout is unverified and the test only pads a 0x1C entry | blocking | confirmed, fixed |
| A13 | Entry sizes | `_walk` does not check that the declared header fits, and skips entries silently after a bad one | should fix | confirmed, fixed |
| A14 | Entry sizes | The rejection test does not cover the old 0x1C import size | should fix | confirmed, fixed |
| C3 | Library tables | Variable-only exports kept, both tables sanity checked | none | rejected |
| C4 | Entry sizes | Only documented sizes accepted | none | rejected |
| C9 | Edges | PSL1GHT TOC disclosed, real binaries with 0x28 exports and non 0x2C imports untested | minor | confirmed, fixed |
| A15 | Claims | Data files said to be identical through history, but upstream `54ab5e9` added 28 NIDs, and the pinned commit date is ambiguous | should fix | confirmed, fixed |
| A16 | Tracker row 17 | Title counts cannot show root cause frequency, so the verdict should be unproven | should fix | confirmed, fixed |
| A17 | Tracker row 5 | Issues 5 and 41 hold real TOC evidence, and executables and PRXs need separating | should fix | confirmed, fixed |
| A18 | Tracker rows 12, 14 | Issue 10 contradicts the speculation about NID names and the claim about pointing at the file | should fix | confirmed, fixed |
| A19 | Tracker rows 3, 16 | Issue 22 was a wrong endianness choice and issue 24 a CTF binary with no root cause | should fix | confirmed, fixed |
| A20 | Claims | Absolute statements about all branches, 97 commits and 38 PRs have no published inventory | minor | confirmed, fixed |
| A21 | Reply draft | The reply says "replaces" is gone, but the changelog still has the word, and a README sentence is ambiguous | minor | confirmed, fixed |
| A22 | NID verification | `compare_imports.py` does not hash names both tools agree on | should fix | confirmed, fixed |
| A23 | NID harvest | Names are accepted against any of four hash variants, which makes variant discovery circular | should fix | confirmed, fixed |
| A24 | Coverage | The 203 versus 57 comparison iterates CellScope's own list and cannot find omissions | should fix | confirmed, fixed |
| A25 | Baseline tests | The new tests import `find_syscalls`, which v0.6.1 lacks, and the PR says 22 tests while 23 were added | should fix | confirmed, fixed |
| B1 | Access | Branch and head could not be opened by the reviewer | blocking | rejected |
| B2 | Access | Issue #3 points could not be checked by the reviewer | blocking | rejected |
| B4 | Claims | Packet claims and upstream issue 4 not readable by the reviewer | blocking | rejected |
| B5 | Claims | Upstream issue 5 not readable by the reviewer | blocking | rejected |
| B6 | Claims | Upstream issues 20, 41, 10, 22, 24 not readable by the reviewer | blocking | rejected |
| B7 | Tests | Test files not readable by the reviewer | blocking | rejected |
| B8 | Changelog | PSL1GHT TOC disclosure not checked by the reviewer | blocking | rejected |
| C5 | Claims | Claims removed or reworded, issue evidence is title only | minor | confirmed, fixed |
| C6 | NID database | Coverage gap disclosed, "replaces" gone | none | rejected |
| C10 | Access | Upstream issue bodies were partly unreadable for the reviewer too | unverified | rejected |

## 8. What outsiders can't reproduce

These results rest on files that can't be shared, so nobody outside the project can
check them. Take them as my report and not as evidence you can rerun.

* **The retail game.** 453 `sc` sites, 451 numbered, 5 functions named after their
  syscall, 57 of 203 imports named, and the same file in Ps3GhidraScripts. It is a
  commercial executable. The file can't be shared, and neither can the dumps made from
  it, because they hold the game's names and addresses.
* **The SDK-built PRX.** 7 sites, 11 names, 841 functions, and `ghidra-import` going from
  29 errors to 0 and from 1 of 4 switch tables to 4.
  It is built with Sony's SDK, which can't be shared, for a private project.
* **20 of the 22 PSL1GHT and Rust programs** (982 sites in all 22). They are built from
  public source, but only two of the built files are in this branch, in `tests/corpus/`,
  so the counts of the others can't be checked from it.

What anyone can rerun:

* All the tests, with `pip install --pre capstone==6.0.0a11 pytest`. They use made-up
  binaries and the two programs in `tests/corpus/`, and no others. The logs of the CI runs need a GitHub sign-in.
* The v0.6.1 baseline: `tools/verification/baseline_tests.py 8bf7d1c`.
* The second check of data references and switch tables on those two programs:
  `tools/verification/check_references.py`. VERIFICATION, section 8, describes
  the required inputs and what the answers mean.
* The table of what each instruction writes: the tests do it with Capstone and the manuals,
  and `tools/verification/check_sleigh.py` with your own Ghidra 12.2.
* The Ghidra smoke test: `tools/ghidra_smoke.py`, also on made-up binaries.
* The syscall table against RPCS3's `lv2.cpp`: `tools/check_syscalls.py`.
* The history of Ps3GhidraScripts: `tools/verification/history_audit.py` on a clone.
* The comparison itself, on any decrypted program you own: the scripts and their order
  are in [tools/verification/README.md](../tools/verification/README.md).
