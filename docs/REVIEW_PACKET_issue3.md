# Review packet: issue #3

This packet is for reviewing the issue #3 fixes before v0.6.2 is released. It holds
the issue, the references, the checks behind every statement, the changelog
section, and the reply drafted for the issue. The code changes are in the pull
request and in the comparison against v0.6.1. Nothing here is released yet.

## 1. Issue #3, in full

[Issue #3](https://github.com/fl4r3tech/CellScope/issues/3), "Wrong syscall numbers, missed syscalls and false claims about Ps3GhidraScripts", opened by
clienthax on 2026-12-12. Quoted as written:

````text
I'm the author of Ps3GhidraScripts, which the README says CellScope "replaces". I read through the code, and a lot of it looks like generated output that nobody checked against real data. Details below.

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
* Ps3GhidraScripts issues (24, all closed, read by title on Dec 14, 2026):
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
   (Nov 7, 2026, the newest commit on Dec 14, 2026). Line numbers below are at that
   commit.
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
3. **History, pull requests and issues.** All 97 commits on every branch were
   checked for older versions of each claim. All 38 pull requests (numbers 2 to 62)
   were read from the repository itself (`refs/pull`): 32 landed on `master`, some
   by rebase, so they were matched by content, and 6 did not (2, 30, 38, 40, 53,
   60). The issues page, read on Dec 14, 2026 with the Open filter, lists no open
   issues. The other 24 numbers from 1 to 62 (1, 4, 5, 7, 10, 12, 17, 19 to 25, 28,
   29, 41, 42, 46, 47, 52, 54, 55, 59) are all closed issues: the same page with the
   Closed filter lists exactly these 24, with their titles and comment counts. Their
   text and comments could not be read here, so an issue counts as evidence only
   for what its title says. What the tracker shows for each row is in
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
only for an older version. The data files and the way syscalls and NIDs are found
are the same in every commit checked. `d8893f6` ran to the end on all three real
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
| 6 | README.md:146 | Signatures are "the successor to `MakePpcSig.py`". | wrong as a statement about Ps3GhidraScripts | No file named `MakePpcSig.py`, and no signature script, is in any of its 97 commits on any branch. Where that script comes from is not known here. | Removed. |
| 7 | README.md:440 | "CellScope was inspired by, and replaces, clienthax's `Ps3GhidraScripts`." | "replaces" wrong (see row 1) | | Reworded: started after working with it, which does not replace it, with the import counts. |
| 8 | CHANGELOG.md:156 | "It replaces the Java `Ps3GhidraScripts` extension and, unlike it, handles PRX relocations." | "replaces" wrong. Relocations confirmed | Its README line 5: "Relocations are not currently supported." On the SDK-built PRX (3,602 relocations), Ghidra did not disassemble three functions in its run that CellScope analyzed after relocating (VERIFICATION, section 3). | "replaces" removed. |
| 9 | ghidra_scripts/PS3_MakeSig.py:7 to 10 | "The successor to MakePpcSig.py", and "the old script kept those bytes fixed". | wrong as a statement about Ps3GhidraScripts (see row 6) | | Removed. The comment now says what PS3_MakeSig does. |
| 10 | src/cellscope/analysis/sigs.py:1, 17 to 22 | The same, and "the old script kept those bytes fixed and produced a signature that broke on the next build". | wrong as a statement about Ps3GhidraScripts (see row 6) | | Removed. |
| 11 | src/cellscope/ps3/syscalls.py:3 | "The old toolkit resolved syscalls from a library table." | wrong | `DefinePS3Syscalls` finds every `sc` in every defined function (lines 249 to 256) and works out `r11` with Ghidra's `SymbolicPropogator` (lines 286 to 289). `Data/syscall.txt` only names the number. Run: 451 of 453 `sc` sites on the retail game got a number. | Removed. |
| 12 | src/cellscope/ps3/nid.py:19 to 20 | "the old toolkit hardcoded a NID table and had no way to tell you the table was stale" | wrong | `FnidUtils.loadFnids` (lines 34 to 41) reads `data/nids.txt` at run time. `GetNameForFnid` prints `Missing fnid, module: ...` for every NID it cannot name (line 27). | Removed. |
| 13 | src/cellscope/ps3/nid.py:14 to 15, 35 to 36, 67 | The NID hash is "folklore-documented and has drifted between sources". | unproven | No source was given. Hashing every name in its 9,100 entry `nids.txt` with CellScope's own `nid_for_name` reproduces 9,091. The other 9 are the module NIDs (`module_start`, `module_info`, ...), which are not hashes. | Removed. |
| 14 | src/cellscope/pipeline.py:16 to 17 | "Silent guessing is what made the old toolkit hard to trust" | wrong | Unknown NIDs are printed (row 12). A syscall whose number cannot be worked out is printed and bookmarked (`DefinePS3Syscalls` lines 291 to 293). The retail game run printed and bookmarked 2. | Removed. |
| 15 | src/cellscope/ps3/libraries.py:11 to 13 | "Sony shipped 0x1C, 0x20 and 0x2C variants. Hardcoding one is why the old scripts desynced and produced garbage on unusual modules." | partly | It does use fixed sizes: the entry count is the table size divided by 0x2C for imports and 0x1C for exports (`AnalyzePs3Binary` lines 322, 338, 356, 367, and the same for exports). But 0x20 has no source, every entry in every test binary is 0x2C or 0x1C, and no case of it going wrong was found. | Removed. The docstring now cites psdevwiki and RPCS3 for the sizes. |
| 16 | src/cellscope/ps3/moduleinfo.py:5 to 8 | It "located these structures by trusting one thing: a segment type, or a fixed arithmetic trick on program header 0", and "the whole run failed" on unusual binaries. | partly | It does find them by program header type (`AnalyzePs3Binary` lines 111 to 133), as RPCS3's loader does. No failure was found: it ran on all three real test binaries. It stopped only on the synthetic test image, which has no section headers (it looks for `.opd` by name). | Removed. |
| 17 | src/cellscope/elf/elffile.py:618 | "The old toolkit's most common 'it doesn't work' report is someone feeding it a retail `EBOOT.BIN`." | wrong, by issue titles | Its 24 issues are all closed. Two titles name an eboot ([4](https://github.com/clienthax/Ps3GhidraScripts/issues/4), [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20)). Eight are about a Ghidra version or the scripts not loading ([17](https://github.com/clienthax/Ps3GhidraScripts/issues/17), [21](https://github.com/clienthax/Ps3GhidraScripts/issues/21), [23](https://github.com/clienthax/Ps3GhidraScripts/issues/23), [55](https://github.com/clienthax/Ps3GhidraScripts/issues/55), [59](https://github.com/clienthax/Ps3GhidraScripts/issues/59), [19](https://github.com/clienthax/Ps3GhidraScripts/issues/19), [52](https://github.com/clienthax/Ps3GhidraScripts/issues/52), [54](https://github.com/clienthax/Ps3GhidraScripts/issues/54)). Even if the five crash reports whose text was not read ([7](https://github.com/clienthax/Ps3GhidraScripts/issues/7), [22](https://github.com/clienthax/Ps3GhidraScripts/issues/22), [24](https://github.com/clienthax/Ps3GhidraScripts/issues/24), [42](https://github.com/clienthax/Ps3GhidraScripts/issues/42), [46](https://github.com/clienthax/Ps3GhidraScripts/issues/46)) were all about an eboot, that would make seven, fewer than eight. No pull request mentions `EBOOT` or `SELF`. | Removed. |
| 18 | src/cellscope/errors.py:6 to 7 | The parser's error design is "the whole reason the old toolkit was painful to debug". | unproven | No evidence. An opinion stated as fact. | Removed. |

Note on row 5: the claim is wrong as written. What is true, and what the
verification shows, is narrower: `AnalyzePs3Binary` gives the whole program one
`r2`, the one in the first descriptor, so in a program with more than one TOC the
functions of the second TOC get the first one's value unless `AssignPs3R2FromOpd`
is also run. Its README does not list `AssignPs3R2FromOpd` among the steps.
CellScope does not say this anywhere public. It is recorded here only because it
explains a difference in the comparison.

#### Statements about CellScope's own results that were wrong

Issue #3 also showed that CellScope's statements about itself had not been checked
against real data. These were.

| # | Where (v0.6.1) | Statement | Verdict | Evidence | Done |
|---|---|---|---|---|---|
| A | README.md:79 to 80, syscalls.py docstring | "Syscall stubs, found by their shape (`li r11,N`, `sc`, `blr`), so the result cannot go stale" | wrong | That shape matched 0 `sc` sites in every real test binary (0 of 453 in the retail game, 0 of 53 in the PSL1GHT sample, 0 of 7 in the PRX). | Fixed in v0.6.2. The README now says how syscalls are found. |
| B | README.md:87 to 89, nidharvest.py docstring | The symbol-table join "gives you ground truth" | wrong for imports | In PSL1GHT builds an import's stub symbol is PSL1GHT's name (`ioPadGetData_stub` for `cellPadGetData`), and v0.6.1 used 100 such names as NID names in one sample. In an SDK-built PRX, v0.6.1 named the two module entry points after unrelated local symbols at the same address. | Fixed in v0.6.2. |
| C | syscalls.py comment | The table "is deliberately small rather than pretending to be authoritative" | confirmed for v0.6.1 (57 entries), still small | v0.6.2 has 112 entries, every one the same call in psdevwiki and RPCS3 (99 spelled the same, 13 where RPCS3 adds a leading underscore or a version number). | Kept, reworded. |

#### The tracker, row by row

What Ps3GhidraScripts' pull requests and issues say about each row. "Landed" means
the change is on `master` at `ea29835`. Issues were read by title only (see "How
each statement was checked"), so an issue is listed when its title bears on the
row, and what its text says is not known.

| # | Tracker evidence |
|---|---|
| 1 | Nothing relevant. |
| 2 | Backs it. Pull requests [44](https://github.com/clienthax/Ps3GhidraScripts/pull/44), [45](https://github.com/clienthax/Ps3GhidraScripts/pull/45), [49](https://github.com/clienthax/Ps3GhidraScripts/pull/49), [50](https://github.com/clienthax/Ps3GhidraScripts/pull/50), [51](https://github.com/clienthax/Ps3GhidraScripts/pull/51), [57](https://github.com/clienthax/Ps3GhidraScripts/pull/57) and [58](https://github.com/clienthax/Ps3GhidraScripts/pull/58) (landed) each add Ghidra versions to the build matrix, one `.zip` per version. Issues [23](https://github.com/clienthax/Ps3GhidraScripts/issues/23), [55](https://github.com/clienthax/Ps3GhidraScripts/issues/55) and [59](https://github.com/clienthax/Ps3GhidraScripts/issues/59) ask for builds for newer Ghidra versions. |
| 3 | Backs the "partly" with more cases. The scripts needed changes for Ghidra 9.2 ([2](https://github.com/clienthax/Ps3GhidraScripts/pull/2) and the commits before it, which change which ELF header fields are read), 10.3 (`cbbdf6c`, a changed `ConstantPropagationContextEvaluator` constructor in `DefinePS3Syscalls`), 11.0 (`5f6fd26`, `ExtensionUtils` moved package) and 12.2 (`checkCanceled`, not fixed). [26](https://github.com/clienthax/Ps3GhidraScripts/pull/26) dropped builds before 10.3 "as the API has changed", and [40](https://github.com/clienthax/Ps3GhidraScripts/pull/40) (not merged) is titled "bump ghidra APIs". Issue titles name Ghidra versions it did not work with, [17](https://github.com/clienthax/Ps3GhidraScripts/issues/17) (10.1.3) and [21](https://github.com/clienthax/Ps3GhidraScripts/issues/21) (10.2.2), and scripts not compiling or not showing, [19](https://github.com/clienthax/Ps3GhidraScripts/issues/19), [52](https://github.com/clienthax/Ps3GhidraScripts/issues/52) and [54](https://github.com/clienthax/Ps3GhidraScripts/issues/54). [24](https://github.com/clienthax/Ps3GhidraScripts/issues/24) reports a null from `Data.getComponent(int)`, the call the 9.2 changes were about. Their text was not read. No pull request or issue title mentions `checkCanceled`. Four breaks are shown, not every change. |
| 4 | Verdict holds, evidence corrected. The "Headless mode" section came with [62](https://github.com/clienthax/Ps3GhidraScripts/pull/62) (landed Nov 15, 2026). Its commit message says headless runs without the extension installed used to stop at the first import stub (reproduced here at `d8893f6`), and that runs with the extension installed already worked (the baseline it compares against). The README line numbers were given as 45 to 56. The file has 54 lines. |
| 5 | Nothing that changes it. Issue [5](https://github.com/clienthax/Ps3GhidraScripts/issues/5) is titled "TOC incorrectly parsed on prototype elfs" (opened between Nov 2020 and May 2021, around when `54ff88e` added OPD parsing), and [41](https://github.com/clienthax/Ps3GhidraScripts/issues/41) asks about `r2`. Their text was not read. The verdict rests on the code at `ea29835` and the runs. |
| 6 | Backs it. No pull request or branch mentions `MakePpcSig`. |
| 7 | Nothing relevant. |
| 8 | Backs the relocations part. No pull request mentions relocations, and README line 5 is the same in every commit. Issue [47](https://github.com/clienthax/Ps3GhidraScripts/issues/47) asks how to decompile static libraries. Its text was not read. |
| 9 | Backs it (see row 6). |
| 10 | Backs it (see row 6). |
| 11 | Backs it. [48](https://github.com/clienthax/Ps3GhidraScripts/pull/48) (landed) changes only comment typos in `data/syscall.txt` and `DefinePS3Syscalls.java`, and 62 only changes where `syscall.txt` is found. `d8893f6` numbered every `sc` it reached the same way. |
| 12 | Backs it. The commit message of 62 reports its own test printing the same 76 unknown NIDs with and without the change. Issue [12](https://github.com/clienthax/Ps3GhidraScripts/issues/12) ("New nid") and [10](https://github.com/clienthax/Ps3GhidraScripts/issues/10) (about the script not asking for `nids.txt`) treat the NID table as a file users add to and point the script at. [53](https://github.com/clienthax/Ps3GhidraScripts/pull/53) (Oct 2025, not merged) would rewrite 1,663 names in `nids.txt` as demangled C++ names. It is not part of the published file. |
| 13 | Nothing that changes it. The count of 9,091 is for the published `nids.txt`. If 53 were merged, its 1,663 demangled names would no longer hash to their NIDs as written. |
| 14 | Backs it for `ea29835`. [56](https://github.com/clienthax/Ps3GhidraScripts/pull/56) (landed Apr 9, 2026) prints "Could not create data at" where a failed `createData` used to stop the script, and 62 shows unknown NIDs being printed. Issue [10](https://github.com/clienthax/Ps3GhidraScripts/issues/10) (2021, about the script not asking for `nids.txt`) might describe an older version that went on without names. Its text was not read. |
| 15 | Nothing relevant. No pull request changes an entry size. |
| 16 | Verdict holds, and the failure part has support. Issue [22](https://github.com/clienthax/Ps3GhidraScripts/issues/22) reports a `NullPointerException` because `shData` is null. `Ps3ElfUtils.getSections` (lines 120 to 123) still reads every section header entry without a null check, so a file whose section headers are not where it expects can still stop the run. Issue [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20) reports that the ELF header of an eboot was not found. Before 56 a failed `createData` also stopped the whole run. `d8893f6`, from before 56, ran to the end on all three real binaries. The synthetic image stops both versions at the same call (`applyDataForce` from `handleExec`, line 71), which 56 did not change. |
| 17 | Changes the verdict from unproven to wrong, by issue titles (see the row). Issues [4](https://github.com/clienthax/Ps3GhidraScripts/issues/4) and [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20) are the only titles that name an eboot. |
| 18 | Nothing relevant. |
| A to C | Nothing relevant. These are about CellScope. |

## 4. The verification (docs/VERIFICATION_v0.6.2.md)

### Verifying v0.6.2 end to end, beside Ps3GhidraScripts

This is what was run to check the issue #3 fixes, the numbers it gave, and every
place CellScope and Ps3GhidraScripts disagree, with which one is right and why.
The statements about Ps3GhidraScripts themselves are checked in
[PS3GHIDRASCRIPTS_CLAIMS.md](PS3GHIDRASCRIPTS_CLAIMS.md).

All of it was run on Dec 14, 2026, on Linux, by the maintainer's setup. None of
it has been repeated on another machine yet.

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
`allpaths.py` is the independent check used where the two disagree on a syscall.

**Test binaries.** The same file went to both tools each time.

| Name here | What it is | Why |
|---|---|---|
| retail game | the main executable of a commercial PS3 game, decrypted from the maintainer's own disc copy. Not named and not shipped: CellScope keeps game files out of the repository. | the case that matters |
| PSL1GHT sample | `sys/threadtest` from PSL1GHT, built for CellScope's test corpus (sha256 `c4914474...f97796`) | open source homebrew, with symbols to check answers against |
| SDK-built PRX | a PRX the maintainer built with Sony's SDK for a private project, with symbols. Not shipped. | exports, variables, relocations |
| synthetic export file | `tests/synthetic_varexport.py`: CellScope's synthetic executable plus an export entry with only variables | no real binary at hand has one |

#### 2. CellScope's own tests

```
python3 -m pytest -q
229 passed in 19.35s

python3 run_tests.py   (pytest blocked, the built-in runner)
229 passed, 0 failed, 0 skipped
```

v0.6.1 had 206. The new tests were also run against v0.6.1. Of the 12 syscall
discovery tests, 11 fail there. The one that passes checks that a stray `sc` word
is not reported, which v0.6.1 also got right. Of the 9 table tests, 6 fail. The 3
that pass pin behavior that was already right. The new harvest test fails. Each
of the 8 pieces of the new syscall code was broken in turn, and a test caught
every one.

Ghidra smoke test on Ghidra 12.2, `python tools/ghidra_smoke.py --ghidra ...`:
`53/53 checks passed`, `GHIDRA SMOKE TEST: PASS`.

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
| CellScope v0.6.2 names | 57 | 66 | 11 |
| CellScope v0.6.2 names that are wrong | 0 | 0 | 0 |
| Ps3GhidraScripts names | 203 | 166 | 11 |
| same name in both | 57 | 66 | 11 |
| named by Ps3GhidraScripts only | 146 | 100 | 0 |
| named by CellScope only | 0 | 0 | 0 |
| different names | 0 | 0 | 0 |

"Wrong" means the name does not hash to the NID, or for the module's own fixed
NIDs (`module_start` and the rest), is not the name RPCS3 gives that NID.

* **Every name Ps3GhidraScripts gives that CellScope does not hashes to the NID.**
  Its 9,100 entry database names every import here, and CellScope's seed table
  (about 155 entries) names 57 of the retail game's 203. Ps3GhidraScripts is
  better at this, by a wide margin. The README now says so. CellScope cannot copy
  that database: the repository has no license file, so it may not be
  redistributed. The gap is open.
* **PSL1GHT sample, 100 names v0.6.1 gave and v0.6.2 does not.** v0.6.1 took the
  symbol at each import stub as the function's name. PSL1GHT calls the stub for
  `cellPadGetData` `ioPadGetData_stub` (and `__ioPadInit` for `cellPadInit`), so
  those were the stubs' names, not the functions'. v0.6.2 only uses a stub's
  symbol when the name hashes to the NID.
* **SDK-built PRX, exports.** v0.6.1 named `module_start` and `module_stop` after
  two local labels that share their addresses, and left `module_info` unnamed.
  v0.6.2 takes only function symbols, drops ELFv1's leading dot, and names the
  module's fixed NIDs the way RPCS3 does. All three now match Ps3GhidraScripts.

#### 5. Exports with only variables

| | CellScope v0.6.1 | CellScope v0.6.2 | Ps3GhidraScripts |
|---|---|---|---|
| SDK-built PRX (2 functions, 1 variable) | 3 of 3 | 3 of 3 | 3 of 3 |
| synthetic export file (an entry with 0 functions, 2 variables) | 0 of 2 | 2 of 2 | not run (below) |

Ps3GhidraScripts stops on the synthetic file with "Could not find OPD": it looks
for `.opd` by section name, and the synthetic image has no section headers. Its
source settles the question instead: `createExportEnts` reads
`num_func + num_var + num_tlsvar` NIDs for every entry (`AnalyzePs3Binary.java`
lines 591 and 611) and skips none for having no functions, so it handles them.
CellScope did not before v0.6.2. None of the real binaries at hand has such an
entry.

#### 6. `ghidra-import` on the retail game

```
cellscope ghidra-import <retail game> --ghidra <Ghidra 12.2> --project ... --overwrite
  functions created/named 18349
  functions from .opd    17501
  library functions named 203      (146 of them by library and NID only)
  library functions typed 122
  r2 ranges set          913
  references injected    70058
  switch tables recovered 204
  syscall sites commented 453
  auto-analysis done in 139s, saved, exit code 0, 319 s in all
```

Read back from the saved project: language `PowerPC:BE:64:64-32addr`, 18,350
functions, all 451 numbered `sc` sites disassembled (the 2 shared entries above
are outside every function, so Ghidra leaves them as bytes, with the comment).

#### 7. What this does not settle

* **The PSL1GHT sample's TOC is wrong in both tools.** Both set `r2 = 0x103F4`,
  which is the low half of the first descriptor's 64-bit code address, not a
  TOC. CellScope v0.6.x reads PSL1GHT's 64-bit descriptors as 32-bit ones. This
  does not touch the syscall or NID results above. It is not fixed in v0.6.2.
* **Only the titles of Ps3GhidraScripts' issues were read.** All 24 are closed.
  Their text was not read, so a detail in one that bears on a claim may not have
  been seen. Every pull request was checked
  ([PS3GHIDRASCRIPTS_CLAIMS.md](PS3GHIDRASCRIPTS_CLAIMS.md), "The tracker, row by
  row").
* **Ps3GhidraScripts was run on Ghidra 11.4.2 and CellScope on 12.2.** Both READMEs
  ask for the same language family (32 bit addresses) and the same cspec change.
* **Nothing here was run on Windows or macOS.**

## 5. The v0.6.2 changelog section

#### v0.6.2 (unreleased, in review): issue #3

Issue #3 (clienthax, the author of Ps3GhidraScripts) showed that CellScope missed
most syscalls, dropped exports that hold only variables, and said things about
Ps3GhidraScripts that were not true. Everything below was checked on a retail
game, a PSL1GHT program and a PRX built with Sony's SDK, beside Ps3GhidraScripts
on the same files: [docs/VERIFICATION_v0.6.2.md](docs/VERIFICATION_v0.6.2.md).

##### Fixed

- **Syscalls are found in real code.** Until now CellScope only recognized
  `li r11,N` / `sc` / `blr` written back to back, and no syscall in any of the
  real programs tested has that shape, so it found none. Every `sc` in the
  analyzed code is now a syscall site, numbered from the value `r11` holds there.
  Where two paths meet before the `sc`, the number is kept only when every path
  loads the same one. A site whose number cannot be worked out is listed as
  `syscall_unknown`, not dropped. On the retail game: 453 sites, 451 numbered,
  every number the same as Ps3GhidraScripts gives.
- **The v0.6.1 changelog said the syscall numbers CellScope read were always
  right.** In real programs it read none, so that said nothing.
- **Exports with only variables are kept.** An export entry with no functions
  was dropped with all its variables. The checks also looked only at the
  function tables. They now check every table an entry uses.
- **Only documented library entry sizes are read.** Exports are 0x1C (and 0x28,
  which psdevwiki gives for 64 bit), imports 0x2C, with the sources in
  `libraries.py`. The 0x20, 0x1C and 0x30 sizes CellScope also accepted have no
  source and appear in no program tested. An entry of any other size is now
  listed in the warnings instead of skipped silently.
- **Import names are only taken from a symbol when the name hashes to the NID.**
  A stub's symbol is the stub's name, which PSL1GHT makes up
  (`ioPadGetData_stub` for `cellPadGetData`). v0.6.1 used 100 such names as NID
  names in one PSL1GHT program. In a PRX, the two module entry points were named
  after local labels at the same address. Every import and export name CellScope
  now gives on the test programs is checked against its NID.
- **A module's own exports are named** (`module_start`, `module_stop`,
  `module_info` and three more): their NIDs are fixed values, not hashes. The
  names are RPCS3's.

##### Added

- **55 more syscall names**, 112 in all: every number the test programs use
  that was missing. Each one is named the same by psdevwiki and RPCS3.
- **`tools/verification/`**: the scripts used for the comparison, so anyone can
  repeat it.

##### Changed

- **What CellScope says about Ps3GhidraScripts.** The word "replaces" is gone
  from the README and this changelog. Every statement about it was checked
  against its source, a run of its scripts, and its history. The wrong and
  unproven ones are removed. The checks, one row per statement, are in
  [docs/PS3GHIDRASCRIPTS_CLAIMS.md](docs/PS3GHIDRASCRIPTS_CLAIMS.md).
- **The README states the NID coverage.** On the retail game, Ps3GhidraScripts'
  database names all 203 imports and CellScope's names 57.
- **Syscall sites in Ghidra get a comment** at the `sc` saying which call it
  makes. A function that only wraps one syscall is named after it.

##### Known limitations

- **PSL1GHT programs still get the wrong `r2`.** CellScope v0.6.x reads PSL1GHT's
  64 bit function descriptors as 32 bit ones, so on the PSL1GHT test program it
  sets `r2` to 0x103F4, which is not a TOC. Ps3GhidraScripts sets the same value.
  The syscall and NID results above do not depend on it. It is not fixed in this
  release ([docs/VERIFICATION_v0.6.2.md](docs/VERIFICATION_v0.6.2.md), section 7).

## 6. The reply drafted for issue #3

Not posted. Written for the maintainer to edit and post himself.

Thanks for taking the time to go through the code and write this up. You were right on almost every point, and checking them properly turned up more problems on my side. Here is where each one landed.

**1. Syscall numbers.** Fixed in v0.6.1, which I released the same day as your issue (crediting you after your post on X). Every entry is now checked against psdevwiki for the names and RPCS3's lv2.cpp for the numbers, and anything they disagree on is left out. For v0.6.2 the table goes from 57 to 112 entries, under the same rule.

**2. Syscall discovery.** You were right, and it was worse than missing most of them. The strict `li r11,N; sc; blr` match found zero syscalls in every real binary I tested. In v0.6.2 every `sc` in the analyzed code is a site, numbered from what r11 holds there, with a check over every path where paths merge. On a retail game, run beside your scripts on the same file: 453 `sc` sites, both tools number the same 451 with the same numbers, and neither can number the other 2 (a shared entry whose callers set r11).

**3. Variable-only exports.** Fixed. The checks now cover every table an entry uses, not just the function tables.

**4. Entry sizes.** Fixed. Only the documented sizes are read now (0x1C and 0x28 for exports, 0x2C for imports, sourced from psdevwiki and RPCS3's loader), and anything else is reported instead of skipped silently.

**5. The statements about Ps3GhidraScripts.** I went through every one, checking your source at ea29835, running your scripts unmodified, and going through the history. All 18 rows are in docs/PS3GHIDRASCRIPTS_CLAIMS.md. The wrong and unproven ones are removed, including all of the ones you listed and the MakePpcSig.py mentions.

**6. NID coverage.** You're right. On the retail game your database names all 203 imports and CellScope's names 57. The README now says that plainly. I haven't pulled in nids.txt because the repo has no license file, so I can't redistribute it. If you're open to adding one, I'd like to use it with credit.

"Replaces" is gone from the README and the CHANGELOG.

Two things I found along the way that you might want to know about:

- On Ghidra 12.2, DefinePS3Syscalls.java doesn't compile: line 250 calls `TaskMonitor.checkCanceled()`, which 12.2 no longer has (it's `checkCancelled()`). Your CI builds the extension without compiling the scripts, so it stays green. I ran your scripts on 11.4.2 for the comparison.
- data/syscall.txt names 146 `sys_time_get_system_time`. psdevwiki and RPCS3 both have 146 as `sys_time_set_current_time`, and PSL1GHT calls it from `__librt_settod_r`.

The fixes are up for review in #4 before v0.6.2 goes out. docs/VERIFICATION_v0.6.2.md has the side by side numbers and every place the two tools disagree. If anything in there is still wrong about your project, tell me and I'll fix it.

Thanks again, and thanks for building Ps3GhidraScripts in the first place.
